// Output-only raw provenance projection. No production, guard or predicate
// receives this data. Semantic resolution and all invariants run before here.
import {literalFromSemantic,rawSourceSpan,sourceLiteral,sourceByteSpan,sourceLength,normalizeTDG} from './normalization-r6.mjs';
const literalKeys=new Set(['name','entityName','parent','organization','city','state','street','locality','branch','location','section','query','raw','team','venue']);
let activeType=null,closedTypes=new Set(),opaqueTypePrefix=null,activeSection=null,closedSection=false,opaqueSection=false,opaqueSectionPrefix=null,branchRawSpellings=new Map(),structuralSpellings=new Map(),identitySpellings=new Map();
// Output field -> existing selected typed source owners. These are parser slot
// identifiers, not language vocabulary. Mirrors use the same owners as fields.
const owners={
 entity:['entityName','entityReferenceR8'],
 source:['sourcePage','searchPublisherR6','officialSearchOwnerR7'],
 type:['type','outputMember','calendarKindR8'],
 section:['section'],query:['query'],
 location:['location','calendarKindR8','calendarGeographyR10'],
 city:['entityCity','entityLocationR8','city'],state:['state'],
 street:['entityStreet','entityStreetR8','attributes'],
 locality:['entityLocalityR10','attributes'],
 venue:['entityVenueR8'],organization:['organization'],
 branch:['entityQualifierR8','entityVenueR8','entityName','entityReferenceR8'],attributeBranch:['attributes'],
 entityLocation:['entityLocationR8','entityCity'],
 entityGeography:['entityNearR10'],exclusions:['entityExclusionsR8'],
 calendarNamedLocation:['calendarNamedLocationRelationR10','calendarKindR8','location','section'],
 calendarGeography:['calendarGeographyR10'],calendarBranch:['calendarBranchR9'],
 team:['calendarTeamR8'],
 result_publisher:['searchResultPublisherR8'],link_publisher:['searchOutputPublisherR8'],source_book:['searchSourceBookR9'],
 attributes:['attributes','calendarAttributesR8','outputMember']
};
let selectedSpans=[],entityOwners=owners.entity,derivedOwners={};
function literal(value,kind='name',expected,role='entity'){
 const slots=role==='entity'?entityOwners:derivedOwners[role]??owners[role]??[];
 return literalFromSemantic(value,kind,expected,selectedSpans.filter(s=>slots.includes(s.slot)).map(s=>s.sourceUTF16Span));
}
function fieldOwner(value,key,parent,role){
 if(value&&typeof value==='object'&&!Array.isArray(value)){
  if(value.witness?.kind==='entity_predicate')return ({reference:'entity',anaphor_binding:'entity',branch:'branch',geography:'entityGeography',exclusions:'exclusions'})[value.kind]??role;
  if(value.witness?.kind==='calendar_predicate')return ({named_location:'calendarNamedLocation',geography:'calendarGeography',branch:'calendarBranch',team:'team'})[value.predicate]??role;
  if(value.witness?.kind==='search_requirement'&&owners[value.kind])return value.kind;
 }
 if(key==='population')return 'population';
 if(parent.kind==='LOCATION')return 'location';
 if(key==='entity'||parent.kind==='ENTITY')return 'entity';
 if(['sourcePages','sourceAuthorities','page'].includes(key)||key==='owner'&&parent.witness?.kind==='publisher_authority')return 'source';
 if(key==='attributes'||parent.kind==='ATTR')return 'attributes';
 if(key==='entityName')return 'entity';
 if(key==='query'||parent.kind==='QUERY')return 'query';
 if(key==='section'||parent.kind==='SECTION')return 'section';
 if(key==='type'||parent.kind==='TYPE')return 'type';
 if(['city','state','street','locality','venue','organization','team'].includes(key))return key;
 if(key==='location'||parent.kind==='LOCATION')return role==='entity'?'entityLocation':'location';
 if(key==='branch'&&['entity','attributes'].includes(role))return 'attributeBranch';
 return role;
}
function projectContract(value,key='',parent={},role='entity',query=null){
 role=fieldOwner(value,key,parent,role);
 if(Array.isArray(value))return value.map(v=>projectContract(v,key,parent,role,query));
 if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,projectContract(v,k,value,role,query)]));
 if(typeof value!=='string')return value;
 // QUERY is an opaque source operand, not an identity spelling. Both its
 // population field and obligation mirror use the same exact source slice.
 if(query&&(key==='query'||key==='want'&&parent.kind==='QUERY'))return query.want;
 if((key==='type'||key==='want'&&parent.kind==='TYPE')&&value===activeType){
  return opaqueTypePrefix?literal(opaqueTypePrefix,'name',undefined,'type')+value.slice(opaqueTypePrefix.length):value;
 }
 if((key==='section'||key==='want'&&parent.kind==='SECTION')&&value===activeSection){
  if(opaqueSection)return literal(value,'name',undefined,'section');
  if(closedSection)return value;
  if(opaqueSectionPrefix)return literal(opaqueSectionPrefix,'name',undefined,'section')+value.slice(opaqueSectionPrefix.length);
 }
 if(key==='raw'&&branchRawSpellings.has(value))return branchRawSpellings.get(value);
 if((literalKeys.has(key)||key==='want'&&['QUERY','SECTION','LOCATION'].includes(parent.kind)||key==='value'&&['location','named_location','geography','result_publisher','link_publisher','source_book'].includes(parent.kind))){
  if(structuralSpellings.has(value)&&(key==='raw'||key==='entityName'||key==='name'&&(parent.disambiguators||parent.kind==='ENTITY')))return structuralSpellings.get(value);
  return literal(value,key==='query'||key==='want'&&parent.kind==='QUERY'?'query':'name',identitySpellings.get(value),role);
 }
 // Open name-qualified TYPE values retain literal prefix spelling. Closed
 // lexical kinds are resolved by their dictionary and retain canonical casing.
 return value;
}
function provenance(obj){
 if(Array.isArray(obj))return obj.map(provenance);
 if(!obj||typeof obj!=='object')return obj;
 const out=Object.fromEntries(Object.entries(obj).map(([k,v])=>[k,provenance(v)]));
 if(obj.sourceUTF16Span){const [a,b]=obj.sourceUTF16Span;out.sourceUTF16Span=rawSourceSpan(a,b);out.sourceUTF8Span=sourceByteSpan(a,b);if('clause'in obj)out.clause=sourceLiteral(a,b);if('text'in obj)out.text=sourceLiteral(a,b);}
 return out;
}
export function projectResult(result,view,G={}){
 let out=provenance(result);
 selectedSpans=(result.sidecar.claims??[]).flatMap(c=>c.slotSpans??[]);
 derivedOwners=result.sidecar.projectionOwners??{};
 // Explicit source-owner resolution can supply the selected entity. Its source
 // span is used only when the selected contract actually binds that identity.
 const sourceOwner=result.contract?.sourcePages?.find(p=>p.owner?.kind==='named_publisher')?.owner?.name;
 const entityName=result.contract?.entity?.name;
 entityOwners=sourceOwner&&entityName&&(entityName===sourceOwner||entityName.startsWith(sourceOwner+"'s "))?[...owners.entity,...owners.source]:owners.entity;
 try{
  closedTypes=new Set([...Object.values(G.event_types_v2??{}),...Object.values(G.search_types_v2??{}),...Object.values(G.calendar_kinds_r3??{})].filter(x=>typeof x==='string').map(normalizeTDG));
  activeType=result.contract?.population?.type;
  activeSection=result.contract?.population?.section;
  const sectionLabels=new Set([...(G.constituentLexicons?.section_labels_r4??[]),...Object.keys(G.calendar_sections_r3??{}),...Object.values(G.calendar_sections_r3??{}),...Object.values(G.search_types_v2??{}),...Object.values(G.rules??{}).flatMap(rules=>rules.map(r=>r.set?.section).filter(Boolean))].map(normalizeTDG));
  opaqueSection=!!activeSection&&(result.sidecar.claims??[]).some(c=>(c.slot==='section'||c.slots?.includes('section'))&&['"',"'"].some(q=>c.clause?.includes(q+activeSection+q)));
  closedSection=!opaqueSection&&sectionLabels.has(activeSection);opaqueSectionPrefix=null;
  if(activeSection&&!closedSection&&!opaqueSection){
   const prefix=(G.calendar_section_qualifiers_r4??[]).map(normalizeTDG).sort((a,b)=>b.length-a.length).find(p=>activeSection.startsWith(p+' ')&&sectionLabels.has(activeSection.slice(p.length+1)));
   if(prefix){if(!/'s$/u.test(prefix))throw Error('ambiguous_section_label');opaqueSectionPrefix=prefix;}
  }
  // Opaque TYPE prefixes are identified by the existing typed production,
  // never by whether the source prefix happens to be capitalized.
  const readers=new Set((result.sidecar.claims??[]).flatMap(c=>(c.via??[]).flatMap(v=>{
   const [rule,index]=v.split(':');return (G.rules?.[rule]?.[Number(index)]?.seq??[]).filter(n=>n&&typeof n==='object'&&n.slot).map(n=>n.slot);
  })));
  opaqueTypePrefix=null;
  if(activeType){
   const legacy=(G.constituentLexicons?.legacy_kind_qualifiers_r4??[]).map(normalizeTDG).find(p=>activeType.startsWith(p+' '));
   const declared=(G.calendar_kind_qualifiers_r4??[]).map(normalizeTDG).sort((a,b)=>b.length-a.length).find(p=>activeType.startsWith(p+' '));
   if(declared)opaqueTypePrefix=declared;
   else if(readers.has('legacyTypeR3')&&legacy)opaqueTypePrefix=legacy;
   else if(readers.has('calendarNamedKindR9')){
    const named=result.contract?.calendarConstraints?.find(p=>p.predicate==='named_location'&&p.value?.name&&activeType.startsWith(p.value.name+' '+p.value.kind+' '))?.value;
    opaqueTypePrefix=named?named.name:activeType.replace(/ (?:event|meeting)$/u,'').replace(/(?<=(?:university|college|institute|school|academy)) campus$/u,'');
   }
  }
  structuralSpellings=new Map();identitySpellings=new Map();branchRawSpellings=new Map();
  // A typed branch's head is closed vocabulary; only its explicit name is opaque.
  for(const p of result.contract?.entityPredicates??[]){
   const d=p.kind==='branch'?p.value:null;
   if(d?.raw)branchRawSpellings.set(d.raw,d.name?d.raw.replace(d.name,literal(d.name,'name',undefined,'branch')):d.raw);
  }
  // Descriptions are closed semantic predicates. Their raw source remains in
  // the sidecar; case cannot change the description or any mirrored predicate.
  const ref=result.contract?.entityPredicates?.find(x=>x.kind==='reference')?.value;
  if(ref){
   const d=ref.description;
   if(d&&typeof d==='object'&&d.raw){
    let spelling=d.raw;
    if(d.name)spelling=spelling.replace(d.name,literal(d.name));
    structuralSpellings.set(d.raw,spelling);
    if(ref.kind==='named_parent_description')identitySpellings.set(result.contract.entity.name,literal(ref.parent)+"'s "+spelling);
    else structuralSpellings.set(result.contract.entity.name,spelling);
   }else if(ref.kind==='site_bound_description')structuralSpellings.set(result.contract.entity.name,result.contract.entity.name);
  }
  let query=null;
  if(result.sidecar.rawQuery!==undefined){
   const [a,b]=result.sidecar.sourceUTF16Span,rawQuery=sourceLiteral(a,b);
   // PROOF-SPEC :7345, :7354: QT-1 may remove only the actual final quoted
   // source character. Case, width, spacing and every other byte are opaque.
   const removedMark=result.sidecar.quoted&&(G.quote_terminal?.terminal_marks??[]).includes(rawQuery.at(-1))?rawQuery.at(-1):null;
   const want=removedMark?rawQuery.slice(0,-1):rawQuery;
   query={rawQuery,rawQueryUTF8Hex:Buffer.from(rawQuery).toString('hex'),want,queryWantUTF8Hex:Buffer.from(want).toString('hex'),
    reading:removedMark?'QT-1':'Q-LITERAL',removedMark};
  }
  out.contract=projectContract(result.contract,'',{},'entity',query);
  if(out.contract?.entity){const ref=out.contract.entityPredicates?.find(x=>x.kind==='reference')?.value;
   if(ref?.kind==='site_bound_description'&&ref.entityType===result.contract.entity.name&&!ref.description){out.contract.entity.name=result.contract.entity.name;}
   if(ref?.kind==='named_parent_description'&&out.contract.entity.name===result.contract.entity.name&&result.contract.entity.name.includes("'s ")){out.contract.entity.name=ref.parent+"'s "+ref.description.raw;}
   for(const o of out.contract.obligations)if(o.kind==='ENTITY')o.name=out.contract.entity.name;
  }
  out.partialObligations=projectContract(result.partialObligations,'',{},'entity',query);
  if(query)Object.assign(out.sidecar,query);
 }catch(e){out.admitted=false;out.outcome='not admitted';out.contract=null;out.reasons=[{code:e.message}];}
 return out;
}
