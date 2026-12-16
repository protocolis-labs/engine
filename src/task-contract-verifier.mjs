// D-311. Host proposals are data, never binding authority or page evidence.
import { canonicalTaskJSON, deepFreeze, normalizeTaskSite, normalizeTaskHostname, taskDigest } from './task-binding.mjs';
import { grammar as G, frozenReadRule, frozenReadSlot, frozenReadPrefixes, frozenFinalizeConstituents, frozenCompileSemantic, frozenNever } from './task-done-grammar/harness.mjs';
// The frozen harness reads its grammar data through a computed path (its own folder joined with the file's name), which
// a packer that follows references cannot see. This literal names the same file, so the data ships with its reader
// (the release builder's closure follows it; package.json names it). Nothing reads through this constant.
const TASK_DONE_GRAMMAR_DATA = new URL('./task-done-grammar/grammar-v2.json', import.meta.url);
import { withSemanticSource, normalizeTDG, quotePair, sourceLiteral } from './task-done-grammar/normalization-r6.mjs';
import { projectResult } from './task-done-grammar/r11-source-projection.mjs';
import { specificRefusalDiagnostics } from './task-refusal-diagnostics.mjs';
import { predicateBearingWords } from './task-done-grammar/predicate-classes-r5.mjs';
import { typeNoun } from './pure/task-type-noun.mjs';
import { compileTaskContract } from './task-contract.mjs';
import { createTieredAdmission, closedSectionSourceMeaning } from './task-contract-tier2.mjs';


const json=canonicalTaskJSON, clone=structuredClone;
const roots=Object.freeze({...G.constituentRoots});
export const TASK_CONSTITUENT_KINDS=Object.freeze(Object.keys(roots));
// A deliberately closed subset of frozen neutral/polite literals. Prepositions
// that assign a role (in/on/at/from/for/by/of/with) must travel with that claim.
// DR-121 R2: the walk's kind vocabulary opens only for the binding's own proposed
// type noun, in its canonical singular (the pure module's reading). An unseeded
// walk keeps its closed vocabulary byte-for-byte; a seeded noun adds exactly one.
// CERT8 (DR-121 R2, the integration): a binding with no proposed contract (admission against the task) is seeded by the
// engine's own reading of the task text (the v1 compiler's population type), so "find packages about json" admits
// "package" exactly as a proposal naming it would; a generic results noun reads as no type and seeds nothing.
const seededTypeNoun=binding=>{
 let type=binding?.contract?.population?.type;
 if(typeof type!=='string'&&typeof binding?.text==='string'){
  try{type=compileTaskContract(binding.text,{site:binding.site,anchor:binding.anchor})?.contract?.population?.type;}catch{type=undefined;}
 }
 return typeof type==='string'&&type&&typeNoun({op:'canonical',noun:type}).singular!==null?type:undefined;
};
export const TASK_FUNCTION_WORDS=Object.freeze(['the','their','its','and','please','kindly','pls']);
const functions=new Set(TASK_FUNCTION_WORDS), delimiters=new Set(['.',',','?',':',';','!','—','–','(',')']);
// Measured frozen readers refuse these leading articles while accepting the
// same closed operand without them. Opaque names, owners and other readers are
// deliberately excluded; a/an are not globally unclaimed function words.
const articleEdgePairs={COUNT_POSITION:new Set(['the']),
  KIND:new Set(['the','an']),ATTRIBUTE:new Set(['a'])};
const articleEdgeData={COUNT_POSITION:new Set(['selection']),
  KIND:new Set(['type','genericReferenceR3','attributes']),ATTRIBUTE:new Set(['attributes'])};
const edgePunctuation=new Set([',',';',':','!','?','.']);
const tokens=text=>[...text.matchAll(/[\p{L}\p{M}\p{N}]+(?:['’][\p{L}\p{M}\p{N}]+)*|[^\s]/gu)]
  .map((m,id)=>({id,text:m[0],span:[m.index,m.index+m[0].length],sourceUTF16Span:[m.index,m.index+m[0].length],
    sourceUTF8Span:[Buffer.byteLength(text.slice(0,m.index)),Buffer.byteLength(text.slice(0,m.index+m[0].length))]}));
const object=x=>x&&Object.getPrototypeOf(x)===Object.prototype;
const semantic=c=>{const out=clone(c);delete out.source;for(const o of out.obligations??[])delete o.source;return out;};
export const sameTaskContract=(a,b)=>json(semantic(a))===json(semantic(b));
function firstDifference(a,b,path='contract',values=null) {
  if(a===b)return null;
  if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b)){
    if(values)Object.assign(values,{engineValue:a??null,proposalValue:b??null,
      enginePresent:a!==undefined,proposalPresent:b!==undefined});
    return path;
  }
  for(const k of [...new Set([...Object.keys(a),...Object.keys(b)])].sort()){
    const difference=firstDifference(a[k],b[k],`${path}.${k}`,values);if(difference)return difference;
  }
  return null;
}
// D-320 / D-322 P1: admission-only, closed draft promotion. These tables are
// the frozen readers' data, including values with no observed development row.
// No requirement, mirror, citation, array order or grammar byte is rewritten.
const promotionBaseFields=new Set(['schema','closed','family','site','population','entity','formFields','selection',
  'attributes','order','method','guards','singletonOfferRequired','singletonOfferType','availabilityBranch','obligations',
  'source','answerPolicy','answerFormat']);
const promotionMirrors={calendarConstraints:['CALENDAR_CONSTRAINT'],selectionSemantics:['SELECTION_SEMANTICS','semantics'],
  searchRequirements:['SEARCH_REQUIREMENT','requirement'],sourcePages:['SOURCE_PAGE','page'],publicListings:['PUBLIC_LISTING'],
  sourceAuthorities:['SOURCE_AUTHORITY'],attributeQualifiers:['ATTRIBUTE_QUALIFIER'],entityPredicates:['ENTITY_PREDICATE','predicate']};
const promotionEntityPages=new Set(['contact','main_contact','general_contact','admissions_contact','undergraduate_admissions_contact',
  'university_contact','campus_contact','location','branch_location','hospital_location','library_location','branch',
  'branch_information','individual_branch_information','visit','visit_information','visitor','visitor_information','directions',
  'visitor_directions','entity_page','hospital_information','campus_information','website']);
const promotionPopulationPages=new Set(['calendar','events_calendar','events_listings','concert_calendar','concert_listings',
  'city_calendar','council_calendar','meetings_calendar','dated_meeting_listings','tournament_calendar','exhibition_listings',
  'fixtures','schedule','programme','whats_on','public_notices']);
const promotionEntityTypes=new Set(['service centre','service center','university','museum','library','restaurant','hospital','agency',
  'council','organization','office','building','branch','campus','site','location','city','venue','orchestra','club','league','zoo',
  'government','gallery','school','airport','institution']);
const promotionPopulationOwnerTypes=new Set(['university','museum','library','venue','orchestra','club','league','organization',
  'restaurant','zoo','government','gallery','school','hospital','airport','institution']);
const promotionDescriptorKinds=new Set(['visitor entrance','entrance','galleries','service centre','service center','restaurant','shop',
  'cafe','library','hospital','campus','site','branch','museum building','building','location','contact center','contact centre','office',
  'admissions office','undergraduate admissions office','undergraduate admission','library building','museum location','contact']);
const promotionSearchKinds=new Set([...Object.values(G.search_types_v2??{}),...Object.values(G.constituentLexicons?.search_kind_aliases??{}),
  ...Object.entries(G.member_types??{}).map(([kind,forms])=>kind==='clinic'?'health clinic':forms[0]),
  'page','product','collection record','encyclopedia entry','business listing','library page','website page','research news',
  'university page','museum page','documentation page','artwork','book record','section','article','news','recipe','webpage','story']);
// DR-121 R2: beside the closed tables, a common noun in its canonical singular
// (the pure module's reading) is an admitted search kind for promoted requirements —
// never a phrase headed by a generic results noun (R1: it names the results).
const promotionSearchKind=value=>typeof value==='string'&&(promotionSearchKinds.has(value)
 ||typeNoun({op:'canonical',noun:value}).singular===value&&!typeNoun({op:'canonical',noun:value.split(' ').at(-1)}).generic);
const promotionCalendarKinds=new Set([...Object.values(G.event_types_v2??{}),...Object.values(G.calendar_kinds_r3??{}),
  'exhibition','event','concert','performance','talk','lecture','tour','program','group','game','fixture','meeting','hearing',
  'conference','workshop','discussion','occurrence','screening','match','activity','storytime']);
const promotionCalendarModifiers=[...(G.calendar_kind_qualifiers_r4??[]),'gallery','calendar','public theater','public music','public science','family','artist','adult book',
  'teen','English conversation','Division I FBS football','NFL','scheduled','public','arts','film','adult',"children's",'home football',
  'football',"women's first-team",'City Council committee','dated zoo event','scheduled event','exhibition','library','committee',
  'classical','ballet','author','museum','opera','science','community','campus','chamber','jazz','dance','theater','theatre','educational','sports'];
const promotionExclusions=[{kind:'entity_kind',value:'cafe'},{kind:'other_location'},{kind:'contact_scope',value:'systemwide'},
  {kind:'contact_scope',value:'specialty_department',role:'phone'},
  {kind:'individual_contact',value:'admission_officer',role:'organizational_email'}];
const promotionText=v=>typeof v==='string'&&v.trim().length>0;
const promotionShape=(v,required,optional=[])=>object(v)&&required.every(k=>Object.hasOwn(v,k))
  &&Object.keys(v).every(k=>required.includes(k)||optional.includes(k));
const promotionEqual=(a,b)=>a!==undefined&&b!==undefined&&json(a)===json(b);
const promotionWitness=(v,kind)=>promotionEqual(v,{kind,required:true,structured:true});
function promotionCalendarKind(value) {
  return promotionCalendarKinds.has(value)||typeof value==='string'&&promotionCalendarModifiers.some(m=>
    value.startsWith(m+' ')&&promotionCalendarKind(value.slice(m.length+1)));
}
function promotionOwner(owner,{population=false}={}) {
  if(!object(owner))return false;
  if(owner.kind==='named_publisher')return promotionShape(owner,['kind','name'])&&promotionText(owner.name);
  return ['bound_site','selected_entity'].includes(owner.kind)&&promotionShape(owner,['kind'],['entityType'])
    &&(!Object.hasOwn(owner,'entityType')||(population?promotionPopulationOwnerTypes:promotionEntityTypes).has(owner.entityType))
    &&(!population||owner.kind!=='selected_entity'||!Object.hasOwn(owner,'entityType'));
}
function promotionDescriptor(v) {
  return promotionShape(v,['raw','kind'],['name','selection','entityType','scope'])&&promotionText(v.raw)
    &&promotionDescriptorKinds.has(v.kind)&&(!Object.hasOwn(v,'name')||promotionText(v.name))
    &&(!Object.hasOwn(v,'selection')||['main','original'].includes(v.selection))
    &&(!Object.hasOwn(v,'entityType')||promotionEntityTypes.has(v.entityType))
    &&(!Object.hasOwn(v,'scope')||v.scope==='visitor');
}
function promotionReference(v,c) {
  if(!object(v))return false;
  if(v.kind==='source_owner')return promotionShape(v,['kind','name','entityType'])&&promotionText(v.name)
    &&promotionEntityTypes.has(v.entityType)&&c.sourcePages?.some(p=>p.owner?.name===v.name);
  if(v.kind==='named_parent_description')return promotionShape(v,['kind','parent','description'])
    &&promotionText(v.parent)&&promotionDescriptor(v.description);
  if(v.kind!=='site_bound_description'||!promotionShape(v,['kind'],['entityType','description','scope']))return false;
  return (!Object.hasOwn(v,'entityType')||promotionEntityTypes.has(v.entityType))
    &&(!Object.hasOwn(v,'scope')||v.scope==='client')&&(!Object.hasOwn(v,'description')||promotionDescriptor(v.description)
      ||['undergraduate admission','undergraduate admission office','undergraduate admissions office','graduate admissions office',
        'admissions office','general office','office'].includes(v.description));
}
function promotionSearchRequirement(r,c) {
  if(!promotionShape(r,['kind','value','site','scope','witness'])||r.scope!=='population'||c.family!=='F-A'
    ||c.method!=='prescribed_search'||!promotionWitness(r.witness,'search_requirement'))return false;
  const v=r.value,attrs=c.attributes??[],p=c.population??{};
  switch(r.kind){
    case 'result_publisher':return promotionText(v);
    case 'link_publisher':return promotionText(v)&&attrs.some(a=>a.role==='url');
    case 'query_match':case 'display_literal':case 'visible_results':case 'unlocalized_search':return v===true;
    case 'documentation_version':return v==='stable'&&p.section==='documentation';
    case 'excluded_type':return v==='catalog record';
    case 'selected_result_type':return promotionSearchKind(v)&&[v,v+' record'].includes(p.type);
    case 'organic_results':return v===true&&p.type==='business listing';
    case 'excluded_sponsored':return promotionEqual(v,{beforeSelection:true});
    case 'distinct_results':return promotionEqual(v,{beforeSelection:true,identity:/(?:page|webpage)$/u.test(p.type??'')?'page_url_without_fragment':'result_identity'});
    case 'result_scope':return v==='website';
    case 'result_language':return ['en','fr','es','de','it','pt','nl','ja','ko','zh','ar','hi','hy','ru'].includes(v);
    case 'source_book':return promotionText(v)&&p.section==='book';
    case 'link_target_type':return promotionSearchKind(v)&&(v===p.type||v==='university page'&&['page','website page'].includes(p.type))
      &&attrs.some(a=>a.role==='url'&&a.targetType===v);
    case 'link_target_site':case 'link_source_site':return v===c.site?.hostname
      &&attrs.some(a=>a.role==='url'&&a[r.kind==='link_target_site'?'targetSite':'sourceSite']===v);
    default:return false;
  }
}
function promotionCalendarConstraint(r,c) {
  if(!object(r)||c.family!=='F-B'||!promotionWitness(r.witness,'calendar_predicate'))return false;
  const shape=(required,optional=[])=>promotionShape(r,['predicate','site','witness',...required],optional),v=r.value;
  switch(r.predicate){
    case 'type_any_of':return shape(['values'])&&Array.isArray(r.values)&&r.values.length===2&&new Set(r.values).size===2
      &&r.values.every(x=>x!=='event'&&promotionCalendarKind(x))&&c.population?.type==='event';
    case 'publicly_advertised':return shape(['value'])&&v===true;
    case 'public_access':return shape(['value','explicitLabel'])&&v==='open_to_public'&&typeof r.explicitLabel==='boolean';
    case 'team':return shape(['name'])&&promotionText(r.name)&&/(?:game|fixture|match)$/u.test(c.population?.type??'');
    case 'team_scope':return shape(['value'])&&["men's first-team","women's first-team"].includes(v);
    case 'branch':return shape(['value'])&&promotionShape(v,['name','kind'],['owner'])&&promotionText(v.name)&&v.kind==='branch'
      &&(!v.owner||promotionShape(v.owner,['kind'])&&v.owner.kind==='bound_site'||promotionShape(v.owner,['kind','name'])&&v.owner.kind==='named'&&promotionText(v.owner.name));
    case 'named_location':return shape(['value'])&&promotionShape(v,['name','kind','relation'],['owner'])&&promotionText(v.name)
      &&['location','branch','campus','site','office'].includes(v.kind)&&['at','for','on','in','near'].includes(v.relation)
      &&(!v.owner||promotionShape(v.owner,['kind'])&&v.owner.kind==='bound_site'||promotionShape(v.owner,['kind','name'])&&v.owner.kind==='named'&&promotionText(v.owner.name));
    case 'geography':return shape(['value'])&&promotionShape(v,['name','relation'])&&promotionText(v.name)
      &&['in','near'].includes(v.relation)&&v.name===c.population?.location;
    case 'audience':return shape(['value'])&&['adults','children','teens','families'].includes(v)
      &&['FIRST','ANY','UPTO'].includes(c.selection?.kind);
    default:return false;
  }
}
function promotionEntityPredicate(r,c) {
  if(!promotionShape(r,['kind','value','site','witness'])||c.family!=='F-C'||!c.entity
    ||!promotionWitness(r.witness,'entity_predicate'))return false;
  const v=r.value,attrs=c.attributes??[];
  switch(r.kind){
    case 'reference':return promotionReference(v,c);
    case 'anaphor_binding':return promotionShape(v,['entityType','entityName','selectedType'],['agreement','requirement'])
      &&promotionEntityTypes.has(v.entityType)&&v.entityName===c.entity.name&&(v.selectedType===null||promotionEntityTypes.has(v.selectedType))
      &&(!Object.hasOwn(v,'agreement')||v.agreement==='required')&&(!Object.hasOwn(v,'requirement')||v.requirement==='selected_entity_type')
      &&(v.selectedType!==null||v.agreement==='required'&&v.requirement==='selected_entity_type');
    case 'branch':return promotionDescriptor(v);
    case 'geography':return promotionShape(v,['relation','name'])&&v.relation==='near'&&promotionText(v.name);
    case 'exclusions':return Array.isArray(v)&&v.length>=1&&v.length<=2&&v.every(x=>promotionExclusions.some(e=>promotionEqual(x,e)));
    case 'direct_contact':return v==='phone'&&attrs.some(a=>a.role==='phone');
    case 'attribute_authority':return promotionShape(v,['role','authority'])&&v.authority==='official'
      &&attrs.some(a=>a.role===v.role&&a.officialAuthority===true);
    case 'attribute_selection':return promotionEqual(v,{role:'address',selection:'main'})
      &&attrs.some(a=>a.role==='address'&&a.addressSelection==='main');
    default:return false;
  }
}
/** Closed admission issues only; caller supplies source spans from its sidecar. */
export function promotionIssues(c) {
  const issues=[],add=(field,reason,value)=>issues.push({field,detail:`field=${field}; ${value??''}reason=${reason}`});
  if(!object(c)){add('contract','not a contract object');return issues;}
  if(!['apc-task-contract.v1','apc-task-contract.draft-r5','apc-task-contract.draft-r7','apc-task-contract.draft-r8'].includes(c.schema))add('schema','not promoted in r1');
  for(const field of Object.keys(c))if(!promotionBaseFields.has(field)&&!Object.hasOwn(promotionMirrors,field))add(field,'not promoted in r1');
  if(!Array.isArray(c.obligations)||!Array.isArray(c.attributes)){add('contract','missing attributes or obligations');return issues;}
  if(c.attributes.some(a=>!object(a))||c.obligations.some(o=>!object(o))){add('contract','invalid attribute or obligation');return issues;}
  const pages=Array.isArray(c.sourcePages)?c.sourcePages:[],attrs=c.attributes;
  const elementsOf=field=>Array.isArray(c[field])?c[field]:[];
  for(const [field,[kind,nested]] of Object.entries(promotionMirrors)){
    const present=Object.hasOwn(c,field),elements=present?(field==='selectionSemantics'?[c[field]]:c[field]):[];
    if(!Array.isArray(elements)||present&&!elements.length){add(field,'nonempty array required');continue;}
    if(new Set(elements.map(x=>json(x))).size!==elements.length)add(field,`invalid_${field}_obligation: duplicate requirement`);
    const mirrors=c.obligations.filter(o=>o?.kind===kind).map(o=>nested?o[nested]:Object.fromEntries(Object.entries(o).filter(([k])=>!['kind','source'].includes(k))));
    if(!promotionEqual(elements,mirrors))add(field,'unmirrored requirement');
    for(const r of elements){
      if(field!=='selectionSemantics'&&(!object(r)||!promotionEqual(r.site,c.site))){add(field,'invalid site clone');continue;}
      let valid=false;
      if(field==='searchRequirements')valid=promotionSearchRequirement(r,c);
      if(field==='calendarConstraints')valid=promotionCalendarConstraint(r,c);
      if(field==='entityPredicates')valid=promotionEntityPredicate(r,c);
      if(field==='sourcePages'){
        const population=r.scope==='population',table=population?promotionPopulationPages:promotionEntityPages;
        valid=pages.length===1&&promotionShape(r,['kind','site','scope','owner','witness'],['alternatives','relation'])
          &&(population?c.family==='F-B':r.scope==='entity'&&c.family==='F-C'&&Boolean(c.entity))
          &&promotionOwner(r.owner,{population})&&(r.owner.kind!=='selected_entity'||Boolean(c.entity))
          &&(!Object.hasOwn(r,'relation')||r.relation==='published_on')&&promotionWitness(r.witness,'page_kind')
          &&(r.kind==='one_of'?!population&&Array.isArray(r.alternatives)&&r.alternatives.length===2
            &&new Set(r.alternatives).size===2&&r.alternatives.every(k=>table.has(k))
            :table.has(r.kind)&&!Object.hasOwn(r,'alternatives'));
      }
      if(field==='sourceAuthorities')valid=promotionShape(r,['target','sourcePageKind','owner','site','witness'])
        &&r.target==='source_page'&&promotionWitness(r.witness,'publisher_authority')
        &&pages.some(p=>p.kind===r.sourcePageKind&&promotionEqual(p.owner,r.owner));
      if(field==='publicListings'){
        valid=promotionWitness(r.witness,'public_listing')&&['F-A','F-B','F-C'].includes(c.family);
        if(r.target==='attribute'){
          const matching=attrs.filter(a=>a.role===r.role&&(a.publicListing===true||a.scope==='public'));
          valid&&=promotionShape(r,['target','role','site','witness'])&&matching.length>0;
          for(const a of matching)if(a.scope!=='public'&&a.purpose!==undefined
            &&!['public','main public','main public visitor','main public customer enquiries','main public customer inquiries'].includes(a.purpose)){
            add(field,`publicListing: compound purpose '${a.purpose}'`,'target=attribute; ');valid=false;
          }
        }else if(r.target==='source_page')valid&&=promotionShape(r,['target','sourcePageKind','site','witness'])&&pages.some(p=>p.kind===r.sourcePageKind);
        else valid&&=['search','population'].includes(r.target)&&promotionShape(r,['target','site','witness'])
          &&(r.target!=='search'||c.family==='F-A'&&c.method==='prescribed_search');
      }
      if(field==='attributeQualifiers'){
        valid=c.family==='F-C'&&Boolean(c.entity)&&promotionShape(r,['role','qualifier','value','site','sourcePageKind','witness'])
          &&pages.some(p=>p.kind===r.sourcePageKind);
        if(r.qualifier==='selection_basis')valid&&=r.role==='phone'&&r.value==='main'&&promotionWitness(r.witness,'main_contact_selection')
          &&attrs.some(a=>a.role==='phone'&&a.selectionBasis==='main'&&/^main(?: (?:public(?: visitor| customer (?:enquiries|inquiries))?|visitor|general information|university switchboard|visitor information|contact|switchboard|restaurant|hospital|office))?$/u.test(a.purpose??''));
        else if(r.qualifier==='schedule_basis')valid&&=r.role==='hours'&&r.value==='usual'&&promotionWitness(r.witness,'usual_schedule')
          &&attrs.some(a=>a.role==='hours'&&a.scheduleBasis==='usual'&&a.regular===true&&['monday','tuesday','wednesday','thursday','friday','saturday','sunday'].includes(a.day));
        else valid=false;
      }
      if(field==='selectionSemantics')valid=c.family==='F-B'&&c.selection?.kind==='UPTO'&&Number.isInteger(c.selection.N)
        &&c.selection.N>=1&&c.selection.N<=12&&['chronological','site_displayed'].includes(c.order?.kind)
        &&promotionEqual(r,{kind:'ordered_prefix_capacity',min:0,max:c.selection.N,shortfall:'allowed',absenceProof:'not_established'})
        &&c.obligations.filter(o=>o.kind==='UPTO').length===1&&c.obligations.find(o=>o.kind==='UPTO').N===c.selection.N;
      if(!valid)add(field,'not promoted in r1',`${field==='calendarConstraints'?'predicate':field==='attributeQualifiers'?'qualifier':field==='publicListings'||field==='sourceAuthorities'?'target':'kind'}=${r?.predicate??r?.qualifier??r?.target??r?.kind}; `);
    }
  }
  if(c.selection?.kind==='UPTO'&&!c.selectionSemantics)add('selectionSemantics','UPTO requires capacity semantics');
  for(const a of attrs){
    if(Object.hasOwn(a,'officialAuthority')&&(a.officialAuthority!==true||!elementsOf('entityPredicates').some(p=>p?.kind==='attribute_authority'&&p.value?.role===a.role)))add('attributes.officialAuthority','not promoted in r1');
    if(Object.hasOwn(a,'publicListing')&&a.publicListing!==true)add('attributes.publicListing','not promoted in r1');
    if((a.publicListing===true||a.scope==='public')&&!elementsOf('publicListings').some(p=>p?.target==='attribute'&&p.role===a.role))add('publicListings','missing attribute listing');
    for(const [key,qualifier]of [['selectionBasis','selection_basis'],['scheduleBasis','schedule_basis']])if(Object.hasOwn(a,key)
      &&!elementsOf('attributeQualifiers').some(q=>q?.role===a.role&&q.qualifier===qualifier&&q.value===a[key]))add('attributeQualifiers',`missing ${key} qualifier`);
  }
  return issues;
}
/** Pure schema promotion; input data and all nested references are preserved. */
export function promoteContract(contract) {
  if(!object(contract)||contract.schema==='apc-task-contract.v1')return contract;
  if(promotionIssues(contract).length)return contract;
  return {...contract,schema:'apc-task-contract.v1'};
}

// TSA r1: the frozen calendar readers already emit these typed operands.
// This bridge accounts for their operators only inside the exact source slot;
// it neither adds a reading nor chooses between complete derivations. The
// frozen finalizer still resolves the bound anchor and rejects incompatible
// duration/window/start combinations.
export function nextDaysOperatorOwned(data,span,claims) {
  if(data.mode!=='calendar')return false;
  const duration=Number.isInteger(data.calendarDuration)&&data.calendarDuration>=1&&data.calendarDuration<=366;
  const start=['today','tomorrow'].includes(data.calendarWindowStart);
  const afterToday=data.window?.role==='event'&&data.window.readingId==='DATE-AFTER-TODAY-NEXT-DAYS';
  return claims.some(claim=>(duration&&claim.slot==='calendarDuration'||start&&claim.slot==='calendarWindowStart'
    ||afterToday&&claim.slot==='window')
    &&span[0]>=claim.a&&span[1]<=claim.b);
}

// P1 operator ownership stays inside the pinned verifier dependency closure.
// No grammar, derivation-search or ordering rule changes here.

const promotionOperandReaders=Object.freeze({
  sourcePage:{type:'entitySourcePageR8',mode:'entity'},
  calendarKindR8:{type:'calendarKindR8',mode:'calendar'},
  entityExclusionsR8:{type:'entityExclusionR8',mode:'entity'},
  calendarAccessR8:{type:'calendarAccessR8',mode:'calendar'},
  calendarBranchR9:{type:'calendarBranchR9',mode:'calendar'},
  calendarTeamScopeR8:{type:'calendarTeamScopeR8',mode:'calendar'},
  window:{type:'calendarWindowR9',mode:'calendar'},
  selection:{type:'nextSelectionR3',mode:'calendar'},
  calendarOutputReferenceR8:{type:'calendarOutputReferenceR8',mode:'calendar'},
  attributes:{type:'calendarAttributesR8',mode:'calendar'},
  entityStreetR8:{type:'entityStreetR8',mode:'entity'},
});
function promotionOperandStructuralToken(slot,value,word,offset,text) {
  const alternatives=values=>Array.isArray(values)&&values.length===2
    &&values.every(x=>typeof x==='string'&&x!=='one_of')&&values[0]!==values[1];
  const disjunction=()=>word==='or'&&text.lastIndexOf(' or ')>=0&&offset===text.lastIndexOf(' or ')+1;
  if(slot==='sourcePage')return value?.kind==='one_of'&&alternatives(value.alternatives)&&disjunction();
  if(slot==='calendarKindR8'){
    if(value?.type==='event'&&alternatives(value.alternatives)
      &&value.alternatives.every(x=>x!=='event')&&disjunction())return true;
    const types=[value?.type,...(Array.isArray(value?.alternatives)?value.alternatives:[])];
    const ownsPhrase=(phrase,tokenOffset)=>[...text.matchAll(new RegExp('(?:^| )'+phrase+'(?= )','gu'))]
      .some(m=>offset===m.index+(m[0].startsWith(' ')?1:0)+tokenOffset)
      &&types.some(t=>typeof t==='string'&&(' '+t+' ').includes(' '+phrase+' '));
    return word==='book'&&ownsPhrase('adult book',6)
      ||word==='first'&&ownsPhrase("women's first-team",8);
  }
  if(slot==='attributes'){
    if(!Array.isArray(value))return false;
    if(['when','if'].includes(word)&&offset===15
      &&[`section labels ${word} shown`,`section labels ${word} displayed`].includes(text))
      return value.length===1&&value[0]?.role==='section_label'&&value[0]?.presence==='if_displayed';
    const ownsPhrase=(phrase,tokenOffset)=>[...text.matchAll(new RegExp('(?:^| )'+phrase+'(?=$|,| and )','gu'))]
      .some(m=>offset===m.index+(m[0].startsWith(' ')?1:0)+tokenOffset);
    return word==='book'&&value.some(a=>a?.role==='book_title')&&ownsPhrase('book titles',0)
      ||word==='or'&&value.some(a=>a?.role==='home_away')&&ownsPhrase('home or away status',5);
  }
  if(slot==='entityStreetR8')return /^\d{1,6}$/u.test(word)&&offset===0
    &&typeof value==='string'&&value.startsWith(word+' ')&&text.startsWith(word+' ');
  if(slot==='entityExclusionsR8')return Array.isArray(value)&&value.length>=1&&value.length<=2&&(
    word==='excluding'&&offset===0&&text.startsWith('excluding ')
    ||word==='than'&&offset===7&&text.startsWith('rather than ')
    ||value.length===2&&disjunction());
  if(slot==='calendarAccessR8')return value?.kind==='public_access'&&value.value==='open_to_public'
    &&typeof value.explicitLabel==='boolean'&&word==='open'&&offset===(value.explicitLabel?18:0)
    &&text===(value.explicitLabel?'explicitly marked ':'')+'open to the public';
  if(slot==='calendarBranchR9')return value?.kind==='branch'&&typeof value.name==='string'&&!!value.name
    &&word==='at'&&offset===0&&text.startsWith('at the ');
  if(slot==='calendarTeamScopeR8')return ["men's first-team","women's first-team"].includes(value)
    &&word==='first'&&offset===text.indexOf(' first ')+1
    &&/^(?:the )?(?:men|women)'s first team's$/u.test(text);
  if(slot==='window')return value?.role==='event'&&value.readingId==='DATE-NEXT-DAYS'
    &&word==='days'&&text.endsWith(' days')&&offset===text.length-4;
  if(slot==='selection')return value?.kind==='FIRST'&&Number.isInteger(value.N)&&value.N>=1&&value.N<=12
    &&word==='next'&&offset===0;
  if(slot==='calendarOutputReferenceR8')return word==='each'&&offset===0
    &&['event','talk','concert','performance','lecture','program','screening','fixture','game'].includes(value)
    &&text===`each ${value}'s`;
  return false;
}
// Source/claim coordinates are the selected frozen reader's normalized spans.
// Only its explicit typed structural token is accepted, never arbitrary opaque text.
// A second frozen read must reproduce the selected payload exactly; therefore
// a fabricated field, reversed alternatives or a stale source claim grants no
// ownership. Final assembly still enforces every contextual relation and veto.
export function promotedOperatorOwned(word,data,span,claims,text,context) {
  if(typeof text!=='string'||!Array.isArray(span)||span.length!==2||!span.every(Number.isInteger)
    ||span[0]<0||span[1]<=span[0]||span[1]>text.length||text.slice(...span)!==word
    ||!data||!Array.isArray(claims))return false;
  for(const claim of claims) {
    const optionalSearch=claim?.slot==='attributes'&&claim.rule==='slot:searchOptionalAttributeR8';
    const reader=optionalSearch?{type:'searchOptionalAttributeR8',mode:'search'}:promotionOperandReaders[claim?.slot];
    // Frozen source-page and optional-attribute productions leave mode unset;
    // their exact typed readers and final assembly still bind their meaning.
    if(!reader||(data.mode!==reader.mode&&!((claim.slot==='sourcePage'||optionalSearch)&&data.mode===undefined))||claim.rule!=='slot:'+reader.type
      ||claim.slot==='selection'&&data.calendarNextR3!==true
      ||!Number.isInteger(claim.a)||!Number.isInteger(claim.b)||claim.a<0||claim.b>text.length
      ||span[0]<claim.a||span[1]>claim.b)continue;
    const value=data[claim.slot],fragment=text.slice(claim.a,claim.b);
    if(!promotionOperandStructuralToken(claim.slot,value,word,span[0]-claim.a,fragment))continue;
    const decoded=frozenReadSlot(reader.type,text,claim.a,claim.b,context,G);
    if(decoded!==null&&canonicalTaskJSON(decoded)===canonicalTaskJSON(value))return true;
  }
  return false;
}

// D-320 admission declarations only. These descriptors are not page evidence
// and do not implement O-SOURCE_PAGE, O-SOURCE_AUTHORITY or O-UPTO.
export const SOURCE_PAGE_WITNESS_POLICY=deepFreeze({distinctKinds:2,atLeastOneOf:['W1','W2','W3'],
 sameAlternative:true,sameTopDocument:true,sameStrictRevision:true});
export function taskWindowReadingNames(contract) {
 const window=contract?.population?.window;
 return (window?.readings??[]).map(r=>{
  const prefix=`${window.readingId}: `;
  if(r.kind==='local_date_interval')return prefix+`${r.from} through ${r.to} ${r.includeFrom&&r.includeTo?'inclusive':`(start ${r.includeFrom?'included':'excluded'}, end ${r.includeTo?'included':'excluded'})`}`;
  if(r.kind==='local_date_lower_bound')return prefix+`${r.from} onward (${r.includeFrom?'inclusive':'exclusive'})`;
  if(r.kind==='local_date_set')return prefix+r.dates.join(', ');
  return prefix+canonicalTaskJSON(r);
 });
}
const fieldKinds={searchRequirements:'SEARCH_REQUIREMENT',sourcePages:'SOURCE_PAGE',sourceAuthorities:'SOURCE_AUTHORITY',
 publicListings:'PUBLIC_LISTING',calendarConstraints:'CALENDAR_CONSTRAINT',entityPredicates:'ENTITY_PREDICATE',attributeQualifiers:'ATTRIBUTE_QUALIFIER',selectionSemantics:'SELECTION_SEMANTICS'};
const fieldSlots={searchRequirements:['searchRequirements','searchRequirementR8','searchPublisherR8','officialSearchR7'],sourcePages:['sourcePage'],
 sourceAuthorities:['sourcePage','officialSearchR7'],publicListings:['attributes','publicPopulationR5','publicSearchR5','sourcePage'],
 calendarConstraints:['calendarKindR8','calendarConstraintR8'],entityPredicates:['entityReferenceR8','entityQualifierR8','attributes'],
 attributeQualifiers:['attributes'],selectionSemantics:['selection']};
function issueSpans(binding,record,field) {
 const kind=fieldKinds[field],clauses=(record?.sidecar?.obligationSources??[]).filter(s=>s.kind===kind).flatMap(s=>s.clauses??[]);
 const fallback=(record?.sidecar?.claims??record?.claims??[]).filter(c=>(c.slots??[c.slot]).some(s=>(fieldSlots[field]??[]).includes(s)));
 const spans=[...clauses,...fallback].map(c=>c.sourceUTF16Span??c.span).filter(s=>Array.isArray(s)&&s.length===2);
 return spans.length?[...new Map(spans.map(s=>[s.join(':'),s])).values()]:[[0,binding.text.length]];
}
function knownSourcePage(phrase,binding) {
 try{return withSemanticSource(phrase,view=>['sourcePageR5','entitySourcePageR8'].some(slot=>
  Boolean(frozenReadSlot(slot,view.text,0,view.text.length,{site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)},G))));}
 catch{return true;} // A reader failure cannot authorize a new lexical diagnosis.
}
const difference=(a,b,path='contract')=>{
 if(a===undefined||b===undefined)return a===b?null:{path,value:a??null,present:a!==undefined};
 if(canonicalTaskJSON(a)===canonicalTaskJSON(b))return null;
 if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return {path,value:a??null,present:true};
 for(const k of [...new Set([...Object.keys(a),...Object.keys(b)])].sort()){
  if(k==='source')continue;const found=difference(a[k],b[k],`${path}.${k}`);if(found)return found;
 }
 return null;
};
// Grow-only extension: old reasons and needs are retained as the same objects.
// New field-specific records precede the existing opaque schema refusal.
// The original derivation, pruning and diagnostic-completion paths are untouched.
export function withSourceAuthorityAdmission(binding,result,compiled,promotionIssues) {
 if(result.admitted)return result;
 const extra=[];
 const add=(code,span,detail,other={})=>extra.push({code,span,detail,...other});
 // Retain the frozen r7 refusal only when its own finalizer recorded it.
 // No wording-only phone-authority classifier is introduced here.
 if(compiled?.sidecar?.semanticErrors?.includes('unsupported_unqualified_phone_authority')){
  const source=binding.text,official=/\bofficial\b/iu.exec(source),phone=/\b(?:telephone number|phone number|telephone|phone)\b/iu.exec(source);
  const span=official&&phone?[Math.min(official.index,phone.index),Math.max(official.index+official[0].length,phone.index+phone[0].length)]:[0,source.length];
  add('unsupported_unqualified_phone_authority',span,"a sole unqualified phone with page-level 'official' is not admitted in r1");
 }
 const records=[compiled,...(result.search?.readings??[])].filter(r=>r?.contract);
 // A malformed proposal is not an engine reading. Diagnose its closed
 // payload separately after refusal, without adding it to the search or
 // borrowing caller claims as source authority.
 const proposed=binding.contract;
 if(object(proposed))try{
  const issues=promotionIssues(proposed),record=records[0];
  const note=(code,field,detail)=>{for(const span of issueSpans(binding,record,field))add(code,span,detail);};
  for(const issue of issues){
   note('draft_only_construct',issue.field,`proposed ${issue.detail}`);
   if(issue.field==='attributeQualifiers')note('invalid_attribute_qualifier',issue.field,`proposed ${issue.detail}`);
   if(issue.field==='publicListings'&&issue.detail.includes('invalid_publicListings_obligation'))
    note('invalid_publicListings_obligation',issue.field,`proposed ${issue.detail}`);
  }
  const attrs=Array.isArray(proposed.attributes)?proposed.attributes:[];
  const pages=Array.isArray(proposed.sourcePages)?proposed.sourcePages:[];
  for(const [i,page] of pages.entries())if(object(page)
    &&(proposed.family==='F-B'&&page.scope!=='population'
      ||proposed.family==='F-C'&&page.scope!=='entity'))
    note('invalid_source_page_scope','sourcePages',`contract.sourcePages.${i}.scope`);
  const qualifiers=Array.isArray(proposed.attributeQualifiers)?proposed.attributeQualifiers:[];
  if(!pages.length&&(qualifiers.length||attrs.some(a=>a?.selectionBasis!==undefined||a?.scheduleBasis!==undefined)))
   note('qualified_attribute_requires_source_page','attributeQualifiers','a qualified contact attribute requires a source-page requirement');
  if(attrs.some(a=>a?.selectionBasis!==undefined&&(a.role!=='phone'||a.selectionBasis!=='main')
    ||a?.scheduleBasis!==undefined&&(a.role!=='hours'||a.scheduleBasis!=='usual')))
   note('invalid_contact_qualifier','attributeQualifiers','contact selection and schedule qualifiers must retain their closed attribute role');
  for(const predicate of Array.isArray(proposed.entityPredicates)?proposed.entityPredicates:[]){
   if(!object(predicate)||promotionEntityPredicate(predicate,proposed))continue;
   if(predicate.kind==='anaphor_binding')note('invalid_anaphor_binding','entityPredicates','the anaphor must bind the selected entity and its declared type');
   if(predicate.kind==='reference')note('invalid_entity_reference','entityPredicates','the entity reference must retain its declared source owner and closed descriptor');
  }
 }catch { /* Malformed caller data cannot replace the engine's refusal. */ }
 for(const record of records) {
  const c=record.contract;if(c.schema==='apc-task-contract.v1')continue;
  const issues=promotionIssues(c);
  for(const issue of issues)for(const span of issueSpans(binding,record,issue.field))add('draft_only_construct',span,`field=${issue.field}; ${issue.detail}`);
  if(issues.length&&!result.reasons?.some(r=>r.code==='unsupported contract schema'))add('unsupported contract schema',[0,binding.text.length],'');
 }
 // Only a refused, explicitly governed source-page phrase can add this reason.
 // Quoted query literals and recognized source-page kinds cannot supply it.
 const quoted=[...binding.text.matchAll(/"[^"\n]*"|“[^”\n]*”/gu)].map(m=>[m.index,m.index+m[0].length]);
 for(const m of binding.text.matchAll(/\b(on|from|using)\s+((?:its|the|that\s+[\p{L}]+['’]s)\s+(?:[\p{L}][\p{L}'’_-]*\s+){1,6}pages?)\b/giu)){
  const span=[m.index,m.index+m[0].length];
  if(quoted.some(([a,b])=>span[0]<b&&span[1]>a)||knownSourcePage(m[2],binding))continue;
  if(!(result.reasons??[]).some(r=>['unconsumed_clause','unconsumed_closed_grammar','constituent reader refused'].includes(r.code)
   &&(r.span??r.sourceUTF16Span)?.[0]<=span[0]&&(r.span??r.sourceUTF16Span)?.[1]>=span[1]))continue;
  add('unsupported_source_page_kind',span,'not a closed page kind; supported: contact, location, visit, directions, entity page, website kinds');
 }
 const competing=(result.search?.competing??[]).map(r=>({...r,key:canonicalTaskJSON(semantic(r.contract))})).sort((a,b)=>a.key<b.key?-1:a.key>b.key?1:0);
 for(let i=0;i<competing.length;i++){
  const reading=competing[i],other=competing[i===0?1:0],diff=difference(semantic(reading.contract),semantic(other.contract));
  if(!diff)continue;
  const path=diff.path.split('.');
  const role=path[1]==='obligations'?reading.contract.obligations?.[Number(path[2])]?.kind?.toLowerCase():path[1]==='population'?path[2]:path[1];
  const slots={query:['query'],type:['type','calendarKindR8'],window:['window','calendarWindowR8','calendarDuration','calendarWindowStart'],
   section:['section'],location:['location'],attributes:['attributes'],attr:['attributes'],entity:['entityName','entityReferenceR8'],
   selection:['selection'],first:['selection'],all:['selection'],any:['selection'],upto:['selection'],atleast:['selection'],
   order:['order'],sourcePages:['sourcePage'],source_page:['sourcePage']}[role]??[];
  const claim=(reading.claims??[]).find(c=>(c.slots??[c.slot]).some(s=>slots.includes(s)));
  const span=claim?.span??claim?.sourceUTF16Span??[0,binding.text.length];
  add('competing_derivation',span,`${diff.path} = ${canonicalTaskJSON(diff.value)}; canonical reading ${reading.key}`,
   {firstDifference:diff.path,engineValue:diff.value,enginePresent:diff.present,canonicalReading:reading.key});
 }
 const old=result.reasons??[],keys=new Set(old.map(r=>canonicalTaskJSON([r.code,r.span,r.detail??''])));
 const ts=[...binding.text.matchAll(/[\p{L}\p{M}\p{N}]+(?:['’][\p{L}\p{M}\p{N}]+)*|[^\s]/gu)];
 const additions=extra.filter(r=>{const key=canonicalTaskJSON([r.code,r.span,r.detail??'']);if(keys.has(key))return false;keys.add(key);return true;}).map(r=>{
  const text=binding.text.slice(...r.span);return {...r,text,clause:text,source:['D-319','D-320','D-322'],sourceUTF16Span:[...r.span],
   sourceUTF8Span:r.span.map(i=>Buffer.byteLength(binding.text.slice(0,i))),tokenIds:ts.flatMap((m,i)=>m.index>=r.span[0]&&m.index+m[0].length<=r.span[1]?[i]:[])};
 });
 if(!additions.length)return result;
 const schemaIndex=old.findIndex(r=>r.code==='unsupported contract schema');
 const specific=additions.filter(r=>r.code==='draft_only_construct');
 const reasons=schemaIndex<0?[...old,...additions]:[
  ...old.slice(0,schemaIndex),...specific,...old.slice(schemaIndex),...additions.filter(r=>r.code!=='draft_only_construct')];
 return {...result,reasons,needs:[...(result.needs??[]),...additions.map((r,i)=>({
  requirementId:`contract:${r.code}:${r.span[0]}:${r.span[1]}:${i}`,id:'N-OPEN',kind:'check',obligationKind:'UNCONSUMED',
  need:'a verified task contract',clause:'C-TOKENS',why:r.code,
  check:`${r.code} at UTF-16 [${r.span}): ${JSON.stringify(r.text)}${r.detail?'; '+r.detail:''}`}))]};
}

// Refused tasks retain the diagnostic inventory that preceded admission
// extensions. Only internal clones enter this profile; callers cannot select
// it and it can never supply admission, a contract, or proof authority.
// Private, per-leaf source witnesses. Caller claims and historical walks cannot
// populate these records or use them as admission authority.
const opaqueSourceProofs=new WeakMap();
const opaqueReasonKey=r=>json([r.code,r.span,r.detail??'']);
// Frozen entity-slots-r8 resolves a bare {name} reference to entityName.
// References carrying any descriptor/predicate remain distinct typed values.
const opaqueSlotKey=w=>w.slot==='entityReferenceR8'&&object(w.value)
  &&Object.keys(w.value).length===1&&typeof w.value.name==='string'
  ?json(['entityName',w.value.name]):json([w.slot,w.value]);
const historicalDiagnosticBindings=new WeakSet();
const historicalDiagnostics=binding=>historicalDiagnosticBindings.has(binding);
const reasonIdentity=r=>json([r.code,r.sourceUTF16Span??null,r.sourceUTF8Span??null,r.tokenIds??null,r.detail??'']);
const needIdentity=n=>JSON.stringify([n.requirementId,n.id,n.clause,n.check,n.why,n.kind,n.obligationKind,n.requirement]);
function preserveRefusalInventory(binding,result,evaluate) {
  if(result.admitted||historicalDiagnostics(binding))return result;
  const previousBinding=clone(binding);
  historicalDiagnosticBindings.add(previousBinding);
  const previous=evaluate(previousBinding);
  if(previous.admitted)return result;
  const reasons=[...(result.reasons??[])],reasonKeys=new Set(reasons.map(reasonIdentity));
  for(const reason of previous.reasons??[]){
    const key=reasonIdentity(reason);
    if(!reasonKeys.has(key)){reasonKeys.add(key);reasons.push(reason);}
  }
  // Preserve old objects and ordinal identities verbatim. New diagnostics
  // must not collide with them: the task-done surface indexes by requirementId.
  const needs=[...(previous.needs??[])],needKeys=new Set(needs.map(needIdentity));
  const ids=new Set(needs.map(n=>n.requirementId));
  for(const need of result.needs??[]){
    const key=needIdentity(need);
    if(needKeys.has(key))continue;
    needKeys.add(key);
    let addition=need;
    if(ids.has(need.requirementId)){
      const base=`extension:${need.requirementId}:${taskDigest(need)}`;
      let id=base,ordinal=0;
      while(ids.has(id))id=`${base}:${++ordinal}`;
      addition={...need,requirementId:id};
    }
    ids.add(addition.requirementId);needs.push(addition);
  }
  // The historical profile intentionally retains its old ordinal inventory:
  // adding a diagnostic cap inside that walk would renumber prior needs. Add
  // a missing cap only after those objects have been retained, with a stable
  // extension identity. The walk was already evaluated; never rerun it or
  // substitute its counters for the current admission/diagnostic search.
  const historicalSearch=previous.search;
  const historicalCaps=[];
  const diagnostic=historicalSearch?.diagnostics;
  if(diagnostic&&!diagnostic.exhausted&&!diagnostic.readerLimited
    &&diagnostic.cap===TASK_DERIVATION_CAP&&diagnostic.explored===diagnostic.cap){
    const cap=openContract(binding,[{code:'derivation_search_cap',span:[0,binding.text.length],
      detail:`explored ${diagnostic.explored} of fixed cap ${diagnostic.cap}; pending derivations remain`}]);
    const key=reasonIdentity(cap.reasons[0]);
    if(!reasonKeys.has(key)){reasonKeys.add(key);reasons.push(cap.reasons[0]);}
    // An identical current cap already owns its need. Sharing that identity
    // does not change its existing current-walk provenance or ordinal ID.
    const template=cap.needs[0];
    let need=needs.find(n=>n.why===template.why&&n.check===template.check
      &&n.id===template.id&&n.clause===template.clause&&n.kind===template.kind
      &&n.obligationKind===template.obligationKind);
    if(!need){
      const base=`extension:historical-cap:${taskDigest(key)}`;
      let id=base,ordinal=0;
      while(ids.has(id))id=`${base}:${++ordinal}`;
      need={...template,requirementId:id};
      ids.add(id);needs.push(need);
    }
    historicalCaps.push({reasonIdentity:key,needRequirementId:need.requirementId,
      profile:'historical',walk:'diagnostic',search:clone(diagnostic)});
  }
  return {...result,reasons,needs,...(historicalSearch?{refusalInventory:{
    historicalSearch:clone(historicalSearch),historicalCaps,currentReasons:clone(result.reasons??[])}}:{})};
}
function finishRefusalInventory(binding,result,compiled,evaluate) {
  if(historicalDiagnostics(binding))return deepFreeze(result);
  const current=withSourceAuthorityAdmission(binding,result,compiled,promotionIssues);
  return deepFreeze(preserveRefusalInventory(binding,current,evaluate));
}
const diagnosticSource=['TASK-DONE-DESIGN-v2 §2.3','TASK-DONE-DESIGN-v2 §2.4','D-311 (2026-10-06)'];
function openContract(binding,reasons,partialObligations=[],extra={}) {
  const originalTokens=tokens(binding.text);
  const ordered=reasons.map(r=>{
    const span=r.sourceUTF16Span??r.span??[0,binding.text.length],text=binding.text.slice(...span);
    return {...r,span:[...span],text,clause:text,source:r.source??[...diagnosticSource],
      sourceUTF16Span:[...span],sourceUTF8Span:span.map(at=>Buffer.byteLength(binding.text.slice(0,at))),
      tokenIds:r.tokenIds??originalTokens.filter(t=>t.span[0]>=span[0]&&t.span[1]<=span[1]).map(t=>t.id)};
  }).sort((a,b)=>a.span[0]-b.span[0]||a.span[1]-b.span[1]);
  // Deduplicate repeated route diagnostics, preserving distinct source
  // intervals (even with identical words) and distinct failure codes.
  const unique=[...new Map(ordered.map(r=>[json([r.code,r.span,r.detail??'']),r])).values()];
  return {...extra,admitted:false,outcome:'not admitted',contract:null,reasons:unique,partialObligations,inventoryComplete:true,
    needs:[...partialObligations.map((o,i)=>({requirementId:`partial:${i}`,id:`N-${o.kind}`,kind:'check',
      obligationKind:o.kind,need:`the required ${o.kind.toLowerCase()}`,clause:`O-${o.kind}`,requirement:o,
      page:'not read',why:'open contract',check:`O-${o.kind}: ${json(o)}; page not read: open contract`})),
    ...unique.map((r,i)=>({requirementId:`residue:${i}`,id:'N-OPEN',kind:'check',obligationKind:'UNCONSUMED',
      need:Buffer.byteLength(r.text)<=48?r.text:`unsupported clause ${i+1} [${r.span})`,clause:'C-TOKENS',why:r.code,
      ...(r.searchProvenance?{searchProvenance:clone(r.searchProvenance)}:{}),
      check:`${r.code} at UTF-16 [${r.span}): ${JSON.stringify(r.text)}${r.detail?'; '+r.detail:''}`}))]};
}
function refusal(binding,code,span=[0,binding.text.length],detail='') {
  return openContract(binding,[{code,span,detail}]);
}
// D-363: source-derived section operands are local to one binding. No proposal
// value, caller claim or persistent vocabulary entry supplies a new lexeme.
const sectionViewCache=new WeakMap();
const sectionRule='constituentCalendarR3',pageRule=G.constituentRoots.SOURCE_PAGE;
const sectionHeads=new Set(Object.values(G.calendar_sections_r3??{}).map(v=>normalizeTDG(v).split(' ').at(-1)));
const declaredSections=new Set([...Object.keys(G.calendar_sections_r3??{}),...Object.values(G.calendar_sections_r3??{}),
  ...(G.constituentLexicons.section_labels_r4??[])].map(normalizeTDG));
for(const q of G.calendar_section_qualifiers_r4??[])for(const v of Object.values(G.calendar_sections_r3??{}))
  declaredSections.add(normalizeTDG(q+' '+v));
const sectionFrames=new Set((G.rules[sectionRule]??[]).flatMap((rule,i)=>
  rule.seq?.some(node=>node?.slot==='calendarSectionR3')&&typeof rule.seq[0]==='string'
  // New source-origin/host-possessive frames require their actual page reader.
  // R3 in/at scope and explicit section-navigation frames remain available.
  &&!['from','on'].includes(normalizeTDG(rule.seq[0]))&&!rule.seq.some(node=>node?.slot==='siteHostR3')
  &&normalizeTDG(rule.seq[0]).split(' ').some(word=>!functions.has(word))?[sectionRule+':'+i]:[]));
const determinerWords=new Set((G.constituentLexicons.instrument_determiners??[])
  .flatMap(text=>normalizeTDG(text).split(/[^\p{L}\p{M}\p{N}']+/u)).filter(Boolean));
const sectionControlWords=new Set([...TASK_FUNCTION_WORDS,...determinerWords,...['neutralR3','politeR3','outputR3',sectionRule]
  .flatMap(rule=>(G.rules[rule]??[]).flatMap(p=>p.seq.filter(node=>typeof node==='string')))
  .flatMap(text=>normalizeTDG(text).split(/[^\p{L}\p{M}\p{N}']+/u)).filter(Boolean)]);
const sectionSpanKey=(value,a,b)=>json([value,a,b]);
const sectionWord=char=>/[\p{L}\p{M}\p{N}_]/u.test(char??'');
function sourceSectionView(binding,view) {
  let byBinding=sectionViewCache.get(view);
  if(!byBinding){byBinding=new WeakMap();sectionViewCache.set(view,byBinding);}
  // Constituent projection may reuse a mutable binding in one semantic view.
  // Identity alone must not retain an earlier site, anchor or source context.
  const signature=json([binding.text,binding.site,binding.anchor,historicalDiagnostics(binding)]);
  const previous=byBinding.get(binding);
  if(previous?.signature===signature)return previous.value;
  const unchanged={grammar:G,spans:[],values:new Set(),readRule:frozenReadRule,readPrefixes:frozenReadPrefixes};
  const done=value=>{byBinding.set(binding,{signature,value});return value;};
  if(historicalDiagnostics(binding)||binding.text.length>G.limits.maxSourceUTF16)return done(unchanged);
  const ts=tokens(view.text);
  if(ts.length>G.limits.maxTokens)return done(unchanged);
  const quoted=[];let opening=null;
  for(let i=0;i<view.text.length;i++){
    if(!['"',"'"].includes(view.text[i])||view.text[i]==="'"&&sectionWord(view.text[i-1])&&sectionWord(view.text[i+1]))continue;
    if(opening===null){opening=i;continue;}
    if(view.text[opening]!==view.text[i]||!quotePair(opening,i)||opening+1===i)return done(unchanged);
    quoted.push([opening,i+1]);opening=null;
  }
  if(opening!==null)return done(unchanged);
  const quotedAt=(a,b)=>quoted.some(([x,y])=>a<y&&b>x);
  const words=[...view.text.matchAll(/[\p{L}\p{M}]+(?:['-][\p{L}\p{M}]+)*/gu)]
    .filter(m=>!sectionWord(view.text[m.index-1])&&!sectionWord(view.text[m.index+m[0].length]))
    .map(m=>({text:m[0],a:m.index,b:m.index+m[0].length}));
  const candidates=new Map(),directCandidates=new Set();
  for(let i=0;i<words.length;i++){
    if(!sectionHeads.has(words[i].text))continue;
    for(let qualifiers=0;qualifiers<=3&&qualifiers<=i;qualifiers++){
      const slice=words.slice(i-qualifiers,i+1),a=slice[0].a,b=slice.at(-1).b;
      if(slice.some((word,j)=>j&&view.text.slice(slice[j-1].b,word.a)!==' '))break;
      const value=view.text.slice(a,b),key=sectionSpanKey(value,a,b);
      if(declaredSections.has(value)||quotedAt(a,b))continue;
      candidates.set(key,{value,a,b});
      if(!slice.slice(0,-1).some(word=>sectionControlWords.has(word.text)||frozenNever.has(word.text)
        ||predicateBearingWords(word.text,G).length))directCandidates.add(key);
    }
  }
  if(!candidates.size)return done(unchanged);
  const context={site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)},spans=[];
  const frozenPages=new Map(ts.filter(token=>!quotedAt(...token.span)).map(token=>
    [token.span[0],frozenReadPrefixes(pageRule,view.text,token.span[0],context,G)]));
  const frozenPageFrames=[...frozenPages].flatMap(([start,readings])=>readings
    .filter(reading=>reading.data.sourcePage).map(reading=>({start,
      end:Math.max(...reading.claims.map(claim=>claim.b)),
      pages:reading.claims.filter(claim=>claim.slot==='sourcePage')})));
  // Ordinary section framing is read by the existing R3 productions. A bare
  // article is not enough to assign this new open operand a semantic role.
  const preliminary={...G,calendar_sections_r3:{...G.calendar_sections_r3,
    ...Object.fromEntries([...candidates.values()].map(({value})=>[value,value]))}};
  for(const token of ts){
    if(quotedAt(...token.span))continue;
    for(const reading of frozenReadPrefixes(sectionRule,view.text,token.span[0],context,preliminary)){
      if(!sectionFrames.has(reading.production))continue;
      const frameEnd=Math.max(...reading.claims.map(claim=>claim.b));
      if(quotedAt(token.span[0],frameEnd))continue;
      for(const claim of reading.claims.filter(claim=>claim.slot==='section')){
        const key=sectionSpanKey(reading.data.section,claim.a,claim.b),candidate=candidates.get(key);
        // An existing typed PAGE owns its closed kind and modifiers. A new
        // in/at operand cannot reinterpret that same frame as a named SECTION.
        const pageOwned=candidate&&frozenPageFrames.some(frame=>frame.start<=token.span[0]&&frame.end>=frameEnd
          &&frame.pages.some(page=>page.a<=candidate.a&&page.b>=candidate.b));
        if(candidate&&directCandidates.has(key)&&!pageOwned)
          spans.push({...candidate,frameStart:token.span[0],frameEnd,production:reading.production});
      }
    }
  }
  // Source-page frames have their own governor and owner syntax. Recover the
  // full label tail using the closed page-kind table and the SAME frozen slot
  // reader. A trial tail must keep every page predicate and shed only its owner.
  // The owner's pronoun/possessive cannot become part of the section label.
  const companions=[],companionIndices=new Map();
  const closedPageKindMap=new Map(Object.entries(G.analyst_r5?.source_page_kinds??{}));
  // The released section resolver also owns stronger page meanings. Keep the
  // longest such suffix, and block aliases whose meaning needs richer data
  // than the page-kind table can carry (owner types or named-location scope).
  for(const section of declaredSections){
    let resolved;
    try{resolved=closedSectionSourceMeaning(section);}
    catch{closedPageKindMap.set(section,null);continue;}
    const {mode,section:label,sourcePage,...extra}=resolved;
    if(!sourcePage&&!Object.keys(extra).length)continue;
    const kind=sourcePage?.kind;
    const representable=typeof kind==='string'&&!Object.keys(extra).length
      &&json(sourcePage)===json({kind,owner:{kind:'bound_site'},publicListing:false});
    const existing=closedPageKindMap.get(section);
    closedPageKindMap.set(section,representable&&(existing===undefined||existing===kind)?kind:null);
  }
  const closedPageKinds=[...closedPageKindMap].sort((a,b)=>b[0].length-a[0].length);
  // A clean novel source label can retain a closed page kind AND its full
  // SECTION. Alias only the source operand, never its owner or modifiers.
  // Use the longest existing suffix kind so a specific kind cannot collapse
  // to the generic calendar/listings head. Existing typed readings stay intact.
  const pageModifierWords=new Set([...(G.analyst_r5.unsupported_qualifiers??[]),...determinerWords,
    ...['publicInstrumentR5','constituentPublicPopulationR5'].flatMap(rule=>(G.rules[rule]??[])
      .flatMap(production=>production.seq.filter(node=>typeof node==='string')))
      .flatMap(text=>normalizeTDG(text).split(' '))]);
  const pageAliases={},usedAliases=new Set();
  for(const [key,candidate] of candidates){
    const qualifiers=candidate.value.split(' ').slice(0,-1);
    if(!directCandidates.has(key)||qualifiers.some(word=>pageModifierWords.has(word)||/'s$/u.test(word)))continue;
    if(['sourcePageR5','calendarSectionR3','calendarNamedSectionR8'].some(slot=>
      frozenReadSlot(slot,view.text,candidate.a,candidate.b,context,G)!==null))continue;
    const suffix=closedPageKinds.find(([surface])=>candidate.value.endsWith(' '+surface));
    if(suffix?.[1])pageAliases[candidate.value]=suffix[1];
  }
  const pageGrammar=Object.keys(pageAliases).length?{...G,analyst_r5:{...G.analyst_r5,
    source_page_kinds:{...G.analyst_r5.source_page_kinds,...pageAliases}}}:G;
  const pageKinds=Object.entries(pageGrammar.analyst_r5.source_page_kinds).sort((a,b)=>b[0].length-a[0].length);
  for(const token of ts){
    if(quotedAt(...token.span))continue;
    for(const reading of pageGrammar===G?frozenPages.get(token.span[0])??[]
      :frozenReadPrefixes(pageRule,view.text,token.span[0],context,pageGrammar)){
      const frameEnd=Math.max(...reading.claims.map(claim=>claim.b));
      if(quotedAt(token.span[0],frameEnd)||!reading.data.sourcePage)continue;
      const [rule,index]=reading.production.split(':'),production=G.rules[rule]?.[Number(index)];
      if(rule!==pageRule||!production||production.seq.filter(node=>node?.ref==='sourcePageR5').length!==1)continue;
      for(const pageClaim of reading.claims.filter(claim=>claim.slot==='sourcePage')){
        const body=view.text.slice(pageClaim.a,pageClaim.b),page=reading.data.sourcePage;
        const suffix=pageKinds.find(([surface,kind])=>kind===page.kind&&(body===surface||body.endsWith(' '+surface)));
        if(!suffix)continue;
        const novelAlias=Object.hasOwn(pageAliases,suffix[0]);
        // Closed SOURCE_PAGE kinds and SECTIONS are different vocabularies.
        // Preserve every released page reading, including its owner and typed
        // modifiers. Existing SECTION readers still apply independently.
        if(!novelAlias)continue;
        // Plain in/at remain section-scope frames. New PAGE aliases require a
        // source-origin frame or an explicit bound host before the page label.
        if(novelAlias&&['in','at'].includes(production.seq[0])
          &&!reading.claims.some(claim=>claim.slot==='siteMention'&&claim.a<pageClaim.a))continue;
        const kindStart=pageClaim.b-suffix[0].length;
        const {owner,...pagePredicates}=page;
        const tails=[...candidates.values()].filter(candidate=>candidate.b===pageClaim.b&&candidate.a>=pageClaim.a
          &&candidate.a<=kindStart&&!candidate.value.split(' ').some(word=>determinerWords.has(word)||functions.has(word)))
          .filter(candidate=>{
            const tail=frozenReadSlot('sourcePageR5',view.text,candidate.a,candidate.b,context,pageGrammar);
            if(!tail||json(tail.owner)!==json({kind:'bound_site'}))return false;
            const {owner,...predicates}=tail;return json(predicates)===json(pagePredicates);
          }).sort((a,b)=>a.a-b.a);
        if(!tails.length)continue;
        // The longest closed kind plus all separately retained modifiers owns
        // its label. An unmatched owner or operator is never a tail candidate.
        const candidate=tails[0],prefix=view.text.slice(pageClaim.a,candidate.a).trim();
        if(novelAlias)usedAliases.add(suffix[0]);
        const seq=production.seq.flatMap(node=>node?.ref==='sourcePageR5'
          ?[...(prefix?[prefix]:[]),{slot:'calendarSectionR3',as:'section'}]:[clone(node)]);
        const companion={seq,set:{mode:'calendar'}},key=json(companion);
        if(!companionIndices.has(key)){
          companionIndices.set(key,(G.rules[sectionRule]??[]).length+companions.length);companions.push(companion);
        }
        spans.push({...candidate,frameStart:token.span[0],frameEnd,
          production:sectionRule+':'+companionIndices.get(key),pageRequirement:{
            production:reading.production,page:clone(page),sourcePageSpan:[pageClaim.a,pageClaim.b],
            ...(reading.data.sourcePageRelationR7?{relation:reading.data.sourcePageRelationR7}:{})}});
      }
    }
  }
  if(!spans.length)return done(unchanged);
  const values=new Set(spans.map(({value})=>value));
  const grammar={...G,calendar_sections_r3:{...G.calendar_sections_r3,
    ...Object.fromEntries([...values].map(value=>[value,value]))},
    ...(usedAliases.size?{analyst_r5:{...G.analyst_r5,source_page_kinds:{...G.analyst_r5.source_page_kinds,
      ...Object.fromEntries([...usedAliases].map(value=>[value,pageAliases[value]]))}}}:{}),
    ...(companions.length?{rules:{...G.rules,[sectionRule]:[...G.rules[sectionRule],...companions]}}:{})};
  const authorized=choice=>typeof choice.data.section==='string'&&choice.claims.some(claim=>claim.slot==='section')
    &&choice.claims.filter(claim=>claim.slot==='section').every(claim=>spans.some(span=>
      span.value===choice.data.section&&span.a===claim.a&&span.b===claim.b&&claim.via?.includes(span.production)
      &&Math.min(...choice.claims.map(c=>c.a))<=span.frameStart&&Math.max(...choice.claims.map(c=>c.b))>=span.frameEnd));
  // A local host can precede the label. The frozen composer's host-order
  // heuristic then suppresses the section-only companion. Enrich the actual
  // typed page result instead, using that companion's exact frozen slot claim.
  // This changes no owner/page/authority predicate and cannot borrow a label
  // from a different frame or from the proposal.
  const companionReadings=new Map();
  const pageSections=choice=>{
    if(!choice.data.sourcePage)return [choice];
    const a=Math.min(...choice.claims.map(claim=>claim.a)),b=Math.max(...choice.claims.map(claim=>claim.b));
    const matches=spans.filter(span=>span.pageRequirement&&span.frameStart===a&&span.frameEnd===b
      &&json(choice.data.sourcePage)===json(span.pageRequirement.page)
      &&choice.data.sourcePageRelationR7===span.pageRequirement.relation
      &&choice.claims.some(claim=>claim.slot==='sourcePage'
        &&json([claim.a,claim.b])===json(span.pageRequirement.sourcePageSpan)));
    if(!matches.length)return [choice];
    const enriched=[];
    for(const span of matches){
      const key=json([span.production,a,b,span.value]);
      if(!companionReadings.has(key))companionReadings.set(key,frozenReadRule(sectionRule,view.text,a,b,context,grammar)
        .filter(reading=>reading.production===span.production&&reading.data.section===span.value));
      for(const companion of companionReadings.get(key)){
        const claims=companion.claims.filter(claim=>claim.slot==='section'&&claim.a===span.a&&claim.b===span.b);
        if(claims.length!==1||choice.data.section!==undefined&&choice.data.section!==span.value)continue;
        enriched.push({...choice,data:{...choice.data,section:span.value},claims:[...choice.claims,
          ...claims.filter(claim=>!choice.claims.some(prior=>prior.slot===claim.slot&&prior.a===claim.a&&prior.b===claim.b))]});
      }
    }
    // A recognized frame with no exact companion must fail closed; retaining
    // its old page-only value here would silently discard the named SECTION.
    return [...new Map(enriched.map(reading=>[readerIdentity(reading),reading])).values()];
  };
  // Keep old results outside this explicitly typed page extension. A new
  // lexeme cannot license another occurrence, extra qualifier or quoted data.
  const wrap=(reader,grammarIndex)=>(...args)=>{
    const original=[...args];original[grammarIndex]=G;
    const baseline=reader(...original),keys=new Set(baseline.map(readerIdentity));
    const local=[...args];local[grammarIndex]=grammar;
    return reader(...local).filter(choice=>keys.has(readerIdentity(choice))||authorized(choice)
      ||choice.data.sourcePage&&spans.some(span=>span.pageRequirement
        &&span.pageRequirement.production===choice.production
        &&json(choice.data.sourcePage)===json(span.pageRequirement.page)
        &&choice.data.sourcePageRelationR7===span.pageRequirement.relation
        &&Math.min(...choice.claims.map(claim=>claim.a))===span.frameStart
        &&Math.max(...choice.claims.map(claim=>claim.b))===span.frameEnd
        &&choice.claims.some(claim=>claim.slot==='sourcePage'
          &&json([claim.a,claim.b])===json(span.pageRequirement.sourcePageSpan)))).flatMap(pageSections);
  };
  return done({grammar,spans,values,site:context.site,readRule:wrap(frozenReadRule,5),readPrefixes:wrap(frozenReadPrefixes,4)});
}
// Preflight evidence only: the complete native D-319 reading, full-contract
// equality and never-droppable ownership remain necessary for admission.
export function hasSourceCompoundSection(binding,value) {
  if(typeof value!=='string'||!value)return false;
  return withSemanticSource(binding.text,view=>sourceSectionView(binding,view).spans.some(span=>
    span.value===normalizeTDG(value)&&sourceLiteral(span.a,span.b)===value));
}
function projectSectionSource(result,view,sectionView) {
  const value=result.contract?.population?.section;
  const out=projectResult(result,view,sectionView.grammar);
  if(!out.admitted||!sectionView.values.has(value))return out;
  const claims=result.sidecar.claims??[],slots=claims.flatMap(claim=>claim.slotSpans??[]),selected=slots.filter(slot=>slot.slot==='section');
  const reject=code=>({...out,admitted:false,outcome:'not admitted',contract:null,reasons:[{code}]});
  const matches=slot=>sectionView.spans.filter(span=>span.value===value
    &&span.a===slot.sourceUTF16Span[0]&&span.b===slot.sourceUTF16Span[1]);
  if(!selected.length||selected.some(slot=>!matches(slot).length))return reject('unowned_compound_section');
  // A label can also occur inside a shorter source-page frame. Only the actual
  // selected owning frame supplies the page/relation requirements: matching
  // label coordinates alone must not merge an unselected nested reading.
  const requirements=[];
  for(const slot of selected){
    const candidates=matches(slot).filter(span=>span.pageRequirement);
    if(!candidates.length)continue;
    const owners=claims.filter(claim=>claim.slotSpans?.includes(slot));
    const owned=candidates.filter(span=>owners.some(owner=>
      json(owner.sourceUTF16Span)===json([span.frameStart,span.frameEnd])
      &&owner.via?.includes(span.pageRequirement.production)
      &&owner.slotSpans.some(source=>source.slot==='sourcePage'
        &&json(source.sourceUTF16Span)===json(span.pageRequirement.sourcePageSpan))));
    if(!owned.length)return reject('unowned_compound_source_page');
    requirements.push(...owned.map(span=>span.pageRequirement));
  }
  // A companion cannot replace its actual page when page dominance or site
  // binding is unavailable. Keep every predicate of that selected page frame.
  for(const requirement of requirements){
    const page=requirement.page,site=sectionView.site;
    if(!slots.some(slot=>slot.slot==='sourcePage'&&json(slot.sourceUTF16Span)===json(requirement.sourcePageSpan)))
      return reject('unowned_compound_source_page');
    const expected={kind:page.kind,site,scope:'population',owner:page.owner,
      ...(requirement.relation?{relation:requirement.relation}:{}),witness:{kind:'page_kind',required:true,structured:true}};
    if(!result.contract.sourcePages?.some(actual=>json(actual)===json(expected)))return reject('compound_source_page_lost');
    if(page.publicListing&&!result.contract.publicListings?.some(actual=>json(actual)===json({target:'source_page',sourcePageKind:page.kind,
      site,witness:{kind:'public_listing',required:true,structured:true}})))return reject('compound_public_listing_lost');
    if(page.officialAuthority&&!result.contract.sourceAuthorities?.some(actual=>json(actual)===json({target:'source_page',sourcePageKind:page.kind,
      owner:page.owner,site,witness:{kind:'publisher_authority',required:true,structured:true}})))return reject('compound_source_authority_lost');
  }
  const literals=new Set();
  for(const slot of selected){
    const [a,b]=slot.sourceUTF16Span,raw=view.rawSpan(a,b);
    if((view.unstable??[]).some(([x,y])=>raw[0]<y&&raw[1]>x))return reject('noncanonical_section_literal');
    literals.add(sourceLiteral(a,b));
  }
  if(literals.size!==1)return reject('ambiguous_section_literal');
  const literal=[...literals][0];
  if(normalizeTDG(literal)!==value)return reject('unowned_compound_section');
  const obligations=out.contract.obligations.filter(o=>o.kind==='SECTION');
  if(obligations.length!==1||normalizeTDG(obligations[0].want)!==value)return reject('compound_section_mirror_mismatch');
  out.contract.population.section=literal;obligations[0].want=literal;
  return out;
}
// Constituent evidence must project through the same source-bound label and
// selected-page ownership rules as native admission. This only projects an
// independently finalized reader result; it neither reads the proposal nor
// supplies a complete contract in place of constituent data.
export function projectTaskConstituentResult(result,view,binding) {
  return projectSectionSource(result,view,sourceSectionView(binding,view));
}
function grammarCandidate(binding,view) {
  const sectionView=sourceSectionView(binding,view);
  const compiled=projectSectionSource(frozenCompileSemantic(view.text,{site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)},sectionView.grammar),view,sectionView);
  if(!compiled.admitted||!sectionView.spans.some(span=>span.pageRequirement))return compiled;
  // The frozen compiler supplies only a generated alignment here. Reconstruct
  // that alignment through the same enriched typed readers before comparing
  // its contract on the grammar route. No proposed value participates.
  const verified=verifyInView(binding,view,{claims:candidateClaims(compiled)},{choices:{},sectionView});
  if(!verified.admitted)return verified;
  const claims=compiled.sidecar.claims.map(claim=>{
    const [a,b]=claim.sourceUTF16Span;
    const owned=verified.sidecar.claims.filter(selected=>selected.sourceUTF16Span[0]>=a&&selected.sourceUTF16Span[1]<=b);
    return {...claim,slots:[...new Set(owned.flatMap(selected=>selected.slots??[]))],
      slotSpans:owned.flatMap(selected=>selected.slotSpans??[])};
  });
  const sidecar={...compiled.sidecar,...verified.sidecar,claims};
  // The frozen obligation-index map predates the added SECTION. Exact selected
  // slot provenance replaces it; an obsolete index must not name another fact.
  delete sidecar.obligationSources;
  return {...compiled,contract:verified.contract,sidecar};
}
function candidateClaims(compiled) {
  return Object.fromEntries(compiled.sidecar.claims.map((c,i)=>[i,{
    kind:c.rule==='CST-DELIMITER'?'NEUTRAL':c.rule.replace(/^CST-/u,''),spans:[c.sourceUTF16Span],
  }]));
}
function completeRefusal(binding,result,compiled) {
  if(result.admitted)return result;
  let partial=compiled?.admitted?compiled.contract.obligations:compiled?.partialObligations??[];
  let sidecar=compiled?.sidecar??result.sidecar;
  const prefixReasons=[];
  // Frozen constituent parsing keeps a recognized prefix's claims but no
  // partial contract. Recheck that complete prefix through the SAME verifier.
  // This only inventories obligations: no open task becomes a certificate.
  const first=compiled?.sidecar?.failedCoreCandidate?.sourceUTF16Span?.[1]
    ??compiled?.reasons?.[0]?.sourceUTF16Span?.[0];
  let retainedEnd=0;
  if(!compiled?.admitted&&partial.length<=1&&first>0) {
    // Do not attach a recognized fragment of an unsupported appended
    // sentence to the completed core. Prefer its last sentence boundary.
    // Authority dots inside a hostname are not sentence delimiters.
    const boundaries=[...binding.text.slice(0,first).matchAll(/[.!?](?=\s|$)/gu)]
      .map(m=>m.index+1);
    const end=boundaries.at(-1)??first;
    const text=binding.text.slice(0,end).trimEnd();
    try {
      const prefix=withSemanticSource(text,view=>{
        const input={...binding,text,textUTF8Hex:Buffer.from(text).toString('hex')};
        if(historicalDiagnostics(binding))historicalDiagnosticBindings.add(input);
        const c=grammarCandidate(input,view);
        return {parsed:c,verified:c.admitted?verifyInView(input,view,{contract:c.contract,claims:candidateClaims(c)}):c};
      });
      if(prefix.parsed.admitted){
        partial=prefix.parsed.contract.obligations;
        if(!prefix.verified.admitted)prefixReasons.push(...prefix.verified.reasons);
        else retainedEnd=text.length;
        // The prefix starts at original offset zero. Retain its verified raw
        // QUERY bytes/offsets alongside the full task's token/residue sidecar.
        const source=prefix.parsed.sidecar;
        if(source?.rawQuery!==undefined)sidecar={...sidecar,...Object.fromEntries(
          ['quoted','sourceUTF16Span','sourceUTF8Span','rawQuery','rawQueryUTF8Hex','reading','removedMark','queryWantUTF8Hex']
            .filter(key=>Object.hasOwn(source,key)).map(key=>[key,source[key]]))};
      }
    }catch { /* A failed prefix cannot supply typed obligations. */ }
  }
  if(!partial.length)try{partial=[{kind:'ORIGIN',site:normalizeTaskSite(binding.site),source:['TASK-DONE-DESIGN-v2 §2.4']}];}catch{ /* invalid binding */ }
  const reasons=[...(result.reasons??[]),...prefixReasons];
  if(!compiled?.admitted)for(const r of compiled?.reasons??[]) {
    const span=r.sourceUTF16Span??r.span??[0,binding.text.length];
    if(!reasons.some(x=>x.code===r.code&&json(x.sourceUTF16Span??x.span??[0,binding.text.length])===json(span)))reasons.push(r);
  }
  // Only a prefix that passed the SAME operator/partition verifier may be
  // removed from generic failed-core residue. Rejected prefix source stays.
  const complete=[];
  for(const reason of reasons){
    const span=reason.sourceUTF16Span??reason.span??[0,binding.text.length];
    if(retainedEnd&&reason.code==='unconsumed_clause'&&span[0]<retainedEnd){
      let start=Math.max(retainedEnd,span[0]);
      while(start<span[1]&&/\s/u.test(binding.text[start]))start++;
      if(start>=span[1])continue;
      complete.push({code:reason.code,span:[start,span[1]],source:reason.source});
    }else complete.push(reason);
  }
  complete.push(...specificRefusalDiagnostics(binding.text,{retainedSpans:retainedEnd?[[0,retainedEnd]]:[],partialCore:retainedEnd>0}));
  return openContract(binding,complete,clone(partial),{...result,sidecar});
}
function merge(a,b) {
  const out=clone(a);
  for(const [k,v] of Object.entries(b)) {
    if(k==='attributes'&&out[k])out[k]=[...out[k],...v].filter((x,i,all)=>all.findIndex(y=>json(x)===json(y))===i);
    else if(Object.hasOwn(out,k)&&json(out[k])!==json(v))throw Error('conflicting_constituents');
    else out[k]=clone(v);
  }
  return out;
}
const operatorData=d=>['query','type','outputMember','section','location','entityName','entityReferenceR8',
  'entityCity','entityStreet','selection','attributes','window','calendarWindowR8','calendarKindR8','checkIn','checkOut',
  'siteMention','methodBrand'].some(k=>d[k]!==undefined);
function operatorValue(data) {
  const value=clone(data);
  // Reader dispatch flags are not different typed meanings. A calendar
  // reader and the generic attribute reader can emit the very same operand.
  delete value.mode;delete value.calendarV2;
  if(value.calendarKindR8&&Object.keys(value.calendarKindR8).length===1&&value.calendarKindR8.type){
    value.type=value.calendarKindR8.type;delete value.calendarKindR8;
  }
  return value;
}
function supportsWord(word,d,span,claims,binding) {
  if(!historicalDiagnostics(binding)&&nextDaysOperatorOwned(d,span,claims))return true;
  // Closed typed anchors and the frozen calendar output relation cannot
  // authorize opaque names or arbitrary neutral production literals.
  if(!historicalDiagnostics(binding)&&claims.some(c=>['anchorMention','weekdayMention'].includes(c.slot)
    &&Object.hasOwn(d,c.slot)&&span[0]>=c.a&&span[1]<=c.b))return true;
  if(!historicalDiagnostics(binding)&&word==='each'&&d.mode==='calendar'&&d.outputRequestR3===true
    &&claims.some(c=>!c.slot&&span[0]>=c.a&&span[1]<=c.b))return true;

  if(claims.some(c=>['siteMention','methodBrand'].includes(c.slot)&&span[0]>=c.a&&span[1]<=c.b))return true;
  // Quoted query interiors are literal operands of QUERY, not sentence syntax.
  if(d.query?.quoted&&span[0]>=d.query.sourceUTF16Span[0]&&span[1]<=d.query.sourceUTF16Span[1])return true;
  if(word==='at'&&(d.siteMention||d.mode==='offer'&&d.entityName)
    &&claims.some(c=>!c.slot&&span[0]>=c.a&&span[1]<=c.b))return true;
  if(d.availability&&d.conditionDomain&&claims.some(c=>!c.slot&&span[0]>=c.a&&span[1]<=c.b))return true;
  if(['all','every','each','any','first','top','exactly','least','at'].includes(word))return !!d.selection;
  if(['last','next','today','tomorrow','upcoming','current','past','before','after','since','between','within','during','week','month','year'].includes(word)
    || Object.hasOwn(G.months,word))return !!(d.window||d.calendarWindowR8||d.upcoming||d.checkIn||d.checkOut);
  if(/^\d/u.test(word)||Object.hasOwn(G.numbers,word))return !!(d.selection||d.window||d.calendarWindowR8||d.checkIn||d.checkOut||d.siteMention);
  if(['total','taxes','fees','per','nightly'].includes(word))return d.attributes?.some(a=>a.basis||a.role==='price')===true;
  if(word==='book')return d.type==='book'||d.outputMember?.value==='book';
  // A predicate without a v1 operator is refused, even in a neutral production.
  return false;
}
// The frozen publication frame makes its name slot a subject, even without
// of/for. Both subject and owned predicate must come from the same production;
// opaque name text or caller claims cannot supply this relation.
function publicationGovernors(selected,slot,text) {
  if(selected.data.mode!=='entity'||!selected.data.attributes?.length)return [];
  const frames=['entityFactR3:3','entityFactR3:13','entityFactR8:4','entityFactR8:5',
    'entityFactR8:6','entityFactR8:7','entityFactR8:8'];
  for(const frame of frames){
    if(!slot.via?.includes(frame))continue;
    const owned=selected.claims.filter(c=>c.via?.includes(frame));
    if(!owned.some(c=>c.slot==='attributes'&&c.b<=slot.a))continue;
    const verb=owned.find(c=>!c.slot&&c.a>=slot.b
      &&['publish','publishes','list','lists'].includes(text.slice(c.a,c.b)));
    if(!verb)continue;
    const question=frame.startsWith('entityFactR3:')||frame==='entityFactR8:8';
    const relative=['entityFactR8:5','entityFactR8:7'].includes(frame);
    const head=owned.find(c=>!c.slot&&c.b<=slot.a&&text.slice(c.a,c.b)===(question?'does':'that'));
    if((question||relative)&&!head)continue;
    return [...(head?[head]:[]),verb];
  }
  return [];
}
// Mirror the frozen composer's local ownership rules before finalization.
// Only existing reader results at one semantic start supply candidates; no
// proposal field or caller hint can add a section, select a type, or split a list.
function localComposerOwnership(view,readPrefixes,context,sectionView=null) {
  const cache=new Map(),ts=tokens(view.text),ends=new Set(ts.map(t=>t.span[1]));
  const starts=new Map(ts.map((t,i)=>[t.span[0],i]));
  const authorities=[...view.text.matchAll(/\b(?:https?:\/\/)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:\/[a-z0-9_~%./?=&#-]*)?/giu)]
    .map(m=>[m.index,m.index+m[0].length]);
  return at=>{
    if(cache.has(at))return cache.get(at);
    const edges=[];
    for(const [kind,root] of Object.entries(roots))for(const choice of readPrefixes(root,view.text,at,context,G)){
      const end=Math.max(...choice.claims.map(c=>c.b));
      if(end<=at||!starts.has(at)||!ends.has(end)
        ||authorities.some(([a,b])=>end>a&&at<b&&!(at<=a&&end>=b)))continue;
      edges.push({kind,end,choice});
    }
    // harness.mjs:337: an imperative followed by a selection owns its token.
    for(const output of edges.filter(e=>e.kind==='OUTPUT')){
      let next=ts.findIndex(t=>t.span[0]>=output.end);
      if(next<0)continue;
      if(normalizeTDG(ts[next].text)==='the')next++;
      if(next<ts.length&&readPrefixes('constituentSelectionR3',view.text,ts[next].span[0],context,G).length)
        for(let i=edges.length-1;i>=0;i--)if(edges[i].kind==='KIND'&&edges[i].end===output.end)edges.splice(i,1);
    }
    const pages=edges.filter(e=>e.choice.data.sourcePage);
    // harness.mjs:345-352: preserve the uniquely longest same-relation section,
    // including its exact source claim, only before the local page host.
    for(const page of pages){
      const host=page.choice.claims.find(c=>c.slot==='siteMention');
      const candidates=edges.filter(e=>!e.choice.data.sourcePage&&e.choice.data.mode==='calendar'
        &&e.choice.data.section&&e.end<=page.end
        &&(!e.choice.data.siteMention||e.choice.data.siteMention===page.choice.data.siteMention)
        &&(!host||(e.choice.claims.find(c=>c.slot==='section')?.a??Infinity)<host.a));
      const end=Math.max(0,...candidates.map(e=>e.end));
      const names=[...new Set(candidates.filter(e=>e.end===end).map(e=>e.choice.data.section))];
      if(names.length===1){
        const section=candidates.find(e=>e.end===end);
        // The typed page extension already owns its exact SECTION. A later
        // companion may confirm it, never overwrite it with another label.
        if(sectionView?.values.has(page.choice.data.section)&&page.choice.data.section!==names[0])
          throw Error('ambiguous_compound_section');
        page.choice={...page.choice,data:{...page.choice.data,section:names[0]},
          claims:[...page.choice.claims,...section.choice.claims.filter(c=>c.slot==='section'
            &&!page.choice.claims.some(prior=>prior.slot===c.slot&&prior.a===c.a&&prior.b===c.b))]};
      }
    }
    // harness.mjs:359-364: a typed attribute list owns the longest slot at its
    // own source start, even inside a larger entity constituent.
    const attributeEnds=new Map();
    for(const edge of edges)for(const claim of edge.choice.claims)if(claim.slot==='attributes')
      attributeEnds.set(claim.a,Math.max(attributeEnds.get(claim.a)??0,claim.b));
    // harness.mjs:353-365: a complete source anchor reserves its longest
    // reader at this start. A malformed explicit anchor head has no fallback.
    const anchors=edges.filter(e=>e.choice.data.anchorMention),index=starts.get(at);
    const headText=view.text.slice(at,ts[Math.min(ts.length-1,index+5)]?.span[1]??at);
    const anchorHead=/^(?:today(?: is| means|:)|as of |if today is |take today |taking today |with today |since today |for this (?:request|question)|for a reference date of |for today\s*,)/iu.test(headText);
    const reserved=anchors.length?Math.max(...anchors.map(e=>e.end)):null;
    const owned=reserved?edges.filter(e=>e.choice.data.anchorMention&&e.end===reserved):anchorHead?[]:edges;
    const result={edges:owned.filter(e=>!e.choice.claims.some(c=>c.slot==='attributes'&&c.b<attributeEnds.get(c.a))),
      // harness.mjs:367-368: the source-page relation replaces its section-only
      // alternative only when this page or the preceding state binds the site.
      sourcePageEnd:data=>Math.max(0,...pages.filter(e=>e.choice.data.siteMention||e.choice.data.methodBrand
        ||e.choice.data.searchPublisherR6||data.siteMention||data.methodBrand||data.searchPublisherR6).map(e=>e.end))};
    cache.set(at,result);return result;
  };
}
function sourceRecord(binding,sidecar) {
  const fields=['quoted','sourceUTF16Span','sourceUTF8Span','rawQuery','rawQueryUTF8Hex','reading','removedMark','queryWantUTF8Hex'];
  return {bindingHash:taskDigest(binding),originalTaskUTF8Hex:binding.textUTF8Hex,
    query:sidecar.rawQuery===undefined?null:Object.fromEntries(fields.map(k=>[k,sidecar[k]]))};
}
function project(contract,data,claims,view,sectionView) {
  const sidecar={claims:claims.map(c=>({slot:c.slot??null,slots:c.slots,via:c.via??[],
    clause:view.text.slice(c.a,c.b),sourceUTF16Span:[c.a,c.b],slotSpans:c.slotSpans.map(s=>({slot:s.slot,sourceUTF16Span:[s.a,s.b]}))})),
    ...(data.query??{})};
  return projectSectionSource({admitted:true,outcome:'contract',contract,partialObligations:[],reasons:[],sidecar},view,sectionView);
}
function verifyInView(binding,view,candidate=binding,derivation=null) {
  // A grammar candidate supplies only its own contract/alignment. Text, site,
  // anchor and proof provenance always belong to the original host binding.
  const fail=(...args)=>refusal(binding,...args), proposed=candidate.contract;
  if(!derivation&&(!object(proposed)||proposed.schema!=='apc-task-contract.v1'||proposed.closed!==true))return fail('invalid proposed contract');
  if(!derivation&&(!Array.isArray(proposed.source)||!proposed.source.every(x=>typeof x==='string')||!Array.isArray(proposed.obligations)
    ||proposed.obligations.some(o=>!object(o)||!Array.isArray(o.source)||!o.source.every(x=>typeof x==='string'))))return fail('invalid contract provenance');
  if(!object(candidate.claims)||!Object.keys(candidate.claims).length)return fail('missing claims');
  const originalTokens=tokens(binding.text), claims=[];
  const sectionView=derivation?.sectionView??sourceSectionView(binding,view);
  const readRule=derivation?.readRule??sectionView.readRule;
  const readPrefixes=derivation?.readPrefixes??sectionView.readPrefixes;
  if(binding.text.length>G.limits.maxSourceUTF16||originalTokens.length>G.limits.maxTokens)return fail('task size limit');
  // Invert only complete original grapheme spans: no slicing an NFKC expansion.
  const starts=new Map(),ends=new Map();
  for(let i=0;i<view.text.length;i++){const [a,b]=view.rawSpan(i,i+1);if(!starts.has(a))starts.set(a,i);ends.set(b,i+1);}
  for(const [id,claim] of Object.entries(candidate.claims)) {
    if(!object(claim)||Object.keys(claim).some(k=>!['kind','spans'].includes(k))||!Object.hasOwn(roots,claim.kind)
      ||!Array.isArray(claim.spans)||!claim.spans.length)return fail('invalid claim',undefined,id);
    for(const span of claim.spans) {
      if(!Array.isArray(span)||span.length!==2||!span.every(Number.isSafeInteger)||span[0]<0||span[1]<=span[0]||span[1]>binding.text.length)
        return fail('invalid span',undefined,id);
      const [a,b]=span;let ns=starts.get(a),ne=ends.get(b);
      const exact=ns!==undefined&&ne!==undefined&&json(view.rawSpan(ns,ne))===json(span);
      if(!exact){
        // Global normalization omits outside whitespace and folds internal
        // whitespace runs. Only those raw edges may lack inverse coordinates;
        // the retained source must still cover complete original graphemes.
        let x=a,y=b;while(x<y&&/\s/u.test(binding.text[x]))x++;
        while(y>x&&/\s/u.test(binding.text[y-1]))y--;
        ns=starts.get(x);ne=ends.get(y);
        if(ns===undefined||ne===undefined||json(view.rawSpan(ns,ne))!==json([x,y]))return fail('unaligned span',span,id);
      }
      claims.push({id,kind:claim.kind,span:[a,b],ns,ne,exact});
    }
  }
  claims.sort((a,b)=>a.span[0]-b.span[0]||a.span[1]-b.span[1]);
  for(let i=1;i<claims.length;i++)if(claims[i].span[0]<claims[i-1].span[1])return fail('overlapping claims',claims[i].span,claims[i].id);
  const authorities=[...view.text.matchAll(/\b(?:https?:\/\/)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:\/[a-z0-9_~%./?=&#-]*)?/gu)]
    .map(m=>[m.index,m.index+m[0].length]);
  for(const c of claims)if(authorities.some(([a,b])=>c.ns<b&&c.ne>a&&!(c.ns<=a&&c.ne>=b)))return fail('split site authority',c.span);
  const edgeExemptions=[];
  let data={r3Constituent:true},readerClaims=[];
  const context={site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)};
  const localEdges=historicalDiagnostics(binding)?null:(derivation?.localEdges??localComposerOwnership(view,readPrefixes,context,sectionView));
  const readAt=(kind,a,b)=>localEdges?localEdges(a).edges.filter(e=>e.kind===kind&&e.end===b).map(e=>e.choice)
    :readRule(roots[kind],view.text,a,b,context,G);
  const claimErrors=[],deferredAmbiguities=[],opaqueSlots=[];
  const readClaim=c=>{
    // Punctuation is accounted explicitly; it is never silently discarded.
    let text=view.text.slice(c.ns,c.ne);
    if(['KIND','ATTRIBUTE','SITE'].includes(c.kind))for(const longer of readPrefixes(roots.ATTRIBUTE,view.text,c.ns,context,G)) {
      const end=Math.max(...longer.claims.map(x=>x.b));
      if(end>c.ne&&longer.data.attributes?.some(a=>a.role==='url'&&(a.targetType||a.targetSite||a.sourceSite)))
        return fail('split typed attribute',view.rawSpan(c.ns,end),'retain the link target and its governing head');
    }
    let candidates;
    if(!c.exact)candidates=[];
    else if(c.kind==='NEUTRAL'&&delimiters.has(text))candidates=[{data:{},claims:[]}];
    else candidates=readAt(c.kind,c.ns,c.ne);
    if(!candidates.length){
      const [a,b]=c.span;let x=a,y=b;
      while(x<y&&/[\s,;:!?]/u.test(binding.text[x]))x++;
      while(y>x&&/[\s,;:!?]/u.test(binding.text[y-1]))y--;
      // A single sentence-final period is eligible only on the refused route.
      // Never peel a leading period, an ellipsis, or a quote delimiter.
      if(y>x&&binding.text[y-1]==='.'){
        y--;while(y>x&&/\s/u.test(binding.text[y-1]))y--;
      }
      const leadingArticle=/^(the|a|an)\s+/iu.exec(binding.text.slice(x,y));
      const article=leadingArticle&&articleEdgePairs[c.kind]?.has(leadingArticle[1].toLowerCase())
        ?leadingArticle:null;
      if(article)x+=article[0].length;
      if(x<y&&(x!==a||y!==b)){
        const ns=starts.get(x),ne=ends.get(y);
        if(ns!==undefined&&ne!==undefined&&json(view.rawSpan(ns,ne))===json([x,y])){
          // Exactly one retry, through the originally claimed reader. Neither
          // the sentence nor a delimited operand is rewritten.
          const retryText=view.text.slice(ns,ne);
          const retried=c.kind==='NEUTRAL'&&delimiters.has(retryText)?[{data:{},claims:[]}]
            :readAt(c.kind,ns,ne);
          // Some KIND/ATTRIBUTE productions also carry opaque publisher names.
          // The measured article exemption covers closed operands only, never
          // a name-bearing alternate production in the same reader.
          if(retried.length&&(!article||retried.every(r=>Object.keys(r.data).every(k=>articleEdgeData[c.kind].has(k))))){
            if(authorities.some(([u,v])=>ns<v&&ne>u&&!(ns<=u&&ne>=v)))return fail('split site authority',c.span);
            // Trimming cannot conceal a typed-link target after this claim.
            if(['KIND','ATTRIBUTE','SITE'].includes(c.kind))for(const longer of readPrefixes(roots.ATTRIBUTE,view.text,ns,context,G)){
              const end=Math.max(...longer.claims.map(z=>z.b));
              if(end>ne&&longer.data.attributes?.some(z=>z.role==='url'&&(z.targetType||z.targetSite||z.sourceSite)))
                return fail('split typed attribute',view.rawSpan(ns,end),'retain the link target and its governing head');
            }
            c.span=[x,y];c.ns=ns;c.ne=ne;text=retryText;candidates=retried;
            edgeExemptions.push(...[[a,x],[y,b]].filter(([u,v])=>u<v));
          }
        }
      }
    }
    if(!candidates.length)return fail('constituent reader refused',c.span,c.kind);
    if(derivation&&derivation.choices[c.id]){
      const key=readerIdentity(derivation.choices[c.id]);
      candidates=candidates.filter(x=>readerIdentity(x)===key);
      if(!candidates.length)return fail('derivation reader mismatch',c.span,c.kind);
    }
    const distinct=new Map(candidates.map(x=>[json(x.data),x]));
    if(distinct.size!==1)return fail('ambiguous span',c.span,'multiple readings within '+c.kind);
    let selected=[...distinct.values()][0];
    if(localEdges&&!selected.data.sourcePage&&selected.data.section
      &&c.ne<=localEdges(c.ns).sourcePageEnd(data))
      return fail('source page owns local section',c.span,'frozen composer relation');
    for(const slot of selected.claims.filter(x=>['siteMention','methodBrand'].includes(x.slot))) {
      const literal=binding.text.slice(...view.rawSpan(slot.a,slot.b));
      // Lexical brands still use the frozen generic brand reader. Literal
      // authorities additionally go through the host binding's shared parser.
      if(/[.:/]/u.test(literal)&&normalizeTaskHostname(literal)!==context.site.hostname)return fail('site value mismatch',view.rawSpan(slot.a,slot.b));
    }
    const head=selected.claims.some(x=>!x.slot&&/[\p{L}\p{N}]/u.test(view.text.slice(x.a,x.b)));
    // The same opaque word can be a name, a place, or a contact qualifier.
    // A claim-level head must govern that slot; an unrelated output verb does
    // not disambiguate it. Keep the governing relation inside this claim.
    for(const slot of selected.claims.filter(x=>['entityName','entityReferenceR8'].includes(x.slot))) {
      const alternatives=['entityPlaceR3','entityPurposeR3','kindR3'].some(kind=>frozenReadSlot(kind,view.text,slot.a,slot.b,context,G)!==null);
      const governors=[...selected.claims.filter(x=>!x.slot&&/(?:\b(?:of|for|named|called|whose)\b|'s)/u.test(view.text.slice(x.a,x.b))),
        ...(!historicalDiagnostics(binding)?publicationGovernors(selected,slot,view.text):[])];
      const governed=governors.length>0;
      if(alternatives&&Object.hasOwn(selected.data,slot.slot))opaqueSlots.push({
        slot:slot.slot,span:view.rawSpan(slot.a,slot.b),value:clone(selected.data[slot.slot]),
        readerSpan:view.rawSpan(c.ns,c.ne),governors:governors.map(x=>view.rawSpan(x.a,x.b))});
      if(alternatives&&!governed){
        const rejected=fail('ambiguous span',view.rawSpan(slot.a,slot.b),'name/place/qualifier; include governing head or preposition');
        if(!derivation)return rejected;
        // A split name in an incompatible tiling is not an admission reading.
        // Retain this veto only if the complete selected data can assemble.
        deferredAmbiguities.push(...rejected.reasons);
      }
    }
    // D-319 enumerates every other ROOT reading to completion. Keep the
    // separate opaque SLOT guard above: those alternatives may lack a root.
    if(!derivation&&!head&&operatorData(selected.data))for(const [kind,rule] of Object.entries(roots)) {
      if(kind===c.kind)continue;
      const others=readRule(rule,view.text,c.ns,c.ne,context,G);
      if(others.some(x=>operatorData(x.data)&&!(data.mode&&x.data.mode&&data.mode!==x.data.mode)
        &&json(operatorValue(x.data))!==json(operatorValue(selected.data))))return fail('ambiguous span',c.span,`${c.kind}/${kind}; include governing head or preposition`);
    }
    const operatorErrors=[];
    for(const token of originalTokens.filter(t=>t.span[0]>=c.span[0]&&t.span[1]<=c.span[1])) {
      const word=normalizeTDG(token.text),ts=[starts.get(token.span[0]),ends.get(token.span[1])];
      // R1 applies to engine-owned proposal derivations. Keep the D-311
      // grammar cross-check and diagnostic-prefix check unchanged.
      // Opaque operands retain supportsWord on both routes.
      const closed=derivation&&selected.claims.some(x=>(!x.slot||['anchorMention','weekdayMention'].includes(x.slot))
        &&ts[0]>=x.a&&ts[1]<=x.b);
      const weekday=derivation&&G.constituentLexicons.weekdays.includes(word)
        &&selected.data.attributes?.some(a=>a.day)
        &&selected.claims.some(x=>x.slot==='attributes'&&ts[0]>=x.a&&ts[1]<=x.b);
      if((frozenNever.has(word)||predicateBearingWords(word).length||/\p{Sc}/u.test(word))
        &&!closed&&!weekday&&(historicalDiagnostics(binding)||!promotedOperatorOwned(word,selected.data,ts,selected.claims,view.text,context))
        &&!supportsWord(word,selected.data,ts,selected.claims,binding))
        operatorErrors.push({code:'unsupported operator',span:token.span,detail:word});
    }
    if(operatorErrors.length)return openContract(binding,operatorErrors);
    if(selected.data.type&&data.type&&selected.data.type!==data.type){
      // Mirror the frozen composer's local attribute-of/for reference rule;
      // a second generic output noun cannot replace a qualified population.
      const lastKind=readerClaims.findLastIndex(c=>c.slots.includes('type'));
      const afterKind=readerClaims.slice(lastKind+1),lastAttribute=afterKind.findLast(c=>c.slots.includes('attributes'));
      const afterAttribute=lastAttribute?afterKind.slice(afterKind.indexOf(lastAttribute)+1):[];
      const attributeRelation=lastAttribute&&/^\s+(?:of|for)\s/iu.test(view.text.slice(lastAttribute.b,c.ns))
        &&afterAttribute.every(c=>c.slots.includes('selection')||c.slots.includes('positionEndR3')
          ||c.rule==='CST-NEUTRAL'&&['of','for','the'].includes(normalizeTDG(view.text.slice(c.a,c.b))));
      const outputAlreadyRequested=readerClaims.slice(0,lastKind).some(c=>c.rule==='CST-OUTPUT'
        &&!['find','locate','look up','identify'].includes(normalizeTDG(view.text.slice(c.a,c.b))));
      const referenceFrame=['search','location'].includes(data.mode)&&!outputAlreadyRequested
        &&afterKind.some(c=>c.rule==='CST-OUTPUT')&&attributeRelation;
      if(lastKind>=0&&referenceFrame&&(data.type.endsWith(' '+selected.data.type)||data.type==='webinar'&&selected.data.type==='event')){
        const rewritten={...selected.data,outputTypeReferenceR4:selected.data.type};delete rewritten.type;
        selected={...selected,data:rewritten};
      }
    }
    try {data=merge(data,selected.data);}catch(e){return fail(e.message,c.span,c.kind);}
    const previous=readerClaims.at(-1);
    if(selected.data.genericReferenceR3&&previous?.slots.includes('type')&&/^\s*$/u.test(view.text.slice(previous.b,c.ns))
      &&!G.constituentLexicons.generic_result_heads.includes(text))return fail('split compound',c.span);
    const slots=selected.claims.filter(x=>x.slot).map(x=>x.slot);
    // The frozen calendar-kind wrapper supplies the population type metadata
    // used by the finalizer's output-scope rules; it does not inject a title.
    if(!historicalDiagnostics(binding)&&selected.data.calendarKindR8){
      slots.push('type');
      if(selected.data.calendarKindR8.publicListing||selected.data.calendarKindR8.type?.startsWith('public '))
        slots.push('publicPopulationR5');
    }
    readerClaims.push({a:c.ns,b:c.ne,rule:'CST-'+c.kind,slot:slots[0],slots,...(derivation?{data:clone(selected.data)}:{}),

      slotSpans:selected.claims.filter(x=>x.slot).map(x=>({slot:x.slot,a:x.a,b:x.b})),
      attributeRoles:selected.data.attributes?.map(a=>a.role)??[],attributes:selected.data.attributes??[],
      sourcePageOfficialAuthority:selected.data.sourcePage?.officialAuthority??false,
      officialSearchR7:selected.data.officialSearchR7??false,
      sourcePageOwnerName:selected.data.sourcePage?.owner?.name??null,via:[selected.production??c.kind]});
  };
  for(const c of claims){const rejected=readClaim(c);if(rejected)claimErrors.push(...rejected.reasons);}
  // A later source suffix cannot repair an earlier claim's operator, reader,
  // ownership or merge error. This internal search check reuses that exact
  // verifier; incomplete partitions and deferred finalizer ambiguities are
  // deliberately not evaluated until a complete leaf exists.
  if(derivation?.prefixCheck){
    const reasons=[...claimErrors];
    // The frozen constituent finalizer's attribute_count_scope_unsupported
    // guard is already permanent once this output head owns its first count,
    // attribute and type in that order. A later source suffix cannot replace
    // these first claims or insert an earlier output head. This is the exact
    // frozen guard; no partial contract or deferred ambiguity is evaluated.
    const heads=readerClaims.filter(c=>c.rule==='CST-OUTPUT'
      &&!/^(?:include|including|showing|giving|presenting)(?:\s|$)/iu.test(view.text.slice(c.a,c.b)));
    for(let h=0;h<heads.length;h++){
      const body=readerClaims.filter(c=>c.a>=heads[h].b&&c.a<(heads[h+1]?.a??view.text.length));
      const a=body.find(c=>c.slots?.includes('attributes')),t=body.find(c=>c.slots?.includes('type')),
        sel=body.find(c=>c.slots?.includes('selection'));
      if(a&&t&&sel&&sel.b<=a.a&&a.b<=t.a&&!a.attributeRoles?.includes('title'))
        reasons.push(...fail('attribute_count_scope_unsupported',view.rawSpan(sel.a,t.b),
          'frozen constituent output-scope guard').reasons);
    }
    return {reasons};
  }
  // An opaque ambiguity is not consistency-checked partial evidence, even
  // when an unread suffix prevents complete finalization. This affects only
  // the observational tier-2 table, never native traversal or pruning.
  if(derivation?.partial)return claimErrors.length||deferredAmbiguities.length
    ?openContract(binding,[...claimErrors,...deferredAmbiguities]):{consistent:true,data,claims:readerClaims};

  // Retried characters are unclaimed source tokens, accounted like the closed
  // function-word exemption. Every unrelated punctuation/operator still needs
  // its own claim; only successful edge retries create these exemptions.
  const partition=[],partitionErrors=[];
  let gap=null;
  const flushGap=()=>{if(gap){partitionErrors.push({code:'missing claim',span:gap});gap=null;}};
  for(const t of originalTokens) {
    const owners=claims.filter(c=>t.span[0]<c.span[1]&&t.span[1]>c.span[0]);
    if(!owners.length) {
      const edge=edgeExemptions.some(([a,b])=>t.span[0]>=a&&t.span[1]<=b);
      const functionWord=functions.has(normalizeTDG(t.text))||edge&&['a','an'].includes(normalizeTDG(t.text));
      const punctuation=edge&&edgePunctuation.has(t.text);
      if(delimiters.has(t.text)&&!punctuation){flushGap();partitionErrors.push({code:'missing claim',span:t.span});continue;}
      if(!functionWord&&!punctuation||gap){if(gap)gap[1]=t.span[1];else gap=[...t.span];}
      if(functionWord||punctuation)partition.push({...t,...(functionWord?{functionWord:true}:{punctuation:true})});
      continue;
    }
    flushGap();
    if(owners.length!==1){partitionErrors.push({code:'overlapping token',span:t.span});continue;}
    if(t.span[0]<owners[0].span[0]||t.span[1]>owners[0].span[1]){partitionErrors.push({code:'split token',span:t.span});continue;}
    partition.push({...t,claim:owners[0].id});
  }
  flushGap();
  if(partitionErrors.length||claimErrors.length)return openContract(binding,[...partitionErrors,...claimErrors]);
  let result;
  try {
    const finalized=frozenFinalizeConstituents(data,readerClaims,view.text,context,sectionView.grammar);
    if(!finalized.chosen)return fail('constituent assembly refused',undefined,finalized.error??'incompatible constituent roles');
    result=project(finalized.chosen.contract,finalized.chosen.data,readerClaims,view,sectionView);
  }catch(e){
    // A search must not treat an interrupted finalizer as a rejected reading:
    // an earlier match cannot establish that the remaining paths agree.
    if(derivation)throw e;
    return fail('constituent assembly refused',undefined,e.message);
  }
  if(!result.admitted)return fail(result.reasons[0]?.code??'source projection refused');
  // Shared by caller verification and every token-complete deriveInView reading.
  if(!historicalDiagnostics(binding))result={...result,contract:promoteContract(result.contract)};
  if(!derivation&&result.contract.schema!=='apc-task-contract.v1')return fail('unsupported contract schema');
  // D-327 admits the frozen event FIRST/site_displayed reading unchanged.
  // Proof must still require N-EVENT_ORDER. Retain the former admission veto
  // solely when reconstructing the historical inventory of a refused task.
  if(historicalDiagnostics(binding)&&result.contract.family==='F-B'&&result.contract.selection.kind==='FIRST'
    &&result.contract.population.window?.role==='event'&&result.contract.order.kind==='site_displayed'){
    const selection=readerClaims.find(c=>c.slots.includes('selection'));
    return fail('unsupported event ordering',selection?view.rawSpan(selection.a,selection.b):undefined,
      'event FIRST requires chronological ascending order with a bound date basis and ordering proof');
  }
  if(deferredAmbiguities.length){
    const refused=openContract(binding,deferredAmbiguities);
    if(!historicalDiagnostics(binding))opaqueSourceProofs.set(refused,{deferred:deferredAmbiguities.flatMap(reason=>
      opaqueSlots.filter(w=>!w.governors.length&&json(w.span)===json(reason.span)).map(w=>({
        ...w,reading:json(semantic(result.contract)),reasonKey:opaqueReasonKey(reason)})))});
    return refused;
  }
  if(!derivation&&!sameTaskContract(proposed,result.contract)){
    const path=firstDifference(semantic(proposed),semantic(result.contract));
    const kind=/^contract\.obligations\.(\d+)/u.exec(path)?.[1];
    const role=kind===undefined?path.split('.')[1]==='population'?path.split('.')[2]:path.split('.')[1]:result.contract.obligations[+kind]?.kind?.toLowerCase();
    const ownerSlots={entity:['entityName','entityReferenceR8'],attr:['attributes'],attributes:['attributes'],selection:['selection'],
      first:['selection'],any:['selection'],all:['selection'],atleast:['selection'],site:['siteMention','methodBrand'],origin:['siteMention','methodBrand'],
      query:['query'],type:['type'],window:['window'],location:['location'],section:['section']}[role]??[];
    const owner=readerClaims.find(c=>c.slots.some(s=>ownerSlots.includes(s)));
    return fail('constituent value mismatch',owner?view.rawSpan(owner.a,owner.b):undefined,path);
  }
  // Semantic equality closes every proposed leaf except source citations.
  // Both routes expose the reconstruction's canonical citations to proof;
  // the original proposal stays bound separately by sourceRecord below.
  const admitted={admitted:true,outcome:'contract',contract:clone(result.contract),reasons:[],needs:[],partition,
    sidecar:result.sidecar,sourceRecord:sourceRecord(binding,result.sidecar)};
  if(!historicalDiagnostics(binding))opaqueSourceProofs.set(admitted,{governed:opaqueSlots
    .filter(w=>w.governors.length).map(w=>({...w,reading:json(semantic(result.contract))}))});
  return admitted;
}
// D-319: the fixed admission budget counts every explored partial or complete
// tiling, including rejected leaves. A refusal additionally inventories actual
// unpruned leaf diagnostics under a separate, equally bounded 4096-node walk
// (at most 8192 traversal nodes total), reusing readers and checked leaves.
// No proposal value or caller span prunes a branch. Neither bound asserts
// that a sentence has fewer readings.
// Reaching it with pending work is an explicit non-admission, even if a match
// was already found. Reader-internal limits also fail closed.
export const TASK_DERIVATION_CAP=4096;
const readerIdentity=x=>json([x.data,x.claims]);
function deriveInView(binding,view) {
  const proposed=binding.contract,fail=(...args)=>refusal(binding,...args);
  if(proposed!==undefined&&(!object(proposed)||proposed.schema!=='apc-task-contract.v1'||proposed.closed!==true))return fail('invalid proposed contract');
  if(proposed!==undefined&&(!Array.isArray(proposed.source)||!proposed.source.every(x=>typeof x==='string')||!Array.isArray(proposed.obligations)
    ||proposed.obligations.some(o=>!object(o)||!Array.isArray(o.source)||!o.source.every(x=>typeof x==='string'))))return fail('invalid contract provenance');
  const ts=tokens(view.text),rawTokens=tokens(binding.text);
  if(binding.text.length>G.limits.maxSourceUTF16||ts.length>G.limits.maxTokens||rawTokens.length>G.limits.maxTokens)return fail('task size limit');
  const context={site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)};
  const cache=new Map(),edges=new Map(),endIndex=new Map(ts.map((t,i)=>[t.span[1],i+1]));
  const memo=(tag,fn)=> (...args)=>{
    const key=json([tag,args[0],args[2],typeof args[3]==='number'?args[3]:null]);
    if(!cache.has(key))cache.set(key,fn(...args));return cache.get(key);
  };
  const sectionView=sourceSectionView(binding,view);
  const readRule=memo('rule',sectionView.readRule),readPrefixes=memo('prefix',sectionView.readPrefixes);
  const localEdges=historicalDiagnostics(binding)?null:localComposerOwnership(view,readPrefixes,context,sectionView);
  const search={cap:TASK_DERIVATION_CAP,explored:0,complete:0,tokenComplete:0,qualifying:0,
    exhausted:true,readings:[],competing:[],derivations:[],partial:[],exploredReadings:[]};
  const readings=new Map(),errors=new Map(),checkedLeaves=new Set(),partialStates=new Map();
  // Evidence-only partial checks never choose, prune or increment a native
  // admission traversal. Retain maximal consistent paths for the tier-2 gate.
  const opaqueVetoes=new Map(),governedOpaque=[];
  const partialCache=new Map();
  const partialState=(claims,choices)=>{
    const key=JSON.stringify([claims,choices]);
    if(!partialCache.has(key))partialCache.set(key,Object.keys(claims).length
      ?verifyInView(binding,view,{claims},{choices,readRule,readPrefixes,localEdges,sectionView,partial:true})
      :{consistent:true,data:{r3Constituent:true},claims:[]});
    return partialCache.get(key);
  };
  const rememberPartial=state=>{if(state?.consistent)partialStates.set(JSON.stringify([state.data,state.claims]),{data:state.data,claims:state.claims});};

  let firstMatch=null,limited=false,pruned=false;
  const leafIdentity=(claims,choices)=>json([claims,choices]);
  const retain=r=>{for(const reason of r.reasons??[]){
    const key=opaqueReasonKey(reason);errors.set(key,reason);
    if(reason.code==='ambiguous span'){
      const witnesses=opaqueSourceProofs.get(r)?.deferred?.filter(w=>w.reasonKey===key)??[];
      const prior=opaqueVetoes.get(key)??[];
      // Keep every instance, including untagged vetoes. Deduplicating reasons
      // cannot erase a different finalized meaning of the same opaque span.
      opaqueVetoes.set(key,[...prior,...(witnesses.length?witnesses:[null])]);
    }
  }};
  const getEdges=i=>{
    if(edges.has(i))return edges.get(i);
    const at=ts[i].span[0],out=[];
    // A skipped function token has no semantic data; delimiter ownership is
    // engine-generated, never borrowed from a caller's alignment.
    if(functions.has(normalizeTDG(ts[i].text)))out.push({end:i+1});
    if(delimiters.has(ts[i].text))out.push({kind:'NEUTRAL',end:i+1,span:view.rawSpan(...ts[i].span)});
    for(const [kind,root] of Object.entries(roots)){
      const starts=[{at,article:false}];
      if(i+1<ts.length&&articleEdgePairs[kind]?.has(normalizeTDG(ts[i].text)))starts.push({at:ts[i+1].span[0],article:true});
      for(const start of starts)for(const choice of (localEdges
        ?localEdges(start.at).edges.filter(e=>e.kind===kind).map(e=>e.choice)
        :readPrefixes(root,view.text,start.at,context,G))){
        if(start.article&&!Object.keys(choice.data).every(k=>articleEdgeData[kind].has(k)))continue;
        const end=Math.max(...choice.claims.map(c=>c.b)),next=endIndex.get(end);
        if(!next||next<=i)continue;
        out.push({kind,end:next,span:view.rawSpan(at,end),choice});
      }
    }
    // Duplicate productions with identical data AND ownership are the same
    // reader result. Different boundaries, roles and readings remain separate.
    const unique=[...new Map(out.map(e=>[json([e.kind??null,e.end,e.span??null,e.choice?readerIdentity(e.choice):null]),e])).values()];
    edges.set(i,unique);return unique;
  };
  const visit=(i,claims,choices,merged,origins)=>{
    if(search.explored===TASK_DERIVATION_CAP){search.exhausted=false;return;}
    search.explored++;
    if(i===ts.length){
      search.complete++;
      const result=verifyInView(binding,view,{claims},{choices,readRule,readPrefixes,localEdges,sectionView});
      checkedLeaves.add(leafIdentity(claims,choices));
      if(!result.admitted){retain(result);
        if(!result.reasons?.some(r=>r.code==='ambiguous span'||/ambiguous_/u.test(r.detail??'')))rememberPartial(partialState(claims,choices));
        return;}
      const state=partialState(claims,choices);rememberPartial(state);
      if(state.consistent)search.derivations.push({contract:result.contract,
        constituents:state.claims.map(c=>({data:clone(c.data??{}),claims:[clone(c)]})),
        contextData:clone(state.data),contextClaims:clone(state.claims),defaults:{implied:true,data:{},claims:[]}});
      search.tokenComplete++;
      governedOpaque.push(...(opaqueSourceProofs.get(result)?.governed??[]));
      const key=json(semantic(result.contract));
      if(!readings.has(key))readings.set(key,{contract:result.contract,claims:result.sidecar.claims});
      if(proposed&&sameTaskContract(result.contract,proposed)){search.qualifying++;firstMatch??=result;}
      return;
    }
    let consistentExtension=false;
    for(const edge of getEdges(i)){
      if(!search.exhausted)return;
      if(!edge.kind){consistentExtension=true;visit(edge.end,claims,choices,merged,origins);continue;}
      if(localEdges&&!edge.choice?.data.sourcePage&&edge.choice?.data.section
        &&ts[edge.end-1].span[1]<=localEdges(ts[i].span[0]).sourcePageEnd(merged))continue;
      if(edge.choice)search.exploredReadings.push({data:edge.choice.data,claims:edge.choice.claims});

      // These reader fields merge monotonically at the leaf. Type may be
      // rewritten by an attribute relation; attributes concatenate there, so
      // neither participates in pruning. No caller/proposal data enters this fold.
      const next={...merged},nextOrigins={...origins};let conflict=null;
      for(const [key,value] of Object.entries(edge.choice?.data??{})){
        if(key==='type'||key==='attributes')continue;
        if(Object.hasOwn(next,key)&&json(next[key])!==json(value)){
          conflict={gate:'derivation_merge',key,
            previous:{value:clone(next[key]),...(origins[key]??{initial:true,sourceUTF16Span:null})},
            incoming:{value:clone(value),kind:edge.kind,sourceUTF16Span:[...edge.span]}};
          break;
        }
        next[key]=value;
        nextOrigins[key]??={kind:edge.kind,sourceUTF16Span:[...edge.span]};
      }
      if(conflict){
        pruned=true;
        // This is the actual pruning gate's refusal, not an invented account
        // of what a discarded leaf would have said. Both operands are owned
        // by frozen readers (or the explicit initial constituent state).
        retain({reasons:[{code:'conflicting_constituents',span:edge.span,detail:edge.kind,
          readerConflict:conflict}]});
        continue;
      }
      const id=String(Object.keys(claims).length);
      const nextClaims={...claims,[id]:{kind:edge.kind,spans:[edge.span]}};
      const nextChoices={...choices,...(edge.choice?{[id]:edge.choice}:{})};
      if(!historicalDiagnostics(binding)&&edge.end<ts.length){
        const prefix=verifyInView(binding,view,{claims:nextClaims},
          {choices:nextChoices,readRule,readPrefixes,localEdges,sectionView,prefixCheck:true});
        if(prefix.reasons.length){pruned=true;retain(prefix);continue;}
      }
      if(partialState(nextClaims,nextChoices).consistent)consistentExtension=true;

      visit(edge.end,nextClaims,nextChoices,next,nextOrigins);
    }
    if(!consistentExtension)rememberPartial(partialState(claims,choices));
  };
  try{visit(0,{},{},{r3Constituent:true},{});}catch(e){
    // An existing reader budget/exception is never treated as an empty branch.
    limited=true;search.exhausted=false;
    retain(fail('derivation_reader_limit',undefined,e.message));
  }
  // Competition belongs to the sentence's canonical engine readings, never
  // to disagreement with a host proposal. Keep a sole reading as mismatch
  // evidence without inventing a second engine reading from the proposal.
  search.readings=[...readings.values()];
  search.partial=[...partialStates.values()];
  search.competing=readings.size>1?search.readings:[];
  // Frozen finalization can conservatively veto an opaque article/possessive
  // reading without returning a contract. Such a veto cannot be discarded in
  // favour of another successful path.
  const unresolved=[...errors.values()].filter(r=>{
    if(r.code==='ambiguous span'){
      const witnesses=opaqueVetoes.get(opaqueReasonKey(r));
      const resolved=!historicalDiagnostics(binding)&&witnesses?.length&&witnesses.every(w=>w&&governedOpaque.some(g=>
        g.reading===w.reading&&json(g.span)===json(w.span)&&opaqueSlotKey(g)===opaqueSlotKey(w)));
      if(resolved)return false;
    }
    // Frozen article/possessive vetoes and all unproven slot ambiguities stay.
    return r.code==='ambiguous span'||/ambiguous_/u.test(r.detail??'');
  });
  if(firstMatch&&search.exhausted&&!search.competing.length&&!unresolved.length)return {...firstMatch,search};
  if(pruned){
    // A merge rejection leaves the leaf verifier's prior data intact and it
    // still checks later claims. The pruning edge alone cannot attest to
    // those later failures. Replay original source tilings in original order,
    // retaining only reasons actually returned by the same leaf verifier.
    // This walk cannot affect admission, readings, competition or their cap.
    const diagnostics={cap:TASK_DERIVATION_CAP,explored:0,complete:0,checked:0,
      exhausted:true,readerLimited:false};
    search.diagnostics=diagnostics;
    const inspect=(i,claims,choices)=>{
      if(diagnostics.explored===TASK_DERIVATION_CAP){diagnostics.exhausted=false;return;}
      diagnostics.explored++;
      if(i===ts.length){
        diagnostics.complete++;
        if(checkedLeaves.has(leafIdentity(claims,choices)))return;
        diagnostics.checked++;
        const result=verifyInView(binding,view,{claims},{choices,readRule,readPrefixes,localEdges,sectionView});
        for(const reason of result.reasons??[]){
          const key=json([reason.code,reason.span,reason.detail??'']);
          // Keep any existing pruning witness's reader-owned operands.
          if(!errors.has(key))errors.set(key,reason);
        }
        return;
      }
      for(const edge of getEdges(i)){
        if(!diagnostics.exhausted)return;
        if(!edge.kind){inspect(edge.end,claims,choices);continue;}
        const id=String(Object.keys(claims).length);
        inspect(edge.end,{...claims,[id]:{kind:edge.kind,spans:[edge.span]}},
          {...choices,...(edge.choice?{[id]:edge.choice}:{})});
      }
    };
    try{inspect(0,{},{});}catch(e){
      diagnostics.exhausted=false;diagnostics.readerLimited=true;
      retain(fail('derivation_reader_limit',undefined,e.message));
    }
  }
  const reasons=[];
  if(!search.exhausted)reasons.push({code:limited?'derivation_reader_limit':'derivation_search_cap',span:[0,binding.text.length],
    detail:limited?'existing reader did not exhaust its search':`explored ${search.explored} of fixed cap ${TASK_DERIVATION_CAP}; pending derivations remain`});
  const diagnosticSearch=search.diagnostics;
  if(!historicalDiagnostics(binding)&&diagnosticSearch&&!diagnosticSearch.exhausted&&!diagnosticSearch.readerLimited
    &&diagnosticSearch.explored===diagnosticSearch.cap&&!reasons.some(r=>r.code==='derivation_search_cap')){
    // Preserve the source-bound cap diagnostic's identity while identifying
    // the walk that actually stopped. Primary exhaustion/admission is unchanged;
    // an existing primary cap reason must not be duplicated or relabeled.
    reasons.push({code:'derivation_search_cap',span:[0,binding.text.length],
      detail:`explored ${diagnosticSearch.explored} of fixed cap ${diagnosticSearch.cap}; pending derivations remain`,
      searchProvenance:{walk:'diagnostic',...diagnosticSearch}});
  }
  if(!firstMatch){
    const mismatch={};
    if(proposed&&search.readings.length===1){
      const engine=semantic(search.readings[0].contract),proposal=semantic(proposed);
      const path=firstDifference(engine,proposal,'contract',mismatch);
      if(path)mismatch.firstDifference=path;
    }
    reasons.push({code:'no_qualifying_derivation',span:[0,binding.text.length],
      detail:'no token-complete derivation equals the proposed canonical contract',readings:search.readings,...mismatch});
  }
  if(search.competing.length)reasons.push({code:'competing_derivations',span:[0,binding.text.length],
    detail:json(search.competing),readings:search.competing});
  reasons.push(...errors.values());
  return openContract(binding,reasons,[],{search});
}
export function verifyTaskContract(binding) {
  try {
    const {result,compiled}=withSemanticSource(binding.text,view=>{
      const result=deriveInView(binding,view);
      let compiled;if(!result.admitted)try{compiled=grammarCandidate(binding,view);}catch { /* original refusal survives */ }
      return {result,compiled};
    });
    // Diagnostic prefix parsing starts after the original normalization context
    // closes; raw lowercase quoted text must still create its own source view.
    return finishRefusalInventory(binding,completeRefusal(binding,result,compiled),compiled,verifyTaskContract);
  }catch(e){return deepFreeze(refusal({text:binding?.text??''},'invalid proposal',[0,binding?.text?.length??0],e.message));}
}
// Pure route selection is exported for an independent disagreement fixture.
export function selectTaskAdmission(binding,proposal,grammar) {
  if(proposal.admitted&&grammar.admitted&&!sameTaskContract(proposal.contract,grammar.contract))return refusal(binding,'contract disagreement');
  if(proposal.admitted)return {...proposal,route:grammar.admitted?'both':'proposal'};
  if(Object.hasOwn(binding,'contract')&&!proposal.admitted)return completeRefusal(binding,{...proposal,route:null,grammarReasons:grammar.reasons},grammar);
  if(grammar.admitted)return {...grammar,route:'grammar'};
  if(!Object.hasOwn(binding,'contract')&&grammar.inventoryComplete)return {...grammar,route:null,grammarReasons:grammar.reasons};
  const result=Object.hasOwn(binding,'contract')?proposal:grammar;
  return completeRefusal(binding,{...result,route:null,grammarReasons:grammar.reasons},grammar);
}
export function admitTaskBindingTier1(binding) {
  try {
    const routes=withSemanticSource(binding.text,view=>{
      const proposal=Object.hasOwn(binding,'contract')?deriveInView(binding,view):refusal(binding,'no proposal');
      let compiled,raw;
      try {
        raw=grammarCandidate(binding,view);
        compiled=raw.admitted&&!historicalDiagnostics(binding)?{...raw,contract:promoteContract(raw.contract)}:raw;
        if(compiled.admitted&&compiled.contract.schema!=='apc-task-contract.v1')compiled=refusal(binding,'unsupported contract schema');
        if(compiled.admitted){
          // Generated alignments receive every proposal check, including exact
          // partition, ambiguity/heads, typed operators and semantic equality.
          const claims=candidateClaims(compiled);
          compiled=verifyInView(binding,view,{contract:compiled.contract,claims});
        }
      }catch(e){compiled=refusal(binding,'grammar refused',undefined,e.message);}
      // Grammar-only enumeration is public tier-2 observation, not a native
      // admission walk. The internal historical clone had no proposal search
      // before this observer existed; exposing one there would manufacture a
      // historical diagnostic-cap need in the preserved refusal inventory.
      const search=Object.hasOwn(binding,'contract')?proposal.search
        :historicalDiagnostics(binding)?undefined:deriveInView(binding,view).search;
      return {proposal,compiled,raw,search};
    });
    const grammar=completeRefusal(binding,routes.compiled,routes.raw);
    const result=finishRefusalInventory(binding,selectTaskAdmission(binding,routes.proposal,grammar),routes.raw,admitTaskBindingTier1);
    return deepFreeze({...result,...(routes.raw?{grammarRaw:routes.raw}:{}),...(routes.search?{search:routes.search}:{})});

  }catch(e){return deepFreeze(refusal({text:binding?.text??''},'invalid binding',[0,binding?.text?.length??0],e.message));}
}

export const admitTaskBinding=createTieredAdmission({admitTier1:admitTaskBindingTier1});

// Every literal requirement is echoed after the proof core's brand check.
// Guards/source citations are machinery; mirrored obligations are not repeated.
export function taskContractEcho(c) {
  const parts=[c.site.hostname];
  if(c.site.permittedHosts.length||c.site.regionalDomains.length)parts.push(json(c.site));
  if(c.entity)parts.push(c.entity.name,...Object.entries(c.entity.disambiguators).map(([k,v])=>`${k}=${json(v)}`));
  else parts.push(json(c.selection));
  for(const [k,v] of Object.entries(c.population))if(v!==null&&(!Array.isArray(v)||v.length))parts.push(`${k}=${json(v)}`);
  parts.push(...c.attributes.map(a=>Object.keys(a).length===1?a.role:json(a)));
  if(!c.entity)parts.push(`order=${json(c.order)}`);
  for(const k of ['method','availabilityBranch','answerPolicy','answerFormat'])if(c[k])parts.push(`${k}=${json(c[k])}`);
  if(c.formFields.length)parts.push(`fields=${json(c.formFields)}`);
  if(c.singletonOfferRequired)parts.push(`singleton=${json(c.singletonOfferType)}`);
  parts.push(...taskWindowReadingNames(c));
  return parts.join('; ');
}
