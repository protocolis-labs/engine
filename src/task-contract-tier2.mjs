// D-321a/D-323: strict contradiction gate; unread is not agreement.
import { canonicalTaskJSON as json, deepFreeze, normalizeTaskSite, taskDigest } from './task-binding.mjs';
import { grammar as G, contractInvariantErrors, frozenLex, frozenReadPrefixes } from './task-done-grammar/harness.mjs';
import { normalizeTDG, withSemanticSource, quotePair } from './task-done-grammar/normalization-r6.mjs';
import { typeNoun } from './pure/task-type-noun.mjs';
import { readCalendarR8Slot, resolveCalendarR8 } from './task-done-grammar/calendar-slots-r8.mjs';
import { readSearchR8Slot } from './task-done-grammar/search-slots-r8.mjs';
import { readEntityR3Attribute } from './task-done-grammar/entity-slots-r3.mjs';
import { readEntityR8Slot } from './task-done-grammar/entity-slots-r8.mjs';
import { projectResult } from './task-done-grammar/r11-source-projection.mjs';
import { specificRefusalDiagnostics } from './task-refusal-diagnostics.mjs';
import { promotionIssues, promoteContract, hasSourceCompoundSection, sameTaskContract, admitTaskBindingTier1 } from './task-contract-verifier.mjs';
// DR-121 R2: seed the walk with the proposed contract's canonical type noun.
const seededTypeNoun=binding=>{
  const type=binding?.contract?.population?.type;
  return typeof type==='string'&&type&&typeNoun({op:'canonical',noun:type}).singular!==null?type:undefined;
};

import { contractLeaves, partialLeaves, selectPartialReadings, collectLexicalReadings, committedReadings, PartialEntityResolutionError, PartialSearchResolutionError, PartialRequirementResolutionError } from './task-contract-readings.mjs';

const object=v=>v&&Object.getPrototypeOf(v)===Object.prototype;
const equal=(a,b)=>a===undefined||b===undefined?a===b:json(a)===json(b);
const sources=v=>Array.isArray(v)&&v.every(s=>typeof s==='string');
const baseGuards=['CLOSED','CURRENT','REVISION','ROW','PRESENTATION','BUDGET'];
const fields=['schema','closed','family','site','population','entity','formFields','selection','attributes','order','method','guards','singletonOfferRequired','singletonOfferType','availabilityBranch','obligations','source','answerPolicy','searchRequirements','publicListings','calendarConstraints','entityPredicates','attributeQualifiers','sourcePages','sourceAuthorities','selectionSemantics'];
const lex=name=>G[name]??G.constituentLexicons?.[name]??{};
const values=(...names)=>names.flatMap(n=>Object.values(lex(n))).flat();
const types=new Set([...values('search_types_v2','calendar_kinds_r3','event_types_v2','search_kind_aliases'),...Object.values(G.member_types).map(a=>a[0]),...(G.constituentLexicons.legacy_kind_qualifiers_r4??[]).map(q=>q+' campus event')]);
for(const qualifier of G.calendar_kind_qualifiers_r4??[])for(const type of values('event_types_v2','calendar_kinds_r3'))types.add(qualifier+' '+type);
const sections=new Set([...values('calendar_sections_r3'),...(G.constituentLexicons.section_labels_r4??[])]);
for(const qualifier of G.calendar_section_qualifiers_r4??[])for(const section of values('calendar_sections_r3'))sections.add(normalizeTDG(qualifier+' '+section));
// D-363: the closed head stays closed. A source phrase is not a dictionary
// entry: the existing typed reader must independently read the whole section.
const sectionHeads=new Set(values('calendar_sections_r3').map(value=>normalizeTDG(value).split(' ').at(-1)));
const word=char=>/[\p{L}\p{M}\p{N}_]/u.test(char??'');
// Share released section semantics through the existing grammar integration
// boundary; source aliases must retain stronger kinds and owner requirements.
export function closedSectionSourceMeaning(section){
  return resolveCalendarR8({mode:'calendar',section},G);
}
function hasLiteral(text,value){
  for(let at=0;(at=text.indexOf(value,at))>=0;at+=value.length)
    if(!word(text[at-1])&&!word(text[at+value.length]))return true;
  return false;
}
function sourceCompoundSection(binding,value){
  const words=value.split(' ');
  if(words.length>4||!words.every(w=>/^[\p{L}\p{M}]+(?:['’\-][\p{L}\p{M}]+)*$/u.test(w))
    ||!sectionHeads.has(normalizeTDG(words.at(-1)))||!hasLiteral(binding.text,value))return false;
  if(hasSourceCompoundSection(binding,value))return true;
  return withSemanticSource(binding.text,view=>{
    const context={site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)};
    for(const token of frozenLex(view.text,true))for(const kind of ['CALENDAR_LEGACY','constituentCalendarR3','CALENDAR_R8'])
      for(const reading of frozenReadPrefixes(G.constituentRoots[kind],view.text,token.a,context,G)){
        if(reading.data.section!==normalizeTDG(value))continue;
        if(reading.claims.some(claim=>claim.slot==='section'
          &&hasLiteral(binding.text.slice(...view.rawSpan(claim.a,claim.b)),value)))return true;
      }
    return false;
  });
}
const purposeWords=role=>new Set(role==='address'?G.constituentLexicons.address_purposes
  :[...G.constituentLexicons.contact_purpose_words,'inquiry','hospital','organizational']);
const knownPurpose=a=>typeof a.purpose==='string'&&(purposeWords(a.role).has(a.purpose)
  ||a.purpose.split(' ').every(word=>purposeWords(a.role).has(word)));
function sourceAttributePurpose(binding,a){
  const head={phone:'phone number',organizational_email:'email address',address:'address'}[a.role];
  return !!head&&typeof a.purpose==='string'&&a.purpose.length>0&&hasLiteral(binding.text,a.purpose)
    &&equal(readEntityR3Attribute(normalizeTDG(a.purpose+' '+head)),a);
}
// Newly released vocabulary requires native D-319 admission: a complete
// partition owns every operator and equals the entire contract. A matching
// partial SECTION can coexist with an unowned negation elsewhere in the task.
function newVocabularyLeaves(c){
  return [
    ...(c.population.section!==null&&!sections.has(normalizeTDG(c.population.section))
      ?[{path:'contract.population.section',value:c.population.section}]:[]),
    ...c.attributes.filter(a=>a.purpose!==undefined&&!knownPurpose(a))
      .map(value=>({path:'contract.attributes',value})),
  ];
}
// Released search readers have finite vocabularies beside the older JSON
// tables. Accept their canonical output, never their plural/input aliases.
const canonicalSearchType=value=>value===normalizeTDG(value)&&['searchAnyKindR10','searchAnyTitledKindR10'].some(slot=>readSearchR8Slot(slot,slot==='searchAnyTitledKindR10'?value+' title':value,{},G)===value);
// Canonical types added by the released calendar reader are also v1 vocabulary.
// Extra constraint fields and plural input aliases are never accepted here.
const canonicalCalendarType=value=>{
  return [value,value+'s',value+'es',value.replace(/y$/u,'ies')].some(input=>{
    const read=readCalendarR8Slot('calendarKindR8',normalizeTDG(input),{},G);
    return read?.type===value&&Object.keys(read).every(key=>key==='type');
  });
};
// An open named calendar type belongs to the frozen typed source span. The
// proposal supplies neither its spelling nor its required named relation.
const namedCalendarProduction=production=>{
  const [rule,index]=production.split(':');
  return (G.rules[rule]?.[Number(index)]?.seq??[]).some(node=>node?.slot==='calendarNamedKindR9');
};
function sourceNamedCalendarType(binding,c){
  if(c.family!=='F-B'||!/ (?:event|meeting)$/u.test(c.population.type))return false;
  return withSemanticSource(binding.text,view=>{
    const context={site:normalizeTaskSite(binding.site),anchor:binding.anchor,typeNoun:seededTypeNoun(binding)},quoted=[];
    const word=char=>/[\p{L}\p{M}\p{N}_]/u.test(char??'');
    let opening=null;
    for(let i=0;i<view.text.length;i++){
      if(!['"',"'"].includes(view.text[i])||view.text[i]==="'"&&word(view.text[i-1])&&word(view.text[i+1]))continue;
      if(opening===null){opening=i;continue;}
      // Malformed or unmatched quote boundaries cannot authorize a named type.
      if(view.text[opening]!==view.text[i]||!quotePair(opening,i)||opening+1===i)return false;
      quoted.push([opening,i+1]);opening=null;
    }
    if(opening!==null)return false;
    const intersectsQuote=(a,b)=>quoted.some(([start,end])=>a<end&&b>start);
    let named=false;
    for(const token of frozenLex(view.text,true)){
      if(intersectsQuote(token.a,token.b))continue;
      for(const reading of frozenReadPrefixes(G.constituentRoots.CALENDAR_R8,view.text,token.a,context,G)){
      if(!namedCalendarProduction(reading.production)||intersectsQuote(token.a,Math.max(token.b,...reading.claims.map(claim=>claim.b))))continue;
      const value=reading.data.calendarKindR8;
      if(!value||Object.keys(value).some(key=>!['type','namedLocation'].includes(key)))continue;
      const constraints=value.namedLocation?[{predicate:'named_location',value:structuredClone(value.namedLocation),site:structuredClone(context.site),witness:{kind:'calendar_predicate',required:true,structured:true}}]:[];
      const contract={population:{type:value.type},calendarConstraints:constraints,obligations:[]};
      const sidecar={claims:[{via:[reading.production],slots:reading.claims.map(claim=>claim.slot).filter(Boolean),
        slotSpans:reading.claims.filter(claim=>claim.slot).map(claim=>({slot:claim.slot,sourceUTF16Span:[claim.a,claim.b]}))}]};
      const projected=projectResult({admitted:true,contract,sidecar,partialObligations:[],reasons:[]},view,G);
      if(projected.admitted&&projected.contract.calendarConstraints.every(required=>c.calendarConstraints?.some(actual=>equal(actual,required))))
        return {type:projected.contract.population.type,matched:true};
      // A differing named projection still owns the noun's exact casing even
      // when its constraints do not match the proposal: ownership evidence.
      if(projected.admitted)named ??= {type:projected.contract.population.type,matched:false};
      }
    }
    return named;
  });
}
for(const label of ['documentation','collection','catalog','website','recipes','products','books','stories'])sections.add(readSearchR8Slot('searchSectionR10',label,{},G));
// Fixed attribute productions are released vocabulary too; they need not have
// an alias in the older slot tables. Qualifier keys remain explicitly closed.
const attributeValues=[...G.attribute_labels.map(a=>a.role),...values('entity_attribute_aliases','output_attributes_v2','output_attribute_aliases'),
  ...(G.rules.constituentAttributeR3??[]).flatMap(production=>production.set?.attributes??[])];
// Calendar r8's finite output dictionary is released vocabulary beside the
// JSON grammar tables. Admit exact reader outputs, not arbitrary mixtures of
// their role/qualifier keys; publication/listing prefixes are closed readers.
const calendarAttributePhrases=['performers','performer','meeting locations','meeting titles','meeting names',
  'published start time','campus locations','event types','advertised languages','age groups','park location',
  'program names','curtain times','performance locations','venues','venue','locations','location','host museum',
  'host museums','authors','hosting libraries','book titles','branches','branch names','library locations','teams',
  'matchups','kickoff times','start times','starting times','published start times','opera titles','production names',
  'production name','production titles','program titles','event names','performance dates','scheduled dates',
  'scheduled game dates','calendar dates','home or away status','competition names','committee names','title','titles',
  'names','name','date','dates','opponents','film titles','film title',
  ...Object.keys(G.output_attributes_v2??{}),...Object.keys(G.constituentLexicons.output_attribute_aliases??{})];
const calendarAttributeValues=new Set(calendarAttributePhrases.flatMap(phrase=>[phrase,'published '+phrase,'listed '+phrase])
  .flatMap(phrase=>readCalendarR8Slot('calendarAttributesR8',normalizeTDG(phrase),{},G)??[]).map(value=>json(value)));
const roles=new Set([...attributeValues.map(v=>typeof v==='string'?v:v.role),'person_title','organizational_email','brand','section_label']);
roles.delete('date_by_population_role');
const policies=new Set();
(function collect(v){if(!v||typeof v!=='object')return;for(const [k,x] of Object.entries(v)){if(k==='answerPolicy'&&typeof x==='string')policies.add(x);else collect(x);}})(G.rules);
const windowIds=new Set([...G.date_readings.map(x=>x.id),'DATE-RELATIVE-RANGE','DATE-UPCOMING-RESOLVED','DATE-THIS-WEEKEND','DATE-NEXT-MONTH','DATE-NEXT-WEEK','DATE-TODAY-TOMORROW','DATE-AFTER-TODAY','DATE-REST-OF-MONTH','DATE-AFTER-TODAY-MONTH','DATE-NEXT-DAYS','DATE-AFTER-TODAY-NEXT-DAYS','DATE-TOMORROW','DATE-EXPLICIT-DAY','DATE-EXPLICIT-RANGE']);
const readingKinds=new Set([...G.date_readings.flatMap(x=>x.readings.map(r=>r.kind)),'local_date_interval','local_date_set']);
const civil=s=>typeof s==='string'&&/^\d{4}-\d{2}-\d{2}$/u.test(s)&&Number.isFinite(Date.parse(s+'T00:00:00Z'))&&new Date(s+'T00:00:00Z').toISOString().slice(0,10)===s;
// Match the frozen semantic-record guard's declared text fields on this
// validation copy, including source-owner entityName. No output is rewritten.
const semanticText=new Set(['name','parent','entityName','entityCity','entityStreet','entityLocationR8','entityVenueR8','entityVenueR9','organization','city','state','street','locality','branch','location','section','query','raw','rawQuery','searchPublisherR6','calendarTeamR8','entityOfficeNameR4','entityType','purpose','scope','sourcePageKind','type','targetType']);
const semanticOperandKinds=new Set(['result_publisher','link_publisher','source_book','geography','named_location']);
// Frozen invariants consume semantic records. Only their declared opaque text
// fields are normalized on this validation copy; the caller contract is intact.
const semanticCopy=v=>Array.isArray(v)?v.map(semanticCopy):object(v)?Object.fromEntries(Object.entries(v).map(([k,x])=>[k,typeof x==='string'&&(semanticText.has(k)||k==='value'&&semanticOperandKinds.has(v.kind))?normalizeTDG(x):semanticCopy(x)])):v;
function frozenInvariantCopy(c){
  const copy=semanticCopy(c),keys=['kind','min','max','shortfall','absenceProof'];
  // The frozen capacity invariant uses insertion-order JSON equality. Host
  // bindings sort keys; adapt this validation copy only, retaining every key
  // and value. Promotion and mirror checks still reject any semantic change.
  const order=value=>!object(value)?value:Object.fromEntries([
    ...keys.filter(key=>Object.hasOwn(value,key)),...Object.keys(value).filter(key=>!keys.includes(key)),
  ].map(key=>[key,value[key]]));
  if(Object.hasOwn(copy,'selectionSemantics'))copy.selectionSemantics=order(copy.selectionSemantics);
  for(const obligation of copy.obligations)if(obligation.kind==='SELECTION_SEMANTICS')
    obligation.semantics=order(obligation.semantics);
  return copy;
}
function mirrors(c){
  const out=[],add=(kind,x)=>out.push({kind,...structuredClone(x)});
  add('ORIGIN',{site:c.site});if(c.entity)add('ENTITY',c.entity);
  for(const [key,kind] of [['query','QUERY'],['section','SECTION'],['type','TYPE'],['location','LOCATION']])if(c.population[key]!==null)add(kind,{want:c.population[key]});
  if(c.population.window)add('WINDOW',c.population.window);
  for(const form of c.formFields)add('DATEFIELD',form);
  if(c.selection.kind!=='ENTITY')add(c.selection.kind,c.selection);
  if(c.order.kind==='chronological')add('ORDER',{order:c.order});
  if(c.answerPolicy)add('ANSWER_POLICY',{policy:c.answerPolicy});
  for(const attr of c.attributes)add('ATTR',attr);
  for(const [field,kind,nested] of [
    ['calendarConstraints','CALENDAR_CONSTRAINT'],['selectionSemantics','SELECTION_SEMANTICS','semantics'],
    ['searchRequirements','SEARCH_REQUIREMENT','requirement'],['sourcePages','SOURCE_PAGE','page'],
    ['publicListings','PUBLIC_LISTING'],['sourceAuthorities','SOURCE_AUTHORITY'],
    ['attributeQualifiers','ATTRIBUTE_QUALIFIER'],['entityPredicates','ENTITY_PREDICATE','predicate']]){
    const elements=field==='selectionSemantics'?(c[field]?[c[field]]:[]):c[field]??[];
    for(const value of elements)add(kind,nested?{[nested]:value}:value);
  }
  return out;
}
export function validateContractShape(binding){
  try{return validateShape(binding);}catch(error){return [{code:'invalid proposed contract',path:'contract',span:[0,binding?.text?.length??0],detail:error.message}];}
}
function validateShape(binding){
  const c=binding?.contract,span=[0,binding?.text?.length??0],errors=[];
  const fail=(path,code='invalid proposed contract',detail='')=>{errors.push({code,path,span,detail:detail||`${code}: ${path}`});return errors;};
  const unknown=(path,value)=>fail(path,'unknown_vocabulary',`${path}=${JSON.stringify(value)}`);
  const closed=(value,keys,path)=>{if(!object(value))return path;return Object.keys(value).find(k=>!keys.includes(k))?`${path}.${Object.keys(value).find(k=>!keys.includes(k))}`:null;};
  const nonempty=x=>typeof x==='string'&&x.length>0;
  if(!object(c))return fail('contract');
  if(c.schema!=='apc-task-contract.v1')return fail('contract.schema');
  if(c.closed!==true)return fail('contract.closed');
  for(const key of Object.keys(c))if(!fields.includes(key))return fail(`contract.${key}`);
  if(!sources(c.source))return fail('contract.source','invalid contract provenance');
  if(!Array.isArray(c.obligations))return fail('contract.obligations','invalid contract provenance');
  for(const [i,o] of c.obligations.entries())if(!object(o)||!sources(o.source))return fail(`contract.obligations.${i}.source`,'invalid contract provenance');
  if(Buffer.byteLength(JSON.stringify(c))>8192)return fail('contract','contract_size_limit');
  let site;try{site=normalizeTaskSite(binding.site);}catch{return fail('binding.site','invalid binding');}
  for(const key of ['hostname','registrableDomain','permittedHosts','regionalDomains'])if(!equal(c.site?.[key],site[key]))return fail(`contract.site.${key}`,'site_binding_mismatch');
  let path=closed(c.site,['hostname','registrableDomain','permittedHosts','regionalDomains'],'contract.site');if(path)return fail(path);
  path=closed(c.population,['query','section','type','location','window','filters'],'contract.population');if(path)return fail(path);
  for(const key of ['query','section','type','location','window','filters'])if(!Object.hasOwn(c.population,key))return fail(`contract.population.${key}`);
  for(const key of ['query','section','type','location'])if(c.population[key]!==null&&!nonempty(c.population[key]))return fail(`contract.population.${key}`);
  // DR-121 R2: beside the closed tables, a proposed common noun in its own canonical
  // singular (the pure module's reading) is an admitted population type — never a
  // case variant of a closed canonical, whose exact casing the closed vocabulary owns,
  // and never a phrase headed by a generic results noun (R1: "website result" names
  // the search's results; its canonical page type is a closed "website page").
  const genericHead=value=>{const last=value.split(' ').at(-1);return typeNoun({op:'canonical',noun:last}).generic;};
  // An open noun is the task's own words: every word but the head occurs in the binding's text as written
  // (case included), followed by a word whose canonical singular is the head (so "packages" admits "package",
  // and a proposal that re-cases the task's words, "north campus event" for "North Campus events", does not).
  const nounInText=value=>{
   const words=value.split(' '),head=words.at(-1),tokens=`${binding?.text??''}`.split(/[^\p{L}\p{N}'\u2019-]+/u).filter(Boolean);
   for(let i=0;i+words.length<=tokens.length;i++){
    if(words.slice(0,-1).every((w,j)=>tokens[i+j]===w)&&typeNoun({op:'canonical',noun:tokens[i+words.length-1]}).singular===head)return true;
   }
   return false;
  };
  const admittedTypeNoun=(value,namedType)=>typeof value==='string'&&typeNoun({op:'canonical',noun:value}).singular===value
   &&!genericHead(value)&&!(typeof namedType==='string'&&namedType!==value)&&nounInText(value)
   &&![...types].some(t=>typeof t==='string'&&t!==value&&t.toLowerCase()===value.toLowerCase());
  if(c.population.type!==null){
   const value=c.population.type,named=sourceNamedCalendarType(binding,c);
   // A corroborated named source either equals the proposal or owns the noun's
   // exact casing: an open noun never replaces it (the mis-cased alias refuses),
   // even when the source's constraints differ from the proposal's.
   const corroborated=!!named&&named.matched&&named.type===value;
   if(!types.has(value)&&!canonicalSearchType(value)&&!canonicalCalendarType(value)&&!corroborated
    &&!admittedTypeNoun(value,named?named.type:null))return unknown('contract.population.type',value);
  }
  if(c.population.section!==null&&!sections.has(normalizeTDG(c.population.section))&&!sourceCompoundSection(binding,c.population.section))
    return fail('contract.population.section','unknown_vocabulary','contract.population.section requires the full contiguous phrase and an equal typed SECTION reading; contract.sourcePages alone cannot supply it');
  if(!Array.isArray(c.population.filters)||c.population.filters.length)return fail('contract.population.filters');
  path=closed(c.selection,['kind','N'],'contract.selection');if(path)return fail(path);
  if(!['FIRST','ANY','ATLEAST','ALL','ENTITY','UPTO'].includes(c.selection.kind))return unknown('contract.selection.kind',c.selection.kind);
  if(['FIRST','ANY','ATLEAST','UPTO'].includes(c.selection.kind)){
    if(!Number.isSafeInteger(c.selection.N)||c.selection.N<1||c.selection.N>12)return fail('contract.selection.N');
  }else if(Object.hasOwn(c.selection,'N'))return fail('contract.selection.N');
  if(c.entity!==null){
    path=closed(c.entity,['name','disambiguators'],'contract.entity');if(path)return fail(path);
    if(!nonempty(c.entity.name))return fail('contract.entity.name');
    path=closed(c.entity.disambiguators,['city','state','street','organization','branch','locality','venue','location'],'contract.entity.disambiguators');if(path)return fail(path);
    for(const [key,value] of Object.entries(c.entity.disambiguators))if(!nonempty(value))return fail(`contract.entity.disambiguators.${key}`);
    if(c.selection.kind!=='ENTITY')return fail('contract.selection');
  }else if(c.selection.kind==='ENTITY')return fail('contract.selection');
  if(!['F-A','F-B','F-C'].includes(c.family)||(c.family==='F-C')!==Boolean(c.entity))return fail('contract.family');
  if(!Array.isArray(c.formFields)||c.formFields.length)return fail('contract.formFields');
  if(!Array.isArray(c.attributes)||!c.attributes.length)return fail('contract.attributes');
  // The same pure closed promotion tables govern both admission tiers. A
  // promoted field is admitted data, never permission to bypass its mirror,
  // witness, source binding, role or finite vocabulary checks.
  const promotion=promotionIssues(c);
  if(promotion.length)return fail('contract.'+promotion[0].field,'draft_only_construct',promotion[0].detail);
  const qualifierKeys=['role','purpose','inquiryPurpose','day','regular','includePostalCode','includeCity','includeQualifications','includeClosedStatus','retainCountryCode','scope','basis','currency','scale','targetType','targetSite','sourceSite','branch','locality','street','publicListing','selectionBasis','scheduleBasis','officialAuthority','addressSelection','presence','creditBasis'];
  for(const [i,a] of c.attributes.entries()){
    if(calendarAttributeValues.has(json(a)))continue;
    const prefix=`contract.attributes.${i}`;path=closed(a,qualifierKeys,prefix);if(path)return fail(path);
    if(!roles.has(a.role))return unknown(prefix+'.role',a.role);
    if(a.role==='brand'&&(c.population.type!=='product'||a.basis!=='displayed'))return fail(prefix);
    if(a.role==='section_label'&&a.presence!=='if_displayed')return fail(prefix);
    const qualifierRoles={inquiryPurpose:['phone','organizational_email'],purpose:['phone','organizational_email','address'],day:['hours'],regular:['hours'],includeQualifications:['hours'],includeClosedStatus:['hours'],includeCity:['address'],includePostalCode:['address'],retainCountryCode:['phone'],scope:['title','person_title','hours'],basis:['price','venue','event_time','address','brand'],currency:['price'],scale:['rating'],targetType:['url'],targetSite:['url'],sourceSite:['url'],branch:['address'],locality:['address'],street:['address'],presence:['section_label'],creditBasis:['artist']};
    for(const [key,value] of Object.entries(a)){
      if(key==='role')continue;
      if(qualifierRoles[key]&&!qualifierRoles[key].includes(a.role))return fail(prefix+'.'+key);
      // Typed URL targets use the same exact canonical outputs as released
      // search populations; the frozen link invariant still requires agreement.
      if(key==='targetType'&&typeof value==='string'&&canonicalSearchType(value))continue;
      if(key==='inquiryPurpose'){
        if(!nonempty(value)||readEntityR8Slot('entityContactPurposeR8',normalizeTDG(value),{},G)!==value)return unknown(prefix+'.'+key,value);
        continue;
      }
      // The released entity reader owns this finite basis vocabulary. The
      // older grammar table omits public entrance; aliases remain rejected.
      if(key==='basis'&&a.role==='address'){
        const read=nonempty(value)&&readEntityR3Attribute(normalizeTDG(value==='mailing'?'mailing address':value+' street address'));
        if(!read||read.role!=='address'||read.basis!==value)return unknown(prefix+'.'+key,value);
        continue;
      }
      if(['selectionBasis','scheduleBasis','officialAuthority','addressSelection'].includes(key)){
        const prescribed=key==='selectionBasis'?a.role==='phone'&&value==='main'
          :key==='scheduleBasis'?a.role==='hours'&&value==='usual'
          :key==='officialAuthority'?value===true
          :a.role==='address'&&value==='main'&&c.entityPredicates?.some(p=>p.kind==='attribute_selection'&&equal(p.value,{role:'address',selection:'main'}));
        if(!prescribed)return fail(prefix+'.'+key,'draft_only_construct');
        continue;
      }
      if(['regular','includeCity','includeQualifications','includeClosedStatus','includePostalCode','retainCountryCode','publicListing','officialAuthority'].includes(key)){if(value!==true)return fail(prefix+'.'+key);continue;}
      if(['branch','locality','street','targetSite','sourceSite'].includes(key)){if(!nonempty(value))return fail(prefix+'.'+key);continue;}
      const allowed=key==='purpose'?purposeWords(a.role):key==='day'?new Set(G.constituentLexicons.weekdays):key==='targetType'?types:
        key==='creditBasis'?new Set(attributeValues.filter(v=>object(v)&&v.role===a.role&&v.creditBasis).map(v=>v.creditBasis)):key==='presence'?new Set(['if_displayed']):key==='scale'?new Set(['preserve_page_scale']):key==='currency'?new Set([null]):key==='scope'?new Set(a.role==='title'?['film']:a.role==='person_title'?['university_leadership','leadership','university','organizational']:['public','dinner','lunch','breakfast','service','visitor']):key==='basis'?new Set(a.role==='address'?[...G.constituentLexicons.address_bases,'postal','mailing']:a.role==='brand'?['displayed']:a.role==='price'?[null,'displayed']:attributeValues.filter(v=>object(v)&&v.role===a.role&&v.basis).map(v=>v.basis)):new Set();
      if(key==='purpose'&&nonempty(value)&&value.split(' ').every(word=>allowed.has(word)))continue;
      if(key==='purpose'&&sourceAttributePurpose(binding,a))continue;
      if(!allowed.has(value))return unknown(prefix+'.'+key,value);
    }
  }
  if(new Set(c.attributes.map(a=>json(a))).size!==c.attributes.length)return fail('contract.attributes');
  path=closed(c.order,['kind','proofText','role','direction','basis'],'contract.order');if(path)return fail(path);
  if(c.order.kind==='site_displayed'){if(!equal(c.order,{kind:'site_displayed',proofText:"the site's displayed order"}))return fail('contract.order');}
  else if(!equal(c.order,{kind:'chronological',role:'event',direction:'ascending',basis:'start_date'}))return unknown('contract.order',c.order);
  if(c.method!==null&&!['prescribed_search','prescribed_search_filters','site_lookup'].includes(c.method))return unknown('contract.method',c.method);
  const guards=[...baseGuards,...(!c.entity?['L1',...(c.selection.kind==='FIRST'?['L2']:[]),'L3','L4','L5']:[])];
  if(!equal(c.guards,guards))return fail('contract.guards');
  for(const [key,value] of [['singletonOfferRequired',false],['singletonOfferType',null],['availabilityBranch',null]])if(c[key]!==value)return fail('contract.'+key);
  if(c.answerPolicy!==undefined){path=closed(c.answerPolicy,['kind','N'],'contract.answerPolicy');if(path)return fail(path);if(!policies.has(c.answerPolicy.kind))return unknown('contract.answerPolicy.kind',c.answerPolicy.kind);if(Object.hasOwn(c.answerPolicy,'N')&&(!Number.isSafeInteger(c.answerPolicy.N)||c.answerPolicy.N<1||c.answerPolicy.N>12))return fail('contract.answerPolicy.N');}
  const w=c.population.window;
  if(w!==null){
    path=closed(w,['role','readingId','readings','selectionInvariantRequired','requiresFilterRoute','predicate','year','N'],'contract.population.window');if(path)return fail(path);
    if(!['event','publication','release','listing_added','submission','posting','upload'].includes(w.role))return unknown('contract.population.window.role',w.role);
    if(!windowIds.has(w.readingId))return unknown('contract.population.window.readingId',w.readingId);
    if(!Array.isArray(w.readings)||!w.readings.length)return fail('contract.population.window.readings');
    for(const [i,r] of w.readings.entries()){
      const prefix=`contract.population.window.readings.${i}`;
      path=closed(r,['kind','from','to','includeFrom','includeTo','inclusive','N','year','context','page_context','dates'],prefix);if(path)return fail(path);
      if(!readingKinds.has(r.kind))return unknown(prefix+'.kind',r.kind);
      if(r.kind==='local_date_interval'){if(!civil(r.from)||!civil(r.to)||r.from>r.to||!equal(Object.keys(r).sort(),['kind','from','to','includeFrom','includeTo'].sort())||r.includeFrom!==true||r.includeTo!==true)return fail(prefix);}
      else if(r.kind==='local_date_set'){if(!equal(Object.keys(r).sort(),['dates','kind'])||!Array.isArray(r.dates)||r.dates.length<2||!r.dates.every(civil))return fail(prefix);}
      else if(r.kind==='local_date_lower_bound'&&civil(r.from)){if(!equal(Object.keys(r).sort(),['from','includeFrom','kind'])||r.includeFrom!==true)return fail(prefix);}
      else if(!G.date_readings.some(entry=>entry.readings.some(template=>equal(template,r))))return fail(prefix);
    }
    const template=G.date_readings.find(row=>row.id===w.readingId);
    if(template&&!equal(w.readings,template.readings))return fail('contract.population.window.readings');
    if(!template){const kinds=['DATE-UPCOMING-RESOLVED','DATE-AFTER-TODAY'].includes(w.readingId)?['local_date_lower_bound']:w.readingId==='DATE-EXPLICIT-RANGE'?['local_date_interval','local_date_set']:['local_date_interval'];if(w.readings.length!==1||!kinds.includes(w.readings[0].kind))return fail('contract.population.window.readings');}
    if(w.selectionInvariantRequired!==(w.readings.length>1&&['FIRST','ALL','PICK'].includes(c.selection.kind)))return fail('contract.population.window.selectionInvariantRequired');
    if(w.requiresFilterRoute!==(c.method==='prescribed_search_filters'))return fail('contract.population.window.requiresFilterRoute');
    for(const key of ['selectionInvariantRequired','requiresFilterRoute'])if(typeof w[key]!=='boolean')return fail('contract.population.window.'+key);
    if(Object.hasOwn(w,'year')&&(!Number.isSafeInteger(w.year)||w.year<1||w.year>9999))return fail('contract.population.window.year');
    if(Object.hasOwn(w,'N')&&(!Number.isSafeInteger(w.N)||w.N<1||w.N>366))return fail('contract.population.window.N');
    if(w.predicate!==undefined&&!['occurs_on','starts_on','runs_overlap'].includes(w.predicate))return unknown('contract.population.window.predicate',w.predicate);
  }
  if(!equal(c.obligations.map(({source,...o})=>o),mirrors(c)))return fail('contract.obligations');
  try{const invariant=contractInvariantErrors(frozenInvariantCopy(c));if(invariant.length)return fail('contract', 'invalid proposed contract',invariant[0]);}catch(e){return fail('contract','invalid proposed contract',e.message);}
  return errors;
}
export const TASK_CONTRACT_KREQ=Object.freeze(['lineage','lineage_action','transaction_action','hidden_extremum','aggregation','summary','judgment','semantic_selection','unbound_relative_location','vague_window','clock_window_unscoped','unsupported_grid_population','unconsumed_semantic_modifier','unregistered_fare_value_shape','unregistered_roundtrip_population','unbounded_mentions','unprescribed_modifier','unreviewed_negative_clause','unsupported_constraint','unsupported_combined_constraint','unsupported_slice_constraint','unsupported_comparison','unsupported_attribute','unprescribed_topic','disjunctive_population','unconsumed_population','draft_only_construct','unsupported_source_page_kind','unsupported_unqualified_phone_authority']);
const mayTry=new Set(['no_qualifying_derivation','competing_derivations','derivation_search_cap','derivation_reader_limit','contract disagreement']);
const setLeafPaths=new Set(['contract.attributes','contract.sourcePages','contract.sourceAuthorities','contract.searchRequirements','contract.publicListings','contract.calendarConstraints','contract.entityPredicates','contract.attributeQualifiers']);
const neverTry=new Set(['invalid proposed contract','invalid contract provenance','site value mismatch','site_binding_mismatch','task size limit','invalid binding','invalid proposal']);
function refused(binding,tier1,reasons,gate){
  const span=[0,binding.text.length];
  const tokens=[...binding.text.matchAll(/[\p{L}\p{M}\p{N}]+(?:['’][\p{L}\p{M}\p{N}]+)*|[^\s]/gu)].map((match,id)=>({id,span:[match.index,match.index+match[0].length]}));
  const additions=reasons.map(r=>{const range=r.span??span,text=binding.text.slice(...range);return {...r,span:range,path:r.path??'contract',detail:r.detail??`${r.path??'contract'}: engine ${json(r.engineValue??null)}; contract ${json(r.proposalValue??null)}`,text,clause:text,sourceUTF16Span:range,sourceUTF8Span:range.map(offset=>Buffer.byteLength(binding.text.slice(0,offset))),tokenIds:tokens.filter(t=>t.span[0]>=range[0]&&t.span[1]<=range[1]).map(t=>t.id),source:Array.isArray(r.source)?r.source:['D-321a','D-323','SPEC-TIER2 A.3'],...(typeof r.source==='string'?{readingSource:r.source}:{})};});
  return {...tier1,admitted:false,outcome:'not admitted',contract:null,route:null,inventoryComplete:true,
    reasons:[...(tier1.reasons??[]),...additions],needs:[...(tier1.needs??[]),...additions.map((r,i)=>({id:'N-CONTRADICTION',clause:'C-CONTRACT',requirementId:`contract:${i}`,kind:'check',need:'a consistent contract',why:'contradiction',
      check:`${r.code}: ${JSON.stringify(binding.text.slice(...r.span))} [${r.span}); ${r.path}; engine ${JSON.stringify(r.engineValue??null)}; contract ${JSON.stringify(r.proposalValue??null)}${r.detail?'; '+r.detail:''}`}))],...(gate?{contractGate:gate}:{})};
}
export function createTieredAdmission({admitTier1,admitTier2=admitAgainstContract}){
  return binding=>{
    if(!object(binding)||typeof binding.text!=='string')return deepFreeze(refused({text:''},{},[{code:'invalid binding',path:'binding',span:[0,0],detail:'binding must be an object with string source text'}]));
    if(Object.hasOwn(binding,'contract')){
      const errors=validateContractShape(binding);
      if(errors.length){
        const placement=sectionPlacementDiagnostic(binding,errors,admitTier1);
        return deepFreeze(placement??refused(binding,{},errors));
      }
    }
    const tier1=admitTier1(binding);
    if(tier1.admitted)return deepFreeze({...tier1,tier:'task'});
    if(!Object.hasOwn(binding,'contract')||(tier1.reasons??[]).some(r=>neverTry.has(r.code))||!(tier1.reasons??[]).some(r=>mayTry.has(r.code)))return deepFreeze(tier1);
    return deepFreeze(admitTier2(binding,tier1));
  };
}
function sectionPlacementDiagnostic(binding,errors,admitTier1){
  if(errors.length!==1||errors[0].code!=='unknown_vocabulary'||errors[0].path!=='contract.population.section')return null;
  const proposal=binding.contract,section=proposal.population.section;
  const mirrors=proposal.obligations.filter(o=>o.kind==='SECTION');
  if(mirrors.length!==1||!equal(Object.fromEntries(Object.entries(mirrors[0]).filter(([key])=>key!=='source')),
    {kind:'SECTION',want:section}))return null;
  const corrected=structuredClone(proposal);corrected.population.section=null;
  corrected.obligations=corrected.obligations.filter(o=>o.kind!=='SECTION');
  // Validate all remaining fields before requesting a native reading. The
  // copy is diagnostic only: neither proposal nor admission is rewritten.
  if(validateContractShape({...binding,contract:corrected}).length)return null;
  const native=admitTier1(binding),readings=native.search?.readings??[];
  if(native.search?.exhausted!==true||readings.length!==1)return null;
  const reading=readings[0],contract=reading.contract;
  if(!contract?.sourcePages?.length||contract.population.section!==null||!sameTaskContract(contract,corrected))return null;
  const owned=reading.claims?.some(claim=>claim.slotSpans?.some(slot=>slot.slot==='sourcePage'
    &&binding.text.slice(...slot.sourceUTF16Span).endsWith(section)
    &&hasLiteral(binding.text.slice(...slot.sourceUTF16Span),section)));
  if(!owned)return null;
  // A sole complete reading can coexist with an unresolved ambiguity veto.
  // Prove the correction through actual native admission; an injected caller
  // may supply a precomputed result for the original binding only.
  const correctedNative=admitTaskBindingTier1({...binding,contract:corrected});
  if(!correctedNative.admitted||!sameTaskContract(correctedNative.contract,corrected))return null;
  const paths=['contract.sourcePages'];
  for(const field of ['publicListings','sourceAuthorities'])
    if(contract[field]?.some(value=>value.target==='source_page'))paths.push('contract.'+field);
  return refused(binding,native,[{code:'source_page_field_placement',path:'contract.population.section',
    engineValue:null,proposalValue:section,
    detail:`The complete native reading places this phrase in ${paths.join(' and ')} and their obligation mirrors. Remove the added contract.population.section and SECTION mirror; preserve every other field. The original proposal remains refused.`}]);
}
export function admitAgainstContract(binding,tier1,view,grammarRaw){
  if(!view)return withSemanticSource(binding.text,v=>admitAgainstContract(binding,tier1,v,grammarRaw));
  const invalid=validateContractShape(binding);if(invalid.length)return refused(binding,tier1,invalid);
  const newVocabulary=newVocabularyLeaves(binding.contract);
  if(newVocabulary.length)return refused(binding,tier1,newVocabulary.map(leaf=>({
    code:'compound_requires_engine_reading',path:leaf.path,span:[0,binding.text.length],
    engineValue:null,proposalValue:leaf.value,
    detail:'new compound vocabulary requires a token-complete native derivation equal to the entire contract; partial agreement cannot prove never-droppable ownership',
  })));
  if(!tier1.search||!Array.isArray(tier1.search.readings))return refused(binding,tier1,[{code:'missing_reading_table',path:'contract',detail:'tier 1 supplied no complete-reading table'}]);
  const contract=binding.contract,proposal=contractLeaves(contract,{includeRequirements:true}),readings=[],reasons=[],agreed=[];
  // One unresolved partial path is refusal evidence, not permission to discard
  // the complete readings or stop evaluating the other independent sources.
  const partialFailures=new Set();
  const collect=(read,empty)=>{
    try{return read();}
    catch(error){
      if(!(error instanceof PartialEntityResolutionError||error instanceof PartialSearchResolutionError||error instanceof PartialRequirementResolutionError))throw error;
      const search=error instanceof PartialSearchResolutionError,requirement=error instanceof PartialRequirementResolutionError;
      const reason={code:requirement?'partial_requirement_resolution_failed':search?'partial_search_resolution_failed':'partial_entity_resolution_failed',path:requirement?error.path:search?'contract.searchRequirements':'contract',span:error.span,source:error.source,
        detail:error.detail,resolverError:error.resolverError,requirement:error.requirement,
        ...(error.projectionError?{projectionError:error.projectionError}:{})};
      const key=json(reason);if(!partialFailures.has(key)){partialFailures.add(key);reasons.push(reason);}
      return empty;
    }
  };
  const raw=grammarRaw??tier1.grammarRaw;
  const whole=(c,source,claims=[])=>{
    c=promoteContract(c);
    const engineLeaves=contractLeaves(c,{includeRequirements:true});
    // Complete readings leave no semantic room for an extra asserted leaf.
    // Sources remain provenance; atomic attributes compare as an unordered set.
    for(const leaf of proposal)if(!engineLeaves.some(engine=>engine.path===leaf.path&&equal(engine.value,leaf.value))&&!engineLeaves.some(engine=>engine.path===leaf.path&&!setLeafPaths.has(leaf.path)))reasons.push({code:'contract_contradiction',path:leaf.path,source,span:[0,binding.text.length],engineValue:null,proposalValue:leaf.value});
    for(const path of ['family','singletonOfferRequired','singletonOfferType','availabilityBranch'])if(!equal(c[path],contract[path]))reasons.push({code:'contract_contradiction',path:'contract.'+path,source,span:[0,binding.text.length],engineValue:c[path]??null,proposalValue:contract[path]??null});
    const slots={query:['query'],type:['type','outputMember','calendarKindR8'],window:['window','calendarWindowR8','calendarDuration'],section:['section'],location:['location'],selection:['selection','positionEndR3'],attributes:['attributes','calendarAttributesR8'],name:['entityName','entityReferenceR8'],method:['method','methodBrand'],hostname:['siteMention','methodBrand']};
    readings.push(...engineLeaves.map(leaf=>{const wanted=slots[leaf.path.split('.').at(-1)]??[],owner=claims.find(claim=>(claim.slots??[claim.slot]).some(slot=>wanted.includes(slot)));return {...leaf,source,span:owner?.sourceUTF16Span??(owner&&Number.isInteger(owner.a)?view.rawSpan(owner.a,owner.b):[0,binding.text.length])};}));
    if(c.schema!=='apc-task-contract.v1')reasons.push({code:'contract_omits_reading',path:'contract.schema',engineValue:c.schema,proposalValue:contract.schema,span:[0,binding.text.length],source});
  };
  for(const row of tier1.search?.readings??[])whole(row.contract??row,'R1',row.claims??[]);
  if(raw?.admitted&&raw.contract)whole(raw.contract,'R2',raw.sidecar?.claims);
  readings.push(...collect(()=>committedReadings(raw,binding,view),[]),
    ...collect(()=>committedReadings({partialObligations:tier1.partialObligations,sidecar:tier1.sidecar??{}},binding,view),[]));
  const lexical=collect(()=>collectLexicalReadings(binding,contract,view),{readings:[],refused:[],explored:[],quoted:[]});
  readings.push(...lexical.readings);reasons.push(...lexical.refused);
  const paths=(tier1.search?.partial??[]).map(row=>row.leaves?row:{...row,leaves:collect(()=>partialLeaves(row.data,row.claims,view,{binding,source:'R5',includeRequirements:true}),[])});
  const explored=[...lexical.explored,...(tier1.search?.exploredReadings??[]).flatMap(row=>collect(()=>partialLeaves(row.data,row.claims,view,{binding,source:'R5',includeRequirements:true}),[]))];
  const selected=selectPartialReadings(paths, {option:'I',explored});readings.push(...selected.readings);
  // Option S vetoes the article/possessive finalizer refusals. Tier 1's
  // `ambiguous span` is vetoed in every option (director ruling on TDI r1,
  // D-321): an aligned agent contract cannot resolve a tier-1 ambiguity.
  for(const veto of tier1.reasons??[])if(veto.code==='ambiguous span'||selected.option==='S'&&/ambiguous_entity_article|ambiguous_opaque_possessive/u.test((veto.code??'')+' '+(veto.detail??'')))reasons.push({code:'contract_contradiction',path:contract.entity?'contract.entity.name':'contract',span:veto.sourceUTF16Span??veto.span??[0,binding.text.length],source:'R5',engineValue:{finalizerVeto:veto.detail??veto.code},proposalValue:contract.entity?.name??contract,detail:veto.detail??veto.code});
  for(const d of [...(tier1.refusalInventory?.currentReasons??tier1.reasons??[]),...specificRefusalDiagnostics(binding.text)])if(TASK_CONTRACT_KREQ.includes(d.code)||TASK_CONTRACT_KREQ.includes(d.detail))reasons.push({...d,code:'recognised_requirement_outside_contract',path:d.path??'contract',detail:d.code+': '+(d.detail??''),engineValue:d.code,proposalValue:null});
  for(const reading of readings){
    const samePath=proposal.filter(p=>p.path===reading.path&&(reading.path!=='contract.attributes'||p.value?.role===reading.value?.role)),alternatives=reading.alternatives??[reading.value];
    if(samePath.some(p=>alternatives.some(v=>equal(p.value,v))))agreed.push({...reading,value:samePath.find(p=>alternatives.some(v=>equal(p.value,v))).value});
    else reasons.push({code:samePath.length?'contract_contradiction':'contract_omits_reading',path:reading.path,span:reading.span??[0,binding.text.length],source:reading.source,engineValue:reading.value,proposalValue:samePath.length===1?samePath[0].value:samePath.length?samePath.map(p=>p.value):null});
  }
  if((tier1.search?.competing?.length??0)>1||tier1.reasons?.some(r=>r.code==='competing_derivations'))if(!reasons.some(r=>r.code==='competing_derivations'))reasons.push({code:'competing_derivations',detail:json(tier1.search?.readings??[]),path:'contract',span:[0,binding.text.length]});
  const gate={option:selected.option??'I',readings,agreed,unread:proposal.filter(p=>!agreed.some(r=>r.path===p.path&&equal(r.value,p.value))),refused:reasons,undecided:selected.undecided??[]};
  if(reasons.length)return refused(binding,tier1,reasons,gate);
  let query=null;
  if(contract.population.query!==null){
    const quoted=lexical.quoted.find(row=>row.value===contract.population.query),rawQuery=quoted?.rawQuery??contract.population.query;
    const at=quoted?.span?.[0]??binding.text.indexOf(rawQuery),sourceUTF16Span=quoted?.span??[at,at+rawQuery.length];
    query={quoted:!!quoted,sourceUTF16Span,sourceUTF8Span:sourceUTF16Span.map(offset=>Buffer.byteLength(binding.text.slice(0,offset))),rawQuery,rawQueryUTF8Hex:Buffer.from(rawQuery).toString('hex'),reading:quoted?.reading??'Q-LITERAL',removedMark:quoted?.removedMark??null,queryWantUTF8Hex:Buffer.from(contract.population.query).toString('hex')};
  }
  return {...tier1,admitted:true,outcome:'contract',contract:structuredClone(contract),route:'contract',tier:'contract',reasons:[],needs:[],contractGate:gate,
    sourceRecord:{bindingHash:taskDigest(binding),originalTaskUTF8Hex:binding.textUTF8Hex,query:query??null}};
}
