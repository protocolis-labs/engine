import {assertSemanticRecord} from './normalization-r6.mjs';
import {projectResult} from './r11-source-projection.mjs';
import {assertNormalized,opaqueNameCandidate,withSemanticSource,pushSemanticSpan,popSemanticSpan,quotePair} from './normalization-r6.mjs';
import fs from 'node:fs';
import {readEntityR8Slot,resolveEntityR8,finishEntityR8,entityInvariantR8} from './entity-slots-r8.mjs';
import {readCalendarR8Slot,resolveCalendarR8,finishCalendarR8,calendarInvariantR8} from './calendar-slots-r8.mjs';
import {readSearchR8Slot,resolveSearchR8,applySearchR8Requirements,searchR8InvariantErrors,searchR8SupportSlots} from './search-slots-r8.mjs';
import {parseDomain,readGenericSlot} from './generic-r2.mjs';
import {readCalendarR3Slot,resolveCalendarR3,scopedPublicCalendarKind} from './calendar-slots-r3.mjs';
import {readConstituentSlot} from './constituent-readers-r3.mjs';
import {readEntityR3Slot} from './entity-slots-r3.mjs';
import {readEntitySlot} from './entity-readers-r2.mjs';
import {predicateBearing} from './predicate-classes-r5.mjs';
import {readAnalystR5Slot,unsupportedAnalystClaim} from './analyst-slots-r5.mjs';
import {typeNoun} from './type-noun-r14.mjs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT=path.dirname(fileURLToPath(import.meta.url));
export const grammar=JSON.parse(fs.readFileSync(path.join(ROOT,'grammar-v2.json'),'utf8'));
import {normalizeTDG as norm} from './normalization-r6.mjs';
const clone=structuredClone;
const literalTokens=new Map();
const semanticCache=new WeakMap();
export const semanticCacheStats={hits:0,misses:0};
const closedFormats=new Set(Object.values(grammar.rules).flat().filter(p=>p.set?.answerFormat&&p.seq.every(n=>typeof n==='string')).map(p=>norm(p.seq.join(' '))));
const stable=x=>JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
const src=['TASK-DONE-DESIGN-v2 §2.4'];
const span=(text,a,b)=>({sourceUTF16Span:[a,b],sourceUTF8Span:[Buffer.byteLength(text.slice(0,a)),Buffer.byteLength(text.slice(0,b))]});
function lex(text,internal=false){assertNormalized(text);return [...text.matchAll(internal?/[\p{L}\p{M}\p{N}]+(?:['’][\p{L}\p{M}\p{N}]+)*|[^\s]/gu:/[\p{L}\p{M}\p{N}]+|[^\s]/gu)].map((m,id)=>({id,text:m[0],key:norm(m[0]),a:m.index,b:m.index+m[0].length}));}
function merge(a,b){const c={...a};for(const [k,v]of Object.entries(b)){if(k in c&&stable(c[k])!==stable(v))return null;c[k]=v;}return c;}
const never=new Set(grammar.never_droppable.filter(x=>x.id!=='ND-PATTERN').flatMap(x=>x.values).flatMap(x=>norm(x).split(' ')));
for(const s of grammar.constituentLexicons.predicate_words_r4??[])for(const w of norm(s).split(' '))never.add(w);
for(const s of [...grammar.units,...Object.keys(grammar.numbers),...Object.keys(grammar.months),'thirteen','fourteen','fifteen','twenty','hundred','thousand','million'])never.add(norm(s));
const forbidden=new Set(['and','or','then','if','unless','that','which','with','without','from','for','on','at','by','to','in','of','email','send','delete','purchase','cancel','sort','sorted','instead','excluding','except','should','must','before','after','into','using','via','use','search','give','list','show','tell','titles','headlines','return','report','include','kindly','please','through','about']);
function safe(text,{name=false,brand=false}={}){assertNormalized(text);const words=norm(text).match(/[\p{L}\p{M}\p{N}]+/gu)||[];return words.length>0&&!/[.,:()\[\]{};!?"“”‘’\p{Sc}]/u.test(text.replace(/(?<=[\p{L}\p{M}])['’](?=[\p{L}\p{M}])/gu,''))&&words.every(w=>!never.has(w)&&!forbidden.has(w)&&!/^\d/u.test(w)&&!/est$/u.test(w))&&(!name||opaqueNameCandidate(text))&&(!brand||!text.includes('.'));}
function validDate(s){assertNormalized(s);if(!/^\d{4}-\d{2}-\d{2}$/u.test(s))return false;const d=new Date(s+'T00:00:00Z');return Number.isFinite(+d)&&d.toISOString().slice(0,10)===s;}
function validAnchor(a){if(!a||!validDate(a.date)||typeof a.zone!=='string')return false;try{new Intl.DateTimeFormat('en',{timeZone:a.zone});return true;}catch{return false;}}
function host(s){assertNormalized(s);if(typeof s!=='string'||/[\s\\]/u.test(s))throw Error('invalid_origin');const u=new URL(s.includes('://')?s:'https://'+s);if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.port||!u.hostname.includes('.')||u.hostname.endsWith('.'))throw Error('invalid_origin');return u.hostname;}
function siteValue(v){const object=v&&typeof v==='object';const hostname=host(object?v.hostname:v);const registrableDomain=parseDomain(hostname,{allowPrivateDomains:true}).domain;if(!registrableDomain||object&&v.registrableDomain&&v.registrableDomain!==registrableDomain)throw Error('invalid_origin');const a=k=>{if(!object||v[k]===undefined)return[];if(!Array.isArray(v[k]))throw Error('invalid_origin');return [...new Set(v[k].map(x=>{if(/[/:?#@]/u.test(x))throw Error('invalid_origin');return host(x);} ))].sort();};return {hostname,registrableDomain,permittedHosts:a('permittedHosts'),regionalDomains:a('regionalDomains')};}
function dateAtom(s){assertNormalized(s);if(/^\d{4}-\d{2}-\d{2}$/u.test(s))return validDate(s)?{iso:s,year:Number(s.slice(0,4))}:null;const m=/^([a-z]+) (\d{1,2})(?:,? (\d{4}))?$/u.exec(norm(s));if(!m||!grammar.months[m[1]])return null;return {month:grammar.months[m[1]],day:+m[2],year:m[3]?+m[3]:null};}
function resolveDate(d,anchor,year){assertSemanticRecord(d);
 if(d.iso)return d.iso;
 const start=d.year??year??+anchor.date.slice(0,4),explicit=d.year!==null&&d.year!==undefined||year!==null&&year!==undefined;
 // Each yearless field resolves independently against the anchor, before ordering checks.
 // A Gregorian 400-year cycle includes every possible valid month/day occurrence.
 for(let y=start;y<=9999&&y<start+(explicit?1:400);y++){
  const s=`${String(y).padStart(4,'0')}-${String(d.month).padStart(2,'0')}-${String(d.day).padStart(2,'0')}`;
  if(validDate(s)&&(explicit||s>=anchor.date))return s;
 }
 throw Error('invalid_date');
}
const addDays=(s,n)=>{const d=new Date(s+'T00:00:00Z');d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10);};
function eventWindow(s,anchor){assertNormalized(s);const n=norm(s);if(/^(?:published|released|added)\b/u.test(n))return null;let reading=grammar.date_readings.find(d=>d.values.includes(n)&&['DATE-UPCOMING','DATE-TODAY','DATE-CURRENT-MONTH'].includes(d.id));if(reading)return {role:'event',readingId:reading.id,readings:clone(reading.readings),selectionInvariantRequired:false,requiresFilterRoute:false};let from,to,id='DATE-EXPLICIT-RANGE';
if(n==='tomorrow'){from=to=addDays(anchor.date,1);id='DATE-TOMORROW';}
else if(n==='next month'){const d=new Date(anchor.date+'T00:00:00Z');d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()+1);from=d.toISOString().slice(0,10);d.setUTCMonth(d.getUTCMonth()+1);d.setUTCDate(0);to=d.toISOString().slice(0,10);id='DATE-NEXT-MONTH';}
else if(/^(?:in |over |within )?the next \d+ days$/u.test(n)){const N=+n.match(/\d+/u)[0];if(N<1||N>366)return null;from=anchor.date;to=addDays(from,N-1);id='DATE-NEXT-DAYS';}
else {const m=/^(?:between (.+) and (.+)|from (.+) (?:to|through) (.+))$/iu.exec(s);if(!m)return null;const a=dateAtom(m[1]??m[3]),b=dateAtom(m[2]??m[4]);if(!a||!b)return null;from=resolveDate(a,anchor,a.year??b.year);to=resolveDate(b,anchor,b.year??+from.slice(0,4));if(to<from)return null;}
return {role:'event',readingId:id,readings:[{kind:'local_date_interval',from,to,includeFrom:true,includeTo:true}],selectionInvariantRequired:false,requiresFilterRoute:false};}
function publicationWindow(s){assertNormalized(s);const m=/^(published|released|added) (.+)$/u.exec(norm(s));if(!m)return null;const role={published:'publication',released:'release',added:'listing_added'}[m[1]];let e=grammar.date_readings.find(x=>x.values.includes(m[2])),extra={};if(/^in \d{4}$/u.test(m[2])){e=grammar.date_readings.find(x=>x.id==='DATE-YEAR');extra.year=+m[2].slice(3);}if(!e)return null;return {role,readingId:e.id,readings:clone(e.readings),selectionInvariantRequired:false,requiresFilterRoute:false,...extra};}
function attributes(s,entity=false){assertNormalized(s);let n=norm(s);const dict=new Map(grammar.attribute_labels.filter(a=>a.role!=='exact_label:Taxes and fees:total').flatMap(a=>a.values.map(v=>[v,a.role])));for(const [v,role]of Object.entries(grammar.entity_attribute_aliases))dict.set(v,role);const parts=n.split(/,?\s+and\s+|,\s*(?:and\s+)?|\s+along with (?:their )?/u);if(parts.some(x=>!dict.has(x)))return null;const roles=parts.map(x=>dict.get(x));if(entity&&roles.some(x=>!['phone','address','hours'].includes(x)))return null;return [...new Set(roles)].map(role=>({role}));}
// The seeded kind noun for one span: the proposal's own verbatim type, only
// when both canonical singulars match AND no closed calendar reader (named or
// plain) owns the span — main's ownership stands.
function seedKind(s,context){
 const seeded=context?.typeNoun;
 if(!seeded)return undefined;
 const noun=typeNoun({op:'canonical',noun:s});
 if(noun.singular===null||noun.singular!==typeNoun({op:'canonical',noun:seeded}).singular)return undefined;
 return readCalendarR8Slot('calendarKindR8',s,context,grammar)||readCalendarR8Slot('calendarNamedKindR9',s,context,grammar)
  ||readCalendarR3Slot('eventKindR3',s,context,grammar)?undefined:seeded;
}
function member(s,seeded){assertNormalized(s);const n=norm(s);if(['title','titles'].includes(n))return {kind:'title'};for(const [canonical,forms]of Object.entries(grammar.member_types))if(forms.includes(n))return{kind:'type',value:canonical==='clinic'?'health clinic':forms[0]};if(/^news articles?$/u.test(n))return{kind:'type',value:'news article'};// DR-121 R1: a generic noun names the search's results, never a type. DR-121 R2: the walk's kind
// vocabulary opens only for the binding's own proposed type noun (context.typeNoun, seeded by the
// callers that hold the contract); an unseeded walk keeps its closed vocabulary byte-for-byte.
if(typeNoun({op:'canonical',noun:s}).generic)return {kind:'generic'};if(seeded&&typeNoun({op:'canonical',noun:s}).singular===seeded)return{kind:'type',value:seeded};for(const prefix of grammar.constituentLexicons.legacy_kind_qualifiers_r4??[])for(const head of grammar.constituentLexicons.legacy_kind_heads_r4??[])if(n===norm(prefix+' '+head))return{kind:'type',value:s.slice(0,prefix.length)+' campus event'};return null;}
function selection(s){assertNormalized(s);const n=norm(s);if(['all','every','each'].includes(n))return{kind:'ALL'};const m=/^(?:(first|top|at least|any|exactly) )?(\d+|\p{L}+)$/u.exec(n);if(!m)return null;const N=grammar.numbers[m[2]]??+m[2];if(!Number.isInteger(N)||N<1||N>12)return null;return{kind:['first','top'].includes(m[1])?'FIRST':m[1]==='at least'?'ATLEAST':'ANY',N};}
function entityName(s){assertNormalized(s);if(/^(?:me|you|us|them|him|her|my|your|our|their|its)(?: |$)/u.test(s))return null;if(safe(s,{name:true})&&s.split(/\s+/u).every(x=>opaqueNameCandidate(x)||['&','of','the','de'].includes(x)))return s;for(const unit of grammar.entity_units){for(const sep of ["'s ",'’s '])if(s.endsWith(sep+unit)){const name=s.slice(0,-sep.length-unit.length);if(safe(name,{name:true}))return s;}}return null;}
function sectionName(s){assertNormalized(s);return grammar.constituentLexicons.section_labels_r4.includes(norm(s))?s:null;}
function finish(d,site,anchor,G=grammar){assertSemanticRecord(d);d=resolveEntityR8(resolveSearchR8(resolveCalendarR8(d,G)),site);let p={query:null,section:null,type:null,location:null,window:null,filters:[]};let c={schema:'apc-task-contract.v1',closed:true,family:null,site,population:p,entity:null,formFields:[],selection:d.selection??{kind:'ALL'},attributes:clone(d.attributes??[]),order:{kind:'site_displayed',proofText:"the site's displayed order"},method:d.method??null,guards:['CLOSED','CURRENT','REVISION','ROW','PRESENTATION','BUDGET'],singletonOfferRequired:false,singletonOfferType:null,availabilityBranch:null,obligations:[],source:['TASK-DONE-DESIGN-v2 §2.3','TASK-DONE-DESIGN-v2 §2.4','TASK-DONE-DESIGN-v2 §4.4']};
if(c.attributes.some(a=>/\bmain\b/iu.test(a.purpose??'')&&a.selectionBasis!=='main'))throw Error('unsupported_main_qualifier');
// R7 selector meanings require an explicitly requested source page. These
// markers are requirements for later evidence, never assertions about a page.
if(c.attributes.some(a=>a.selectionBasis||a.scheduleBasis)&&!d.sourcePage)throw Error('qualified_attribute_requires_source_page');
if(c.attributes.some(a=>a.purpose==='main')&&d.sourcePageRelationR7!=='published_on')throw Error('bare_main_requires_explicit_publication');
for(const k of ['type','section','location','window'])if(d[k]!==undefined)p[k]=clone(d[k]);if(d.query)p.query=d.query.want;
if(d.requiresSiteMention&&!d.siteMention&&!d.methodBrand&&!d.searchPublisherR6)throw Error('explicit_site_mention_required');
if(d.shortfallTypeR6&&d.shortfallTypeR6!==p.type)throw Error('conflicting_shortfall_type');
if(d.requiredMode&&d.requiredMode!==d.mode)throw Error('unbound_answer_policy');
if(d.calendarNextR3&&!p.window){p.window=readGenericSlot('eventWindowV2','upcoming',{anchor},grammar);}
if(d.calendarNextR3&&p.window){p.window.predicate='starts_on';c.order={kind:'chronological',role:'event',direction:'ascending',basis:'start_date'};}
if(d.calendarChronologicalR3&&p.window)c.order={kind:'chronological',role:'event',direction:'ascending',basis:'start_date'};
if(d.calendarV2&&!d.r3Constituent&&d.selection?.kind==='FIRST'&&p.window){p.window.predicate='starts_on';c.order={kind:'chronological',role:'event',direction:'ascending',basis:'start_date'};}
if(d.nextCalendar||d.weekendCalendar){if(p.window)throw Error('duplicate_window');p.window=readGenericSlot('eventWindowV2',d.nextCalendar?'upcoming':'this weekend',{anchor},grammar);}
if(d.calendarV2&&p.window){if(d.nextCalendar||d.calendarDatePredicate==='starts_on')p.window.predicate='starts_on';if(!d.r3Constituent&&d.selection?.kind==='FIRST'){if(!d.nextCalendar&&p.window.readingId!=='DATE-EXPLICIT-RANGE')throw Error('ambiguous_calendar_order');if(p.window.predicate!=='starts_on')throw Error('unbound_chronological_selection');c.order={kind:'chronological',role:'event',direction:'ascending',basis:'start_date'};}}
if(d.upcoming){if(p.window)throw Error('duplicate_window');p.window=eventWindow('upcoming',anchor);}
if(d.outputMember?.kind==='type'){if(!p.type)p.type=d.outputMember.value;else if(d.outputMember.value!==p.type&&d.outputMember.value!==p.type.split(' ').at(-1)&&!(p.type==='webinar'&&d.outputMember.value==='event'))throw Error('conflicting_member');}
if(d.mode==='search'){if(!p.query||!p.type)throw Error('missing_search_slot');if(!c.attributes.length)c.attributes=[{role:'title'}];if((d.searchIdentity||d.outputMember?.kind==='title'||d.outputShape==='members_with_attributes')&&!c.attributes.some(a=>a.role==='title'))c.attributes.unshift({role:'title'});if(c.selection.kind==='FIRST')c.family='F-A';}
if(d.mode==='calendar'){if(!p.type||!p.window)throw Error('missing_calendar_slot');if(p.window.role!=='event')throw Error('incompatible_calendar_date_role');if(!c.attributes.length)c.attributes=grammar.defaults.calendar_answer.map(role=>({role}));if(d.calendarV2){if(!d.attributeFirstR3&&!c.attributes.some(a=>['title','opponent'].includes(a.role)))c.attributes.unshift({role:'title'});c.family='F-B';}else if(['ALL','ATLEAST'].includes(c.selection.kind))c.family='F-B';}
if(d.mode==='entity'){
 if(!d.siteMention&&!d.boundOwnSiteR3)throw Error('explicit_site_mention_required');
 if(Boolean(d.entityQuestionAttributeR3)!==Boolean(d.entityQuestionSubjectR3)||Boolean(d.entityWhereQuestionR3)!==Boolean(d.entityWhereAnswerR3))throw Error('unbound_entity_relation');
 if(d.entityOnlyAddressLikeR3&&(new Set(c.attributes.map(a=>a.role)).size!==1||c.attributes.some(a=>!['address','organizational_email'].includes(a.role))))throw Error('incompatible_address_frame');
 if(d.entityAnaphorR3&&!d.entityOwnSourceR3)throw Error('unbound_entity_anaphor');
 if(d.entityWhereQuestionR3&&!c.attributes.some(a=>a.role==='address'))throw Error('incompatible_where_frame');
 if(c.attributes.some(a=>!['phone','address','hours','person_title','organizational_email'].includes(a.role)))throw Error('incompatible_entity_attribute');
 if(!d.entityName||!c.attributes.length)throw Error('incomplete_entity');
 if(d.entityFrameRole&&!c.attributes.some(a=>a.role===d.entityFrameRole))throw Error('incompatible_entity_frame');
 if(d.entityOnlyRole&&c.attributes.some(a=>a.role!==d.entityOnlyRole))throw Error('incompatible_entity_only');
 if(d.entityRetainCountryCode)c.attributes=c.attributes.map(a=>a.role==='phone'?{...a,retainCountryCode:true}:a);

 c.entity={name:d.entityName,disambiguators:d.organization?{organization:d.organization}:{}};c.selection={kind:'ENTITY'};c.family='F-C';
 for(const [key,val] of [['city',d.entityCity],['street',d.entityStreet]])if(val)c.entity.disambiguators[key]=val;
 if(d.entityAttributePurpose){if(c.attributes.some(a=>a.purpose&&a.purpose!==d.entityAttributePurpose&&!(a.purpose==='public'&&a.publicListing===true)))throw Error('conflicting_contact_purpose');if(c.attributes.some(a=>!['phone','organizational_email'].includes(a.role)))throw Error('incompatible_contact_purpose');c.attributes=c.attributes.map(a=>({...a,purpose:d.entityAttributePurpose}));}
 if(d.entityIncludePostalCode){if(!c.attributes.some(a=>a.role==='address'))throw Error('incompatible_postal_code_clause');c.attributes=c.attributes.map(a=>a.role==='address'?{...a,includePostalCode:true}:a);}
 for(const a of c.attributes)if(a.role==='address')for(const k of ['branch','locality','street'])if(a[k]){if(c.entity.disambiguators[k]&&c.entity.disambiguators[k]!==a[k])throw Error('conflicting_entity_disambiguator');c.entity.disambiguators[k]=a[k];}
}
if(d.mode==='offer'){c.entity={name:d.entityName,disambiguators:{city:d.city,state:d.state}};c.selection={kind:'ANY',N:1};c.formFields=['checkIn','checkOut'].map((k,i)=>({role:i?'check_out':'check_in',want:resolveDate(d[k],anchor),...(!d[k].year?{yearlessResolution:'on_or_after_anchor'}:{})}));if(c.formFields[1].want<=c.formFields[0].want)throw Error('reversed_dates');c.singletonOfferRequired=true;c.singletonOfferType='room';c.family='F-C';}
if(d.conditionDomain&&d.conditionDomain!==(d.mode==='offer'?'hotel':d.mode==='flight'?'flight':null))throw Error('unbound_'+d.conditionDomain+'_contingency');
if(d.availability==='hotel_positive_branch'){if(d.mode!=='offer')throw Error('unbound_hotel_contingency');c.availabilityBranch={positive:'certifiable if all obligations/guards hold',negative:'unsupported; NOT VERIFIED needs empty-result proof'};}
if(p.window){p.window.requiresFilterRoute=c.method==='prescribed_search_filters';p.window.selectionInvariantRequired=p.window.readings.length>1&&['FIRST','ALL','PICK'].includes(c.selection.kind);if(p.window.role==='event'&&!/(?:event|webinar|training|movie|listing|concert|performance|screening|lecture|fixture|game|match|talk|exhibition|festival|tour|program|group|meeting|hearing|conference|workshop|discussion|occurrence|activity|storytime)$/u.test(p.type??''))throw Error('unbound_event_role');}
c.attributes=c.attributes.map(a=>{if(a.forTypes&&!a.forTypes.includes(p.type))throw Error('incompatible_attribute_population');const {forTypes,...attr}=a;return attr;});
c.attributes=c.attributes.map(a=>a.role==='date_by_population_role'?{role:p.window?.role??(/(?:article|paper|story|news|news item|news release|publication|report)$/u.test(p.type??'')?'publication':d.mode==='search'?'displayed_date':'event')}:a.role==='price'?{role:'price',currency:null,basis:null}:a.role==='rating'?{role:'rating',scale:'preserve_page_scale'}:a);
if(d.onlyAttributesR3){const wants=d.onlyAttributesR3.map(a=>a.role==='date_by_population_role'?p.window?.role??(/(?:article|paper|story|news|news item|news release|publication|report)$/u.test(p.type??'')?'publication':d.mode==='search'?'displayed_date':'event'):a.role);if(c.attributes.some(a=>!wants.includes(a.role))||wants.some(w=>!c.attributes.some(a=>a.role===w)))throw Error('conflicting_output_restriction');}
if(c.attributes.some(a=>a.role==='organizational_email'&&!a.purpose)&&!/(?:press|enquiries|inquiries|contact) office|office|registry|secretariat|department$/iu.test(c.entity?.name??''))throw Error('unqualified_email_role');
if(!c.attributes.length)throw Error('missing_attributes');const priority={title:0,publication:1,event:1,displayed_date:1,event_time:2};c.attributes=c.attributes.sort((a,b)=>(priority[a.role]??3)-(priority[b.role]??3));
if(!c.entity)c.guards.push('L1',...(c.selection.kind==='FIRST'?['L2']:[]),'L3','L4','L5');
const add=(kind,fields)=>c.obligations.push({kind,...clone(fields),source:[...src]});add('ORIGIN',{site});if(c.entity)add('ENTITY',c.entity);for(const [k,kind]of [['query','QUERY'],['section','SECTION'],['type','TYPE'],['location','LOCATION']])if(p[k])add(kind,{want:p[k]});if(p.window)add('WINDOW',p.window);for(const f of c.formFields)add('DATEFIELD',f);if(c.selection.kind!=='ENTITY')add(c.selection.kind,c.selection);if(c.order.kind==='chronological')add('ORDER',{order:c.order});if(d.shortfallN!==undefined&&d.shortfallN!==c.selection.N)throw Error('conflicting_shortfall_quantity');if(d.answerPolicy){c.answerPolicy={kind:d.answerPolicy,...(d.shortfallN!==undefined?{N:d.shortfallN}:{})};add('ANSWER_POLICY',{policy:c.answerPolicy});}for(const a of c.attributes)add('ATTR',a);
finishCalendarR8(d,c,site,add);applySearchR8Requirements(d,c,site,add);
// R5 explicitly requests new draft proof obligations. These are requirements,
// not fabricated page facts or compatibility claims about the installed verifier.
const publicTargets=[];
if(d.searchPublisherR6){
 if(d.mode!=='search'||d.sourcePage)throw Error('conflicting_search_source_page');
 d.sourcePage={kind:'search',owner:{kind:'named_publisher',name:d.searchPublisherR6},publicListing:false};
}
if(d.sourcePage){
 if(!d.siteMention&&!d.methodBrand&&!d.searchPublisherR6)throw Error('unbound_source_page_site');
 if(d.sourcePage.owner?.kind==='selected_entity'&&!c.entity)throw Error('unbound_source_page_entity');
 c.sourcePages=[{kind:d.sourcePage.kind,site:clone(site),scope:c.entity?'entity':'population',owner:clone(d.sourcePage.owner),...(d.sourcePageRelationR7?{relation:d.sourcePageRelationR7}:{}),witness:{kind:'page_kind',required:true,structured:true}}];
 for(const page of c.sourcePages)add('SOURCE_PAGE',{page});
 if(d.sourcePage.publicListing)publicTargets.push({target:'source_page',sourcePageKind:d.sourcePage.kind});
}
if(d.publicSearchR5)publicTargets.push({target:'search'});
if(d.publicPopulationR5)publicTargets.push({target:'population'});
if(d.publicAttributePurposeR6)for(const a of c.attributes)publicTargets.push({target:'attribute',role:a.role});
for(const a of c.attributes)if(a.publicListing||a.scope==='public')publicTargets.push({target:'attribute',role:a.role});
if(publicTargets.length){c.publicListings=publicTargets.filter((x,i,a)=>a.findIndex(y=>stable(x)===stable(y))===i).map(x=>({...x,site:clone(site),witness:{kind:'public_listing',required:true,structured:true}}));for(const x of c.publicListings)add('PUBLIC_LISTING',x);}
if(c.sourcePages||c.publicListings){c.schema='apc-task-contract.draft-r5';c.source.push('D-304/D-305 TDG-r5 draft witness extensions');}
const authorityTargets=[];
// The r7 authority extension deliberately retains the previous conservative
// boundary for a sole unqualified phone. Qualified contact selections and
// typed address/title/list requests have explicit reviewed draft meanings.
// This is a generic shape restriction, independent of source text or corpus.
if(d.sourcePage?.officialAuthority&&c.entity&&c.attributes.length===1&&c.attributes[0].role==='phone'&&!c.attributes[0].purpose&&!c.attributes[0].publicListing&&!c.attributes[0].scope)throw Error('unsupported_unqualified_phone_authority');
if(d.sourcePage?.officialAuthority)authorityTargets.push({target:'source_page',sourcePageKind:d.sourcePage.kind,owner:clone(d.sourcePage.owner)});
if(d.officialSearchR7){
 if(d.mode!=='search'||c.method!=='prescribed_search'||!d.siteMention)throw Error('unbound_official_search');
 authorityTargets.push({target:'search',owner:d.officialSearchOwnerR7??(d.searchPublisherR6?{kind:'named_publisher',name:d.searchPublisherR6}:{kind:'bound_site'})});
}
if(authorityTargets.length){
 c.sourceAuthorities=authorityTargets.map(x=>({...x,site:clone(site),witness:{kind:'publisher_authority',required:true,structured:true}}));
 for(const x of c.sourceAuthorities)add('SOURCE_AUTHORITY',x);
}
const attributeQualifiers=[];
for(const a of c.attributes){
 if(a.selectionBasis){
  if(a.role!=='phone'||a.selectionBasis!=='main'||!/^main(?: (?:public(?: visitor| customer (?:enquiries|inquiries))?|visitor|general information|university switchboard|visitor information|contact|switchboard|restaurant|hospital|office))?$/u.test(a.purpose??''))throw Error('unsupported_contact_selector');
  attributeQualifiers.push({role:a.role,qualifier:'selection_basis',value:a.selectionBasis,site:clone(site),sourcePageKind:d.sourcePage.kind,witness:{kind:'main_contact_selection',required:true,structured:true}});
 }
 if(a.scheduleBasis){
  if(a.role!=='hours'||a.scheduleBasis!=='usual'||!a.day||!a.regular)throw Error('unsupported_schedule_basis');
  attributeQualifiers.push({role:a.role,qualifier:'schedule_basis',value:a.scheduleBasis,site:clone(site),sourcePageKind:d.sourcePage.kind,witness:{kind:'usual_schedule',required:true,structured:true}});
 }
}
if(attributeQualifiers.length){c.attributeQualifiers=attributeQualifiers;for(const x of attributeQualifiers)add('ATTRIBUTE_QUALIFIER',x);}
if(c.sourceAuthorities||c.attributeQualifiers){c.schema='apc-task-contract.draft-r7';c.source.push('D-304/D-305 TDG-r7 draft witness extensions');}
finishEntityR8(d,c,site,add);
if(c.calendarConstraints||c.selectionSemantics||c.searchRequirements||c.entityPredicates)c.schema='apc-task-contract.draft-r8';
const errors=contractInvariantErrors(c);if(errors.length)throw Error(errors[0]);return c;}

/** Structural checks are independent of expected fixture fields. */
export function contractInvariantErrors(c){assertSemanticRecord(c);
 const errors=[...entityInvariantR8(c),...calendarInvariantR8(c),...searchR8InvariantErrors(c)],entities=c.obligations.filter(o=>o.kind==='ENTITY');
 const payload=o=>Object.fromEntries(Object.entries(o).filter(([k])=>!['kind','source'].includes(k)));
 const complete=e=>e&&typeof e.name==='string'&&e.name.length>0&&e.disambiguators&&typeof e.disambiguators==='object'&&!Array.isArray(e.disambiguators)&&Object.values(e.disambiguators).every(v=>typeof v==='string'&&v.length>0);
 if(c.entity){if(!complete(c.entity)||entities.length!==1||!complete(entities[0])||stable(payload(entities[0]))!==stable(c.entity))errors.push('invalid_entity_obligation');}
 else if(entities.length||c.selection.kind==='ENTITY')errors.push('unbound_entity_selection');
 const keys=c.obligations.map(o=>stable(Object.fromEntries(Object.entries(o).filter(([k])=>k!=='source'))));
 if(new Set(keys).size!==keys.length)errors.push('duplicate_obligation');
 for(const [field,kind]of [['sourcePages','SOURCE_PAGE'],['publicListings','PUBLIC_LISTING'],['sourceAuthorities','SOURCE_AUTHORITY'],['attributeQualifiers','ATTRIBUTE_QUALIFIER']]){
  const values=c[field]??[],ob=c.obligations.filter(x=>x.kind===kind).map(o=>kind==='SOURCE_PAGE'?o.page:payload(o));
  if(stable(values)!==stable(ob)||values.some(x=>stable(x.site)!==stable(c.site)||x.witness?.required!==true||x.witness?.structured!==true))errors.push('invalid_'+field+'_obligation');
 }
 for(const q of c.attributeQualifiers??[]){
  const key=q.qualifier==='selection_basis'?'selectionBasis':q.qualifier==='schedule_basis'?'scheduleBasis':null;
  if(!key||!c.attributes.some(a=>a.role===q.role&&a[key]===q.value)||!c.sourcePages?.some(p=>p.kind===q.sourcePageKind))errors.push('unbound_attribute_qualifier');
  if(q.qualifier==='selection_basis'&&(q.role!=='phone'||q.value!=='main'||q.witness?.kind!=='main_contact_selection'))errors.push('invalid_contact_qualifier');
  if(q.qualifier==='schedule_basis'&&(q.role!=='hours'||q.value!=='usual'||q.witness?.kind!=='usual_schedule'||!c.attributes.some(a=>a.role==='hours'&&a.day&&a.regular)))errors.push('invalid_schedule_qualifier');
 }
 for(const a of c.attributes??[])for(const [key,qualifier]of [['selectionBasis','selection_basis'],['scheduleBasis','schedule_basis']])if(a[key]&&!(c.attributeQualifiers??[]).some(q=>q.role===a.role&&q.qualifier===qualifier&&q.value===a[key]))errors.push('missing_attribute_qualifier');
 for(const a of c.sourceAuthorities??[]){
  if(!['source_page','search'].includes(a.target)||a.witness?.kind!=='publisher_authority')errors.push('invalid_source_authority');
  if(a.target==='source_page'&&!c.sourcePages?.some(p=>p.kind===a.sourcePageKind&&stable(p.owner)===stable(a.owner)))errors.push('unbound_source_authority');
  if(a.target==='search'&&(c.family!=='F-A'||c.method!=='prescribed_search'))errors.push('unbound_search_authority');
 }
 for(const p of c.sourcePages??[])if(p.owner?.kind==='selected_entity'&&!c.entity)errors.push('unbound_source_page_entity');
 return errors;
}

/** Pure entry: data grammar + sentence + trusted site/anchor. Never reads a corpus. */
// A determiner immediately before an opaque identity may belong to its name.
// Source case cannot select the shorter identity. Closed descriptions have no
// opaque leading article; all other competing article readings stay open.
function ambiguousEntityArticle(sentence,c){assertNormalized(sentence,'entity article');
 const names=[];
 const ref=c.entityPredicates?.find(p=>p.kind==='reference')?.value;
 if(c.entity&&ref?.kind!=='site_bound_description')names.push(ref?.kind==='named_parent_description'?ref.parent:c.entity.name);
 // Named source owners are equally opaque; an article cannot be discarded
 // from them merely because the selected contract has no ENTITY field.
 const owners=v=>{if(!v||typeof v!=='object')return;if(['named_publisher','named'].includes(v.kind)&&typeof v.name==='string')names.push(v.name);for(const x of Object.values(v))if(x&&typeof x==='object')owners(x);};
 owners(c.sourcePages);owners(c.calendarConstraints);
 for(const r of c.searchRequirements??[])if(['result_publisher','link_publisher','source_book'].includes(r.kind)&&typeof r.value==='string')names.push(r.value);
 for(const name of names){
  if(/^(?:the|a|an) /u.test(name))return true;
  for(const article of ['the','a','an','its']){
   const phrase=article+' '+name;let i=-1;
   while((i=sentence.indexOf(phrase,i+1))>=0){
    if(!/[\p{L}\p{M}\p{N}]/u.test(sentence[i-1]??'')&&!/[\p{L}\p{M}\p{N}]/u.test(sentence[i+phrase.length]??''))return true;
   }
  }
 }
 return false;
}
// An untyped possessive tail could be a role, relation or qualifier. Raw
// capitalization cannot certify it as part of an opaque identity. Only the
// existing named-parent descriptor supplies the missing semantic structure.
function ambiguousOpaquePossessive(sentence,c){assertNormalized(sentence,'opaque possessive');
 const ref=c.entityPredicates?.find(p=>p.kind==='reference')?.value;
 if(c.entity&&ref?.kind!=='named_parent_description'&&/['’]s? /u.test(c.entity.name))return true;
 const owners=v=>{if(!v||typeof v!=='object')return false;if(['named_publisher','named'].includes(v.kind)&&typeof v.name==='string'&&/['’]s? /u.test(v.name))return true;return Object.values(v).some(x=>x&&typeof x==='object'&&owners(x));};
 return owners(c.sourcePages);
}
function compileSemantic(sentence,context={},G=grammar,isolatedRead=null){assertNormalized(sentence,'compileSemantic');
 const text=typeof sentence==='string'?sentence:'';const ts=lex(text);let site,error;try{site=siteValue(context.site??context.website);if(!validAnchor(context.anchor))throw Error('invalid_anchor');if(!text||text.length>G.limits.maxSourceUTF16||ts.length>G.limits.maxTokens||text!==text.toWellFormed())throw Error('invalid_task');}catch(e){error=e.message;}
 let r3Best=null; const semanticErrors=new Set();let stateCount=0;const cache=new Map(),slotCache=new Map();
 const raw=(a,b)=>a<b?text.slice(ts[a].a,ts[b-1].b):'';
 const claim=(a,b,rule,slot)=>({a:ts[a]?.a??text.length,b:ts[b-1]?.b??text.length,rule,...(slot?{slot}:{})});
 function quotedAt(i){const pairs={'"':'"',"'":"'",'“':'”','‘':'’'},open=ts[i]?.text;if(!pairs[open])return null;const start=ts[i].a;let end=-1;
  for(let j=start+1;j<text.length;j++){const ch=text[j];if(!['"',"'",'“','”','‘','’'].includes(ch))continue;if(["'",'’'].includes(ch)&&/[\p{L}\p{M}]/u.test(text[j-1]??'')&&(/[\p{L}\p{M}]/u.test(text[j+1]??'')||(['"','“'].includes(open)&&/\s/u.test(text[j+1]??''))))continue;if(ch!==pairs[open]||!quotePair(start,j))return null;end=j;break;}
  if(end<0)return null;const j=ts.findIndex(t=>t.a===end);if(j<0||!text.slice(start+1,end))return null;return{end:j+1,raw:text.slice(start+1,end),a:start+1,b:end};
 }
 function slots(type,i){const key=type+':'+i;if(slotCache.has(key))return slotCache.get(key);const out=[];const q=quotedAt(i);
  if(['query','entity','section','quoted'].includes(type)&&q){let value=q.raw;if(type==='query'){const removed=G.quote_terminal.terminal_marks.includes(q.raw.at(-1))?q.raw.at(-1):null;value={want:removed?q.raw.slice(0,-1):q.raw,quoted:true,rawQuery:q.raw,rawQueryUTF8Hex:Buffer.from(q.raw).toString('hex'),reading:removed?'QT-1':'Q-LITERAL',removedMark:removed,...span(text,q.a,q.b)};value.queryWantUTF8Hex=Buffer.from(value.want).toString('hex');if(!value.want.length)value=null;}if(type==='query'&&value){value.want=norm(value.want);value.rawQuery=norm(value.rawQuery);if(!value.want)value=null;}if(value!==null)out.push({i:q.end,value});slotCache.set(key,out);return out;}
  if(['"',"'",'“','”','‘','’'].includes(ts[i]?.text)){slotCache.set(key,out);return out;}
  if(type==='quoted'){slotCache.set(key,out);return out;}
  for(let j=i+1;j<=Math.min(ts.length,i+60);j++){const s=raw(i,j),n=norm(s);let value=null;if(/geography|location/iu.test(type)&&closedFormats.has(s))continue;
   pushSemanticSpan(ts[i].a,ts[j-1].b);try{switch(type){
    default:value=readEntityR8Slot(type,s,context,G)??readCalendarR8Slot(type,s,context,G)??readSearchR8Slot(type,s,context,G)??readAnalystR5Slot(type,s,context,G)??readConstituentSlot(type,s,context,G)??readCalendarR3Slot(type,s,context,G)??readEntityR3Slot(type,s,context)??readGenericSlot(type,s,context,G)??readEntitySlot(type,s,context);break;
    case 'selection':value=selection(s);break;
    // A span the closed calendar readers already own is never a seeded kind.
    case 'type':{const m=member(s,seedKind(s,context));if(m?.kind==='type')value=m.value;break;}
    case 'member':value=member(s,seedKind(s,context));break;
    case 'eventType':{const m=member(s,seedKind(s,context));if(m?.kind==='type'&&/(?:event|webinar|training|movie|listing)$/u.test(m.value))value=m.value;else if(['listing','listings'].includes(n))value='listing';break;}
    case 'attributes':value=attributes(s);break;
    case 'entityAttributes':value=attributes(s,true);break;
    case 'taxAttribute':if(n==='total taxes and fees')value=[{role:'exact_label',label:'Taxes and fees',basis:'total'}];break;
    case 'entity':value=entityName(s);break;
    case 'section':value=sectionName(s);break;
    case 'date':value=dateAtom(s);break;
    case 'eventWindow':value=eventWindow(s,context.anchor);break;
    case 'publicationWindow':value=publicationWindow(s);break;
    case 'zone':if(s===norm(context.anchor.zone))value=context.anchor.zone;break;
    case 'siteHostR3':case 'site':case 'brand':{if(['siteHostR3','site'].includes(type)&&!/[\s'’]/u.test(s)){try{const u=new URL(s.includes('://')?s:'https://'+s);if(u.pathname==='/'&&!u.search&&!u.hash&&host(s)===site.hostname)value=host(s);}catch{}}
      if(type!=='siteHostR3'&&value===null&&safe(s,{name:true,brand:true})&&norm(s).replace(/[^\p{L}\p{N}]/gu,'')===site.registrableDomain.split('.')[0].replace(/[^\p{L}\p{N}]/gu,''))value=site.hostname;break;}
    case 'query':if(safe(s)&&!predicateBearing(s,G)&&!/[.,:()[\]{}]/u.test(s)){value={want:s,quoted:false,rawQuery:s,rawQueryUTF8Hex:Buffer.from(s).toString('hex'),queryWantUTF8Hex:Buffer.from(s).toString('hex'),reading:'Q-LITERAL',removedMark:null,...span(text,ts[i].a,ts[j-1].b)};}break;
   }}catch(e){if(e.message?.startsWith("unnormalized_semantic_input"))throw e;/* A failed typed slot consumes nothing. */}finally{popSemanticSpan();}
   if(['entityV2','entityPlaceV2','entityUnpossessedV2'].includes(type)&&value!==null){const words=norm(s).match(/[\p{L}\p{M}\p{N}]+/gu)||[];if(words.some(w=>never.has(w)||/^\d/u.test(w)))value=null;}
   if(type==='selectionR3'&&n==='first'&&!Object.entries({...G.search_types_v2,...G.calendar_kinds_r3,...G.event_types_v2}).some(([surface,kind])=>surface===kind&&lex(norm(surface)).every((t,k)=>ts[j+k]?.key===t.key)))value=null;
   if(value!==null)out.push({i:j,value});
  }slotCache.set(key,out);return out;
 }
 function node(n,i){if(++stateCount>G.limits.maxStates)throw Error('grammar_state_budget');if(typeof n==='string'){let expected=literalTokens.get(n);if(!expected){expected=lex(norm(n)).map(x=>x.key);literalTokens.set(n,expected);}if(expected.every((k,j)=>ts[i+j]?.key===k))return[{i:i+expected.length,data:{},claims:[claim(i,i+expected.length,'literal')]}];return[];}
  if(n.ref)return rule(n.ref,i);if(n.optional)return[{i,data:{},claims:[]},...node(n.optional,i)];if(n.slot)return slots(n.slot,i).map(x=>({i:x.i,data:{[n.as]:x.value,...(n.slot==='eventKindR3'&&scopedPublicCalendarKind(raw(i,x.i),G)?{publicPopulationR5:true}:{}),...(n.slot==='entityPurposeR3'&&norm(raw(i,x.i)).split(' ').includes('public')?{publicAttributePurposeR6:true}:{})},claims:[claim(i,x.i,'slot:'+n.slot,n.as)]}));throw Error('invalid_grammar_node');}
 function rule(name,i){const key=name+':'+i;if(cache.has(key))return cache.get(key);const out=[];for(const [pi,p]of (G.rules[name]??[]).entries()){let states=[{i,data:p.set??{},claims:[]}];for(const n of p.seq){const next=[];for(const a of states)for(const b of node(n,a.i)){const data=merge(a.data,b.data);if(data)next.push({i:b.i,data,claims:[...a.claims,...b.claims]});}states=next;if(!states.length)break;}for(const x of states)out.push({...x,claims:x.claims.map(c=>({...c,via:[...(c.via??[]),name+':'+pi]})),production:name+':'+pi});}
  // INT r5 precision: an existing closed instrument determiner is not also an
  // opaque publisher name. Require the SAME complete instrument-noun endpoint;
  // real named owners and unmatched phrases keep their existing readings.
  // Check earlier token starts too: the constituent parser can consume "the"
  // separately before attempting an opaque reading of "website's ...".
  if(name==='instrumentR3'&&out.some(x=>x.data.namedSearchInstrumentR6)){
   const determinerWidth=Math.max(0,...(G.rules.instrumentDeterminerR3??[])
    .filter(p=>p.seq.every(n=>typeof n==='string')).map(p=>lex(norm(p.seq.join(' '))).length));
   for(let index=out.length-1;index>=0;index--){
    const candidate=out[index];if(!candidate.data.namedSearchInstrumentR6)continue;
    const owner=candidate.claims.find(c=>c.slot==='searchPublisherR6');if(!owner)continue;
    let closed=false;
    for(let start=Math.max(0,i-determinerWidth);start<=i&&!closed;start++)for(const determiner of rule('instrumentDeterminerR3',start)){
     if(ts[start]?.a>owner.a||(ts[determiner.i-1]?.b??-1)<owner.b)continue;
     if(rule('instrumentNounR3',determiner.i).some(noun=>noun.i===candidate.i)){closed=true;break;}
    }
    if(closed)out.splice(index,1);
   }
  }
  cache.set(key,out);return out;}

 // Engine port: reuse the existing dispatcher on original semantic coordinates.
 // Full compilation does not enter this branch.
 if(isolatedRead!==null&&!isolatedRead.states){
  const start=ts.findIndex(t=>t.a===isolatedRead.start);
  if(isolatedRead.prefixes)return error||start<0?[]:rule(isolatedRead.rule,start);
  const end=ts.findIndex(t=>t.b===isolatedRead.end)+1;
  if(error||start<0||end<=start)return isolatedRead.rule===undefined?null:[];
  if(isolatedRead.rule!==undefined)return rule(isolatedRead.rule,start).filter(x=>x.i===end);
  return slots(isolatedRead.slot,start).find(x=>x.i===end)?.value??null;
 }

 // R3: each edge is one typed constituent, independent of sentence position.
 // The state is a semantic slot set; no whole-sentence A-C production is queried.
 function compose(a,b){
  const d={...a};
  for(const [k,v] of Object.entries(b)){
   if(['query','entityName','selection','checkIn','checkOut','location'].includes(k)&&k in d)return null;
   if(['siteMention','methodBrand'].includes(k)&&[d.siteMention,d.methodBrand].some(x=>x&&x!==v))return null;
   if(k==='type'&&d.type&&d.type!==v)return null;
   if(k==='attributes'&&d.attributes){d.attributes=[...d.attributes,...v].filter((x,i,all)=>all.findIndex(y=>stable(y)===stable(x))===i);continue;}
   if(k==='window'&&d.window){if(stable({...d.window,readingId:null})!==stable({...v,readingId:null}))return null;continue;}
   if(k in d&&stable(d[k])!==stable(v))return null;
   d[k]=v;
  }
  return d;
 }
 function constituentParse(){
  const authoritySpans=[...text.matchAll(/\b(?:https?:\/\/)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:\/[a-z0-9_~%./?=&#-]*)?/giu)].map(m=>[m.index,m.index+m[0].length]);
  const coversAuthorities=(a,b)=>authoritySpans.every(([x,y])=>b<=x||a>=y||a<=x&&b>=y);
  const atomTokens=lex(text,true);
  const legalStart=new Set(atomTokens.map(t=>t.a)),legalEnd=new Set(atomTokens.map(t=>t.b));
  const cells=Array.from({length:ts.length+1},()=>new Map());
  if(isolatedRead?.states)for(const [index,state] of isolatedRead.states.entries())cells[ts.length].set(String(index),{...state,i:ts.length});
  else cells[0].set('{}',{i:0,data:{r3Constituent:true},claims:[],atoms:[]});
  let best=null;const results=[];
  for(let i=0;!isolatedRead?.states&&i<ts.length;i++){
   if(!cells[i].size)continue;
   const edges=[];
   if(['.',',','?',':',';','!','—','–','(',')'].includes(ts[i].text)&&coversAuthorities(ts[i].a,ts[i].b))edges.push({i:i+1,data:{},type:'DELIMITER'});
   for(const [type,name]of Object.entries(G.constituentRoots??{}))for(const e of rule(name,i)){
    if(e.i<=i||!coversAuthorities(ts[i].a,ts[e.i-1].b)||!legalStart.has(ts[i].a)||!legalEnd.has(ts[e.i-1].b))continue;
    if(type==='KIND'&&/^(?:publication|release|upload|posting|submission) dates?$/iu.test(raw(i,Math.min(ts.length,i+2))))continue;
    if(e.data.query&&!e.data.query.quoted){
     const q=e.data.query.sourceUTF16Span;
     if(text.slice(q[0]-2,q[0])==='  '||text.slice(q[1],q[1]+2)==='  ')continue;
    }
    edges.push({...e,type});
   }
   // A recognized page-kind relation owns the complete source phrase. It
   // cannot also become an invented named SECTION with the same span.
   // An imperative before a count outranks an identically spelled member noun.
   for(const e of [...edges].filter(e=>e.type==='OUTPUT')){let j=e.i;if(ts[j]?.key==='the')j++;if(rule('constituentSelectionR3',j).length)for(let k=edges.length-1;k>=0;k--)if(edges[k].type==='KIND'&&edges[k].i===e.i)edges.splice(k,1);}
   // A complete typed URL label owns its qualifier; KIND cannot steal it.
   const typedLinkEnd=Math.max(0,...edges.filter(e=>e.data.attributes?.some(a=>a.role==='url'&&(a.targetType||a.targetSite||a.sourceSite))).map(e=>e.i));
   for(let k=edges.length-1;k>=0;k--)if(['KIND','ATTRIBUTE','SITE'].includes(edges[k].type)&&edges[k].i<typedLinkEnd)edges.splice(k,1);
   const sourcePageEdges=edges.filter(e=>e.data.sourcePage);
   // Source-page and section are compatible readings of an explicitly named
   // calendar section. Preserve both when the same local relation supplies them.
   for(const page of sourcePageEdges){
    const pageHost=page.claims?.find(c=>c.slot==='siteMention');
    const candidates=edges.filter(e=>!e.data.sourcePage&&e.data.mode==='calendar'&&e.data.section&&e.i<=page.i&&(!e.data.siteMention||e.data.siteMention===page.data.siteMention)&&(!pageHost||(e.claims?.find(c=>c.slot==='section')?.a??Infinity)<pageHost.a));
    const end=Math.max(0,...candidates.map(e=>e.i));const names=[...new Set(candidates.filter(e=>e.i===end).map(e=>e.data.section))];
    if(names.length===1){const section=candidates.find(e=>e.i===end);page.data={...page.data,section:names[0]};page.claims=[...(page.claims??[]),...(section.claims??[]).filter(c=>c.slot==='section')];}
   }
   const anchors=edges.filter(e=>e.data.anchorMention);
   const anchorHead=/^(?:today(?: is| means|:)|as of |if today is |take today |taking today |with today |since today |for this (?:request|question)|for a reference date of |for today\s*,)/iu.test(raw(i,Math.min(ts.length,i+6)));
   const reserved=anchors.length?Math.max(...anchors.map(e=>e.i)):null;
   const restrictions=edges.filter(e=>e.data.onlyAttributesR3);
   const restrictedEnd=restrictions.length?Math.max(...restrictions.map(e=>e.i)):null;
   const kindEnd=Math.max(0,...edges.filter(e=>e.type==='KIND'&&e.data.type).map(e=>e.i));
   const attributeEnds=new Map();
   for(const e of edges)for(const c of e.claims??[])if(c.slot==='attributes')attributeEnds.set(c.a,Math.max(attributeEnds.get(c.a)??0,c.b));
   // Typed list ownership is anchored at the attribute's own source start,
   // even when its containing constituent also includes a complete ENTITY.
   const completeAttributes=e=>!(e.claims??[]).some(c=>c.slot==='attributes'&&c.b<attributeEnds.get(c.a));
   const filtered=(reserved?edges.filter(e=>e.data.anchorMention&&e.i===reserved):anchorHead?[]:restrictedEnd?edges.filter(e=>e.data.onlyAttributesR3&&e.i===restrictedEnd):edges.filter(e=>!(e.type==='KIND'&&e.data.type&&e.i<kindEnd))).filter(completeAttributes);
   for(const state of cells[i].values())for(const edge of filtered){
    const sourcePageEnd=Math.max(0,...sourcePageEdges.filter(e=>e.data.siteMention||e.data.methodBrand||e.data.searchPublisherR6||state.data.siteMention||state.data.methodBrand||state.data.searchPublisherR6).map(e=>e.i));
    if(!edge.data.sourcePage&&edge.data.section&&edge.i<=sourcePageEnd)continue;
    // Adjacent nouns form a compound kind; a generic reference may not erase its head.
    const previous=state.claims.at(-1);
    if(edge.data.genericReferenceR3&&previous?.slots?.includes('type')&&/^\s*$/u.test(text.slice(previous.b,ts[i].a))&&!(G.constituentLexicons.generic_result_heads??[]).includes(norm(raw(i,edge.i))))continue;
    let edgeData=edge.data;
    if(edgeData.type&&state.data.type&&edgeData.type!==state.data.type){
     // A generic noun can refer back to a specific population only within a
     // local attribute-of/for output phrase over a search/filter population. Conjunction alone never narrows or
     // unions two populations (events and public events; articles and papers).
     const lastKind=state.claims.findLastIndex(c=>c.slots?.includes('type'));
     const afterKind=state.claims.slice(lastKind+1),lastAttribute=afterKind.findLast(c=>c.slots?.includes('attributes'));
     const afterAttribute=lastAttribute?afterKind.slice(afterKind.indexOf(lastAttribute)+1):[];
     const attributeRelation=lastAttribute&&/^\s+(?:of|for)\s/iu.test(text.slice(lastAttribute.b,ts[i].a))&&afterAttribute.every(c=>c.slots?.includes('selection')||c.slots?.includes('positionEndR3')||c.rule==='CST-NEUTRAL'&&['of','for','the'].includes(norm(text.slice(c.a,c.b))));
     const outputAlreadyRequested=state.claims.slice(0,lastKind).some(c=>c.rule==='CST-OUTPUT'&&!['find','locate','look up','identify'].includes(norm(text.slice(c.a,c.b))));
     const referenceFrame=['search','location'].includes(state.data.mode)&&!outputAlreadyRequested&&afterKind.some(c=>c.rule==='CST-OUTPUT')&&attributeRelation;
     if(lastKind<0||!referenceFrame||!(state.data.type.endsWith(' '+edgeData.type)||state.data.type==='webinar'&&edgeData.type==='event'))continue;
     edgeData={...edgeData,outputTypeReferenceR4:edgeData.type};delete edgeData.type;
    }
    const data=compose(state.data,edgeData);if(!data)continue;
    // Bare type/attribute reference words do not manufacture an execution method.
    const subslots=edge.claims?.filter(c=>c.slot).map(c=>c.slot)??[];
    if(edge.data.publicSearchR5)subslots.push('publicSearchR5');
    if(edge.data.calendarKindR8){subslots.push('type');if(edge.data.calendarKindR8.publicListing||edge.data.calendarKindR8.type?.startsWith('public '))subslots.push('publicPopulationR5');}
    for(const k of searchR8SupportSlots)if(edge.data[k]!==undefined&&!subslots.includes(k))subslots.push(k);
    if(edge.data.publicPopulationR5)subslots.push('publicPopulationR5');
    if(edge.data.publicAttributePurposeR6)subslots.push('publicAttributePurposeR6');
    if(edge.data.officialSearchR7)subslots.push('officialSearchR7');
    const c={...claim(i,edge.i,'CST-'+edge.type,subslots[0]),slots:subslots,slotSpans:(edge.claims??[]).filter(x=>x.slot).map(x=>({slot:x.slot,a:x.a,b:x.b})),attributeRoles:edge.data.attributes?.map(a=>a.role)??[],attributes:edge.data.attributes??[],sourcePageOfficialAuthority:edge.data.sourcePage?.officialAuthority??false,officialSearchR7:edge.data.officialSearchR7??false,sourcePageOwnerName:edge.data.sourcePage?.owner?.name??null,via:[edge.production??edge.type]};
    const item={i:edge.i,data,claims:[...state.claims,c],atoms:[...state.atoms,edge.type]};
    const key=stable(data),old=cells[edge.i].get(key);
    if(!old||old.claims.length>item.claims.length)cells[edge.i].set(key,item);
    if(!best||item.i>best.i||item.i===best.i&&item.claims.length<best.claims.length)best=item;
    if(cells[edge.i].size>1500)throw Error('constituent_state_budget');
   }
  }
  for(const state of cells[ts.length].values()){
   let d={...state.data};
   if(state.claims.some(c=>unsupportedAnalystClaim(c,text))){semanticErrors.add('unsupported_qualifier_meaning');continue;}
   if(d.nothingElseR3&&d.attributes?.length&&!d.onlyAttributesR3)d.onlyAttributesR3=d.attributes;
   const firstAttr=state.claims.find(c=>c.slots?.includes('attributes'));
   let memberOutputCommitmentR5=false,invalidAttributeCountR5=false;
   const heads=state.claims.filter(c=>c.rule==='CST-OUTPUT'&&!/^(?:include|including|showing|giving|presenting)(?:\s|$)/iu.test(text.slice(c.a,c.b)));
   for(let h=0;h<heads.length;h++){
    const body=state.claims.filter(c=>c.a>=heads[h].b&&c.a<(heads[h+1]?.a??text.length));
    const a=body.find(c=>c.slots?.includes('attributes')),t=body.find(c=>c.slots?.includes('type')),sel=body.find(c=>c.slots?.includes('selection'));
    if(t&&(!a&&sel||a&&t.b<=a.a&&!/^\s+$/u.test(text.slice(t.b,a.a))))memberOutputCommitmentR5=true;
    if(a&&t&&sel&&sel.b<=a.a&&a.b<=t.a&&!a.attributeRoles?.includes('title'))invalidAttributeCountR5=true;
   }
   if(invalidAttributeCountR5){semanticErrors.add('attribute_count_scope_unsupported');continue;}
   if(firstAttr){
    const firstAttrStart=firstAttr.slotSpans?.find(s=>s.slot==='attributes')?.a??firstAttr.a;
    const output=state.claims.findLast(c=>c.b<=firstAttrStart&&c.rule==='CST-OUTPUT'&&!/^(?:include|including|showing|giving|presenting)(?:\s|$)/iu.test(text.slice(c.a,c.b)));
    const firstType=state.claims.find(c=>c.a>=(output?.b??0)&&c.slots?.includes('type'));
    // A population noun in the search input does not determine output shape.
    // Adjacent 'article authors' is an attribute head, unlike 'articles with authors'.
    if(!firstType||firstAttrStart<firstType.a||firstType.b<=firstAttrStart&&/^\s+$/u.test(text.slice(firstType.b,firstAttrStart)))d.attributeFirstR3=true;
   }
   if(d.calendarHaveR3){if(!d.siteMention)continue;const wc=state.claims.find(c=>c.slots?.includes('window'));if(wc&&/^\p{L}+ \d+ through /iu.test(text.slice(wc.a,wc.b)))continue;}
   if((d.entityCity||d.entityLocationR8)&&state.claims.some(c=>c.slots?.some(s=>['entityName','entityReferenceR8'].includes(s))&&c.slots?.includes('attributes')&&/^(?:the )?(?:street )?address (?:of|for) /iu.test(text.slice(c.a,c.b))))continue;
   if(d.positionEndR3){if(d.selection)continue;d.selection={kind:'FIRST',N:d.positionEndR3};}
   try{d=resolveEntityR8(d,site);}catch(e){semanticErrors.add(e.message);continue;}
   if(d.entitySourceAnaphorR7){
    if(!d.sourcePage){semanticErrors.add('unbound_entity_source_anaphor');continue;}
    if(!d.entityName&&d.sourcePage.owner?.kind==='named_publisher')d.entityName=d.sourcePage.owner.name;
    if(!d.entityName){semanticErrors.add('unbound_entity_source_anaphor');continue;}
   }
   if(!d.mode)d.mode=d.entityName?'entity':d.query&&d.method?'search':d.window?.role==='event'||d.upcoming?'calendar':null;
   if(!['search','calendar','entity','offer','location'].includes(d.mode))continue;
   if(d.outputDistributionR4&&!['search','calendar','location'].includes(d.mode))continue;
   if(d.mode==='location'&&(!d.type||!d.location||d.method!=='filter'||d.entityName||d.query||d.window))continue;
   if(d.mode==='offer'&&(!d.entityName||!d.city||!d.state||!d.siteMention||!d.checkIn||!d.checkOut||d.query||d.type||d.method||d.window||d.location||d.selection||d.attributes?.length!==1||d.attributes[0].role!=='exact_label'))continue;
   if(d.mode==='search'){
    if(d.requiresInstrumentR4&&!state.claims.some(c=>c.rule==='CST-INSTRUMENT'))continue;
    const qi=d.query?.sourceUTF16Span?.[0];
    if(!d.siteMention&&!d.methodBrand&&!d.searchPublisherR6&&!state.claims.some(c=>c.slots?.includes('type')&&c.b<=qi))continue;
    if(!d.method||!d.query)continue;
    if(!d.attributes?.length&&d.onlyAttributesR3)d.attributes=d.onlyAttributesR3;
    if(!d.attributes?.length)d.attributes=[{role:'title'}];
    // The member before its attributes requests its title identity. An author
    // attribute is not an exception; an attribute-first output remains distinct.
    if(!d.attributes.some(a=>a.role==='title')&&(!d.attributeFirstR3||memberOutputCommitmentR5))d.searchIdentity=true;
   }
   if(d.mode==='calendar'&&d.window&&!d.upcoming&&d.window.readingId!=='DATE-UPCOMING')d.calendarV2=true;
   if(d.mode==='calendar'&&(d.upcoming||d.window?.readingId==='DATE-UPCOMING')&&!d.calendarNextR3)d.calendarV2=false;
   if(d.mode==='entity'&&(d.query||d.method||d.window||d.selection||d.type||d.outputMember||d.section||d.location))continue;
   if(d.positionReferenceR3&&d.mode!=='search'&&d.mode!=='calendar')continue;
   try{d=resolveCalendarR3(d,context,G);const contract=finish(d,site,context.anchor,G);if(ambiguousEntityArticle(text,contract))semanticErrors.add('ambiguous_entity_article');if(ambiguousOpaquePossessive(text,contract))semanticErrors.add('ambiguous_opaque_possessive');results.push({...state,data:d,contract});}catch(e){semanticErrors.add(e.message);}
  }
  // An ambiguous full reading vetoes the sentence, not only that candidate.
  // Otherwise removing it could select a weaker surviving predicate set.
  if(semanticErrors.has('ambiguous_opaque_possessive'))return {error:'ambiguous_opaque_possessive',best};
  if(semanticErrors.has('ambiguous_entity_article'))return {error:'ambiguous_entity_article',best};
  const unique=new Map(results.map(s=>[stable({contract:s.contract,query:s.data.query??null,answerFormat:s.data.answerFormat??null}),s]));
  if(unique.size>1)return {error:'ambiguous_semantic_parse',best};
  return {chosen:unique.size?[...unique.values()][0]:null,best};
 }

 if(isolatedRead?.states)return error?{error,best:null}:constituentParse();

 let leading=[],starts=[{i:0,data:{},claims:[]}],cores=[],complete=[],chosen=null,partial=null,frameClaims=[];
 function compatibleFrame(frame,data){return !frame.conditionDomain||frame.conditionDomain===(data.mode==='offer'?'hotel':data.mode==='flight'?'flight':null);}
 function diagnosticDomain(before){
  // Diagnostic recognition never emits a core or contract. Domain words must occur
  // before the suffix, and a recognized unrelated core always takes precedence.
  if(cores.length||partial)return null;
  const words=norm(raw(0,before));
  if(/\bflights?\b/u.test(words)||/\bbusiness class seats\b/u.test(words)||(/\b(?:cancellation and change|cancellation|change) fee policy\b/u.test(words)&&/\bfrom\b.+\bto\b.+\btrip\b/u.test(words)))return 'flight';
  if(/\b(?:hotel|rooms?)\b/u.test(words))return 'hotel';
  return null;
 }
 function suffixes(i,data,claims){const seen=new Set();const visit=(p,d,cs)=>{const key=p+':'+stable(d);if(seen.has(key))return[];seen.add(key);let j=p,ds=[...cs];while(j<ts.length&&['.',',','?',';','!'].includes(ts[j].text)){ds.push(claim(j,j+1,'delimiter'));j++;}let values=[{i:j,data:d,claims:ds}];for(const s of rule('suffix',j)){if(!compatibleFrame(s.data,d))continue;const merged=merge(d,s.data);if(merged)values.push(...visit(s.i,merged,[...ds,...s.claims.map(x=>({...x,rule:'FR-SUFFIX'}))]));}return values;};return visit(i,data,claims);}
 if(!error)try{
  const tiled=constituentParse();r3Best=tiled.best; if(tiled.chosen){chosen=tiled.chosen;cores=[chosen];complete=[chosen];}
  if(tiled.error)error=tiled.error;
  let at=0;for(;;){const p=rule('polite',at).sort((a,b)=>b.i-a.i)[0];if(!p)break;leading.push(...p.claims.map(x=>({...x,rule:'FR-POLITE'})));at=p.i;}
  // Independent full trailing frames are consumed even if the core is unsupported.
  if(!chosen){for(let i=at;i<ts.length;i++){
   if(i&&!['.','?','!',';'].includes(ts[i-1].text))continue;
   const claimed=[...leading,...(partial?.claims??[]),...frameClaims];
   const matches=rule('suffix',i).filter(s=>
    // TOK-1 permits independent full contingency, not unattached output,
    // formatting or anchor fragments that have no admitted core.
    !s.data.requiredMode&&/^if\b/u.test(norm(raw(i,s.i)))&&(s.data.answerPolicy||s.data.availability)&&
    !s.claims.some(c=>claimed.some(p=>p.a<c.b&&p.b>c.a))&&
    (compatibleFrame(s.data,partial?.data??{})||s.data.conditionDomain===diagnosticDomain(i))
   ).sort((a,b)=>b.i-a.i);
   if(matches.length){const s=matches[0];frameClaims.push(...s.claims.map(c=>({...c,rule:'FR-SUFFIX'})));i=s.i-1;}
  }}
 }catch(e){error=e.message;chosen=null;partial=null;}
 // D-315 / TOK-1: a failed candidate owns no core source. Candidate
 // alignment is diagnostic only; only a complete core may consume its words.
 let coreClaims=partial?.claims??leading;
 // A syntactically recognized date cannot claim an incompatible semantic role.
 if(!chosen&&semanticErrors.has('incompatible_calendar_date_role'))coreClaims=coreClaims.filter(c=>!c.slots?.includes('window'));
 const claims=chosen?.claims??[...coreClaims,...frameClaims.filter(c=>!coreClaims.some(p=>p.a<c.b&&p.b>c.a))];
 if(!chosen)for(let i=0;i<ts.length;i++)if(['.',',','?','!',';'].includes(ts[i].text)&&!(ts[i-1]?.b===ts[i].a&&ts[i+1]?.a===ts[i].b)&&!claims.some(c=>c.a<=ts[i].a&&c.b>=ts[i].b))claims.push(claim(i,i+1,'delimiter'));
 const tokens=lex(text,true).map(t=>{const owners=claims.filter(c=>c.a<t.b&&c.b>t.a);const intervals=owners.map(c=>[Math.max(c.a,t.a),Math.min(c.b,t.b)]).sort((a,b)=>a[0]-b[0]);let pos=t.a;for(const [a,b]of intervals){if(a>pos)break;pos=Math.max(pos,b);}return{id:t.id,text:t.text,...span(text,t.a,t.b),consumed:pos>=t.b,derivation:owners.map(x=>({rule:x.rule,slot:x.slot??null,via:x.via??[]}))};});
 const residue=[];for(const t of tokens.filter(t=>!t.consumed)){const last=residue.at(-1);if(last&&/^\s*$/u.test(text.slice(last.sourceUTF16Span[1],t.sourceUTF16Span[0]))){last.sourceUTF16Span[1]=t.sourceUTF16Span[1];last.sourceUTF8Span[1]=t.sourceUTF8Span[1];last.tokenIds.push(t.id);last.clause=text.slice(...last.sourceUTF16Span);}else residue.push({code:error??'unconsumed_clause',clause:text.slice(...t.sourceUTF16Span),sourceUTF16Span:[...t.sourceUTF16Span],sourceUTF8Span:[...t.sourceUTF8Span],tokenIds:[t.id]});}
 if(chosen&&residue.length){error='accounting_failure';chosen=null;}
 const partialObligations=partial?.contract.obligations??(site?[{kind:'ORIGIN',site,source:src}]:[]);
 const reasons=chosen?[]:residue.length?residue:[{code:error??'unsupported_semantics',clause:text,...span(text,0,text.length),tokenIds:tokens.map(t=>t.id)}];
 const sidecar={grammar:G.schema,certificateEnabled:false,anchor:clone(context.anchor??null),tokens,consumedTokenIds:tokens.filter(t=>t.consumed).map(t=>t.id),residueTokenIds:tokens.filter(t=>!t.consumed).map(t=>t.id),claims:claims.map(c=>({rule:c.rule,slot:c.slot??null,slots:c.slots??(c.slot?[c.slot]:[]),via:c.via??[],slotSpans:(c.slotSpans??(c.slot?[c]:[])).map(s=>({slot:s.slot,...span(text,s.a,s.b)})),clause:text.slice(c.a,c.b),...span(text,c.a,c.b)})),...(chosen?.data.query??partial?.data.query??{}),answerPolicy:chosen?.data.answerPolicy??null,answerFormat:chosen?.data.answerFormat??null,states:stateCount,semanticErrors:[...semanticErrors],coreCandidates:cores.length,partialConstituents:r3Best?.atoms??[],partialData:r3Best?.data??null};
 if(!chosen&&r3Best?.i)sidecar.failedCoreCandidate={...span(text,0,ts[r3Best.i-1].b)};
 // Preserve resolver-selected ownership for derived opaque fields. These
 // normalized slot identifiers are consumed only by output projection.
 const selectedSlots=new Set(claims.flatMap(c=>(c.slotSpans??(c.slot?[c]:[])).map(s=>s.slot)));
 const resolved=chosen?.data??{};
 const locationSlots=resolved.calendarGeographyR10?['calendarGeographyR10']:resolved.calendarKindR8?.location?['calendarKindR8']:['location'];
 const identitySlots=['entityName','entityReferenceR8'];
 const branchSlots=selectedSlots.has('entityQualifierR8')?['entityQualifierR8']:selectedSlots.has('entityVenueR8')&&!resolved.entityVenueR8?['entityVenueR8']:identitySlots;
 const namedLocationSlots=/ campus calendar$/u.test(resolved.section??'')?['section']:selectedSlots.has('calendarNamedLocationRelationR10')?['calendarNamedLocationRelationR10']:/\b(?:location|branch|campus|site|office)(?:['’]s)?$/u.test(resolved.location??'')?locationSlots:['calendarKindR8'];
 sidecar.projectionOwners={location:locationSlots,branch:branchSlots,calendarNamedLocation:namedLocationSlots};
 const supportSlots={ENTITY_PREDICATE:['entityNearR10','entityName','entityReferenceR8','entityQualifierR8','entityExclusionsR8','entityContactPurposeR8','entityAnaphorR8','attributes','sourcePage','entityDirectPhoneR8'],CALENDAR_CONSTRAINT:['section','calendarKindR8','calendarAccessR8','calendarTeamR8','calendarTeamScopeR8','calendarBranchR9','calendarAudienceR10','calendarNamedLocationRelationR10','calendarGeographyR10'],UPTO:['selection'],SELECTION_SEMANTICS:['selection'],SEARCH_REQUIREMENT:searchR8SupportSlots,ORIGIN:['siteMention','methodBrand','searchPublisherR6'],ENTITY:['entityName','entityReferenceR8','entityQualifierR8','entityStreetR8','entityLocationR8','entityVenueR8','organization','city','state'],QUERY:['query'],SECTION:['section'],TYPE:['type','outputMember','calendarKindR8'],LOCATION:['location','calendarGeographyR10'],WINDOW:['window'],DATEFIELD:['checkIn','checkOut'],FIRST:['selection'],ANY:['selection'],ATLEAST:['selection'],ALL:['selection','type','outputMember'],ATTR:['attributes','outputMember','calendarAttributesR8'],SOURCE_PAGE:['sourcePage','searchPublisherR6','siteMention','section'],SOURCE_AUTHORITY:['sourcePage','officialSearchR7'],ATTRIBUTE_QUALIFIER:['attributes','sourcePage'],PUBLIC_LISTING:['sourcePage','attributes','type','publicSearchR5']};
 sidecar.obligationSources=(chosen?.contract.obligations??partialObligations).map((o,index)=>({index,kind:o.kind,source:o.source,binding:o.kind==='ORIGIN'?'site':o.kind==='WINDOW'||o.kind==='DATEFIELD'?'anchor':null,clauses:sidecar.claims.filter(c=>c.slots.some(slot=>(o.kind==='PUBLIC_LISTING'?({search:['publicSearchR5'],source_page:['sourcePage'],population:['publicPopulationR5'],attribute:['attributes','publicAttributePurposeR6']}[o.target]??[]):supportSlots[o.kind]??[]).includes(slot))||(o.kind==='WINDOW'&&c.via.some(v=>v.startsWith('upcoming:')))),defaultRule:o.kind==='ATTR'&&!sidecar.claims.some(c=>c.slot==='attributes')?'defaults: '+(chosen?.data.mode??partial?.data.mode??'open'):o.kind==='ALL'&&!sidecar.claims.some(c=>c.slot==='selection')?'defaults.no_output_number':null}));
 return {outcome:chosen?'contract':'not admitted',admitted:!!chosen,contract:chosen?.contract??null,reasons,residue:chosen?[]:residue,partialObligations:chosen?[]:partialObligations,needs:chosen?[]:[...partialObligations.map(o=>({catalogue:'N-'+o.kind,clause:o,page_fact:'not read: open contract'})),...reasons.map(r=>({catalogue:'N-OPEN',...r,page_fact:'original task source residue'}))],sidecar};
}
export function compile(sentence,context={},G=grammar){
 return withSemanticSource(typeof sentence==='string'?sentence:'', view=>{
 let cache=semanticCache.get(G);if(!cache){cache=new Map();semanticCache.set(G,cache);}
 const key=stable([view.text,view.quotes,context]);
 let result=cache.get(key);if(!result){semanticCacheStats.misses++;result=compileSemantic(view.text,context,G);if(cache.size>=4096)cache.clear();cache.set(key,result);}else semanticCacheStats.hits++;
 return projectResult(result,view,G);
 });
}
export const canonical=stable;
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const arg=process.argv[2];if(!arg){console.error('Usage: node /absolute/path/harness.mjs --sentences /absolute/path/list.jsonl | --stdin');process.exitCode=2;}
 else{let text;if(arg==='--stdin')text=fs.readFileSync(0,'utf8');else if(arg==='--sentences'&&path.isAbsolute(process.argv[3]??''))text=fs.readFileSync(process.argv[3],'utf8');else throw Error('absolute sentence-list path required');const rows=text.trimStart().startsWith('[')?JSON.parse(text):text.split(/\r?\n/u).filter(Boolean).map(JSON.parse);for(const row of rows){const r=compile(row.sentence,row.context);console.log(JSON.stringify({id:row.id??null,sentence:row.sentence,...r}));}}
}

// Engine port API: aliases expose frozen primitives; original compile behavior is unchanged.
export {compileSemantic as frozenCompileSemantic, finish as frozenFinish, siteValue as frozenSiteValue, selection as frozenSelection,
 attributes as frozenAttributes, member as frozenMember, entityName as frozenEntityName,
 eventWindow as frozenEventWindow, publicationWindow as frozenPublicationWindow,
 lex as frozenLex, span as frozenSpan, never as frozenNever,
 ambiguousEntityArticle, ambiguousOpaquePossessive};
// Inputs are coordinates in one active withSemanticSource(binding.text) view.
// These endpoints never normalize their input or move source ownership offsets.
function frozenReadCoordinates(text,start,end){
 assertNormalized(text);
 if(!Number.isInteger(start)||!Number.isInteger(end)||start<0||end<=start||end>text.length)throw Error('invalid_semantic_span');
}
export function frozenReadRule(ruleName,text,start,end,context={},G=grammar){
 frozenReadCoordinates(text,start,end);
 return compileSemantic(text,context,G,{rule:ruleName,start,end});
}
export function frozenReadSlot(type,text,start,end,context={},G=grammar){
 frozenReadCoordinates(text,start,end);
 return compileSemantic(text,context,G,{slot:type,start,end});
}

// Finalize externally aligned constituents through all released terminal guards.
// claims must have the exact CST wrapper shape produced by constituentParse.
export function frozenFinalizeConstituents(data,claims,text,context={},G=grammar){
 assertNormalized(text);
 return compileSemantic(text,context,G,{states:[{data:structuredClone(data),claims:structuredClone(claims),atoms:[]}]});
}

// All existing rule candidates at one token-aligned semantic start; no new cutoff.
export function frozenReadPrefixes(ruleName,text,start,context={},G=grammar){
 frozenReadCoordinates(text,start,text.length);
 return compileSemantic(text,context,G,{rule:ruleName,start,prefixes:true});
}
