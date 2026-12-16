import {assertSemanticRecord,registerSemanticTypes} from './normalization-r6.mjs';
import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
// R8 typed calendar constituents. Pure readers: no IO, sites, task IDs or corpus matching.
import {normalizeTDG as norm} from './normalization-r6.mjs';
import {readCalendarR3Slot} from './calendar-slots-r3.mjs';
import {predicateBearing} from './predicate-classes-r5.mjs';
import {readSearchR8Slot} from './search-slots-r8.mjs';
import {readEntityR3Name} from './entity-slots-r3.mjs';
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const addDay=(s,n)=>{const d=new Date(s+'T00:00:00Z');d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10);};
const number=(s,G)=>(assertNormalized(s,'number'),G.numbers[s]??({thirteen:13,fourteen:14,fifteen:15,twenty:20,'twenty one':21}[s])??(/^\d+$/u.test(s)?+s:null));
const kindHeads={exhibitions:'exhibition',events:'event',concerts:'concert',performances:'performance',talks:'talk',lectures:'lecture',tours:'tour',programs:'program',groups:'group',games:'game',fixtures:'fixture',meetings:'meeting',hearings:'hearing',conferences:'conference',workshops:'workshop',discussions:'discussion',occurrences:'occurrence',screenings:'screening',matches:'match',activities:'activity',storytimes:'storytime'};
// Each closed modifier remains in TYPE; it is never a neutral/filler word.
const modifiers=['gallery','calendar','public theater','public music','public science','family','artist','adult book','teen','English conversation','Division I FBS football','NFL','scheduled','public','arts','film','adult',"children's",'home football','football',"women's first-team",'City Council committee','dated zoo event','scheduled event','exhibition','library','committee','classical','ballet','author','museum','opera','science','community','campus','chamber','jazz','dance','theater','theatre','educational','sports'];
registerSemanticTypes(modifiers.flatMap(modifier=>Object.values(kindHeads).map(kind=>modifier+' '+kind)));
const ambiguousNamedLocation=s=>(assertNormalized(s,'ambiguousNamedLocation'),/\b(?:and|or|location|branch|campus|site|office)\b/iu.test(s));
function knownEntityOwner(s){assertNormalized(s);return /\b(?:university|college|school|academy|institute|museum|library|hospital|restaurant|agency|council|organization|office|theatre|theater|center|centre|laboratory|foundation|association|company|corporation)\b/iu.test(s);}
function namedRelation(s,G,relation='at',{declaredOwner=false,literalPossessive=false}={}){assertNormalized(s);
 const m=/^(?:(its|the) )?(.+?) (location|branch|campus|site|office)(?:['’]s)?$/iu.exec(s.trim());if(!m||predicateBearing(m[2],G))return null;
 const boundOwner=norm(m[1]??'')==='its',possessive=/^(.+?)['’]s (.+)$/u.exec(m[2]);
 // A possessive inside an explicitly site-owned name is literal. Otherwise
 // only an institutional owner or a declared closed legacy relation may split.
 if(possessive&&!boundOwner&&!literalPossessive&&!declaredOwner&&!knownEntityOwner(possessive[1]))return null;
 const owned=possessive&&!boundOwner&&!literalPossessive?possessive:null,name=owned?owned[2]:m[2];if(ambiguousNamedLocation(name)||!readEntityR3Name(name)||owned&&(!readEntityR3Name(owned[1])||/\b(?:and|or)\b/iu.test(owned[1])))return null;
 return {name,kind:norm(m[3]),relation,...(owned?{owner:{kind:'named',name:owned[1]}}:boundOwner?{owner:{kind:'bound_site'}}:{})};
}
const attrs={
 'performers':{role:'performer'},'performer':{role:'performer'},'meeting locations':{role:'location',scope:'meeting'},
 'meeting titles':{role:'title',scope:'meeting'},'meeting names':{role:'title',scope:'meeting'},
 'published start time':{role:'event_time',published:true},'campus locations':{role:'location',scope:'campus'},
 'event types':{role:'event_type'},'advertised languages':{role:'language',advertised:true},
 'age groups':{role:'age_group'},'park location':{role:'location',scope:'park'},
 'program names':{role:'title',scope:'program'},'curtain times':{role:'event_time',basis:'curtain'},
 'performance locations':{role:'location',scope:'performance'},

 'venues':{role:'venue'},'venue':{role:'venue'},'locations':{role:'location'},'location':{role:'location'},
 'host museum':{role:'host_museum'},'host museums':{role:'host_museum'},'authors':{role:'author'},'hosting libraries':{role:'host_library'},
 'book titles':{role:'book_title'},'branches':{role:'branch'},'branch names':{role:'branch'},'library locations':{role:'location',scope:'library'},
 'teams':{role:'teams'},'matchups':{role:'teams'},'kickoff times':{role:'event_time',basis:'kickoff'},
 'start times':{role:'event_time'},'starting times':{role:'event_time'},'published start times':{role:'event_time',published:true},
 'opera titles':{role:'title',scope:'opera'},'production names':{role:'title',scope:'production'},'production name':{role:'title',scope:'production'},'production titles':{role:'title',scope:'production'},
 'program titles':{role:'title',scope:'program'},'event names':{role:'title'},'performance dates':{role:'event'},'scheduled dates':{role:'event',scheduled:true},'scheduled game dates':{role:'event',scheduled:true},'calendar dates':{role:'event'},
 'home or away status':{role:'home_away'},'competition names':{role:'competition'},'committee names':{role:'committee'},
 'title':{role:'title'},'titles':{role:'title'},'names':{role:'title'},'name':{role:'title'},'date':{role:'event'},'dates':{role:'event'},'opponents':{role:'opponent'}
};
export function readCalendarR8Slot(type,s,context,G){assertNormalized(s);const n=norm(s);
 if(type==='calendarWindowR9'){
  // The occurrence verb and interval preposition have separate grammatical roles.
  const m=/^(occurring|happening|taking place|scheduled|dated|starting|beginning) (within|during) (.+)$/u.exec(n)??(/^during (.+)$/u.test(n)?[n,null,'during',n.slice(7)]:null);
  if(!m)return null;
  const N=readCalendarR3Slot('calendarDurationR3',(m[2]==='during'?'within':m[2])+' '+m[3],context,G),a=context.anchor?.date;
  const value=N&&a?{role:'event',readingId:'DATE-NEXT-DAYS',readings:[{kind:'local_date_interval',from:a,to:addDay(a,N-1),includeFrom:true,includeTo:true}],selectionInvariantRequired:false,requiresFilterRoute:false}:readCalendarR3Slot('calendarWindowR3',m[2]+' '+m[3],context,G);
  return value&&['starting','beginning'].includes(m[1])?{...value,predicate:'starts_on'}:value;
 }
 if(type==='calendarNamedKindR9'){
  const m=/^(.+) (events|meetings)$/u.exec(s.trim());
  if(!m||/^(?:list|show|give|return|name|find|locate|check|report|identify|tell|display|include|provide|present|state)(?: |$)/iu.test(m[1])||predicateBearing(m[1],G)||!readEntityR3Name(m[1])&&!namedRelation(m[1],G))return null;
  // Proper-name qualifiers stay in TYPE, preserving their ordered identity.
  // Existing closed qualified-kind readings have precedence and identical meaning.
  const old=readCalendarR3Slot('eventKindR3',s,context,G);if(old)return null;
  const institutionalCampus=/\b(?:university|college|institute|school|academy) campus$/u.test(m[1])&&!/^(?:its|the) /u.test(m[1]);
  const namedLocation=institutionalCampus?null:namedRelation(m[1],G);if(!institutionalCampus&&!namedLocation)return null;return {type:m[1]+' '+(m[2]==='events'?'event':'meeting'),...(namedLocation?{namedLocation}:{})};
 }
 if(type==='calendarBranchR9'){
  const m=/^at the (.+) branch$/u.exec(s.trim());
  const value=m&&namedRelation(m[1]+' branch',G);if(!value)return null;const {relation,...branch}=value;return branch;
 }

 if(type==='calendarNamedLocationRelationR10'){const m=/^(at|for|on|in|near) (.+)$/u.exec(s.trim());if(!m||/^at the .+ branch$/u.test(s.trim())||readCalendarR3Slot('calendarLocationR3',s,context,G))return null;return namedRelation(m[2],G,m[1]);}
 if(type==='calendarGeographyR10'){const m=/^(in|near) (.+)$/u.exec(s.trim());if(!m||/\b(?:location|branch|campus|site|office)\b/iu.test(m[2])||predicateBearing(m[2],G)||readSearchR8Slot('searchLanguageR10',m[2],context,G)||!readEntityR3Name(m[2]))return null;return {name:m[2],relation:m[1]};}
 if(type==='calendarAudienceR10'){const m=/^for (adults|children|teens|families)$/u.exec(n);return m?{value:m[1]}:null;}
 if(type==='calendarCapacityR8'){const m=/^up to (.+)$/u.exec(n),N=m&&number(m[1],G);return N>=1&&N<=12?{kind:'UPTO',N}:null;}
 if(type==='calendarBoundedWindowR8'){
  const m=/^(?:(scheduled|dated|occurring|starting) )?after today (?:and )?within the next (.+) days$/u.exec(n);if(!m)return null;
  const N=number(m[2],G),a=context.anchor?.date;if(!a||!Number.isInteger(N)||N<1||N>366)return null;
  return {role:'event',readingId:'DATE-AFTER-TODAY-NEXT-DAYS',readings:[{kind:'local_date_interval',from:addDay(a,1),to:addDay(a,N),includeFrom:true,includeTo:true}],predicate:m[1]==='starting'?'starts_on':'occurs_on',selectionInvariantRequired:false,requiresFilterRoute:false};
 }
 if(type==='calendarKindR8'){
  // Disjunction keeps its alternatives as explicit constraints; no union inference from AND.
  const publicAd=/^publicly (advertised|listed) (.+)$/u.exec(n);if(publicAd){const v=readCalendarR8Slot(type,publicAd[2],context,G)??readCalendarR3Slot('eventKindR3',publicAd[2],context,G);if(v)return{...(typeof v==='string'?{type:v}:v),[publicAd[1]==='listed'?'publicListing':'advertised']:true};}
  // A closed qualifier combines with any independently recognized activity head.
  // The full qualifier remains part of TYPE; no adjective is discarded.
  if(!readCalendarR3Slot('eventKindR3',s,context,G)){for(const modifier of ['public',...modifiers]){const prefix=norm(modifier)+' ';if(!n.startsWith(prefix))continue;const rest=n.slice(prefix.length),v=readCalendarR3Slot('eventKindR3',rest,context,G)??readCalendarR8Slot(type,rest,context,G);if(v&&(typeof v==='string'||Object.keys(v).every(k=>k==='type')))return{type:modifier+' '+(typeof v==='string'?v:v.type)};}}
  const alternatives=n.split(' or ');if(alternatives.length===2){const a=alternatives.map(x=>readCalendarR8Slot('calendarKindR8',x,context,G)??(readCalendarR3Slot('eventKindR3',x,context,G)?{type:readCalendarR3Slot('eventKindR3',x,context,G)}:null));if(a.every(x=>x&&x.type!=='event'&&Object.keys(x).every(k=>k==='type')))return{type:'event',alternatives:a.map(x=>x.type)};}
  for(const [head,value]of Object.entries(kindHeads)){
   if(n===head&&!G.calendar_kinds_r3[head])return{type:value};
   if(n.endsWith(' '+head)){
    const prefix=n.slice(0,-head.length-1),key=modifiers.find(x=>norm(x)===prefix);
    if(key&&!G.calendar_kinds_r3[n])return{type:key+' '+value};
   }
  }
  return null;
 }
 if(type==='calendarAttributesR8'){
  const parts=n.replace(/^(?:their|the) /u,'').split(/,?\s+and\s+|,\s*(?:and\s+)?/u);
  const dict={...attrs,...G.output_attributes_v2,...G.constituentLexicons.output_attribute_aliases};
  const attribute=x=>{x=x.replace(/^(?:their|the) /u,'');if(x==='film titles'||x==='film title')return{role:'title',scope:'film'};if(dict[x])return dict[x];const m=/^(published|listed) (.+)$/u.exec(x),v=m&&dict[m[2]];return v?{...(typeof v==='string'?{role:v}:v),[m[1]]:true}:null;};
  const a=parts.map(attribute);return a.every(Boolean)?a.map(x=>typeof x==='string'?{role:x}:{...x}):null;
 }
 if(type==='calendarOutputReferenceR8'){
  const m=/^(?:each )?(event|talk|concert|performance|lecture|program|screening|fixture|game)'s$/u.exec(n);return m?m[1]:null;
 }
 if(type==='calendarAccessR8'){
  const m=/^(explicitly marked )?open to the public$/u.exec(n);return m?{kind:'public_access',value:'open_to_public',explicitLabel:!!m[1]}:null;
 }
 if(type==='calendarNamedSectionR8'){const m=/^(.+) campus calendar$/u.exec(s.trim());return m&&readEntityR3Name(m[1])?s.trim():null;}
 if(type==='calendarTeamOwnerR8'){const m=/^(.+?)['’]s$/u.exec(s.trim());if(!m)return null;if(readEntityR3Name(m[1]))return m[1];const team=/^(.+?) (?:((?:men|women)['’]s) )?(baseball|basketball|football|hockey|soccer|volleyball|rugby|cricket|tennis|lacrosse|softball)$/u.exec(m[1]);return team&&readEntityR3Name(team[1])&&!predicateBearing(team[1],G)?m[1]:null;}
 if(type==='calendarTeamScopeR8'){const m=/^(?:the )?(men|women)'s first team's$/u.exec(n);return m?m[1]+"'s first-team":null;}
 if(type==='calendarNamedLocationR8'){
  const m=/^at (.+)$/u.exec(s.trim());if(!m||!/\b(?:library|center|centre|hall|theatre|theater|auditorium|arena|stadium)$/u.test(m[1]))return null;return readEntityR3Name(m[1]);
 }
 if(type==='calendarNamedPlaceKindR8'){
  const m=/^(.+) performances$/u.exec(s.trim());if(!m||!m[1].split(/[-\s]/u).every(x=>opaqueNameCandidate(x)||['upon','on','in','the','of'].includes(x)))return null;
  return readEntityR3Name(m[1])?{type:'performance',location:m[1]}:null;
 }
 return null;
}
export function resolveCalendarR8(d,G={}){assertSemanticRecord(d);
 if(d.mode!=='calendar')return d;
 if(d.section){const n=norm(d.section);
  if(/ campus calendar$/u.test(n)){const relation=namedRelation(d.section.replace(/ calendar$/iu,''),G,'at',{literalPossessive:true});if(!relation)throw Error('ambiguous_calendar_named_source');if(d.calendarNamedLocationRelationR10&&!eq(d.calendarNamedLocationRelationR10,relation))throw Error('conflicting_calendar_named_location');d.calendarNamedLocationRelationR10=relation;}
  const source=n==='university calendar'?{kind:'calendar',owner:{kind:'bound_site',entityType:'university'}}:n==='museum calendar'?{kind:'calendar',owner:{kind:'bound_site',entityType:'museum'}}:n==='concert listings'?{kind:'concert_listings',owner:{kind:'bound_site'}}:n==='public notices listings'?{kind:'public_notices',owner:{kind:'bound_site'}}:/ campus calendar$/u.test(n)?{kind:'calendar',owner:{kind:'bound_site'}}:null;
  if(source){if(d.sourcePage&&!eq(d.sourcePage,{...source,publicListing:false}))throw Error('conflicting_calendar_source');d.sourcePage={...source,publicListing:false};}
 }
 if(d.calendarKindR8){
  const k=d.calendarKindR8;if(d.type&&d.type!==k.type)throw Error('conflicting_calendar_kind');d.type=k.type;
  if(k.location){if(d.location&&d.location!==k.location)throw Error('conflicting_calendar_location');d.location=k.location;}
  if(k.type.startsWith('public ')||k.publicListing)d.publicPopulationR5=true;
 }
 // A pre-existing closed location constituent still owes the same typed relation.
 if(d.location&&/\b(?:location|branch|campus|site|office)(?:['’]s)?$/iu.test(d.location)){const declaredOwner=readCalendarR3Slot('calendarLocationR3','at '+d.location,{},G)===d.location;const relation=namedRelation(d.location,G,'at',{declaredOwner});if(!relation)throw Error('ambiguous_calendar_named_location');d.calendarNamedLocationRelationR10??=relation;}
 // Audience extensions are confined to an explicitly bounded selected list.
 if(d.calendarAudienceR10&&(!d.selection||!['FIRST','ANY','UPTO'].includes(d.selection.kind)))throw Error('unbounded_calendar_audience');
 if(d.calendarGeographyR10){if(d.location&&d.location!==d.calendarGeographyR10.name)throw Error('conflicting_calendar_geography');d.location=d.calendarGeographyR10.name;}
 if(d.calendarTeamScopeR8){if(!['fixture','game','football game'].includes(d.type))throw Error('incompatible_team_scope');d.type=d.calendarTeamScopeR8+' '+d.type;}
 if(d.calendarOutputReferenceR8&&!d.type?.endsWith(d.calendarOutputReferenceR8)&&!(d.calendarOutputReferenceR8==='event'&&d.type?.endsWith('event occurrence')))throw Error('unbound_calendar_output_reference');
 if(d.calendarAttributesR8){
  d.attributes=[...(d.attributes??[]),...d.calendarAttributesR8].filter((x,i,a)=>a.findIndex(y=>eq(x,y))===i);
 }
 // Preserve PROOF-SPEC FIRST displayed-order default. NEXT and explicit
 // chronological constituents carry their established temporal sort rule.
 if(d.displayedOrderR8&&(d.calendarChronologicalR3||d.calendarNextR3))throw Error('conflicting_calendar_orders');
 return d;
}
export function finishCalendarR8(d,c,site,add){assertSemanticRecord(d);assertSemanticRecord(c);
 if(d.mode!=='calendar')return;
 const predicates=[];
 const namedLocations=[d.calendarNamedLocationRelationR10,d.calendarKindR8?.namedLocation].filter(Boolean);if(namedLocations.length>1&&!eq(namedLocations[0],namedLocations[1]))throw Error('conflicting_calendar_named_location');if(namedLocations.length)predicates.push({kind:'named_location',value:namedLocations[0]});
 if(d.calendarGeographyR10)predicates.push({kind:'geography',value:d.calendarGeographyR10});
 if(d.calendarAudienceR10)predicates.push({kind:'audience',value:d.calendarAudienceR10.value});
 if(d.calendarBranchR9)predicates.push({kind:'branch',value:d.calendarBranchR9});
 if(d.calendarTeamR8){if(!/(?:game|fixture|match)$/u.test(c.population.type??''))throw Error('unbound_calendar_team');predicates.push({kind:'team',name:d.calendarTeamR8});}
 if(d.calendarTeamScopeR8)predicates.push({kind:'team_scope',value:d.calendarTeamScopeR8});
 if(d.calendarKindR8?.alternatives)predicates.push({kind:'type_any_of',values:d.calendarKindR8.alternatives});
 if(d.calendarKindR8?.advertised)predicates.push({kind:'publicly_advertised',value:true});
 if(d.calendarAccessR8)predicates.push(d.calendarAccessR8);
 if(predicates.length){c.calendarConstraints=predicates.map(p=>({predicate:p.kind,...Object.fromEntries(Object.entries(p).filter(([k])=>k!=='kind')),site:structuredClone(site),witness:{kind:'calendar_predicate',required:true,structured:true}}));for(const p of c.calendarConstraints)add('CALENDAR_CONSTRAINT',p);}
 if(c.selection.kind==='UPTO'){
  if(!['chronological','site_displayed'].includes(c.order.kind))throw Error('unbound_calendar_capacity_order');
  c.selectionSemantics={kind:'ordered_prefix_capacity',min:0,max:c.selection.N,shortfall:'allowed',absenceProof:'not_established'};
  add('SELECTION_SEMANTICS',{semantics:c.selectionSemantics});
 }
 if(c.calendarConstraints||c.selectionSemantics){c.schema='apc-task-contract.draft-r8';c.source.push('D-307 TDG-r8 calendar draft witness extensions');}
}
export function calendarInvariantR8(c){assertSemanticRecord(c);const e=[],payload=o=>Object.fromEntries(Object.entries(o).filter(([k])=>!['kind','source'].includes(k)));
 const ps=(c.obligations??[]).filter(o=>o.kind==='CALENDAR_CONSTRAINT').map(payload);
 // A predicate's semantic kind is nested to avoid colliding with the obligation kind.
 if(!eq(c.calendarConstraints??[],ps))e.push('invalid_calendar_constraints');
 for(const p of c.calendarConstraints??[]){
  if(c.family!=='F-B'||!eq(p.site,c.site)||p.witness?.kind!=='calendar_predicate'||p.witness.required!==true||p.witness.structured!==true)e.push('invalid_calendar_constraint_witness');
  if(!['type_any_of','publicly_advertised','public_access','team','team_scope','branch','audience','named_location','geography'].includes(p.predicate))e.push('unknown_calendar_constraint');
  if(p.predicate==='type_any_of'&&(!Array.isArray(p.values)||p.values.length!==2||new Set(p.values).size!==2||p.values.some(v=>typeof v!=='string'||!v||v==='event')||c.population.type!=='event'))e.push('invalid_calendar_type_alternatives');
  if(p.predicate==='public_access'&&(p.value!=='open_to_public'||typeof p.explicitLabel!=='boolean'))e.push('invalid_calendar_access');
  if(p.predicate==='publicly_advertised'&&p.value!==true)e.push('invalid_calendar_advertisement');
  if(p.predicate==='team'&&(typeof p.name!=='string'||!p.name))e.push('invalid_calendar_team');
  if(p.predicate==='branch'&&(!p.value?.name||p.value.kind!=='branch'))e.push('invalid_calendar_branch');
  if(p.predicate==='named_location'&&(typeof p.value?.name!=='string'||!p.value.name.trim()||!['location','branch','campus','site','office'].includes(p.value.kind)||!['at','for','on','in','near'].includes(p.value.relation)))e.push('invalid_calendar_named_location');
  if(p.predicate==='named_location'&&p.value?.owner&&!(p.value.owner.kind==='bound_site'&&!p.value.owner.name||p.value.owner.kind==='named'&&typeof p.value.owner.name==='string'&&p.value.owner.name.trim()))e.push('invalid_calendar_named_location_owner');
  if(p.predicate==='geography'&&(typeof p.value?.name!=='string'||!p.value.name.trim()||!['in','near'].includes(p.value.relation)||p.value.name!==c.population.location))e.push('invalid_calendar_geography');
  if(p.predicate==='audience'&&(!['adults','children','teens','families'].includes(p.value)||!['FIRST','ANY','UPTO'].includes(c.selection.kind)))e.push('invalid_calendar_audience');
  if(p.predicate==='team_scope'&&!["men's first-team","women's first-team"].includes(p.value))e.push('invalid_calendar_team_scope');
 }
 if(c.selection.kind==='UPTO'){
  if(!eq(c.selectionSemantics,{kind:'ordered_prefix_capacity',min:0,max:c.selection.N,shortfall:'allowed',absenceProof:'not_established'}))e.push('invalid_calendar_capacity_policy');
  const up=c.obligations.filter(o=>o.kind==='UPTO');if(up.length!==1||up[0].N!==c.selection.N)e.push('invalid_calendar_capacity_mirror');
  if(c.family!=='F-B'||!['chronological','site_displayed'].includes(c.order.kind)||!Number.isInteger(c.selection.N)||c.selection.N<1||c.selection.N>12||c.selectionSemantics?.max!==c.selection.N||c.selectionSemantics?.min!==0)e.push('invalid_calendar_capacity');
  const o=c.obligations.filter(o=>o.kind==='SELECTION_SEMANTICS');if(o.length!==1||!eq(o[0].semantics,c.selectionSemantics))e.push('missing_calendar_capacity_semantics');
 }else if(c.selectionSemantics)e.push('unexpected_calendar_capacity_semantics');
 return e;
}
