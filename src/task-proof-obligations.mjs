/** R2 obligation predicates. Pure source-fact projection evaluation; never imports legacy verification.
 * PROOF-SPEC O-*, L1..L5, derived exactPredicate/independentRecord/requiredMembers/
 * qualifiedPositionRefutation/selectionEqualAllReadings/owningSummary/logicalStart/organic/readOrder.
 * context is made by the terminal: rows, closure, admitted freshness, host binding. P booleans
 * named after derived predicates are deliberately ignored. Missing structural leaves abstain.
 */
import { normWhole, normalizedIdentity, strictDate, dateInput, strictNumber, exactTypedAddress, addressLeaves,
  entityIdentity, siteIdentity, typeWitness } from './task-proof-values.mjs';
import { corroborateWitness, corroborateProjection, corroboratePagingWitness } from './task-proof-corroboration.mjs';
import { corroborateControlState, typeName } from './task-proof-controls.mjs';
import { typeNoun } from './pure/task-type-noun.mjs';
import { summaryCount } from './pure/task-summary-count.mjs';
import { SEARCH_CORRECTION_PHRASES } from './pure/search-notice.mjs';
import { factView, factScope, factPath, factSourceEqual, factSourceMismatchPaths, factStatesKey, factMemo } from './task-proof-access.mjs';

const arr = value => Array.isArray(value) ? value : [];
const present = value => value !== undefined && value !== null;
const finite = value => typeof value === 'number' && Number.isFinite(value);
const record = value => value!==null && typeof value==='object' && !Array.isArray(value);
const whole = (a,b) => typeof a === 'string' && typeof b === 'string' && normWhole(a) === normWhole(b);
const sortedKeys = (_,v) => v && !Array.isArray(v) && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])) : v;
// TDW2 r2 (latency): a plain record of this module's own making (never a
// projection view) whose fields are scalars or lists of strings, such as a
// normalized identity, has exactly this sorted-key text. Integer-like keys,
// toJSON, nested records and every other value keep the general serializer.
const flatText = value => {
 if(factPath(value)!==null||Object.getPrototypeOf(value)!==Object.prototype||typeof value.toJSON==='function')return undefined;
 let text='{';
 for(const key of Object.keys(value).sort()){
  if(/^(?:0|[1-9]\d*)$/u.test(key))return undefined;
  const field=value[key];let member;
  if(field===undefined)continue;
  if(field===null||typeof field==='string'||typeof field==='number'||typeof field==='boolean')member=JSON.stringify(field);
  else if(Array.isArray(field)&&factPath(field)===null&&typeof field.toJSON!=='function'&&field.every(item=>typeof item==='string'))member=JSON.stringify(field);
  else return undefined;
  text+=`${text.length>1?',':''}${JSON.stringify(key)}:${member}`;
 }
 return `${text}}`;
};
const canon = value => {
 if(value!==null&&typeof value==='object'&&!Array.isArray(value)){const text=flatText(value);if(text!==undefined)return text;}
 return JSON.stringify(value, sortedKeys);
};
const equal = (a,b) => present(a) && present(b) && canon(a) === canon(b);
// CERT9 lane d (latency): a member's normalized identity and its canonical text are derived once per fact path and
// scope stack (factMemo: the same reads, so the same ledger); every caller still receives its own copy.
const copyIdentity = value => value!==null&&typeof value==='object'?{...value,...(Array.isArray(value.hrefs)?{hrefs:[...value.hrefs]}:{})}:value;
const rowTuple = row => ({identityTuple:row.memberIdentityTuple ?? row.identityTuple,identityComplete:true,truncated:false});
const identity = member => copyIdentity(factMemo(member,'normalizedIdentity',()=>normalizedIdentity(member)));
const identityText = member => factMemo(member,'obligations.identityText',()=>{const value=normalizedIdentity(member);return value===null?null:canon(value);});
const tupleText = row => factMemo(row,'obligations.tupleText',()=>{const value=normalizedIdentity(rowTuple(row));return value===null?null:canon(value);});
// sameTuple(row,member) by the canonical texts: both operands are always derived, as before.
const sameTuple = (row,member) => {const a=tupleText(row),b=identityText(member);return a!==null&&b!==null&&a===b;};
// equal(identity(member),tuple) for a tuple already derived.
const matchesTuple = (member,tuple) => {const a=identityText(member);return a!==null&&present(tuple)&&a===canon(tuple);};
const sourceNode = source => source?.nodeId ?? source?.id;
const independentNode = (a,b) => {const ids=source=>[source?.nodeId,source?.id].filter(v=>typeof v==='string'&&v.length>0),left=ids(a),right=ids(b);return left.length>0&&right.length>0&&left.every(id=>!right.includes(id));};
const tupleOfRow = row => copyIdentity(factMemo(row,'tupleOfRow',()=>normalizedIdentity(rowTuple(row))));
const sameMember = (a,b) => {const x=identityText(a),y=identityText(b);return x!==null&&y!==null&&x===y;};
const ownsCellNow = (cell,member) => !!member && !!cell && typeof cell==='object' && !Array.isArray(cell) && cell.ownedByMember === true &&
  [member.rootNodeId,member.id,member.key,member.sectionId].filter(Boolean).includes(cell.ownerId ?? cell.entitySectionId) &&
  (!cell.memberIdentityTuple || sameTuple(cell,member));
// CERT9 lane d (latency): whether a cell is owned by a member, once per (cell, member, scope stack) (factMemo: the
// same reads at the first call, none after, so the same ledger).
const ownsCell = (cell,member) => {const of=factPath(member);return of===null?ownsCellNow(cell,member):factMemo(cell,`ownsCell ${of}`,()=>ownsCellNow(cell,member));};
const ruleId = (O,i) => O.id ?? `${O.kind}:${i}`;
const selection = contract => contract.selection ?? {};
const minimum = contract => ['FIRST','ANY','ATLEAST'].includes(selection(contract).kind) ? selection(contract).N : 1;
const okNative = source => ['native','aria'].includes(source?.stateFrom);
const label = value => normWhole(value,{label:true});
const roleLabels = Object.freeze({
 check_in:['check-in','check in','check-in date','check in date','arrival date'],check_out:['check-out','check out','check-out date','check out date','departure date'],
 departure:['depart','departure date','outbound date'],return:['return','return date','returning date'],location:['location','city','destination','where to','place'],origin:['from','origin'],destination:['to','destination','where to'],
 adults:['adults'],guests:['guests'],children:['children'],rooms:['rooms'],publication:['published','posted','released','publication date'],event:['starts','event date','when','date'],modified:['updated','modified'],
 author:['author','authors'],phone:['phone','tel','telephone'],address:['address'],hours:['hours','operating hours'],genre:['genre'],title:['title','headline','name'],price:['price'],rating:['rating','score','reviews'],
 event_time:['time','start time','start times'],taxes_and_fees:['taxes and fees'],listing_added:['added','date added','listed'],
});
// CERT8 lane C (DR-122, C4): itemprop is a reviewed structural source for every itemprop the reader's own role
// table reads (src/browser-page-task-proof.mjs roleTable: title, name, headline, datePublished, releaseDate,
// dateModified, startDate, endDate, author, telephone, address, price, ratingValue, openingHours, genre), with the
// same completeness demands as a labelled pair. An itemprop outside the table stays unclassified (the reader states
// no such cell; a supplied one refuses as before).
const itemprops = {title:['name','headline','title'],name:['name'],publication:['datePublished','releaseDate'],modified:['dateModified'],event:['startDate','endDate'],
 author:['author'],phone:['telephone'],address:['address'],price:['price'],rating:['ratingValue'],hours:['openingHours'],genre:['genre']};
/** CORE-4: the cell role names the core reviews (its labelled roles, its itemprop roles, its literal displayed roles). */
export const TASK_PROOF_CELL_ROLES=Object.freeze([...new Set([...Object.keys(roleLabels),...Object.keys(itemprops),'title','name','displayed_date'])]);
const facetClasses = [['color','colour'],['pet-friendly','pets allowed','allow pets'],['for sale']];
const facetEqual = (a,b) => whole(a,b) || facetClasses.some(group=>group.includes(label(a))&&group.includes(label(b)));
export { facetEqual as facetLabelEqual };
const notices = ['no results',...SEARCH_CORRECTION_PHRASES,'similar','you may also like'];
const organicTokens = new Set(['ad','ads','sponsored','promoted','partner','featured','pinned','advertisement','anzeige','anzeigen','gesponsert','werbung','publicité','sponsorisé','annonce','patrocinado','patrocinada','anuncio','promocionado','publicidade','sponsorizzato','pubblicità','gesponsord','advertentie','広告','广告','廣告','광고']);
const textLeaves = v => typeof v === 'string' ? [v] : Array.isArray(v) ? v.flatMap(textLeaves) : v && typeof v === 'object' ? Object.values(v).flatMap(textLeaves) : [];
const hasMarker = values => textLeaves(values).some(v=>{const n=normWhole(v);return organicTokens.has(n)||arr(n?.match(/[\p{L}\p{N}]+/gu)).some(t=>organicTokens.has(t));});
const hasNotice = values => textLeaves(values).some(v=>notices.some(n=>normWhole(v)?.includes(n)));
function result(O,i,proven=false,refuted=false,reason='required source witness unavailable',failures=[]) {
 const id=ruleId(O,i); const checked=corroborateWitness({channels:[{path:`rule.${id}`,observed:proven,expected:true}],failures}); const p=checked.proven; return {id,kind:O.kind,proven:p,refuted:!p&&refuted===true,needs:p?[]:[{id:`N-${O.kind}`,obligationId:id,kind:O.kind,requirement:O,reason,failures:failures.length?failures:checked.failures}]};
}
const failure=(path,observed,expected,reason)=>({path,observed:observed===undefined?null:observed,...(observed===undefined?{absent:true}:{}),expected,reason});
const reject=(failures,path,observed,expected,reason)=>{failures?.push(failure(path,observed,expected,reason));return false;};
function rejectedScalarEncoding(channels,path,value){
 if(value===null||typeof value!=='object')return;
 const visit=(path,observed)=>{
  channels.push({path,observed,expected:'reviewed primitive scalar value',compare:()=>false,reason:'structured scalar encoding and its descendants have no reviewed value comparator'});
  if(observed&&typeof observed==='object')for(const [key,child] of Object.entries(observed)){
   const suffix=Array.isArray(observed)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
   visit(`${path}${suffix}`,child);
  }
 };
 visit(path,value);
}
function exactOperandDifferences(path,observed,expected,reason='every sequence operand must equal the independently normalized member identity; source metadata cannot qualify a semantic tuple'){
 const channels=[];
 const visit=(path,actual,want)=>{
  if(actual===want||equal(actual,want))return;
  const actualObject=actual!==null&&typeof actual==='object',expectedObject=want!==null&&typeof want==='object';
  const suffix=(value,key)=>Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
  if(actualObject&&expectedObject&&Array.isArray(actual)===Array.isArray(want)){
   for(const key of new Set([...Object.keys(actual),...Object.keys(want)]))visit(`${path}${suffix(actual,key)}`,actual[key],want[key]);
  }else {
   channels.push({path,observed:actual,expected:want,compare:()=>false,reason});
   if(actualObject)for(const [key,child] of Object.entries(actual))visit(`${path}${suffix(actual,key)}`,child,undefined);
  }
 };
 visit(path,observed,expected);return channels;
}
function addressPathFailures(path,value,expectedPaths,matches){
 if(matches||!Array.isArray(value))return [];
 const channels=[],length=Math.max(value.length,...expectedPaths.map(expected=>expected.length));
 for(let index=0;index<length;index++){
  const actual=value[index];
  if(typeof actual==='string'&&actual.length&&expectedPaths.some(expected=>expected[index]===actual))continue;
  channels.push({path:`${path}[${index}]`,observed:actual,expected:expectedPaths.map(expected=>expected[index]),compare:()=>false,reason:'address path component must belong to an independently requested exact typed leaf'});
 }
 return channels;
}
const listPath=(P,list)=>`P.lists[${arr(P.lists).indexOf(list)}]`;
function independenceFailures(source,other){
 const keys=['nodeId','id'],ids=keys.map(key=>other?.[key]).filter(v=>typeof v==='string'&&v.length>0);
 const colliding=keys.filter(key=>ids.includes(source?.[key]));
 const unavailable=keys.filter(key=>typeof source?.[key]!=='string'||!source[key].length);
 const failed=colliding.length?colliding:unavailable;
 return failed.map(key=>failure(`${factPath(source)}.${key}`,source?.[key],{nonempty:true,independentOfNodeIds:ids},'independent record or echo must name a different node from its control'));
}
// The specification names these source slots but supplies no producer encoding.
// A consumed alternative claim cannot silently be bypassed to choose a witness.
function qualifiedSourceEncoding(P,source,keys){
 const path=factPath(source),channels=[];
 for(const key of keys)if(source&&Object.hasOwn(source,key)&&!(key==='dateReadings'&&Array.isArray(source[key])&&source[key].length===0))channels.push({
  path:`${path}.${key}`,observed:source[key],expected:'reviewed producer encoding for this supplied source claim',compare:()=>false,
  reason:'the supplied source claim has no defined producer encoding in the proof specification',
 });
 return channels.length?corroborateProjection(P,[],channels):{proven:true,failures:[]};
}
function qualifiedDateSources(P,member,role,anchor,failures=[]){
 const checks=[...arr(P.cells),...arr(member?.cells)].filter(cell=>cell?.role===role&&ownsCell(cell,member))
  .map(cell=>{
   const channels=[],path=factPath(cell),record=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
   const rejectEncoding=(path,value,expected)=>{
    channels.push({path,observed:value,expected,compare:()=>false,reason:'date locale evidence must use its reviewed witness object or array shape'});
    if(value&&typeof value==='object')for(const [key,child] of Object.entries(value)){
     const suffix=Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
     rejectEncoding(`${path}${suffix}`,child,expected);
    }
   };
   const witness=(value,path)=>{
    if(!record(value)){rejectEncoding(path,value,'locale witness object');return;}
   };
   if(Object.hasOwn(cell,'localeWitness'))witness(cell.localeWitness,`${path}.localeWitness`);
   if(Object.hasOwn(cell,'localeWitnesses')){
    if(!Array.isArray(cell.localeWitnesses))rejectEncoding(`${path}.localeWitnesses`,cell.localeWitnesses,'locale witness array');
    else cell.localeWitnesses.forEach((value,index)=>witness(value,`${path}.localeWitnesses[${index}]`));
   }
   const add=(suffix,observed,expected,compare,reason)=>channels.push({path:`${path}${suffix}`,observed,expected,compare,reason});
   const raw=cell.rawText,numeric=typeof raw==='string'&&!/^\d{4}-\d{2}-\d{2}(?:T|$)/u.test(raw)&&/\p{N}/u.test(raw)&&!/[A-Za-z]/u.test(raw);
   if(Object.hasOwn(cell,'calendar'))add('.calendar',cell.calendar,'gregory',value=>value==='gregory','supplied occurrence calendar must be the reviewed Gregorian calendar');
   if(numeric&&record(cell.localeWitness)){
    const w=cell.localeWitness;let locale,resolved;
    try{locale=new Intl.Locale(w.locale);if(locale.region)resolved=new Intl.DateTimeFormat(locale.toString(),{calendar:'gregory',numberingSystem:w.numberingSystem,timeZone:'UTC',year:'numeric',month:'2-digit',day:'2-digit'}).resolvedOptions();}catch{}
    add('.localeWitness.locale',w.locale,'region-qualified BCP47 locale',value=>typeof value==='string'&&!!locale?.region,'numeric occurrence order needs an independently resolved regional locale');
    add('.localeWitness.occurrenceId',w.occurrenceId,cell.nodeId,value=>typeof value==='string'&&value===cell.nodeId,'locale witness must belong to this occurrence node');
    add('.localeWitness.source',w.source,['own-lang','nearest-lang','data-locale','date-source'],value=>['own-lang','nearest-lang','data-locale','date-source'].includes(value),'locale source must use the reviewed occurrence-bound channel');
    add('.localeWitness.calendar',w.calendar,'gregory',value=>value==='gregory','occurrence locale witness must declare Gregorian calendar');
    if(resolved)add('.localeWitness.numberingSystem',w.numberingSystem,resolved.numberingSystem,value=>typeof value==='string'&&value===resolved.numberingSystem,'locale numbering witness must equal the resolved numbering system');
    add('.numberingSystem',cell.numberingSystem,resolved?.numberingSystem??w.numberingSystem,value=>typeof value==='string'&&value.length>0&&value===w.numberingSystem&&(!resolved||value===resolved.numberingSystem),'declared occurrence numbering system must corroborate the independently resolved witness');
    if(!Object.hasOwn(cell,'calendar')&&cell.datetime==null)add('.calendar',cell.calendar,'gregory',value=>value==='gregory','numeric occurrence needs its Gregorian calendar or a valid datetime witness');
    // The witness tuple is an independent source, so a bad declared alias must
    // not prevent validation of otherwise agreeing displayed/date operands.
    const visible=strictDate(dateInput(cell,{calendar:w.calendar,numberingSystem:w.numberingSystem,datetime:undefined}),anchor);
    if(visible)add('.rawText',raw,'whole occurrence date in its witnessed locale',()=>true,'displayed numeric date must parse under its independent occurrence witness');
    if(cell.datetime!==undefined){
     const attr=strictDate({role:cell.role,rawText:cell.datetime,datetime:cell.datetime},anchor);
     add('.datetime',cell.datetime,visible?.date??'valid ISO datetime',()=>!!attr&&(!visible||attr.day===visible.day&&(attr.instantMs==null||visible.instantMs==null||attr.instantMs===visible.instantMs)),'datetime must independently parse and agree with the witnessed visible occurrence date');
    }
   }
   return factScope(P,'guard:CLOSED',()=>{
    const encoding=qualifiedSourceEncoding(P,cell,['dateReadings']),shape=corroborateProjection(P,[],channels);
    return {proven:encoding.proven&&shape.proven,failures:[...encoding.failures,...shape.failures]};
   });
  });
 failures.push(...checks.flatMap(check=>check.failures));
 return checks.every(check=>check.proven);
}

function predicateAliases(predicate){
 if(!predicate||typeof predicate!=='object'||Array.isArray(predicate))return null;
 const result={...predicate};
 for(const [source,target] of [['lower','min'],['upper','max'],['includeLower','includeMin'],['includeUpper','includeMax']]){
  if(!Object.hasOwn(result,source))continue;
  if(Object.hasOwn(result,target)&&!equal(result[source],result[target]))return null;
  result[target]=result[source];delete result[source];
 }
 return result;
}
/** Complete typed predicate equality, including multiset multiplicity and every supplied dimension. */
export function exactPredicate(want,actual) {
 want=predicateAliases(want);actual=predicateAliases(actual);
 if (!want || !actual || typeof want!=='object' || typeof actual!=='object') return false;
 const kind=want.kind; if(!['boolean','scalar','set','range','date_range'].includes(kind)||actual.kind!==kind||!present(want.operator)||!present(actual.operator))return false;
 const keys=kind==='boolean'||kind==='scalar'?['kind','operator','value']:kind==='set'?['kind','operator','values']:['kind','operator','min','max','includeMin','includeMax','unit'];
 if(!keys.every(k=>present(want[k])&&present(actual[k])))return false;
 const typed=p=>{if(kind==='boolean')return typeof p.value==='boolean';if(kind==='scalar')return typeof p.value==='string'||finite(p.value);if(kind==='set')return Array.isArray(p.values)&&p.values.length>0&&p.values.every(v=>typeof v==='string'||finite(v));return (kind==='date_range'?dayOf(p.min)!==null&&dayOf(p.max)!==null:finite(p.min)&&finite(p.max))&&typeof p.includeMin==='boolean'&&typeof p.includeMax==='boolean'&&typeof p.unit==='string'&&!!p.unit;};
 if(!typed(want)||!typed(actual))return false;
 const normalize=p=>{const out={};for(const k of Object.keys(p).sort())out[k]=k==='values'?arr(p[k]).map(v=>typeof v==='string'?normWhole(v):v).sort((a,b)=>canon(a).localeCompare(canon(b))):typeof p[k]==='string'&&!['unit','currency','basis'].includes(k)?normWhole(p[k]):p[k];return out;};
 return equal(normalize(want),normalize(actual));
}
function wantPredicate(O){if(O.kind==='RANGE'&&O.want&&typeof O.want==='object')return {kind:'range',operator:'between',...O.want};if(O.want&&typeof O.want==='object')return O.want;if(O.predicate)return O.predicate;if(typeof O.want==='boolean')return {kind:'boolean',operator:'equals',value:O.want};if(Array.isArray(O.want))return {kind:'set',operator:'in',values:O.want};return {kind:'scalar',operator:'equals',value:O.want};}

/** Single producer of explicit role and positive cell ownership; semantic markup corroborates visible cells. */
export function structuralCellFailures(cell,member,{role=cell?.role,path=factPath(cell)??'P.cells',requireOwnerId=false,compareMember=true}={}){
 if(!cell||typeof cell!=='object'||Array.isArray(cell))return [failure(path,cell,'cell source object','an inventory element must be an observed cell object')];
 const failures=[],nonempty=value=>typeof value==='string'&&value.trim().length>0;
 const demand=(valid,key,observed,expected,reason)=>{if(!valid)failures.push(failure(`${path}.${key}`,observed,expected,reason));};
 demand(cell?.ownedByMember===true,'ownedByMember',cell?.ownedByMember,true,'a structural cell requires positive member ownership');
 const owners=[member?.rootNodeId,member?.id,member?.key,member?.sectionId].filter(nonempty),ownerKey=requireOwnerId||cell?.ownerId!==undefined?'ownerId':'entitySectionId';
 const owns=nonempty(cell?.[ownerKey])&&owners.includes(cell[ownerKey]);
 if(compareMember)demand(owns,ownerKey,cell?.[ownerKey],owners,'cell ownership must bind its independently identified member');
 const memberPath=factPath(member);
 if(compareMember&&!owns&&memberPath){
  const keys=['rootNodeId','id','key','sectionId'].filter(key=>member?.[key]!==undefined||key==='rootNodeId');
  for(const key of keys)failures.push(summarySourceFailure(`${memberPath}.${key}`,member?.[key],cell?.[ownerKey],'the observed member custody candidate does not match its independently identified cell owner; no failed alternative establishes ownership'));
 }
 // A supplied tuple is a semantic claim even when normalization fails.
 // Validate the existing normalizedIdentity operands before attempting a
 // member comparison; successful normalization cannot be its own prerequisite.
 if(Object.hasOwn(cell,'memberIdentityTuple')){
  const tuple=cell.memberIdentityTuple,tp='memberIdentityTuple';
  if(!record(tuple))demand(false,tp,tuple,'normalized member identity tuple object','supplied cell identity must have the reviewed tuple encoding');
  else {
   demand(['identifier','place'].includes(tuple.kind),`${tp}.kind`,tuple.kind,['identifier','place'],'supplied cell identity kind must have a reviewed normalization');
   demand(!!normWhole(tuple.title),`${tp}.title`,tuple.title,'nonempty whole identity title','supplied cell identity requires its complete normalized title');
   if(tuple.truncated)demand(false,`${tp}.truncated`,tuple.truncated,false,'supplied cell identity cannot be truncated');
   if(tuple.kind==='identifier')demand(!!normWhole(tuple.identifier,{caseSensitive:true}),`${tp}.identifier`,tuple.identifier,'nonempty whole identifier','supplied cell identifier must be available before identity comparison');
   if(tuple.kind==='place'){
    if(!Array.isArray(tuple.hrefs)||!tuple.hrefs.length)demand(false,`${tp}.hrefs`,tuple.hrefs,'nonempty complete href tuple','supplied place identity requires its observed href inventory');
    else for(const [index,href] of tuple.hrefs.entries()){
     let valid=false;try{const url=new URL(href);valid=typeof href==='string'&&href.length>0&&['http:','https:'].includes(url.protocol)&&!url.username&&!url.password;}catch{}
     demand(valid,`${tp}.hrefs[${index}]`,href,'whole safe HTTP(S) URL','every supplied place identity href must have a valid normalization');
    }
   }
  }
 }
 if(compareMember&&memberPath&&Object.hasOwn(cell,'memberIdentityTuple')){
  const actual=normalizedIdentity({identityTuple:member?.identityTuple,identityComplete:true,truncated:false}),expected=tupleOfRow(cell);
  if(member?.keyKind!==undefined&&member.keyKind!==member?.identityTuple?.kind)failures.push(summarySourceFailure(`${memberPath}.keyKind`,member.keyKind,member?.identityTuple?.kind,'member key classification must agree with its independently supplied identity tuple'));
  if(actual&&expected&&!equal(actual,expected)){
   const differences=exactOperandDifferences(`${memberPath}.identityTuple`,actual,expected,'member identity operand differs from its independently retained cell identity');
   const read=(value,suffix)=>[...suffix.matchAll(/\.([^.[\]]+)|\[(\d+)\]/gu)].reduce((current,match)=>current?.[match[1]??Number(match[2])],value);
   for(const difference of differences){
    const suffix=difference.path.slice(`${memberPath}.identityTuple`.length);
    failures.push(summarySourceFailure(difference.path,read(member.identityTuple,suffix),difference.expected,difference.reason));
    failures.push(summarySourceFailure(`${path}.memberIdentityTuple${suffix}`,read(cell.memberIdentityTuple,suffix),difference.observed,'cell identity operand differs from its independently retained enclosing member identity'));
   }
  }
 }
 demand(nonempty(cell?.rawText),'rawText',cell?.rawText,'nonempty whole displayed text','structural cell text must be available independently of its markup');
 demand(nonempty(cell?.nodeId),'nodeId',cell?.nodeId,'nonempty source node','structural cell identity must be available');
 demand(nonempty(cell?.role)&&(!nonempty(role)||cell.role===role),'role',cell?.role,nonempty(role)?role:'nonempty structural role','cell role must identify its requested semantic source');
 if(cell?.truncated===true)demand(false,'truncated',cell.truncated,false,'structural cell cannot be truncated');
 if(cell?.complete===false)demand(false,'complete',cell.complete,true,'structural cell cannot be incomplete');
 // Preserve the actual failed operand of the existing labelled-role rule.
 // This reports a supplied label mismatch without changing source admission
 // or treating the otherwise valid structuralSource tag as the contradiction.
 const source=typeof cell.structuralSource==='object'?cell.structuralSource?.kind:cell.structuralSource;
 const labels=typeof role==='string'?roleLabels[role]:undefined;
 if(['labelled_pair','exact_label'].includes(source)&&Array.isArray(labels)&&record(cell.roleEvidence)&&
  Object.hasOwn(cell.roleEvidence,'label')&&cell.roleEvidence.label!==null&&cell.roleEvidence.label!==undefined){
  const observed=cell.roleEvidence.label;
  demand(labels.includes(label(observed)),'roleEvidence.label',observed,labels,'supplied structural label must identify its independently requested or observed cell role');
 }
 return failures;
}
export function structuralRole(cell,requestedRole,member,P) {
 P=factView(P);
 const role=requestedRole!==null&&typeof requestedRole==='object'?requestedRole.role:requestedRole;
 if(!cell||!role||!ownsCell(cell,member)||typeof cell.rawText!=='string'||!cell.rawText.trim()||!cell.nodeId||cell.truncated===true||cell.complete===false)return false;
 if(cell.role!==role)return false;
 const source=typeof cell.structuralSource==='object'?cell.structuralSource?.kind:cell.structuralSource;
 const evidence=cell.roleEvidence??{};
 if(source==='literal_displayed')return ['title','name','displayed_date'].includes(role);
 if(source==='semantic_itemprop')return arr(itemprops[role]).includes(evidence.itemprop??cell.itemprop)&&cell.visible!==false;
 if(source==='list_event_label'){
  const containing=P?arr(P.lists).filter(list=>arr(list?.members).includes(member)):[];
  const listId=P?(containing.length===1?containing[0].id:undefined):member.listId;
  // Canonical containment classifies the cell independently. The supplied
  // member alias is checked separately, so it cannot invalidate a good label.
  return role==='event'&&evidence.sectionRole==='event'&&typeof listId==='string'&&!!listId&&evidence.listId===listId&&evidence.labelOwnerId===member.ownerId&&!arr(evidence.contradictions).length;
 }
 if(!['labelled_pair','exact_label'].includes(source))return false;
 if(role==='exact_label')return label(evidence.label??cell.label)==='taxes and fees'&&cell.basis==='total';
 if(role.startsWith('exact_label:')){const [,name,basis]=role.split(':');return label(evidence.label??cell.label)===label(name)&&cell.basis===basis;}
 return arr(roleLabels[role]).includes(label(evidence.label??cell.label));
}
// CERT9 lane d (latency): a member's logical cells, once per (member, scope stack). Every effect of cellsOfNow is a
// read or an idempotent corroboration (an identical channel is never added twice), so a repeat under the same stack
// changes no ledger entry; each caller receives its own array.
function cellsOf(P,member){return factPath(P)!=='P'||factPath(member)===null?cellsOfNow(P,member):[...factMemo(member,'cellsOf',()=>cellsOfNow(P,member))];}
function cellsOfNow(P,member){
 // A nested cell explicitly belongs to this source member. Check its owner
 // before filtering so a contradictory owner cannot erase its own exact need.
 const owners=[member.rootNodeId,member.id,member.key,member.sectionId].filter(Boolean);
 const nestedIds=arr(member.cells).map(cell=>cell?.nodeId),nestedNodes=nestedIds.filter(value=>typeof value==='string'&&value.length);
 const sourceCandidates=[...arr(member.cells).map((source,index)=>({source,path:`${factPath(member)}.cells[${index}]`})),
  ...arr(P.cells).map((source,index)=>({source,path:`P.cells[${index}]`})).filter(({source})=>!source||typeof source!=='object'||Array.isArray(source)||source.memberIdentityTuple&&sameTuple(source,member)||nestedNodes.includes(source.nodeId))];
 for(const {source,path} of sourceCandidates){const failed=structuralCellFailures(source,member,{path,requireOwnerId:member!==P.entity});if(failed.length)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],failed.map(fact=>({...fact,compare:()=>false}))));}
 for(const cell of arr(member.cells))if(cell?.ownedByMember===true){
  const sourcePath=factPath(cell),key=cell.ownerId==null?'entitySectionId':'ownerId';
  if(sourcePath)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[{path:`${sourcePath}.${key}`,observed:cell[key],expected:owners,compare:value=>owners.includes(value),reason:'nested owned cell must remain bound to its enclosing source member'}]));
 }
 const diagnose=(left,right)=>{
  if(factSourceEqual(left,right))return;
  const channels=[],read=(source,parts)=>parts.reduce((value,key)=>value?.[key],source);
  for(const parts of factSourceMismatchPaths(left,right)){
   const suffix=parts.map(key=>typeof key==='number'?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`).join('');
   for(const [source,peer] of [[left,right],[right,left]])channels.push({
    path:`${factPath(source)}${suffix}`,observed:read(source,parts),expected:read(peer,parts),compare:()=>false,
    reason:'flat and member-owned source inventories must agree on every supplied or absent cell operand',
   });
  }
  factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],channels));
 };
 if(Array.isArray(P.cells)&&Array.isArray(member.cells)){
  // Broader pairing is diagnostic only. A surviving node or role may identify
  // the damaged mirror, but cannot relax the strict certification gates below.
  const nestedSources=arr(member.cells),flatSources=P.cells.filter(cell=>ownsCell(cell,member)
   ||cell?.memberIdentityTuple&&sameTuple(cell,member)
   // CERT9 lane d (latency): nestedSources.some(other=>typeof cell?.nodeId==='string'&&cell.nodeId===other?.nodeId) by
   // the nested node ids read above in this same scope (the same truth value and the same reads, repeated ones aside).
   ||nestedSources.length>0&&typeof cell?.nodeId==='string'&&nestedIds.includes(cell.nodeId));
  const missingMirror=flatSources.length===1&&nestedSources.length===0?{path:`${factPath(member)}.cells[0]`,peer:flatSources[0]}:
   flatSources.length===0&&nestedSources.length===1&&P.cells.length===0?{path:'P.cells[0]',peer:nestedSources[0]}:null;
  if(missingMirror)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[{path:missingMirror.path,expected:{nodeId:missingMirror.peer.nodeId,role:missingMirror.peer.role},compare:()=>false,reason:'the supplied mirrored inventory is missing its sole independently observed cell'}]));
  const left=new Set(flatSources),right=new Set(nestedSources),nonempty=value=>typeof value==='string'&&value.length>0;
  for(const match of [
   (a,b)=>nonempty(a?.nodeId)&&a.nodeId===b?.nodeId&&nonempty(a.role)&&a.role===b?.role,
   (a,b)=>nonempty(a?.nodeId)&&a.nodeId===b?.nodeId,
   (a,b)=>nonempty(a?.role)&&a.role===b?.role,
  ])for(const source of [...left]){
   const peers=[...right].filter(peer=>match(source,peer));
   if(peers.length!==1||[...left].filter(other=>match(other,peers[0])).length!==1)continue;
   diagnose(source,peers[0]);left.delete(source);right.delete(peers[0]);
  }
  if(left.size&&right.size===0)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[{
   path:`${factPath(member)}.cells[${nestedSources.length}]`,observed:undefined,
   expected:[...left].map(source=>({nodeId:source.nodeId,role:source.role})),compare:()=>false,
   reason:'the supplied nested inventory is missing independently observed flat sources at its absent boundary',
  }]));
  const flat=P.cells.filter(c=>ownsCell(c,member)).map(c=>`${c.nodeId}|${c.role}`).sort();
  const nested=member.cells.filter(c=>ownsCell(c,member)).map(c=>`${c.nodeId}|${c.role}`).sort();
  if(!equal(flat,nested))return [];
 }
 const cells=[...arr(P.cells),...arr(member.cells)],bySource=new Map();
 for(const cell of cells){
  if(!ownsCell(cell,member))continue;
  const key=`${cell.nodeId}|${cell.role}`,previous=bySource.get(key);
  if(previous&&!factSourceEqual(previous,cell)){diagnose(previous,cell);return [];}
  bySource.set(key,cell);
 }
 return [...bySource.values()];
}
function oneCellNow(P,member,role){const cells=cellsOf(P,member).filter(c=>structuralRole(c,role,member,P));return cells.length===1?cells[0]:null;}
function oneCell(P,member,role){return typeof role!=='string'||factPath(P)!=='P'||factPath(member)===null?oneCellNow(P,member,role):factMemo(member,`oneCell ${role}`,()=>oneCellNow(P,member,role));}
// The inventory gate above establishes one logical cell. Each retained source
// copy still has to run through the actual semantic consumer independently.
function cellSourceMirrors(P,member,cell){
 return [...arr(P.cells),...arr(member?.cells)].filter(source=>source?.nodeId===cell?.nodeId&&source?.role===cell?.role&&ownsCell(source,member));
}
function cellDiagnosticPaths(P,cell){
 const paths=[factPath(cell)].filter(Boolean);
 for(const [index,source] of arr(P.cells).entries())if(source?.nodeId===cell?.nodeId&&source?.role===cell?.role)paths.push(`P.cells[${index}]`);
 return [...new Set(paths.length?paths:['P.cells'])];
}

function sectionFacts(P,want){
 const witnesses=[],channels=[];
 const add=(kind,nodeId,value,path)=>{
  if(nodeId)channels.push({path,observed:value,expected:want,compare:whole,reason:'independent section channels disagree'});
  if(nodeId&&whole(value,want)&&!witnesses.some(w=>w.kind===kind||w.nodeId===nodeId))witnesses.push({kind,nodeId});
 };
 for(const [i,h] of arr(P.heading?.h1).entries())add('h1',h.nodeId,h.text,`P.heading.h1[${i}].text`);
 for(const [i,nav] of arr(P.currentNav).entries()){
  const path=`P.currentNav[${i}]`;
  // Read every state channel before selecting a witness. An inactive alias
  // cannot filter out a contradictory active native/ARIA observation.
  const states=[['selected',nav.selected],['current',nav.current],['ariaSelected',nav.ariaSelected],['nativeSelected',nav.nativeSelected],
   ['native.selected',nav.native?.selected],['aria.selected',nav.aria?.selected],
   ['ariaCurrent',nav.ariaCurrent],['nativeCurrent',nav.nativeCurrent],
   ['native.current',nav.native?.current],['aria.current',nav.aria?.current]];
  const supplied=states.filter(([,value])=>value!==undefined);
  const active=supplied.some(([key,value])=>value===true||(/current$/iu.test(key)&&value==='page'));
  for(const [key,value] of supplied){
   const current=/current$/iu.test(key);
   channels.push({path:`${path}.${key}`,observed:value,expected:current?(active?['page',true]:[false,'false']):active,
    compare:v=>current?(active?(v==='page'||v===true):(v===false||v==='false')):v===active,
    reason:'all supplied native and ARIA navigation states must agree before choosing a SECTION witness'});
  }
  if(active)add('nav',nav.nodeId,nav.label,`${path}.label`);
 }
 for(const [i,segment] of arr(P.title?.segments).entries())add('title',segment.nodeId,segment.text,`P.title.segments[${i}].text`);
 // TDW2 r2 (lane C). The path witness is the same relation as before: a segment whole-equal to the
 // section name with its spaces as hyphens. Its channel now states that relation over the address that
 // was read; it used to compare the requested name with itself, which the terminal ledger re-evaluated
 // as the whole address against the name and so refused every page whose path names its section.
 const href=P.location?.href??P.address?.href??'',slug=normWhole(want)?.replaceAll(' ','-');
 const pathNames=(address,wanted)=>{const parsed=addressLeaves(address);return parsed.complete&&parsed.pathSegments.some(segment=>whole(segment?.value??segment,wanted));};
 const a=addressLeaves(href);if(a.complete)for(let i=0;i<a.pathSegments.length;i++){const raw=a.pathSegments[i]?.value??a.pathSegments[i];if(whole(raw,slug)){
  channels.push({path:'P.address.href',observed:href,expected:slug,compare:pathNames,reason:'independent section channels disagree'});
  if(!witnesses.some(w=>w.kind==='path'||w.nodeId===`path:${i}`))witnesses.push({kind:'path',nodeId:`path:${i}`});
 }}
 const corroboration=corroborateProjection(P,[],channels);
 const failures=[...corroboration.failures];
 if(witnesses.length<2)for(const [path,observed] of [['P.heading.h1',P.heading?.h1],['P.currentNav',P.currentNav],['P.title.segments',P.title?.segments],['P.address.href',P.address?.href??P.location?.href]])failures.push(failure(path,observed,{section:want,independentWitnesses:2},'SECTION needs two independent whole section witnesses'));
 return {proven:witnesses.length>=2&&corroboration.proven,witnesses,failures};
}
// CORE-4 (the director's ruling B, 10 Oct 2026): QUERY observed by the engine. The current document's address
// carries the task's query as ONE exact query-string leaf: exactly one leaf of the parsed address whose value is
// whole-equal to the requested query (normalized as every whole comparison here), seen once, and no other leaf
// carrying it. The loaded address is the request that produced this document, so the leaf is the query this
// document answers. Facts only; QUERY and L1 decide what else they need beside it.
export function queryAddressRoute(P,O){
 P=factView(P);
 const href=P?.location?.href??P?.address?.href;
 if(!O||typeof O.want!=='string'||!O.want.trim()||typeof href!=='string')return {proven:false,path:null,href};
 const parsed=addressLeaves(href);
 if(!parsed.complete||P?.address?.complete!==true)return {proven:false,path:null,href};
 const carrying=parsed.leaves.filter(leaf=>whole(leaf?.value,O.want));
 const one=carrying.length===1&&(carrying[0].multiplicity??1)===1&&Array.isArray(carrying[0].path)&&carrying[0].path.length>0;
 // The page's own search controls must not contradict the leaf (D-414): a text or search control holding the query
 // whose form posts, or submits to another address than this one, or two such controls in one form, mean this address
 // is not that form's request.
 const forms=P?.searchForms;
 // Each entry in the reviewed encoding: CERT9 lane e (CERT9-e-1) adds the optional sameOrigin (the form's action is
 // on this document's origin, any path), stated by the adapter beside here. Since the echo route's drop (DR-161/DR-162)
 // no rule reads it; it stays an accepted, inert fact of the encoding. CERT9-e-2 adds the optional name.
 const encoded=Array.isArray(forms)&&forms.every(f=>record(f)&&typeof f.nodeId==='string'&&!!f.nodeId&&typeof f.value==='string'&&typeof f.method==='string'
  &&typeof f.here==='boolean'&&typeof f.form==='string'&&!!f.form&&Object.keys(f).every(key=>['nodeId','value','method','here','form','sameOrigin','name'].includes(key))
  &&(!Object.hasOwn(f,'sameOrigin')||typeof f.sameOrigin==='boolean')&&(!Object.hasOwn(f,'name')||typeof f.name==='string'&&!!f.name));
 const holding=encoded?forms.filter(f=>whole(f.value,O.want)):[];
 // CERT9 lane e, round-2 review fix (CERT9-e-2): the control's NAME binds it to the leaf. A form control submits its
 // value under its own name, so a control corroborates the address's query leaf only when its name's parameter path
 // (by the core's own parser) is that leaf's path. The address-leaf join claims the one leaf whose VALUE is the query,
 // whatever its name; without this a box named q holding "widgets" (the site refilled it with the agent's earlier
 // search, or the agent typed it) "corroborates" a tag leaf of a browse page (/browse?tag=widgets), whose list is not
 // the search's population. A control whose name is not stated binds nothing (unobservable: refused).
 const leafPath=one?carrying[0].path:null;
 const named=f=>typeof f.name==='string'&&!!f.name&&!!leafPath&&equal(formLeafParameterPath(f.name),leafPath);
 const formsAgree=encoded&&holding.every(f=>f.method==='get'&&f.here===true&&named(f))
  // Two controls of one form holding the query would submit it twice: the one-leaf address is not that form's request.
  &&new Set(holding.map(f=>f.form)).size===holding.length
  // CERT9-e-2: the leaf is a search form's own parameter of this address. Some text or search control of a GET form to
  // this very address is named for the leaf (a control holding the query, or the page's own box holding another value
  // or none). A page with no such control states nothing that makes the leaf a query rather than a tag, a category or
  // an owner of the same value: no search form at all, or only a header form to another path, refuse.
  &&forms.some(f=>f.method==='get'&&f.here===true&&named(f));
 // DR-161/DR-162 drop (CERT9 integration): CERT9-e-1's echo route (DR-155, DR-155a) is reverted; QUERY's address
 // route is main's D-414 form route, with CERT9-e-2's name binding above (a tightening, kept).
  return {proven:one&&formsAgree&&exactTypedAddress(href,[{path:carrying[0].path,value:O.want,type:'string'}]),path:one?carrying[0].path:null,href};
}
// The parameter path a form control's name submits under, by the core's own parser.
export function formLeafParameterPath(name){
 if(typeof name!=='string'||!name)return null;
 const parsed=addressLeaves(`https://form-leaves.invalid/?${encodeURIComponent(name)}=x`);
 return parsed.complete&&parsed.leaves.length===1?parsed.leaves[0].path:null;
}
// CERT8 lane C (DR-122, C1): the search form's own leaves. The submitting form is the one whose text value is the
// query (P.searchForms): exactly one control holds the query and its form submits by GET to this document's own
// address (the facts the observed QUERY route already corroborates). That form's leaves (P.formLeaves: the reader's
// statement, per form that holds a text or search input, of its hidden inputs and its non-text controls' current
// values) are the form's own: an address leaf whose name and value equal one of them does not count as "another
// leaf". No form holding the query, or two (the address does not name its producer): leaves stay what they are today.
export function searchFormLeaves(P,contract){
 P=factView(P);
 const query=arr(contract?.obligations).find(o=>o?.kind==='QUERY');
 if(!query||typeof query.want!=='string'||!query.want.trim())return null;
 const forms=arr(P?.searchForms);
 if(!forms.length)return null;
 const holding=forms.filter(f=>record(f)&&typeof f.value==='string'&&whole(f.value,query.want)&&f.method==='get'&&f.here===true&&typeof f.form==='string'&&!!f.form);
 if(holding.length!==1)return null;
 const leaves=arr(P?.formLeaves).filter(leaf=>record(leaf)&&leaf.form===holding[0].form);
 return {form:holding[0].form,leaves,query};
}
function matchingList(contract,P,context){
 // CORE-4: where the lists state rule R's facts, the answer's list must be the population R selects.
 const population=populationWitness(P);
 if(population.stated){const rows=arr(context.rows),list=population.list;
  return list&&rows.every(row=>{const t=tupleOfRow(row);return !!t&&arr(list.members).some(m=>matchesTuple(m,t));})?list:null;}
 const lists=arr(P.lists);const rows=arr(context.rows);let candidates=lists.filter(l=>record(l)&&Array.isArray(l.members)&&l.members.length>0&&l.members.every(record));
 if(rows.length)candidates=candidates.filter(l=>rows.every(row=>{const t=tupleOfRow(row);return !!t&&l.members.some(m=>matchesTuple(m,t));}));
 if(candidates.length!==1)return null;
 return candidates[0];
}
// CERT9 lane b (DR-157): the reader's summary parse, in the reader's own words (src/pure/task-summary-count.mjs op
// readStatement; the reader states the same count and quoted query). The core reads each text field the same way, so a
// projection whose parsed fields are absent (an older reader) is held to what its text states all the same.
const summaryReads=s=>['text','rawText'].filter(key=>typeof s?.[key]==='string').map(key=>({key,...summaryCount({op:'readStatement',text:s[key]})}));
// DR-161/DR-162 drop (CERT9 integration): lane b's summary display exemption (summaryReadWholeByAddressRoute) is
// removed; under the address route a bound summary is demanded on screen as on main. The parse feeds only the refusal
// channels below.
function summaryFor(P,list){const candidates=arr(P.summary).filter(s=>list?s.listId===list.id&&(!list.summaryId||s.id===list.summaryId):!!P.entity?.sectionId&&s.entitySectionId===P.entity.sectionId);return candidates.length===1?candidates[0]:null;}
// DR-164 (CERT9 final review): a range of positions the list's bound summary states ("4–6 of 6 articles", "Results 4
// to 6 of 6,000") names where the list starts; the reader states that start (rangeStart, src/pure/task-summary-count.mjs
// op rangeStart in the reader's own words) and the adapter passes it on. It must be the first position: any other start
// refuses L2 and FIRST, whatever route observed the start (an address with no paging leaf cannot outweigh the page's
// own statement that it shows member 4 onwards). Refusal only: a summary stating no range (a single "N of M" states
// none) adds nothing. A summary bound from the enclosing region is read too (it can only refuse here), and so is a
// summary bound to no list that states a later start (a page-two statement beside the page's count summary leaves both
// unbound); one bound to another list speaks for that list. Where no summary states a range, nothing is read
// (factStatesKey reads no fact).
function summaryRangeStartFailures(P,list,reason){
 if(!factStatesKey(P,'summary','rangeStart'))return [];
 const bound=summaryFor(P,list);
 return arr(P.summary).filter(s=>record(s)&&s.rangeStart!==undefined&&s.rangeStart!==1&&(s===bound||s.listId===undefined))
  .map(s=>failure(`${factPath(s)??`P.summary[${arr(P.summary).indexOf(s)}]`}.rangeStart`,s.rangeStart,1,reason));
}
// DR-166 (item small 2): a single "Showing N of M" names how many results the page shows; the reader states that N
// (shownCount, src/pure/task-summary-count.mjs op shownCount in the reader's own words) and the adapter passes it on.
// Where the list's bound summary states it, stands ON SCREEN (a display receipt of its node in view) and N is below the
// number of answers given, the page says it shows fewer results than were answered: L5 (the complete required extent)
// refuses. Refusal only. Every other single "N of M" adds nothing: N at least the answers given, a summary with no
// receipt in view (one that must be shown is refused off screen by PRESENTATION already), a summary of no list or of
// another list, an "N of M" without "showing". Where no summary states a shown count, nothing is read (factStatesKey
// reads no fact).
function summaryShownFailures(P,list,answers){
 if(!factStatesKey(P,'summary','shownCount'))return [];
 const bound=summaryFor(P,list);
 if(!record(bound)||bound.shownCount===undefined||!Number.isSafeInteger(answers)||!(Number.isSafeInteger(bound.shownCount)&&bound.shownCount<answers))return [];
 if(typeof bound.nodeId!=='string'||!bound.nodeId||!arr(P.presentation?.receipts).some(r=>record(r)&&r.nodeId===bound.nodeId&&r.inView===true))return [];
 return [failure(`${factPath(bound)??`P.summary[${arr(P.summary).indexOf(bound)}]`}.shownCount`,bound.shownCount,{atLeast:answers},'the bound summary on screen says the page shows fewer results than were answered')];
}
// CERT9-a-4 (review of DR-146 read 1): a summary bound to a list from the region ENCLOSING the list's owner may be
// stale or broader than the list, so it is read only where it can refuse (ownership, the address route's channels,
// a field echo's ownership channel, the mandatory records, a noun that contradicts TYPE). A route that PROVES a
// clause from a summary's own statement (TYPE by its noun, the search route by its count and echoes) reads only a
// summary of the list's own owner region, as before the binding existed (when an enclosing summary always refused
// in ownership()).
function ownSummaryFor(P,list){const summary=summaryFor(P,list);return summary&&(!list||summary.ownerId===list.ownerId)?summary:null;}
const summarySourceFailure=(path,observed,expected,reason)=>({path,...(observed===undefined?{absent:true}:{observed}),expected,reason});
// A failed lookup may still have one independently identifiable source. This
// pairing supplies diagnostics only: summaryFor remains the acceptance gate,
// and callers use these facts only after their alternative routes also fail.
function summaryLookupFailures(P,list){
 const sources=arr(P.summary).filter(record),section=P.entity?.sectionId;
 const peers=sources.filter(source=>list?
  !!list.summaryId&&(source.id===list.summaryId||source.nodeId===list.summaryId)||
   !!list.id&&source.listId===list.id||sources.length===1&&!!list.ownerId&&source.ownerId===list.ownerId:
  !!section&&(source.entitySectionId===section||source.ownerId===section));
 if(peers.length!==1)return [];
 const source=peers[0],path=factPath(source)??`P.summary[${arr(P.summary).indexOf(source)}]`;
 const operands=list?[['listId',list.id],...(list.summaryId?[['id',list.summaryId]]:[])]:[['entitySectionId',section]];
 return operands.filter(([key,expected])=>source[key]!==expected).flatMap(([key,expected])=>[
  summarySourceFailure(`${path}.${key}`,source[key],expected,'this independently identified summary source fails an owning-summary lookup operand; diagnostic pairing does not establish ownership'),
  ...(list?[summarySourceFailure(`${factPath(list)??listPath(P,list)}.${key==='listId'?'id':'summaryId'}`,expected,source[key],'the observed list lookup operand does not match its independently identified owning summary')]:[]),
 ]);
}
function ownership(contract,P,list,failures){
 let valid=true;const path=listPath(P,list),rejectFact=(path,value,want,reason)=>{valid=false;return reject(failures,path,value,want,reason);},fail=(suffix,value,want,reason)=>rejectFact(`${path}${suffix}`,value,want,reason);
 if(!list)return rejectFact(...populationOperand(P),'one list owning every answer member','no unique answer population');
 if(list.inMain!==true)fail('.inMain',list.inMain,true,'list is not positively in the main region');
 if(!list.ownerId)fail('.ownerId',list.ownerId,'nonempty owner id','list ownership is absent');
 if(!Array.isArray(list.interveningBlocks))fail('.interveningBlocks',list.interveningBlocks,[],'intervening blocks have not been read');
 const summary=summaryFor(P,list); const N=minimum(contract);const query=arr(contract.obligations).find(O=>O.kind==='QUERY');
 const section=arr(contract.obligations).find(O=>O.kind==='SECTION');
 const sectionOwns=section&&sectionFacts(P,section.want??section.name).proven&&list.sectionId&&arr(P.heading?.h1).some(h=>h.nodeId===list.sectionId&&h.ownerId===list.ownerId);
 const sequenceRecords=arr(P.records).filter(r=>r.kind==='sequence'&&r.listId===list.id);
 const sequenceChecks=sequenceRecords.map(r=>{
  const tuplePath=`${factPath(r)}.memberIdentityTuples`,expected=list.members.map(identity);
  return factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[{path:factPath(r),value:r,requireComplete:true}],
   [{path:`${factPath(r)}.documentId`,observed:r.documentId,expected:P.documentId},
    {path:`${factPath(r)}.documentGeneration`,observed:r.documentGeneration,expected:P.read?.documentGeneration},
    {path:tuplePath,observed:r.memberIdentityTuples,expected},...exactOperandDifferences(tuplePath,r.memberIdentityTuples,expected)]));
 });
 const receipt=sequenceRecords.length>0&&sequenceChecks.every(check=>check.proven);
 // CORE-4 (ruling B): the population the engine observed. On a document whose address carries the query as one
 // exact leaf (queryAddressRoute), the list rule R selects is the search's population; R's measured soundness (0
 // wrong selections of 63 pages, DR-81) is the witness. Read through the projection so the facts are consumed.
 const witness=populationWitness(P),observedQuery=witness.stated&&query?queryAddressRoute(P,query):{proven:false};
 const populationOwns=witness.stated&&!!witness.list&&witness.list===list&&observedQuery.proven===true;
 if(sequenceChecks.some(check=>!check.proven)){valid=false;failures?.push(...sequenceChecks.flatMap(check=>check.failures));}
 if(!summary&&!sectionOwns&&!receipt&&!populationOwns){
  failures?.push(...summaryLookupFailures(P,list));
  const candidates=arr(P.records).filter(r=>r.listId===list.id||r.kind==='sequence');
  // A sequence can remain independently identifiable after its list lookup
  // fails. Preserve both operands of that failed relation only; these peers
  // never establish ownership or replace the strict sequenceRecords lookup.
  const memberTuples=arr(list.members).map(identity),identityPeers=Array.isArray(list.members)&&memberTuples.length>0?candidates.filter(r=>r.kind==='sequence'&&
   typeof r.listId==='string'&&r.listId.length>0&&r.documentId===P.documentId&&r.documentGeneration===P.read?.documentGeneration&&
   memberTuples.every(Boolean)&&equal(r.memberIdentityTuples,memberTuples)):[];
  if(identityPeers.length===1&&identityPeers[0].listId!==list.id)failures?.push(failure(`${path}.id`,list.id,identityPeers[0].listId,
   'the list identity differs from its independently identified sequence source; diagnostic pairing does not establish ownership'));
  for(const record of candidates)for(const [key,expected] of [['kind','sequence'],['listId',list.id]])if(record[key]!==expected)
   failures?.push(failure(`${factPath(record)}.${key}`,record[key],expected,'no owning summary or section; the supplied alternative sequence record is not bound to this list'));
  if(!candidates.length)failures?.push(failure('P.records',P.records,{kind:'sequence',listId:list.id},'no independent sequence ownership record is available'));
  rejectFact('P.summary',P.summary,{listId:list.id,ownerId:list.ownerId},'no uniquely owning summary, section or sequence record');
 }
 const sp=`P.summary[${arr(P.summary).indexOf(summary)}]`;
 // CERT9 lane a (DR-146 read 1): a summary of the region enclosing the list's owner (DR-141) owns the list when the
 // binding is corroborated: rule R selects this list as the population, the list itself claims this summary, no other
 // list claims it, and the list's owner lies inside the summary's owner region. Such a summary is read for every fact
 // it states (main, notices, count against N, quoted query); its count is never the population's owner here, so the
 // list's ownership still needs another route (the address route, a section or a sequence record).
 const named=value=>typeof value==='string'&&value.length>0;
 const enclosing=!!summary&&witness.stated&&witness.list===list&&named(summary.id)&&list.summaryId===summary.id
  &&named(summary.ownerId)&&named(list.ownerId)&&list.ownerId.startsWith(`${summary.ownerId}/`)
  &&arr(P.lists).filter(l=>record(l)&&l.summaryId===summary.id).length===1;
 if(summary){
  const counts=list.universeComplete===true&&present(list.total)&&present(summary.count)?[{path:`${sp}.count`,observed:summary.count,expected:list.total},{path:`${path}.total`,observed:list.total,expected:summary.count,reason:'stated list total must corroborate the owning summary count'}]:[];
  const corroboration=corroborateProjection(P,[{path:sp,value:summary,requireComplete:true}],counts);
  if(!corroboration.proven){valid=false;failures?.push(...corroboration.failures);}
  if(summary.inMain!==true)rejectFact(`${sp}.inMain`,summary.inMain,true,'summary is outside the main region');
  if(summary.ownerId!==list.ownerId&&!enclosing){rejectFact(`${sp}.ownerId`,summary.ownerId,list.ownerId,'summary owner differs from list owner');fail('.ownerId',list.ownerId,summary.ownerId,'list owner differs from its independently identified owning summary');}
  if(!Array.isArray(summary.notices))rejectFact(`${sp}.notices`,summary.notices,[],'summary notice inventory is unavailable');
  for(const key of ['notices','text','rawText'])if(hasNotice(summary[key]))rejectFact(`${sp}.${key}`,summary[key],'no fallback/substitution notice','summary has fallback/substitution notices');
  if(finite(summary.count)&&summary.count<N)rejectFact(`${sp}.count`,summary.count,{atLeast:N},'owning count is below required cardinality');
 }
 if(!(summary&&!enclosing&&Number.isInteger(summary.count)&&summary.count>=N)&&!sectionOwns&&!receipt&&!populationOwns)rejectFact(summary?`${sp}.count`:'P.summary',summary?summary.count:P.summary,{integerAtLeast:N},'no positive population count or alternative ownership route');
 for(const [index,block] of arr(list.interveningBlocks).entries()){
  const suffix=`.interveningBlocks[${index}]`;
  const rejectEncoding=(suffix,value,expected)=>{
   fail(suffix,value,expected,'intervening ownership evidence must use the reviewed explicit list-block operands');
   if(value&&typeof value==='object')for(const [key,child] of Object.entries(value)){
    const part=Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
    rejectEncoding(`${suffix}${part}`,child,expected);
   }
  };
  if(!record(block)){rejectEncoding(suffix,block,'explicit list-block source object');continue;}
  if(block.kind!=='list'){
   fail(suffix,block,'reviewed list-block classification','an unknown or missing classification cannot prove the absence of intervening competing content');
   rejectEncoding(`${suffix}.kind`,block.kind,'list');
  }
  for(const key of ['link','heading'])if(typeof block[key]!=='boolean')rejectEncoding(`${suffix}.${key}`,block[key],'explicit boolean item-like operand');
  if(!Number.isSafeInteger(block.memberCount)||block.memberCount<0)rejectEncoding(`${suffix}.memberCount`,block.memberCount,'nonnegative safe-integer member count');
  else if(block.memberCount>=N)fail(`${suffix}.memberCount`,block.memberCount,{lessThan:N},'a repeated list at least as large as the requested population breaks ownership');
  if(block.link===true&&block.heading===true)for(const key of ['link','heading'])fail(`${suffix}.${key}`,block[key],{notBothLinkAndHeading:true},'an item-like link and heading block breaks population ownership');
 }
 if(query&&summary)for(const key of ['quotedQuery','highlightedQuery'])if(present(summary[key])&&!whole(summary[key],query.want))rejectFact(`${sp}.${key}`,summary[key],query.want,'summary query differs from requested query');
 return valid;
}
// CORE-4 (the director's ruling on FIRST/ROW, 11 Oct 2026). Where the lists state rule R's facts (the population
// dialect), a member of the witnessed population is excluded from a prefix count ONLY when the page states it not
// organic: a marker on the member, its owner path or (stated by the reader) an element inside it that the page marks
// as an advertisement or sponsorship by structure. An unknown is no reason to skip: a member with no such mark counts
// (with the majority template or, by the ruling's else clause, without it); a unique unclassified badge decides
// nothing. Elsewhere the reviewed rule stands unchanged (majority template and a resolved nonvariant badge).
const populationDialect=P=>!!P&&factStatesKey(P,'lists','population');
function organicInfo(list,member,l1,dialect=false){
 const shapes=arr(list?.members).map(m=>record(m)?m.templateShape:undefined).filter(x=>typeof x==='string'&&x.length);const counts=new Map();for(const shape of shapes)counts.set(shape,(counts.get(shape)??0)+1);
 const majority=[...counts].find(([,n])=>n>arr(list?.members).length/2)?.[0];
 if(dialect){
  // Every member's ownership is read (a member the page marks is still one of the population's members).
  const owned=member.ownerId===list.ownerId,promoted=hasMarker([member.markers,member.ownerPathLabels,member.ownAttributes??[],member.text??'']);
  const organic=!!l1&&Array.isArray(member.markers)&&Array.isArray(member.ownerPathLabels)&&!promoted&&owned;
  return {knownOrganic:organic,knownPromoted:promoted,unknown:!organic&&!promoted,majority};
 }
 const knownSignals=Array.isArray(member.markers)&&Array.isArray(member.ownerPathLabels)&&typeof member.badgeVariance==='boolean';
 const promoted=hasMarker([member.markers,member.ownerPathLabels,member.ownAttributes??[],member.text??'']);
 const organic=l1&&knownSignals&&!promoted&&member.ownerId===list.ownerId&&!!majority&&member.templateShape===majority&&member.badgeVariance===false;
 return {knownOrganic:organic,knownPromoted:promoted,unknown:!organic&&!promoted,majority};
}
function boxOperandFailures(box,path,{heightOnly=false}={}){
 if(!record(box))return [failure(path,box,'complete positive source box','member geometry needs its observed box object')];
 const failures=[];
 for(const [key,alias,positive] of heightOnly?[['h','height',true]]:[['x',null,false],['y',null,false],['w','width',true],['h','height',true]]){
  const actualKey=box[key]==null&&alias&&box[alias]!==undefined?alias:key,value=box[actualKey];
  if(!finite(value)||positive&&value<=0)failures.push(failure(`${path}.${actualKey}`,value,positive?'positive finite dimension':'finite coordinate','every source box operand used in the observed order must be available and valid'));
 }
 return failures;
}
function logicalStart(P,list,l1,failures,startObserved=false){
 const path=listPath(P,list),fail=(suffix,value,want,reason)=>reject(failures,`${path}${suffix}`,value,want,reason);
 if(!l1){
  // Failed ownership cannot erase independently observed logical-start
  // vetoes. This branch remains false; these are additional refusal operands.
  for(const [key,want] of [['complete',true],['metadataUnknown',false],['loadPrevious',false],['loadNewer',false]])if(list?.virtualisation?.[key]!==want)
   fail(`.virtualisation.${key}`,list?.virtualisation?.[key],want,'logical start remains unavailable or vetoed even when population ownership also fails');
  return false;
 }
 if(list.positionFacts?.complete!==true)return fail('.positionFacts.complete',list.positionFacts?.complete,true,'position facts are incomplete');
 for(const key of ['pagers','addressSlice'])if(!Array.isArray(list[key]))return fail(`.${key}`,list[key],[],'position route inventory is unavailable');
 const members=list.members,v=list.virtualisation,first=members[0];
 for(const [key,want] of [['complete',true],['metadataUnknown',false],['loadPrevious',false],['loadNewer',false]])if(v?.[key]!==want)return fail(`.virtualisation.${key}`,v?.[key],want,'virtualisation state is unavailable or vetoed');
 for(const key of ['leadingSpacer','trailingSpacer','translateX','translateY','top'])if(!finite(v[key]))return fail(`.virtualisation.${key}`,v[key],'finite number','virtual position is unavailable');
 const heights=members.map(m=>m.box?.h??m.box?.height),heightFailures=members.flatMap((m,index)=>boxOperandFailures(m.box,`${path}.members[${index}].box`,{heightOnly:true}));if(heightFailures.length){failures?.push(...heightFailures);return false;}
 for(const key of ['leadingSpacer','trailingSpacer'])if(v[key]>=Math.min(...heights))return fail(`.virtualisation.${key}`,v[key],{lessThan:Math.min(...heights)},'spacer hides logical members');
 for(const key of ['translateX','translateY','top'])if(v[key]!==0)return fail(`.virtualisation.${key}`,v[key],0,'virtual offset hides logical start');
 for(const key of ['dataIndex','renderedIndex'])if(present(first?.[key])&&first[key]!==0)return fail(`.members[0].${key}`,first[key],0,'first materialized member has a later index');
 const headers=list.positionFacts.headers??0;
 for(let i=0;i<members.length;i++){
  const m=members[i];
  for(const k of ['renderedIndex','dataIndex'])if(present(m[k])&&(!Number.isInteger(m[k])||m[k]!==i))return fail(`.members[${i}].${k}`,m[k],i,'supplied member indices must agree with the current materialized order');
  for(const k of ['ariaPosinset','ariaRowindex'])if(present(m[k])&&(!Number.isInteger(m[k])||m[k]!==i+1+(k==='ariaRowindex'?headers:0)))return fail(`.members[${i}].${k}`,m[k],i+1+(k==='ariaRowindex'?headers:0),'logical member indices conflict');
  if(present(m.ariaSetsize)&&(!Number.isInteger(m.ariaSetsize)||m.ariaSetsize<members.length||members.some(n=>present(n.ariaSetsize)&&n.ariaSetsize!==m.ariaSetsize)))return fail(`.members[${i}].ariaSetsize`,m.ariaSetsize,{atLeast:members.length,consistent:true},'set sizes are inconsistent');
  if(present(m.ariaRowcount)&&(!Number.isInteger(m.ariaRowcount)||m.ariaRowcount!==members.length+headers))return fail(`.members[${i}].ariaRowcount`,m.ariaRowcount,members.length+headers,'row count conflicts with materialized extent');
 }
 // CORE-4 (the director's L2 ruling): the start the engine observed (see observedStart): the population starts at the
 // search's first result. Stated positions above still refuse when they contradict; a pager that names this list
 // still has to show page one; a pager that does not, refuses only when it states another current page.
 let route=first?.ariaPosinset===1||(first?.ariaRowindex===1&&list.positionFacts.row1Header===false)||startObserved===true;
 const nonempty=value=>typeof value==='string'&&value.trim().length>0;
 const listIdUnique=nonempty(list.id)&&arr(P.lists).every(l=>nonempty(l?.id))&&arr(P.lists).filter(l=>l?.id===list.id).length===1;
 const malformedPagers=list.pagers.flatMap((pager,index)=>record(pager)?[]:[failure(`${path}.pagers[${index}]`,pager,'pager source object','every supplied paging route must have a reviewed source shape')]);
 if(malformedPagers.length){failures?.push(...malformedPagers);return false;}
 let pagerAliasesAgree=true;
 for(let i=0;i<list.pagers.length;i++){
  const p=list.pagers[i],ariaIds=typeof p.ariaControls==='string'?p.ariaControls.trim().split(/\s+/u):arr(p.ariaControls);
  const explicit=listIdUnique&&ariaIds.length===1&&ariaIds[0]===list.id;
  const owner=nonempty(p.ownerId)&&nonempty(list.ownerId)&&p.ownerId===list.ownerId&&p.ownerListCount===1&&arr(P.lists).every(l=>nonempty(l?.ownerId))&&arr(P.lists).filter(l=>l?.ownerId===p.ownerId).length===1;
  const region=nonempty(p.regionId)&&nonempty(list.regionId)&&p.regionId===list.regionId&&list.candidateCountInRegion===1&&p.interveningList===false&&arr(P.lists).every(l=>nonempty(l?.regionId))&&arr(P.lists).filter(l=>l?.regionId===p.regionId).length===1;
  const aliasFailure=(key,observed,expected,reason)=>{pagerAliasesAgree=false;failures?.push(failure(`${path}.pagers[${i}].${key}`,observed,expected,reason));};
  if(startObserved===true&&!explicit&&!owner&&!region){
   const touch=value=>{if(record(value)||Array.isArray(value))for(const key of Object.keys(value))touch(value[key]);};touch(p);
   if(Object.hasOwn(p,'currentPage')&&p.currentPage!==1)return fail(`.pagers[${i}].currentPage`,p.currentPage,1,'a pager on the page states another current page than the first');
   continue;
  }
  // Choosing one positive route cannot erase another supplied target claim.
  if(Object.hasOwn(p,'ariaControls')&&!explicit){
   aliasFailure('ariaControls',p.ariaControls,[list.id],'supplied pager target must name the independently identified unique list');
   if(Array.isArray(p.ariaControls))for(let index=0;index<Math.max(1,p.ariaControls.length);index++)if(index!==0||p.ariaControls[index]!==list.id)aliasFailure(`ariaControls[${index}]`,p.ariaControls[index],index===0?list.id:undefined,'each pager target component must agree with the single controlled list');
  }
  for(const key of ['ownerId','regionId'])if(Object.hasOwn(p,key)&&(!nonempty(p[key])||!nonempty(list[key])||p[key]!==list[key]))aliasFailure(key,p[key],list[key],`supplied pager ${key} must agree with the independently identified list`);
  if(Object.hasOwn(p,'interveningList')&&p.interveningList!==false)aliasFailure('interveningList',p.interveningList,false,'a supplied pager containment claim cannot retain an intervening list behind another target route');
  if(Object.hasOwn(p,'ownerListCount')){
   const owners=arr(P.lists),known=nonempty(list.ownerId)&&owners.every(l=>nonempty(l?.ownerId)),count=owners.filter(l=>l?.ownerId===list.ownerId).length;
   if(!known||p.ownerListCount!==count)aliasFailure('ownerListCount',p.ownerListCount,{exactObservedOwnerCount:known?count:null},'pager owner count must agree with the independently observed list inventory');
  }
  if(!explicit&&!owner&&!region){if(!route){
   for(const key of ['ariaControls','ownerId','regionId'])failures?.push(failure(`${path}.pagers[${i}].${key}`,p[key],{listId:list.id,ownerId:list.ownerId??null,regionId:list.regionId??null},'pager has no positive uniquely contained target list'));
   if(p.ownerId||p.regionId)failures?.push(failure('P.lists',arr(P.lists).map(l=>({id:l?.id,ownerId:l?.ownerId??null,regionId:l?.regionId??null})),{oneMatchingList:true},'pager containment must be independently unique'));
  }continue;}
  if(p.currentPage!==1)return fail(`.pagers[${i}].currentPage`,p.currentPage,1,'bound pager does not show page one');
  const channels=[['nativeSelected',p.nativeSelected,true],['ariaSelected',p.ariaSelected,true],['ariaCurrent',p.ariaCurrent,'page'],['native.selected',p.native?.selected,true],['aria.selected',p.aria?.selected,true],['aria.current',p.aria?.current,'page'],['native.currentPage',p.native?.currentPage,1],['aria.currentPage',p.aria?.currentPage,1]];
  const observed=channels.filter(([,value])=>value!==undefined);
  if(p.native!==undefined&&p.native?.selected===undefined)observed.push(['native.selected',undefined,true]);
  if(p.aria!==undefined&&p.aria?.selected===undefined&&p.aria?.current===undefined)observed.push(['aria.selected',undefined,true]);
  const corroboration=corroborateProjection(P,[{path:`${path}.pagers[${i}]`,value:p}],observed.map(([key,value,want])=>({path:`${path}.pagers[${i}].${key}`,observed:value,expected:want})));
  if(!observed.some(([key])=>!key.endsWith('.currentPage')))return fail(`.pagers[${i}]`,p,'native-selected, aria-selected or aria-current page','page one is not positively selected');
  if(!corroboration.proven){failures?.push(...corroboration.failures);return false;}
  route=true;
 }
 for(let i=0;i<list.addressSlice.length;i++){
  const a=list.addressSlice[i],ap=`${path}.addressSlice[${i}]`;
  const corroboration=corroboratePagingWitness(P,a,ap,exactTypedAddress,addressLeaves);
  if(!corroboration.proven){failures?.push(...corroboration.failures);return false;}
  route=true;
 }
 if(!route){if(list.pagers.length===0)failures?.push(failure(`${path}.pagers`,list.pagers,'an independently bound selected page-one pager or another proven logical-start route','the observed pager inventory supplies no logical-start witness; no former element index is inferred'));for(const key of ['ariaPosinset','ariaRowindex'])failures?.push(failure(`${path}.members[0].${key}`,first?.[key],1,'physical first member does not prove logical start'));return false;}
 return pagerAliasesAgree;
}
function ambiguousListPagerFailures(P){
 const failures=[],nonempty=value=>typeof value==='string'&&value.trim().length>0;
 // The containing list is observable even when no unique answer population
 // can be selected. Diagnose supplied target contradictions without choosing
 // a population or granting a positive pager route.
 for(const [index,list] of arr(P.lists).entries())if(record(list))for(const [pagerIndex,pager] of arr(list.pagers).entries())if(record(pager)){
  for(const key of ['ownerId','regionId'])if(Object.hasOwn(pager,key)&&(!nonempty(pager[key])||!nonempty(list[key])||pager[key]!==list[key]))
   failures.push(failure(`P.lists[${index}].pagers[${pagerIndex}].${key}`,pager[key],list[key],`supplied pager ${key} must agree with its containing list even when the answer population is ambiguous`));
 }
 return failures;
}
function readOrder(list,count,wholeExtent,failures,path='P.lists[0]'){
 const fail=(suffix,value,want,reason)=>reject(failures,`${path}${suffix}`,value,want,reason);
 if(!list||list.readComplete!==true)return fail('.readComplete',list?.readComplete,true,'reading extent is incomplete');
 const need=wholeExtent?list.members.length:Math.min(list.members.length,count+1);if(!wholeExtent&&list.members.length<count+1&&!(list.universeComplete===true&&(list.endMarker===true||list.total===list.members.length))){
  for(const [key,expected] of [['total',list.members.length],['endMarker',true],['universeComplete',true]])if(list[key]!==expected)fail(`.${key}`,list[key],expected,'without the next member boundary, a complete end witness is required');
  return fail('.members',list.members,{boundary:count+1,completeEnd:true},'missing next member boundary and complete end witness');
 }
 const boxes=list.members.slice(0,need).map(m=>m.box),operandFailures=boxes.flatMap((box,index)=>boxOperandFailures(box,`${path}.members[${index}].box`));if(operandFailures.length){failures?.push(...operandFailures);return false;}
 const norm=boxes.map(b=>({x:b.x,y:b.y,w:b.w??b.width,h:b.h??b.height}));
 let ordered=true;
 const relation=(operands,expected,reason)=>{ordered=false;for(const [index,key] of operands){const alias=key==='w'?'width':key==='h'?'height':null,actual=boxes[index][key]==null&&alias?alias:key;fail(`.members[${index}].box.${actual}`,boxes[index][actual],expected,reason);}};
 for(let i=0;i<norm.length;i++)for(let j=i+1;j<norm.length;j++){
  const a=norm[i],b=norm[j];const vertical=a.y<b.y+b.h&&b.y<a.y+a.h;const horizontal=a.x<b.x+b.w&&b.x<a.x+a.w;
  if(vertical){
   if(horizontal||a.x+a.w>b.x)relation([[i,'x'],[i,'w'],[j,'x']],{earlierRightEdgeAtMostLaterX:true},'overlapping vertical extents require disjoint horizontal order');
   // When both extents overlap, neither horizontal nor vertical separation is
   // available. Report both failed edge relations, without unrelated far edges.
   if(horizontal)relation([[i,'y'],[i,'h'],[j,'y']],{earlierBottomEdgeAtMostLaterY:true},'overlapping horizontal extents require disjoint vertical order');
   if(a.y!==b.y)relation([[i,'y'],[j,'y']],{equalRowY:true},'members sharing a visual row must have matching row origins');
   if(a.h!==b.h)relation([[i,'h'],[j,'h']],{equalRowHeight:true},'members sharing a visual row must have matching row heights');
  }else if(a.y+a.h>b.y)relation([[i,'y'],[i,'h'],[j,'y']],{earlierBottomEdgeAtMostLaterY:true},'nonoverlapping visual rows must follow DOM order');
 }
 return ordered;
}
const dayOf=date=>{if(typeof date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(date))return null;const t=Date.parse(`${date}T00:00:00Z`);return Number.isFinite(t)&&new Date(t).toISOString().slice(0,10)===date?t/86400000:null;};
const ymd=(y,m,d)=>dayOf(`${String(y).padStart(4,'0')}-${String(m).padStart(2,'0')}-${String(d).padStart(2,'0')}`);
// TDW2 r2 (latency): whether a zone name constructs and formats is a pure
// function of the name for the life of the process; retain a bounded answer.
const zoneAnswers=new Map();
function formattableZone(zone){
 let answer=zoneAnswers.get(zone);
 if(answer===undefined){
  try{new Intl.DateTimeFormat('en',{timeZone:zone}).format(0);answer=true;}catch{answer=false;}
  if(zoneAnswers.size>=64)zoneAnswers.clear();zoneAnswers.set(zone,answer);
 }
 return answer;
}
function windowRanges(window,anchor){
 if(!window||!Array.isArray(window.readings)||!window.readings.length||!anchor||dayOf(anchor.date)===null||typeof anchor.zone!=='string')return null;
 if(!formattableZone(anchor.zone))return null;
 const [y,m,d]=anchor.date.split('-').map(Number),today=dayOf(anchor.date),ranges=[];
 const clamp=(year,month,day)=>ymd(year,month,Math.min(day,new Date(Date.UTC(year,month,0)).getUTCDate()));
 for(const r of window.readings){let lo,hi;if(present(r.from)&&dayOf(r.from)!==null)lo=dayOf(r.from);if(present(r.to)&&dayOf(r.to)!==null)hi=dayOf(r.to);
  switch(r.kind){case 'local_day':lo=today;hi=today;break;case 'local_date_lower_bound':lo=today;hi=Infinity;break;case 'calendar_year':{const year=r.year==='slot'?window.year:r.year;if(!Number.isInteger(year)||year<1||year>9999)return null;lo=ymd(year,1,1);hi=ymd(year,12,31);break;}case 'previous_calendar_year':lo=ymd(y-1,1,1);hi=ymd(y-1,12,31);break;case 'trailing_calendar_year':lo=clamp(y-1,m,d);hi=today;break;case 'trailing_calendar_month':lo=clamp(m===1?y-1:y,m===1?12:m-1,d);hi=today;break;case 'previous_calendar_month':lo=ymd(m===1?y-1:y,m===1?12:m-1,1);hi=ymd(y,m,1)-1;break;case 'calendar_month_of_anchor':lo=ymd(y,m,1);hi=ymd(m===12?y+1:y,m===12?1:m+1,1)-1;break;case 'trailing_days':{const n=r.N??r.days??window.N;if(!Number.isInteger(n)||n<1)return null;lo=today-n;hi=today;break;}case 'explicit':case 'range':break;default:return null;}
  if(lo===null||hi===null||!present(lo)||!present(hi)||lo>hi)return null;for(const key of ['inclusive','includeFrom','includeTo'])if(present(r[key])&&typeof r[key]!=='boolean')return null;if(present(r.inclusive)&&['includeFrom','includeTo'].some(key=>present(r[key])&&r[key]!==r.inclusive))return null;ranges.push({lo,hi,includeLo:(r.includeFrom??r.inclusive)!==false,includeHi:(r.includeTo??r.inclusive)!==false});
 }return ranges;
}
// TDW2 r2 (lane C). A reading travels verbatim from the contract into the WINDOW
// mandatory predicate and its displayed receipt, which must equal it exactly.
// windowRanges applies includeFrom to whichever lower bound it computes, but it
// reads `from` only for the explicit kinds: every kind below derives its bounds
// from the bound anchor. There a supplied origin is admitted only as the one
// this rule implements for the kind (none where the kind takes none); a civil
// date or any other value would be displayed and never applied.
const windowOrigins=Object.freeze({local_day:'anchor',local_date_lower_bound:'anchor',calendar_year:null,previous_calendar_year:null,trailing_calendar_year:'anchor minus 1 calendar year',trailing_calendar_month:'anchor minus 1 calendar month',previous_calendar_month:null,calendar_month_of_anchor:null,trailing_days:'anchor minus N civil days'});
function windowOriginFailures(window,path){
 const failures=[];
 for(const [index,r] of arr(window?.readings).entries()){
  if(!record(r)||!present(r.from)||typeof r.kind!=='string'||!Object.hasOwn(windowOrigins,r.kind))continue;
  const origin=windowOrigins[r.kind];
  if(r.from!==origin)failures.push(failure(`${path}.readings[${index}].from`,r.from,origin??'no origin: this reading kind takes none','the window rule derives this reading from the bound anchor; a supplied origin must be exactly the one it implements'));
 }
 return failures;
}
function admittedWindowRanges(window,anchor){return windowOriginFailures(window,'window').length?null:windowRanges(window,anchor);}
function dateEligibility(P,member,window,anchor){
 const role=window?.role??window?.dateRole;
 const sourceFailures=[];
 if(role&&!qualifiedDateSources(P,member,role,anchor,sourceFailures))return {decided:false,perReading:[],strong:false,weakOutside:false,failures:sourceFailures};
 const c=role&&oneCell(P,member,role);
 const dates=c?cellSourceMirrors(P,member,c).map(source=>strictDate(source,anchor)):[];
 const date=dates.length&&dates.every(Boolean)?dates[0]:null;const ranges=admittedWindowRanges(window,anchor);
 if(!date||!ranges)return {decided:false,perReading:[],strong:false,weakOutside:false};
 if(!date.yearBearing){
  const overlaps=r=>{
   if(!Number.isFinite(r.lo)||!Number.isFinite(r.hi))return true;
   const lo=r.lo-1,hi=r.hi+1,start=new Date(lo*86400000).getUTCFullYear(),end=new Date(hi*86400000).getUTCFullYear();
   if(end-start>=400)return true;
   for(let year=start;year<=end;year++){const day=ymd(year,date.month,date.dayOfMonth);if(day!==null&&day>=lo&&day<=hi)return true;}return false;
  };
  return {decided:false,date,perReading:[],strong:false,weakOutside:!ranges.some(overlaps)};
 }
 if(date.strong!==true)return {decided:false,date,perReading:[],strong:false,weakOutside:false};
 const inRange=(range,pad=0)=>date.day>=range.lo-pad&&date.day<=range.hi+pad&&(range.includeLo||date.day!==range.lo)&&(range.includeHi||date.day!==range.hi);
 const boundaryUnknown=!date.offsetBearing&&ranges.some(r=>Math.abs(date.day-r.lo)<=1||Number.isFinite(r.hi)&&Math.abs(date.day-r.hi)<=1);const perReading=ranges.map(r=>inRange(r));return {decided:!boundaryUnknown,date,perReading:boundaryUnknown?[]:perReading,strong:!boundaryUnknown&&perReading.every(Boolean),boundaryUnknown,weakOutside:!boundaryUnknown&&!ranges.some(r=>inRange(r,date.offsetBearing?0:1))};
}
const windowMembers=d=>[...(d.comparisonMembers??d.required),...d.answered].filter((member,i,members)=>!members.slice(0,i).some(previous=>sameMember(previous,member)));
function memberEligible(P,m,contract,anchor,l1,list){
 const organic=organicInfo(list,m,l1,populationDialect(P));if(!organic.knownOrganic)return {decided:organic.knownPromoted,strong:false,perReading:[],organic};
 const w=contract.population?.window??arr(contract.obligations).find(O=>O.kind==='WINDOW');
 if(w){const d=dateEligibility(P,m,w,anchor);return {...d,organic};}
 return {decided:true,strong:true,perReading:[true],organic};
}
// CORE-4 (ruling DR-81; the director's ruling A of 10 Oct 2026). The population witness on a page that holds
// several lists. The producer may state, per list, the facts rule R reads: `population` {titleTier: the one
// title tier that names EVERY member (heading, itemprop, aria-heading, token) or `none`; main: a main ancestor;
// chrome: an ancestor that is page chrome (nav, header, footer, aside, dialog, menu, menubar, toolbar, tablist,
// by element or role); nested: inside another list's member; members: how many members the list owns}, and per
// page the rival result groups (`P.populationRivals`: three or more sibling blocks, no list members, each stating
// a linked title, in main outside chrome, by the id of the element that holds them). Where any list states them,
// every list must, and the population is the ONE list with a title tier, in main, outside chrome, not nested,
// with three or more members; none or several select nothing (no choice by size or order), and a rival group
// that neither holds that list nor lies inside it selects nothing. The selected list's own facts are corroborated
// here: its stated count is its observed member count and every member has a title node and a title. A
// projection that states no population facts is judged exactly as before ({stated:false}).
export const TASK_PROOF_POPULATION_TIERS=Object.freeze(['heading','itemprop','aria-heading','token']);
const POPULATION_FACTS=Object.freeze(['titleTier','main','chrome','nested','members']);
export function populationWitness(P){
 P=factView(P);
 // The dialect is told from the snapshot's shape: a projection without population facts reads nothing here.
 if(!factStatesKey(P,'lists','population'))return {stated:false,list:null,index:-1,failures:[]};
 const lists=arr(P?.lists),statesTitled=factStatesKey(P,'lists','membersTitled');
 const failures=[],candidates=[],nonempty=value=>typeof value==='string'&&value.length>0;
 for(const [index,list] of lists.entries()){
  const path=`P.lists[${index}].population`,f=record(list)?list.population:undefined;
  const valid=record(f)&&Object.keys(f).every(key=>POPULATION_FACTS.includes(key))&&(f.titleTier==='none'||TASK_PROOF_POPULATION_TIERS.includes(f.titleTier))
   &&['main','chrome','nested'].every(key=>typeof f[key]==='boolean')&&Number.isSafeInteger(f.members)&&f.members>=0;
  if(!valid){failures.push(failure(path,f,{titleTier:[...TASK_PROOF_POPULATION_TIERS,'none'],main:'boolean',chrome:'boolean',nested:'boolean',members:'nonnegative integer'},'every list of a page that states population facts states them in the reviewed encoding'));continue;}
  // CERT8 (the director's ruling DR-131): a list may state whether any of its members is titled (`membersTitled`);
  // with its member count that is the statement by which the core consumes a list rule R excludes. Read only where
  // some list states it (told from the snapshot's shape). It must agree with rule R's facts: a list titled by one
  // tier has a titled member; a list of no members has none.
  if(statesTitled){const titled=list.membersTitled;
   if(titled!==undefined&&(typeof titled!=='boolean'||f.titleTier!=='none'&&titled!==true||f.members===0&&titled!==false)){
    failures.push(failure(`P.lists[${index}].membersTitled`,titled,{boolean:true,trueWhenTitledByOneTier:f.titleTier!=='none',falseWithoutMembers:f.members===0},'every list of a page that states population facts states them in the reviewed encoding, in agreement with its title tier and member count'));continue;}}
  if(f.titleTier!=='none'&&f.main===true&&f.chrome===false&&f.nested===false&&f.members>=3)candidates.push({list,index});
 }
 const rivals=P?.populationRivals;
 if(!Array.isArray(rivals))failures.push(failure('P.populationRivals',rivals,'list of rival result groups','a page that states population facts states its rival result groups'));
 else for(const [index,rival] of rivals.entries())if(!record(rival)||!nonempty(rival.nodeId)||!Number.isSafeInteger(rival.blocks)||rival.blocks<3||Object.keys(rival).some(key=>!['nodeId','blocks'].includes(key)))
  failures.push(failure(`P.populationRivals[${index}]`,rival,{nodeId:'nonempty element identity',blocks:'integer of at least 3'},'a rival result group is stated by its holding element and its block count'));
 if(failures.length)return {stated:true,list:null,index:-1,failures};
 if(candidates.length!==1)return {stated:true,list:null,index:-1,failures:[failure('P.lists',candidates.map(c=>c.list.id),{exactlyOne:'list titled by one tier, in main, outside page chrome, not nested, with three or more members'},
  candidates.length?'several lists qualify as the results population; none is chosen by size or order':'no list qualifies as the results population')]};
 const {list,index}=candidates[0],path=`P.lists[${index}]`;
 for(const [at,rival] of rivals.entries()){
  const holds=nonempty(list.id)&&list.id.startsWith(`${rival.nodeId}/`),inside=nonempty(list.id)&&rival.nodeId.startsWith(`${list.id}/`);
  if(!holds&&!inside&&rival.nodeId!==list.id)failures.push(failure(`P.populationRivals[${at}].nodeId`,rival.nodeId,{holdsOrInside:list.id},'a rival group of linked titled blocks in main may be the results; the population is not witnessed'));
 }
 const members=arr(list.members);
 if(list.population.members!==members.length)failures.push(failure(`${path}.population.members`,list.population.members,members.length,'the stated member count must equal the observed member inventory'));
 for(const [at,member] of members.entries())if(!record(member)||!nonempty(member.titleNodeId)||!nonempty(member.title))
  failures.push(failure(`${path}.members[${at}].titleNodeId`,record(member)?member.titleNodeId:member,'the member\'s title node and title','a list stated titled must name every member\'s title'));
 return failures.length?{stated:true,list:null,index:-1,failures}:{stated:true,list,index,failures};
}
// CERT8 (the director's ruling DR-131): the list operand a failure of the population states. Where the lists state rule
// R's facts and R selects the population, that operand is the population's own list: every other list is no operand of
// a population demand (it is consumed by its reader's statement, or it is unrelated), so a refusal's facts do not read
// it. Otherwise every list, exactly as before. Evaluated only where such a failure is stated.
function populationOperand(P){
 const witness=populationWitness(P);
 return witness.stated&&witness.list?[`P.lists[${witness.index}]`,witness.list]:['P.lists',P.lists];
}
// CORE-4: a cell that belongs to another list than the selected population: its owner is no member of the
// population and lies inside that list's element (identities are element paths, so inside is a proper prefix).
// Returns that list's index, else -1. Reads the cell's owner and the lists' identities only.
export function populationOtherListOf(P,witness,cell){
 P=factView(P);
 if(!witness?.stated||!witness.list||!record(cell))return -1;
 const owner=cell.ownerId??cell.entitySectionId;
 if(typeof owner!=='string'||!owner)return -1;
 if(arr(witness.list.members).some(member=>record(member)&&[member.rootNodeId,member.id,member.key].filter(Boolean).includes(owner)))return -1;
 let found=-1;
 for(const [index,list] of arr(P?.lists).entries())if(index!==witness.index&&typeof list?.id==='string'&&list.id&&owner.startsWith(`${list.id}/`)
  &&(found<0||list.id.length>arr(P.lists)[found].id.length))found=index;
 return found;
}
// CORE-4 (the director's TYPE ruling, 10 Oct 2026): the task's type noun restricts only where the page offers a
// type distinction. The reader states the page's type choices (P.typeChoices): each select or radio group of a form
// that holds a text or search input (with that form's text values) and each tablist in main, with what is selected.
// (a) A choice of THIS search (a form whose text value is the query) or a tablist in main is a distinction: every
// such choice must select exactly one option whose text is the task's noun (the vocabulary's type forms), else TYPE
// refuses. (b) Members that state an itemtype must all state the noun (its last path segment), else TYPE refuses.
// (c) With no distinction, members of one template and one itemtype or none: TYPE is discharged, "no type
// distinction on this page: every member is of the search's one kind", with those facts. Only where the lists state
// rule R's facts; a page that states no type choices refuses.
// CORE-4 (ruling B): `links` in scope `endpoint` are the page's alternatives to the address's endpoint (path).
const TYPE_CHOICE_KINDS=Object.freeze(['select','radio','tablist','links']),TYPE_CHOICE_SCOPES=Object.freeze(['search-form','main','endpoint']);
export function typeDistinctionRoute(P,O,contract,d){
 P=factView(P);
 const failures=[],wanted=typeName(O?.want??O?.noun),query=arr(contract?.obligations).find(o=>o?.kind==='QUERY')?.want;
 const fail=(path,observed,expected,reason)=>failures.push(failure(path,observed,expected,reason));
 const choices=P?.typeChoices,strings=v=>Array.isArray(v)&&v.every(x=>typeof x==='string');
 if(!wanted||!d?.list)return {proven:false,failures:[failure('P.lists',null,'a witnessed population and a requested type','TYPE has no population or requested type')]};
 if(!Array.isArray(choices)){fail('P.typeChoices',choices,'the page\'s type choices','a page whose lists state population facts states its type choices');return {proven:false,failures};}
 let distinction=0;
  for(const [index,c] of choices.entries()){
   const path=`P.typeChoices[${index}]`;
   // CERT8 lane C (DR-122, C2): a select or radio choice may state its selected options' VALUES beside their
   // texts (the reader states them: a scope segment is the selected option's value or text). Same length as the
   // texts, and no other kind states values.
   if(!record(c)||typeof c.nodeId!=='string'||!c.nodeId||!TYPE_CHOICE_KINDS.includes(c.kind)||!TYPE_CHOICE_SCOPES.includes(c.scope)||!strings(c.selected)||!strings(c.formQueryValues)
    ||c.kind==='links'!==(c.scope==='endpoint')
    ||Object.hasOwn(c,'selectedValues')&&(!strings(c.selectedValues)||!['select','radio'].includes(c.kind)||c.selectedValues.length!==c.selected.length)
    // CERT8 (DR-137): a select or radio choice may state its option texts (`options`); no other kind states them.
    ||Object.hasOwn(c,'options')&&(!strings(c.options)||!['select','radio'].includes(c.kind))
    ||Object.keys(c).some(key=>!['nodeId','kind','scope','selected','selectedValues','options','formQueryValues'].includes(key))){fail(path,c,'a type choice {nodeId, kind, scope, selected, selectedValues, options, formQueryValues}','a type choice is stated in the reviewed encoding');continue;}
  const ofThisSearch=c.kind==='tablist'?c.scope==='main':c.kind==='links'?c.scope==='endpoint':c.scope==='search-form'&&typeof query==='string'&&c.formQueryValues.some(value=>whole(value,query));
  if(!ofThisSearch)continue;
   // CERT8 (the director's ruling DR-137): a select or radio group that states its options is a type distinction only
   // where one of them is the task's type (DR-121 R3 on each option); one that offers it nowhere (a sort order, a
   // topic, a match mode) is no type distinction, and whatever it restricts is CLOSED's question (its load state and
   // the address). A choice stated without options is judged as before.
   if(['select','radio'].includes(c.kind)&&Object.hasOwn(c,'options')&&!typeNoun({op:'offersNoun',noun:wanted,options:c.options}).offers)continue;
   distinction+=1;
   // DR-121 R3: a selected option proves the type by its last word's singular.
   if(c.selected.length!==1||!typeNoun({op:'matchesOption',noun:wanted,text:c.selected[0]}).matches)fail(`${path}.selected`,c.selected,{one:wanted},'the page offers a type distinction for this search and its selection is not the task\'s type');
 }
  const members=arr(d.members),types=[];
  for(const [index,m] of members.entries())for(const [at,t] of arr(m?.typeSources).entries())if(record(t)&&t.kind==='itemtype'){
   const segment=typeof t.value==='string'?t.value.split(/[/#]/u).filter(Boolean).at(-1):null;types.push(segment);
   // DR-121 R4: the itemtype's last path segment, lowercased and split on case
   // change, matches on its last word's singular.
   if(!typeNoun({op:'matchesItemtype',noun:wanted,itemtype:t.value}).matches)fail(`${listPath(P,d.list)}.members[${index}].typeSources[${at}].value`,t.value,wanted,'a member\'s stated itemtype contradicts the task\'s type');
   // CERT8 lane C (DR-122, C5): rule (b) demands the source's completeness and owner as the core demands them of
   // other member facts: an itemtype on an ancestor the members share names that ancestor, not the member's own type.
   if(t.complete!==true)fail(`${listPath(P,d.list)}.members[${index}].typeSources[${at}].complete`,t.complete,true,'a member\'s stated itemtype source must be positively complete');
   const owners=[m?.rootNodeId,m?.id].filter(v=>typeof v==='string'&&v.length>0);
   if(!owners.includes(t.ownerId))fail(`${listPath(P,d.list)}.members[${index}].typeSources[${at}].ownerId`,t.ownerId,owners,'a member\'s stated itemtype source must name the member whose type it states');
  }
 const shapes=new Set(members.map(m=>m?.templateShape));
 if(shapes.size!==1||typeof [...shapes][0]!=='string')fail(`${listPath(P,d.list)}.members`,[...shapes],'one member template','the members are of more than one template: no single kind is witnessed');
 return {proven:failures.length===0,failures,distinction,itemtypes:types.length};
}
// CORE-4 (the director's L2 ruling, 10 Oct 2026): the population starts at the search's first result when the engine
// observed it: the lists state rule R's facts and the list is the population R selects; the document is the one the
// proven search loaded (its address carries the query as one exact leaf) and its address holds no other leaf (no
// paging, offset or cursor leaf); the host's record says no op of this task changed the document since (no pager,
// "load more" or scroll-load op: every op only watched or showed it, the record complete).
export function observedStart(contract,P,list,context){
 P=factView(P);
 if(context?.untouched!==true)return false;
 const witness=populationWitness(P);
 if(!witness.stated||!witness.list||witness.list!==list)return false;
 const query=arr(contract?.obligations).find(o=>o?.kind==='QUERY');
 if(!query||queryAddressRoute(P,query).proven!==true)return false;
 const route=queryAddressRoute(P,query);
 // CERT8 lane C (DR-122, C1): the address may carry the submitting form's own leaves beside the query's one exact
 // leaf; every other leaf keeps the refusal (a paging, offset or cursor leaf matches no form control).
 const own=searchFormLeaves(P,contract);
 const formOwn=leaf=>own!==null&&arr(own.leaves).some(f=>leaf.value===f.value&&Array.isArray(leaf.path)&&equal(leaf.path,formLeafParameterPath(f.name)));
 return arr(addressLeaves(P?.location?.href??P?.address?.href).leaves).every(leaf=>Array.isArray(route.path)&&equal(leaf.path,route.path)||formOwn(leaf));
}
// Diagnose source preconditions before failed identities or eligibility can
// filter their own observed operands out of the required member population.
function listSourceFacts(contract,P,context={}){
 const primary=arr(contract.obligations).flatMap((O,index)=>['QUERY','TYPE','FIRST','ANY','ATLEAST','ALL','PICK','ATTR','SORT','WINDOW'].includes(O.kind)?[ruleId(O,index)]:[]),groups={L1:[],L4:[],L5:[],ROW:[]};
 const nonempty=value=>typeof value==='string'&&value.trim().length>0;
 const demand=(guard,valid,path,observed,expected,reason)=>{if(!valid)groups[guard].push({path,observed,expected,compare:()=>false,reason});return valid;};
 // CORE-4: where the lists state rule R's facts, only the selected population's members are demanded here.
 const population=populationWitness(P),dialect=population.stated;
 if(demand('L1',Array.isArray(P.lists)&&P.lists.length>0,'P.lists',P.lists,'nonempty list source inventory','list selection requires an observed array of list sources'))for(const [index,list] of P.lists.entries()){
  if(population.stated&&index!==population.index)continue;
  const path=`P.lists[${index}]`;
  if(!demand('L1',record(list),path,list,'list source object','list inventory elements must have the reviewed source shape'))continue;
  const summaries=arr(P.summary).filter(summary=>record(summary)&&nonempty(summary.listId)&&(list.summaryId?summary.id===list.summaryId:nonempty(list.ownerId)&&summary.ownerId===list.ownerId));
  const expectedId=summaries.length===1?summaries[0].listId:null;
  demand('L1',nonempty(list.id)&&(!expectedId||list.id===expectedId),`${path}.id`,list.id,expectedId??'nonempty source list identity','list identity must bind its independently identified owning summary');
  if(!demand('L1',Array.isArray(list.members)&&list.members.length>0,`${path}.members`,list.members,'nonempty member source inventory','owning list requires its observed member inventory'))continue;
  for(const [memberIndex,member] of list.members.entries()){
   const mp=`${path}.members[${memberIndex}]`;
   if(!demand('L1',record(member),mp,member,'member source object','member inventory elements must have the reviewed source shape'))continue;
   const promoted=hasMarker([member.markers,member.ownerPathLabels,member.ownAttributes??[],member.text??'']),requireIdentity=context.requireTerminalIdentity===true&&!promoted;
   if(!promoted){
    const info=organicInfo(list,member,true,dialect);
    for(const key of ['markers','ownerPathLabels'])demand('L4',Array.isArray(member[key]),`${mp}.${key}`,member[key],[],'organic classification requires its observed marker inventory before eligibility filtering');
    if(!demand('L4',member.ownerId===list.ownerId,`${mp}.ownerId`,member.ownerId,list.ownerId,'organic member ownership must agree with its independently containing population before eligibility filtering'))
     demand('L4',false,`${path}.ownerId`,list.ownerId,member.ownerId,'population ownership must agree with its independently contained organic member; both failed source operands remain explicit');
    if(!dialect)demand('L4',!!info.majority&&member.templateShape===info.majority,`${mp}.templateShape`,member.templateShape,info.majority??'positive majority template','organic member template must agree with the independently observed majority before eligibility filtering');
   }
   if(!promoted&&!dialect)demand('L4',member.badgeVariance===false,`${mp}.badgeVariance`,member.badgeVariance,false,'eligibility needs a positively resolved nonvariant organic badge classification unless an independent marker already establishes a promoted member');
   if(requireIdentity||Object.hasOwn(member,'identityComplete'))demand('L5',member.identityComplete===true,`${mp}.identityComplete`,member.identityComplete,true,'materialized members require a complete positive identity');
   if(requireIdentity||Object.hasOwn(member,'truncated'))demand('L5',member.truncated===false,`${mp}.truncated`,member.truncated,false,'materialized member identity cannot be truncated or unknown');
   const tuple=member.identityTuple;
   if((requireIdentity||Object.hasOwn(member,'identityTuple'))&&demand('L5',record(tuple),`${mp}.identityTuple`,tuple,'complete normalized identity tuple','member identity must retain its explicit source tuple')){
    if(Object.hasOwn(member,'keyKind'))demand('L5',member.keyKind===tuple.kind,`${mp}.keyKind`,member.keyKind,tuple.kind,'supplied member classification must agree with its independently observed identity tuple');
    demand('L5',['identifier','place'].includes(tuple.kind),`${mp}.identityTuple.kind`,tuple.kind,['identifier','place'],'member identity kind must have a reviewed normalized comparison');
    demand('L5',nonempty(tuple.title),`${mp}.identityTuple.title`,tuple.title,'nonempty identity title','normalized identity requires its whole title');
    if(tuple.kind==='identifier')demand('L5',nonempty(tuple.identifier),`${mp}.identityTuple.identifier`,tuple.identifier,'nonempty whole identifier','identifier identity requires its own complete identifier');
    if(tuple.kind==='place'){
     const hrefs=tuple.hrefs;
     if(demand('L5',Array.isArray(hrefs)&&hrefs.length>0,`${mp}.identityTuple.hrefs`,hrefs,'nonempty complete href tuple','place identity requires its href inventory'))for(const [hrefIndex,href] of hrefs.entries()){
      let valid=false;try{const u=new URL(href);valid=nonempty(href)&&['http:','https:'].includes(u.protocol)&&!u.username&&!u.password;}catch{}
      demand('L5',valid,`${mp}.identityTuple.hrefs[${hrefIndex}]`,href,'whole safe HTTP(S) URL','each place identity href must have a complete reviewed URL encoding');
     }
    }
   }
   const peers=arr(member.cells).filter(cell=>record(cell)&&cell.ownerId===(member.rootNodeId??member.id)&&nonempty(cell.memberKey));
   if(peers.length)demand('L5',nonempty(member.key)&&peers.every(cell=>cell.memberKey===member.key),`${mp}.key`,member.key,peers.map(cell=>cell.memberKey),'member key must agree with its independently retained owned cell references');
   const nested=arr(member.cells),nodeIds=nested.map(cell=>cell?.nodeId).filter(nonempty);
   const eventSources=[...nested,...arr(P.cells).filter(cell=>record(cell)&&(nodeIds.includes(cell.nodeId)||cell.memberIdentityTuple&&sameTuple(cell,member)))]
    .filter(cell=>record(cell)&&(typeof cell.structuralSource==='object'?cell.structuralSource?.kind:cell.structuralSource)==='list_event_label');
   for(const cell of eventSources){
    const cp=factPath(cell),evidence=cell.roleEvidence;
    demand('ROW',member.listId===list.id&&nonempty(list.id),`${mp}.listId`,member.listId,list.id,'event member scope must equal its independently containing list');
    demand('ROW',cell.role==='event',`${cp}.role`,cell.role,'event','list-event structural evidence must describe an event occurrence');
    demand('ROW',evidence?.sectionRole==='event',`${cp}.roleEvidence.sectionRole`,evidence?.sectionRole,'event','list-event evidence must identify its event section');
    demand('ROW',evidence?.listId===list.id&&nonempty(list.id),`${cp}.roleEvidence.listId`,evidence?.listId,list.id,'event label scope must independently equal its containing list, even when the member alias agrees');
    demand('ROW',evidence?.labelOwnerId===member.ownerId&&nonempty(member.ownerId),`${cp}.roleEvidence.labelOwnerId`,evidence?.labelOwnerId,member.ownerId,'event label ownership must equal its independently observed member owner');
    if(evidence?.contradictions!==undefined)demand('ROW',Array.isArray(evidence.contradictions)&&evidence.contradictions.length===0,`${cp}.roleEvidence.contradictions`,evidence.contradictions,[],'event label ownership cannot retain contradictory scope evidence');
   }
  }
 }
 return Object.entries(groups).flatMap(([guard,channels])=>factScope(P,['guard:CLOSED',`guard:${guard}`,...primary],()=>corroborateProjection(P,[],channels)).failures);
}
export function deriveProofMembers(contract={},P={},context={}){
 P=factView(P);
 if(selection(contract).kind==='ENTITY'){
  const entity=P.entity,valid=!!identity(entity),members=valid?[entity]:[],rows=arr(context.rows);const answered=valid?rows.flatMap(row=>sameTuple(row,entity)?[entity]:[]):[];
  const window=contract.population?.window??arr(contract.obligations).find(O=>O.kind==='WINDOW');const eligibility=valid?[window?dateEligibility(P,entity,window,context.binding?.anchor):{decided:true,strong:true,perReading:[true]}]:[];
  return {list:null,members,answered,required:members,eligibility,readingSelections:members.length?[members.map(identity)]:[],selectionInvariant:eligibility.every(e=>e.decided),allDecided:eligibility.every(e=>e.decided),complete:valid&&answered.length===1&&rows.length===1,l1:false};
 }
 listSourceFacts(contract,P,context);
 const list=matchingList(contract,P,context);const members=arr(list?.members),l1=ownership(contract,P,list);const rows=arr(context.rows);
 const answered=rows.flatMap(row=>{const t=tupleOfRow(row);const ms=members.filter(m=>matchesTuple(m,t));return ms.length===1?ms:[];});
 const tuples=answered.map(identity);const distinct=tuples.every((t,i)=>t&&!tuples.slice(0,i).some(p=>equal(t,p)));
 const eligibility=members.map(m=>memberEligible(P,m,contract,context.binding?.anchor,l1,list));
 const allDecided=eligibility.every(e=>e.decided);const kind=selection(contract).kind,N=selection(contract).N;
 const readingCount=Math.max(1,...eligibility.map(e=>e.perReading.length));const readingSelections=[];
 for(let r=0;r<readingCount;r++){let selected=members.filter((_,i)=>eligibility[i].perReading[r]===true);if(kind==='FIRST')selected=selected.slice(0,N);else if(['ANY','ATLEAST'].includes(kind))selected=answered.filter(m=>eligibility[members.indexOf(m)].perReading[r]===true);else if(kind==='PICK')selected=members;readingSelections.push(selected.map(identity));}
 const invariant=allDecided&&readingSelections.every(seq=>equal(seq,readingSelections[0]));
 let required=[];if(kind==='FIRST')required=members.filter((_,i)=>eligibility[i].strong).slice(0,N);else if(['ANY','ATLEAST'].includes(kind))required=answered;else if(kind==='ALL')required=members.filter((_,i)=>eligibility[i].strong);else if(kind==='PICK')required=answered;else if(kind==='ENTITY'&&P.entity)required=[P.entity];
 return {list,members,comparisonMembers:kind==='PICK'?members:required,answered,required,eligibility,readingSelections,selectionInvariant:invariant,allDecided,complete:!!list&&rows.length===answered.length&&distinct&&required.length>0,l1};
}
// Supplied alternative route evidence still has to corroborate its own source.
// These checks do not turn prefix completeness into universe completeness.
function suppliedListFacts(contract,P,list,count,wholeExtent){
 const groups={L1:[],L2:[],L3:[],L5:[]};if(!list)return groups;
 const path=listPath(P,list),members=arr(list.members),nonempty=value=>typeof value==='string'&&value.trim().length>0;
 const add=(guard,suffix,observed,expected,compare,reason)=>groups[guard].push({path:`${path}${suffix}`,observed,expected,compare,reason});
 const region=list.regionId;
 if(Object.hasOwn(list,'regionId'))add('L1','.regionId',region,'nonempty enclosing-region reference',nonempty,'the supplied region reference must identify a semantic region');
 if(Object.hasOwn(list,'candidateCountInRegion')){
  const candidates=arr(P.lists).filter(candidate=>candidate?.regionId===region).length;
  if(nonempty(region))add('L1','.candidateCountInRegion',list.candidateCountInRegion,candidates,value=>Number.isSafeInteger(value)&&value>0&&value===candidates,'region candidate count must equal the independently inventoried lists in that region');
  else if(!Object.hasOwn(list,'regionId'))add('L1','.regionId',region,'nonempty enclosing-region reference',nonempty,'a supplied region candidate count needs its enclosing region identity');
 }
 for(const [index,member] of members.entries())if(Object.hasOwn(member,'titleNodeId')){
  const title=oneCell(P,member,'title');
  const sources=[...arr(member.cells),...arr(P.cells)].filter(cell=>record(cell)&&(cell.nodeId===member.titleNodeId||cell.role==='title'&&cell.memberIdentityTuple&&sameTuple(cell,member)));
  const diagnosticNodes=[...new Set(sources.filter(source=>source.role==='title'&&nonempty(source.nodeId)).map(source=>source.nodeId))];
  const expectedNode=title?.nodeId??(diagnosticNodes.length===1?diagnosticNodes[0]:undefined);
  add('L5',`.members[${index}].titleNodeId`,member.titleNodeId,expectedNode??'one uniquely identified title source',value=>nonempty(value)&&!!expectedNode&&value===expectedNode,'supplied title-node reference must agree with its independently identified title source; diagnostic pairing does not establish structural custody');
  for(const source of sources){
   const sourcePath=factPath(source),failed=structuralCellFailures(source,member,{role:'title',path:sourcePath,requireOwnerId:true});
   groups.L5.push(...failed.map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false})));
   groups.L5.push({path:`${sourcePath}.nodeId`,observed:source.nodeId,expected:member.titleNodeId,compare:(actual,expected)=>nonempty(actual)&&nonempty(expected)&&actual===expected,reason:'title source node must corroborate its independently retained member title reference'});
   if(!failed.length&&!structuralRole(source,'title',member,P))groups.L5.push({path:`${sourcePath}.structuralSource`,observed:source.structuralSource,expected:'reviewed owned title source',compare:()=>false,reason:'a member title reference requires the observed title classification even at the read boundary'});
  }
  const memberOwner=member.rootNodeId??member.id;
  const receipts=arr(P.presentation?.receipts).filter(receipt=>receipt?.role==='title'&&(receipt.nodeId===member.titleNodeId||receipt.ownerId===memberOwner&&whole(receipt.rawValue,member.title)));
  for(const receipt of receipts)for(const [key,expected] of [['nodeId',member.titleNodeId],['ownerId',memberOwner]])groups.L5.push({path:`${factPath(receipt)}.${key}`,observed:receipt[key],expected,compare:(actual,want)=>nonempty(actual)&&actual===want,reason:'displayed title custody must corroborate its independently identified member and title source'});
 }
 // Reading order uses the next materialized boundary as well as the answer
 // prefix. A skeleton or undrawn boundary cannot supply that comparison.
 const extent=wholeExtent?members.length:Math.min(members.length,count+1);
 for(let index=0;index<extent;index++)for(const [key,expected] of [['materialised',true],['skeleton',false],['undrawn',false]])
  add('L3',`.members[${index}].${key}`,members[index][key],expected,value=>value===expected,'every member used for the observed order, including its boundary, must be materialized');
 const positions=list.positionFacts,headers=positions?.headers??0;
 if(positions&&Object.hasOwn(positions,'headers'))add('L2','.positionFacts.headers',positions.headers,'nonnegative integer header count',value=>Number.isSafeInteger(value)&&value>=0,'logical row indices require a complete integer header count');
 if(positions&&Object.hasOwn(positions,'row1Header'))add('L2','.positionFacts.row1Header',positions.row1Header,headers>0,value=>typeof value==='boolean'&&Number.isSafeInteger(headers)&&headers>=0&&value===(headers>0),'first-row header observation must agree with the observed header count');
 if(positions&&typeof positions.row1Header==='boolean'&&Number.isSafeInteger(headers)&&headers>=0&&positions.row1Header!==(headers>0))add('L2','.positionFacts.headers',positions.headers,{positive:positions.row1Header},()=>false,'observed header count must agree with the independent first-row header observation');
 const total=list.total,end=list.endMarker,complete=list.universeComplete,continuation={next:list.next,more:list.more,undrawn:list.undrawn};
 const exactTotal=Number.isSafeInteger(total)&&total===members.length;
 const endValid=end===true&&(!present(total)||exactTotal);
 if(Object.hasOwn(list,'total'))add('L5','.total',total,{integerAtLeast:members.length},value=>Number.isSafeInteger(value)&&value>=members.length,'stated total cannot be smaller than the independently observed member inventory');
 if(Object.hasOwn(list,'endMarker'))add('L5','.endMarker',end,{boolean:true,declaredTotal:total,observedMembers:members.length},value=>typeof value==='boolean'&&(!value||endValid),'a positive end marker must agree with the declared count and observed member inventory');
 if(Object.hasOwn(list,'universeComplete'))add('L5','.universeComplete',complete,{exactTotalOrEnd:true},value=>typeof value==='boolean'&&(!value||exactTotal||endValid),'a complete universe claim needs an exact observed total or consistent positive end marker');
 if(complete===true&&!exactTotal&&!endValid){
  add('L5','.total',total,members.length,()=>false,'the failed complete-universe relation lacks its exact total operand');
  add('L5','.endMarker',end,true,()=>false,'the failed complete-universe relation lacks its consistent positive end operand');
 }
 if(end===true&&present(total)&&!exactTotal)add('L5','.total',total,members.length,()=>false,'the declared total contradicts the positive end marker and observed member inventory');
 for(const [key,value] of Object.entries(continuation))if(Object.hasOwn(list,key))add('L5',`.${key}`,value,complete===true||endValid?false:'boolean continuation observation',actual=>typeof actual==='boolean'&&(!(complete===true||endValid)||actual===false),'a complete universe or consistent positive end cannot claim further or undrawn members; an observed prefix may');
 const primary=arr(contract.obligations).flatMap((O,index)=>['FIRST','ANY','ATLEAST','ALL','PICK'].includes(O.kind)?[ruleId(O,index)]:[]);
 const titleRequirements=arr(contract.obligations).flatMap((O,index)=>O.kind==='ATTR'&&O.role==='title'?[ruleId(O,index)]:[]);
 for(const guard of Object.keys(groups)){
  const ids=['guard:CLOSED',`guard:${guard}`,...primary,...(guard==='L5'?titleRequirements:[])];
  groups[guard]=factScope(P,ids,()=>corroborateProjection(P,[],groups[guard])).failures;
 }
 return groups;
}
export function evaluateListGuards(contract={},P={},context={}){
 P=factView(P);
 const d=deriveProofMembers(contract,P,context),{list,members,required}=d;const kind=selection(contract).kind;
 if(kind==='ENTITY')return [];
 if(!list){const exact=listSourceFacts(contract,P,context),population=populationWitness(P),failures=exact.length?exact:population.stated&&population.failures.length?[...population.failures]:[failure('P.lists',population.stated?population.list?.id??null:P.lists,'one list owning every answer member','no unique reviewed list source binds the answer population')];failures.push(...ambiguousListPagerFailures(P));return ['L1','L2','L3','L4','L5'].map(id=>result({id,kind:id},0,false,false,'list source inventory is unavailable or ambiguous',failures));}
 const comparisonPick=kind==='PICK'||arr(contract.obligations).some(O=>O.kind==='PICK');
 const N=selection(contract).N??required.length;const extent=comparisonPick||['ANY','ATLEAST','ALL'].includes(kind),path=listPath(P,list);
 const relevant=comparisonPick?members:kind==='FIRST'?[...required,...d.answered.filter(m=>!required.includes(m))]:d.answered;
 const lastRequired=Math.max(0,...relevant.map(m=>members.indexOf(m)+1)),failures=Array.from({length:5},()=>[]);
 const supplied=suppliedListFacts(contract,P,list,Math.max(N,lastRequired),extent);
 const l1=factScope(P,'guard:L1',()=>ownership(contract,P,list,failures[0])),dialect=populationDialect(P);
 if(!l1)failures[1].push(...failures[0]);
 const started=factScope(P,'guard:L2',()=>observedStart(contract,P,list,context));
 // DR-164: a range the bound summary states starts at the first position, or L2 refuses (whatever route found the start).
 const rangeFailures=factScope(P,'guard:L2',()=>summaryRangeStartFailures(P,list,'a range of positions the bound summary states must start at the first result'));
 failures[1].push(...rangeFailures);
 const proofs=[l1,factScope(P,'guard:L2',()=>logicalStart(P,list,l1,failures[1],started))&&!rangeFailures.length,factScope(P,'guard:L3',()=>readOrder(list,Math.max(N,lastRequired),extent,failures[2],path))];
 let organic=relevant.length>0;if(!organic)failures[3].push(failure(`${path}.members`,members,'nonempty relevant members','no relevant member is available'));
 for(const member of relevant){const info=organicInfo(list,member,l1,dialect);if(info.knownOrganic)continue;organic=false;const index=members.indexOf(member),mp=`${path}.members[${index}]`;
  if(!l1)failures[3].push(...failures[0]);
  for(const key of ['markers','ownerPathLabels'])if(!Array.isArray(member[key]))failures[3].push(failure(`${mp}.${key}`,member[key],[],'organic marker inventory is unavailable'));
  for(const key of ['markers','ownerPathLabels','ownAttributes','text'])if(hasMarker(member[key]))failures[3].push(failure(`${mp}.${key}`,member[key],'no promoted marker','member or owner carries a promoted marker'));
  if(member.ownerId!==list?.ownerId)failures[3].push(failure(`${mp}.ownerId`,member.ownerId,list?.ownerId,'member owner differs from the population owner'));
  if(!dialect&&(!info.majority||member.templateShape!==info.majority))failures[3].push(failure(`${mp}.templateShape`,member.templateShape,info.majority??'positive majority template','member template is unknown or differs from the majority'));
  if(!dialect&&member.badgeVariance!==false)failures[3].push(failure(`${mp}.badgeVariance`,member.badgeVariance,false,'member badge variance is unresolved or nonuniform'));
 }
 proofs.push(organic);
 let complete=!!list;
 for(const [key,want] of [['readComplete',true]])if(list?.[key]!==want){complete=false;failures[4].push(failure(`${path}.${key}`,list?.[key],want,'materialized extent is unread'));}
 if(!Number.isInteger(list?.prefixCompleteThrough)||list.prefixCompleteThrough<Math.max(N,lastRequired)){complete=false;failures[4].push(failure(`${path}.prefixCompleteThrough`,list?.prefixCompleteThrough,{atLeast:Math.max(N,lastRequired)},'materialized prefix is incomplete'));}
 if(!relevant.length){complete=false;failures[4].push(failure(`${path}.members`,members,'nonempty relevant member extent','required members are absent'));}
 for(const member of relevant){const index=members.indexOf(member);for(const [key,want] of [['materialised',true],['skeleton',false],['undrawn',false]])if(member[key]!==want){complete=false;failures[4].push(failure(`${path}.members[${index}].${key}`,member[key],want,'member is not completely materialized'));}if(typeof member.title!=='string'||!member.title.trim()){complete=false;failures[4].push(failure(`${path}.members[${index}].title`,member.title,'nonempty title','materialized member title is absent'));}}
 // DR-166 (item small 2): the bound summary on screen says the page shows at least as many results as were answered.
 const shownFailures=factScope(P,'guard:L5',()=>summaryShownFailures(P,list,arr(context.rows).length));
 if(shownFailures.length){complete=false;failures[4].push(...shownFailures);}
 proofs.push(complete);
 const stampSources=[{path,value:list},...members.map((value,i)=>({path:`${path}.members[${i}]`,value}))];
 const corroboration=corroborateProjection(P,stampSources);
 if(!corroboration.proven)for(let i=0;i<proofs.length;i++){proofs[i]=false;failures[i].push(...corroboration.failures);}
 for(let index=0;index<proofs.length;index++)if(supplied[`L${index+1}`]?.length){proofs[index]=false;failures[index].push(...supplied[`L${index+1}`]);}
 const primary=arr(contract.obligations).flatMap((O,index)=>['FIRST','ANY','ATLEAST','ALL','PICK'].includes(O.kind)?[ruleId(O,index)]:[]);
 for(const [index,failed] of failures.entries())if(failed.length)factScope(P,['guard:CLOSED',`guard:L${index+1}`,...primary],()=>corroborateProjection(P,[],failed.map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false}))));
 return proofs.map((p,i)=>result({id:`L${i+1}`,kind:`L${i+1}`},i,!!p,false,'list source witnesses do not satisfy the guard',p?[]:failures[i]));
}
// Supplied predicate metadata never substitutes for an independently observed value.
function recordPredicate(record,predicate){
 const value=record.value;
 if(['range','date_range'].includes(predicate?.kind))return value&&typeof value==='object'?value:null;
 if(predicate?.kind==='set')return Array.isArray(value)?{kind:'set',operator:predicate.operator,values:value}:null;
 if(predicate?.kind==='boolean')return typeof value==='boolean'?{kind:'boolean',operator:predicate.operator,value}:null;
 if(predicate?.kind==='scalar'){
  const observed=present(value)?value:typeof predicate.value==='string'?record.rawText:undefined;
  return present(observed)?{kind:'scalar',operator:predicate.operator,value:observed}:null;
 }
 return null;
}
function predicateShapeFailures(predicate,path,expectedPredicate){
 const typed=predicateAliases(predicate),expected=predicateAliases(expectedPredicate),failures=[];
 if(predicate&&typeof predicate==='object'&&expected)for(const [alias,canonical] of [['lower','min'],['upper','max'],['includeLower','includeMin'],['includeUpper','includeMax']]){
  for(const key of [alias,canonical])if(Object.hasOwn(predicate,key)&&Object.hasOwn(expected,canonical)&&!equal(predicate[key],expected[canonical]))failures.push(failure(`${path}.${key}`,predicate[key],expected[canonical],'supplied range dimension must equal the independently requested endpoint or inclusivity'));
 }
 if(!typed)return [...failures,failure(path,predicate,'complete reviewed typed predicate','predicate is absent, malformed or has conflicting aliases')];
 const add=(key,expected,reason)=>{const alias={min:'lower',max:'upper',includeMin:'includeLower',includeMax:'includeUpper'}[key],sourceKey=Object.hasOwn(predicate,key)?key:alias&&Object.hasOwn(predicate,alias)?alias:key;failures.push(failure(`${path}.${sourceKey}`,predicate[sourceKey],expected,reason));};
 if(!['boolean','scalar','set','range','date_range'].includes(typed.kind))add('kind',['boolean','scalar','set','range','date_range'],'predicate kind must have a reviewed comparison');
 if(!present(typed.operator))add('operator','explicit operator','typed predicate operator is absent');
 if(typed.kind==='boolean'&&typeof typed.value!=='boolean')add('value','boolean','boolean predicate requires an explicit boolean value');
 if(typed.kind==='scalar'&&!(typeof typed.value==='string'||finite(typed.value)))add('value','string or finite number','scalar predicate cannot carry an object, null or nonfinite value');
 if(typed.kind==='set'){
  if(!Array.isArray(typed.values)||!typed.values.length)add('values','nonempty scalar multiset','set predicate requires a complete nonempty value multiset');
  else for(const [index,value] of typed.values.entries())if(!(typeof value==='string'||finite(value)))failures.push(failure(`${path}.values[${index}]`,value,'string or finite number','every predicate multiset member must be a reviewed scalar value'));
 }
 if(['range','date_range'].includes(typed.kind)){
  for(const key of ['min','max'])if(typed.kind==='range'?!finite(typed[key]):dayOf(typed[key])===null)add(key,typed.kind==='range'?'finite number':'strong exact ISO date','range endpoint must have the reviewed value type');
  for(const key of ['includeMin','includeMax'])if(typeof typed[key]!=='boolean')add(key,'boolean','range inclusivity must be explicit');
  if(typeof typed.unit!=='string'||!typed.unit)add('unit','nonempty unit','range unit must be explicit');
 }
 return failures;
}
function addressOperandFailures(P,b,path){
 const failures=[],href=P.address?.href??P.location?.href,add=(suffix,value,expected,reason)=>failures.push(failure(`${path}${suffix}`,value,expected,reason));
 const rejectValue=(suffix,value)=>{
  add(suffix,value,'primitive typed address leaf value','a structured address value and its descendants have no reviewed scalar address comparator');
  if(value!==null&&typeof value==='object')for(const [key,child] of Object.entries(value)){
   const part=Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
   rejectValue(`${suffix}${part}`,child);
  }
 };
 let shaped=Array.isArray(b?.leaves)&&b.leaves.length>0;
 if(!shaped)add('.leaves',b?.leaves,'nonempty typed address leaf multiset','address binding leaves are absent or malformed');
 for(const [index,leaf] of arr(b?.leaves).entries()){
  const suffix=`.leaves[${index}]`;
  if(!leaf||typeof leaf!=='object'||Array.isArray(leaf)){shaped=false;add(suffix,leaf,'typed address leaf object','each address operand must be a leaf record');continue;}
  if(!Array.isArray(leaf.path)||!leaf.path.length){shaped=false;add(`${suffix}.path`,leaf.path,'nonempty string path','address leaf path is absent or malformed');}
  else for(const [partIndex,part] of leaf.path.entries())if(typeof part!=='string'||!part){shaped=false;add(`${suffix}.path[${partIndex}]`,part,'nonempty string','every exact address path segment must be a whole string');}
  if(leaf.multiplicity!==undefined&&(!Number.isSafeInteger(leaf.multiplicity)||leaf.multiplicity<1||leaf.multiplicity>1000)){shaped=false;add(`${suffix}.multiplicity`,leaf.multiplicity,{integer:1,atMost:1000},'address multiplicity must be a bounded positive integer');}
  if(leaf.value!==null&&typeof leaf.value==='object'){shaped=false;rejectValue(`${suffix}.value`,leaf.value);}
 }
 const matches=shaped&&exactTypedAddress(href,b.leaves);
 if(shaped&&!matches)for(const [index,leaf] of b.leaves.entries()){
  for(const key of ['path','type','value','multiplicity','source','unit','currency','basis'])if(['path','type','value'].includes(key)||leaf[key]!==undefined)add(`.leaves[${index}].${key}`,leaf[key],{exactlyMatchesURL:href},'supplied operand of a failed complete typed-address multiset comparison');
  for(const [indexPart,part] of leaf.path.entries())add(`.leaves[${index}].path[${indexPart}]`,part,{exactlyMatchesURL:href},'supplied path segment of a failed complete typed-address multiset comparison');
 }
 return {proven:matches,failures};
}
function controlFacts(O,P,context,list){
 const controls=arr(P.controls).filter(c=>facetEqual(c.label??c.groupLabel,O.name)),failures=[];
 const failedSources=items=>{
  if(!items.length)return;
  const checks=items.map(f=>({path:f.path,observed:f.absent?undefined:f.observed,expected:f.expected,reason:f.reason,compare:()=>false}));
  failures.push(...factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],checks)).failures);
 };
 if(!controls.length){
  failures.push(failure('P.controls',P.controls,{label:O.name},'no control has the requested whole facet label'));
  const channels=arr(P.controls).flatMap((source,index)=>['label',...(source.groupLabel!==undefined?['groupLabel']:[])].map(key=>({path:`P.controls[${index}].${key}`,observed:source[key],expected:O.name,compare:facetEqual,reason:'no matching control exists; this observed facet label cannot bind the requested constraint'})));
  failures.push(...corroborateProjection(P,[],channels).failures);return {failures};
 }
 const c=controls[0],p=c.predicate,want=wantPredicate(O);const populationId=list?.id??P.entity?.sectionId;
 for(const other of controls){
  const path=`P.controls[${arr(P.controls).indexOf(other)}]`;
  failures.push(...corroborateProjection(P,[{path,value:other,requireComplete:true}]).failures);
  failures.push(...corroborateProjection(P,[],[{path:`${path}.id`,observed:other.id,expected:'nonempty control identity',compare:value=>typeof value==='string'&&value.length>0,reason:'requested control requires the same positive source identity as the closure inventory'}]).failures);
  failures.push(...factScope(P,'guard:CLOSED',()=>corroborateControlState(other,{path,populationScope:populationId,normalize:normWhole})).failures);
  failedSources(predicateShapeFailures(other.predicate,`${path}.predicate`));
  if(!populationId)failures.push(failure(`${path}.populationScope`,other.populationScope,'positive list/entity population binding','requested population is unavailable'));
  if(!exactPredicate(p,other.predicate))failures.push(failure(`${path}.predicate`,other.predicate,p,'duplicate controls disagree on the full predicate'));
  const selected=arr(other.selectedOptions).filter(o=>o?.selected!==false).map(o=>o?.value??o);
  if(p?.kind!=='set'&&selected.length)failures.push(failure(`${path}.selectedOptions`,other.selectedOptions,[],'non-set predicate has extra selected alternatives'));
  const candidates=arr(P.records).filter(r=>facetEqual(r.role??r.label,O.name)&&r.outsidePanel===true&&(list?r.listId===list.id:r.entitySectionId===P.entity?.sectionId)&&r.documentId===P.documentId);
  const records=candidates.filter(r=>independentNode(r,other));
  if(!records.length)for(const record of candidates)failedSources(independenceFailures(record,other));
  let corroborated=records.length>0;
   const inspectRecord=(record,diagnoseSelectors=false)=>{
    const rp=`P.records[${arr(P.records).indexOf(record)}]`,observed=recordPredicate(record,other.predicate);
    const textFallback=other.predicate?.kind==='scalar'&&typeof other.predicate.value==='string';
    const valueKey=present(record.value)||!textFallback?'value':'rawText';
    const channels=[{path:`${rp}.${valueKey}`,observed:record[valueKey],expected:other.predicate,compare:()=>exactPredicate(observed,other.predicate)}];
    // Both observed value and optional predicate metadata independently compare
    // with the committed control; a missing value cannot blame agreeing metadata.
    if(present(record.predicate))channels.push({path:`${rp}.predicate`,observed:record.predicate,expected:other.predicate,compare:exactPredicate});
    if(Object.hasOwn(record,'entitySectionId'))channels.push({path:`${rp}.entitySectionId`,observed:record.entitySectionId,
     expected:list?list.sectionId:P.entity?.sectionId,compare:(value,section)=>typeof section==='string'&&section.length>0&&value===section,
     reason:'supplied record section must bind the independently observed selected population section'});
    if(diagnoseSelectors){
     const roleKeys=present(record.role)?['role']:Object.hasOwn(record,'label')?['label']:['role','label'];
     for(const key of roleKeys)channels.push({path:`${rp}.${key}`,observed:record[key],expected:O.name,compare:facetEqual,reason:'independent record must name the requested whole facet'});
     for(const [key,expected] of [['outsidePanel',true],[list?'listId':'entitySectionId',list?list.id:P.entity?.sectionId],['documentId',P.documentId]])
      channels.push({path:`${rp}.${key}`,observed:record[key],expected,reason:'independent record must retain its observed outside-panel population and document binding'});
     // Rejected selectors must not turn still-agreeing display operands into
     // unconsumed claims. Compare them to the retained source-node receipts.
     const displayed=arr(P.presentation?.receipts).filter(shown=>shown.nodeId===sourceNode(record));
     for(const shown of displayed){
      channels.push({path:`${rp}.ownerId`,observed:record.ownerId,expected:shown.ownerId});
      channels.push({path:`${rp}.rawText`,observed:record.rawText,expected:shown.rawValue,compare:whole});
     }
    }
    if(other.predicate?.kind==='scalar'&&typeof other.predicate.value==='string'&&present(record.rawText))channels.push({path:`${rp}.rawText`,observed:record.rawText,expected:other.predicate.value,compare:whole});
    if(other.predicate?.kind==='set'&&Array.isArray(record.value))for(const [index,value] of record.value.entries())if(!(typeof value==='string'||finite(value))){
     channels.push({path:`${rp}.value[${index}]`,observed:value,expected:'string or finite numeric set member',compare:()=>false,reason:'independent set records require primitive semantic members'});
     rejectedScalarEncoding(channels,`${rp}.value[${index}]`,value);
    }
    if(['range','date_range'].includes(other.predicate?.kind)&&record.value&&typeof record.value==='object'&&!Array.isArray(record.value)){
     const expected=predicateAliases(other.predicate),aliases={lower:'min',upper:'max',includeLower:'includeMin',includeUpper:'includeMax'};
     if(expected){
      const keys=new Set([...Object.keys(record.value),...Object.keys(expected).filter(key=>!Object.keys(aliases).some(alias=>aliases[alias]===key&&Object.hasOwn(record.value,alias)))]);
      for(const key of keys){
       const canonicalKey=aliases[key]??key,actual=record.value[key],wanted=expected[canonicalKey];
       const agrees=typeof actual==='string'&&typeof wanted==='string'&&!['unit','currency','basis'].includes(canonicalKey)?whole(actual,wanted):actual===wanted||equal(actual,wanted);
       if(!agrees)channels.push(...exactOperandDifferences(`${rp}.value.${key}`,actual,wanted,'independent range record operands must losslessly match the control predicate; source metadata is not a range dimension'));
      }
     }
    }
    if(other.predicate?.kind==='set'&&Array.isArray(record.value)&&Array.isArray(other.predicate.values)){
     const remaining=other.predicate.values.slice();
     for(const [index,value] of record.value.entries()){
      const match=remaining.findIndex(want=>typeof value==='string'&&typeof want==='string'?whole(value,want):equal(value,want));
      if(match>=0){remaining.splice(match,1);continue;}
      channels.push({path:`${rp}.value[${index}]`,observed:value,expected:other.predicate.values,compare:()=>false,
       reason:'independent record member has no matching occurrence in the committed control multiset'});
     }
     if(remaining.length&&record.value.length<other.predicate.values.length)channels.push({path:`${rp}.value[${record.value.length}]`,observed:undefined,expected:remaining,
      reason:'independent record multiset lacks an occurrence required by the committed control'});
    }
    const check=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[{path:rp,value:record,requireComplete:true}],channels));
    failures.push(...check.failures);return check.proven;
   };
   for(const record of records){const valid=inspectRecord(record);corroborated=corroborated&&valid;}
  if(other.addressBinding){
   const b=other.addressBinding,ap=`${path}.addressBinding`;
   const check=corroborateProjection(P,[{path:ap,value:b}],['documentId','committed'].map(key=>({path:`${ap}.${key}`,observed:b[key],expected:key==='documentId'?P.documentId:true})));
   const operands=addressOperandFailures(P,b,ap),predicateFailures=predicateShapeFailures(b.predicate,`${ap}.predicate`,other.predicate),predicateEqual=exactPredicate(other.predicate,b.predicate);
   if(!facetEqual(b.role,O.name))failures.push(failure(`${ap}.role`,b.role,O.name,'committed address role must match the requested whole facet'));
   if(P.address?.complete!==true)failures.push(failure('P.address.complete',P.address?.complete,true,'address corroboration requires a complete current address'));
   if(!predicateEqual){
    failedSources(predicateFailures);
    const expected=predicateAliases(other.predicate),actual=predicateAliases(b.predicate);
    if(expected&&actual)for(const key of new Set([...Object.keys(expected),...Object.keys(actual)])){
     const same=key==='values'?exactPredicate({...expected,values:expected.values},{...expected,values:actual.values}):equal(expected[key],actual[key]);
     if(same)continue;
     const alias={min:'lower',max:'upper',includeMin:'includeLower',includeMax:'includeUpper'}[key],sourceKey=Object.hasOwn(b.predicate??{},key)?key:alias&&Object.hasOwn(b.predicate??{},alias)?alias:key;
     failedSources([failure(`${ap}.predicate.${sourceKey}`,b.predicate?.[sourceKey],expected[key],'address predicate dimension must equal the committed control predicate')]);
     if(key==='values'&&Array.isArray(actual.values)&&Array.isArray(expected.values)){
      const remaining=expected.values.slice(),items=[];
      for(const [index,value] of actual.values.entries()){
       const match=remaining.findIndex(want=>typeof value==='string'&&typeof want==='string'?whole(value,want):equal(value,want));
       if(match>=0){remaining.splice(match,1);continue;}
       items.push(failure(`${ap}.predicate.values[${index}]`,value,expected.values,'address predicate member has no matching occurrence in the committed control multiset'));
      }
      if(remaining.length&&actual.values.length<expected.values.length)items.push(failure(`${ap}.predicate.values[${actual.values.length}]`,undefined,remaining,'address predicate multiset lacks an occurrence required by the committed control'));
      failedSources(items);
     }
    }
   }
   const addressOK=check.proven&&facetEqual(b.role,O.name)&&P.address?.complete===true&&operands.proven&&predicateEqual;
   if(!addressOK){failedSources(operands.failures);failures.push(...check.failures,failure(ap,b,other.predicate,'committed address must corroborate every observed independent record'));}
   if(!records.length)corroborated=addressOK;
  }
   if(!corroborated){
    // Keep accepted alternatives unchanged. Only a failed witness search
    // diagnoses the actual source selectors that excluded every candidate.
    if(!candidates.length)for(const source of arr(P.records))if(source&&typeof source==='object'&&!Array.isArray(source))inspectRecord(source,true);
    failures.push(failure('P.records',records,other.predicate,'no independent role/owner/document-bound observed record agrees with this control'));
   }
 }
 const base=failures.length===0,equals=exactPredicate(want,p);
 // Source agreement and equality to the requested predicate are independent
 // conjuncts. Keep every differing supplied dimension in the primary need.
 if(!equals)for(const other of [...controls]){
  const path=`${factPath(other)??`P.controls[${arr(P.controls).indexOf(other)}]`}.predicate`;
  failedSources(predicateShapeFailures(other.predicate,path,want));
  const actual=predicateAliases(other.predicate),expected=predicateAliases(want);
  if(!actual||!expected)failures.push(failure(path,other.predicate,want,'committed predicate must exactly equal the requested predicate'));
  else for(const key of new Set([...Object.keys(actual),...Object.keys(expected)])){
   const same=key==='values'?exactPredicate({...expected,values:expected.values},{...expected,values:actual.values}):equal(actual[key],expected[key]);
   if(!same){
    const alias={min:'lower',max:'upper',includeMin:'includeLower',includeMax:'includeUpper'}[key],sourceKey=Object.hasOwn(other.predicate??{},key)?key:alias&&Object.hasOwn(other.predicate??{},alias)?alias:key;
    failedSources([failure(`${path}.${sourceKey}`,other.predicate?.[sourceKey],expected[key],'committed predicate dimension must exactly equal the requested predicate')]);
    if(key==='values'&&Array.isArray(actual.values)&&Array.isArray(expected.values)){
     const remaining=expected.values.slice(),items=[];
     for(const [index,value] of actual.values.entries()){
      const match=remaining.findIndex(want=>typeof value==='string'&&typeof want==='string'?whole(value,want):equal(value,want));
      if(match>=0){remaining.splice(match,1);continue;}
      items.push(failure(`${path}.values[${index}]`,value,expected.values,'predicate member has no matching occurrence in the independently requested complete multiset'));
     }
     if(remaining.length&&actual.values.length<expected.values.length)items.push(failure(`${path}.values[${actual.values.length}]`,undefined,remaining,'predicate multiset lacks a required occurrence'));
     failedSources(items);
    }
   }
  }
 }
 const fresh=arr(context.freshness?.predicateRoutes).some(f=>f.obligationId===O.id&&f.accepted===true);
 if(!fresh)failures.push(failure('admission.predicateRoutes',context.freshness?.predicateRoutes,{obligationId:O.id,accepted:true},'committed requested predicate requires admitted freshness'));
 return {base,equals,fresh,control:c,controls,failures};
}
function fieldLookup(O,P,list){
 const role=O.role??(O.kind==='LOCATION'?'location':null);
 const fields=arr(P.fields).filter(f=>f.role===role&&arr(roleLabels[role]).includes(label(f.label)));
 const summary=summaryFor(P,list),values=arr(summary?.values);
 const candidates=values.filter(e=>e.role===role&&arr(roleLabels[role]).includes(label(e.label))&&e.serverOwned===true&&e.documentId===P.documentId);
 const f=fields.length===1?fields[0]:null;
 const diagnosticPeers=!candidates.length&&f?values.filter(source=>record(source)&&(source.role===role||
  arr(roleLabels[role]).includes(label(source.label))||
  present(summary?.ownerId)&&source.ownerId===summary.ownerId&&equal(source.value,f.value))):[];
 return {fields,summary,candidates,diagnosticPeers,sources:obligationSources(O,P)};
}
function fieldFacts(O,P,context,list,lookup){
 const role=O.role??(O.kind==='LOCATION'?'location':null);
 const ownerId=list?.ownerId??P.entity?.sectionId;
 const inventoryNeed=(path,observed,reason,extra={})=>corroborateWitness({channels:[{
  path,observed,expected:{role,ownerId,documentId:P.documentId,count:1,...extra},compare:()=>false,reason,
 }]});
 const fields=lookup.fields;
 if(fields.length!==1){
  const missing=inventoryNeed('P.fields',P.fields,fields.length?'requested field is ambiguous in the observed inventory':'requested field is absent from the observed inventory');
  if(!fields.length)for(const [index,source] of arr(P.fields).entries()){
   const path=`P.fields[${index}]`;
   if(source.role!==role)missing.failures.push(failure(`${path}.role`,source.role,role,'observed field does not have the requested role; no matching field exists'));
   if(!arr(roleLabels[role]).includes(label(source.label)))missing.failures.push(failure(`${path}.label`,source.label,roleLabels[role],'observed field does not have a reviewed requested-role label; no matching field exists'));
  }
  return missing;
 }
 const f=fields[0],summary=lookup.summary,ownershipFailures=[];
 const fp=factPath(f)??`P.fields[${arr(P.fields).indexOf(f)}]`;
 const checkedSources=channels=>{
  const checked=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],channels));
  ownershipFailures.push(...checked.failures);return checked.proven;
 };
 const fieldChannels=[{path:`${fp}.id`,observed:f.id,expected:'nonempty field identity',compare:value=>typeof value==='string'&&value.length>0,reason:'requested field requires the same positive source identity as the closure inventory'}];
 const intendedSection=P.entity?.sectionId??list?.sectionId;
 const supplied=key=>Object.hasOwn(f,key),nonempty=value=>typeof value==='string'&&value.length>0;
 if(supplied('entitySectionId'))fieldChannels.push({path:`${fp}.entitySectionId`,observed:f.entitySectionId,expected:intendedSection,reason:'supplied field section must corroborate the independently selected entity or population'});
 if(supplied('listId'))fieldChannels.push({path:`${fp}.listId`,observed:f.listId,expected:list?.id,reason:'supplied field list must name the independently selected result population'});
 // ownerId is the observed form/panel owner. A global form is legitimate when
 // a separate section/list alias positively binds the semantic population.
 const semanticScope=nonempty(intendedSection)&&f.entitySectionId===intendedSection||nonempty(list?.id)&&f.listId===list.id;
 if(supplied('ownerId'))fieldChannels.push({path:`${fp}.ownerId`,observed:f.ownerId,expected:semanticScope?'nonempty observed form owner':ownerId,compare:(actual,expected)=>nonempty(actual)&&(semanticScope||actual===expected),reason:'field owner must identify a form bound to the requested entity or population'});
 if(!nonempty(f.ownerId)&&!nonempty(f.entitySectionId))for(const key of ['ownerId','entitySectionId'])fieldChannels.push({path:`${fp}.${key}`,observed:f[key],expected:ownerId,reason:'field requires a positive owner or entity-section alias'});
 const predicate=f.predicate;
 if(!predicate||typeof predicate!=='object'||Array.isArray(predicate))fieldChannels.push({path:`${fp}.predicate`,observed:predicate,expected:{kind:O.kind,role,want:O.want},compare:()=>false,reason:'field requires its complete role-bound requested predicate'});
 else for(const [key,expected] of Object.entries({kind:O.kind,role,want:O.want}))fieldChannels.push({path:`${fp}.predicate.${key}`,observed:predicate[key],expected,reason:'field predicate operand must corroborate the independently requested role and value'});
 const rejectEncoding=(path,value)=>{
  fieldChannels.push({path,observed:value,expected:'reviewed field source encoding',compare:()=>false,reason:'this supplied field encoding has no reviewed comparator'});
  if(value&&typeof value==='object')for(const [key,child] of Object.entries(value)){
   const suffix=Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
   rejectEncoding(`${path}${suffix}`,child);
  }
 };
 if(supplied('roleEvidence'))rejectEncoding(`${fp}.roleEvidence`,f.roleEvidence);
 if(f.addressBinding&&typeof f.addressBinding==='object')for(const key of ['direction','field','label','multiplicity','occurrence','rawText','text','type','value'])if(Object.hasOwn(f.addressBinding,key))rejectEncoding(`${fp}.addressBinding.${key}`,f.addressBinding[key]);
 checkedSources(fieldChannels);
 const echoPath=summary?`P.summary[${arr(P.summary).indexOf(summary)}].values`:'P.summary';
 const echoInventory=summary?summary.values:P.summary;
 const echoNeed=reason=>inventoryNeed(echoPath,echoInventory,reason,{serverOwned:true,independentOfNodeId:sourceNode(f)});
 const candidates=lookup.candidates;
 const echoes=candidates.filter(e=>independentNode(e,f));
 let unresolvedEcho=null;
 if(!echoes.length&&candidates.length)unresolvedEcho={proven:false,failures:candidates.flatMap(e=>independenceFailures(e,f))};
 if(echoes.length>1)unresolvedEcho=echoNeed('requested independent server echo is ambiguous in the observed owning-summary inventory');
 let echo=unresolvedEcho?undefined:echoes[0];
 if(echo){
  const path=factPath(echo)??`${echoPath}[${arr(summary.values).indexOf(echo)}]`,sp=factPath(summary);
  const intendedSection=P.entity?.sectionId??list?.sectionId;
  const ownershipChannels=[
   {path:`${sp}.ownerId`,observed:summary.ownerId,expected:ownerId},
   {path:`${path}.ownerId`,observed:echo.ownerId,expected:summary.ownerId},
  ];
  if(intendedSection!==undefined||summary.entitySectionId!==undefined||echo.entitySectionId!==undefined){
   ownershipChannels.push({path:`${sp}.entitySectionId`,observed:summary.entitySectionId,expected:intendedSection},
    {path:`${path}.entitySectionId`,observed:echo.entitySectionId,expected:summary.entitySectionId});
  }
  const ownership=corroborateProjection(P,[],ownershipChannels.map(c=>({...c,reason:'nested summary values must belong to their owning summary and the intended entity/population'})));
  ownershipFailures.push(...ownership.failures);
 }
 const needsAddress=!echo&&!unresolvedEcho,binding=f.addressBinding;
 if(needsAddress||binding!==undefined){
  const currentAddress=P.location?.href??P.address?.href;
  const admitted=context.freshness?.route==='F-DOC'&&arr(context.freshness?.predicateRoutes).some(route=>route.obligationId===O.id&&route.accepted===true);
  const type=O.kind==='COUNTFIELD'?'number':O.kind==='DATEFIELD'?'date':'string';const addressValue=O.kind==='DATEFIELD'?strictDate(dateInput(f,{rawText:f.rawText??String(f.value)}),context.binding?.anchor,{context:'form'})?.date:f.value;
  const bindingObject=binding&&typeof binding==='object'&&!Array.isArray(binding);
  const hasPath=bindingObject&&Object.hasOwn(binding,'path'),path=needsAddress||hasPath?binding?.path:undefined,pathShape=Array.isArray(path)&&path.length>0&&path.every(part=>typeof part==='string'&&part.length>0);
  const pathMatches=pathShape&&exactTypedAddress(currentAddress,[{path,type,value:addressValue}]);
  const bindingChannels=[];
  if(!bindingObject)bindingChannels.push({path:`${fp}.addressBinding`,observed:binding,expected:{role,path:'exact current typed address path'},compare:()=>false,reason:'supplied field address binding must use the reviewed role-bound object encoding'});
  else {
   if(needsAddress||Object.hasOwn(binding,'role'))bindingChannels.push({path:`${fp}.addressBinding.role`,observed:binding.role,expected:role,reason:'field address echo must have the independently requested role'});
   if(needsAddress||hasPath)bindingChannels.push({path:`${fp}.addressBinding.path`,observed:path,expected:{currentAddress,type,value:addressValue},compare:()=>pathMatches,reason:'field address path must select the exact requested typed value'});
   if((needsAddress||hasPath)&&!pathMatches&&Array.isArray(path)){
    const expectedPaths=arr(O.addressLeaves).filter(leaf=>leaf.type===type&&equal(leaf.value,addressValue)&&Array.isArray(leaf.path)).map(leaf=>leaf.path);
    for(const [index,part] of path.entries())if(typeof part!=='string'||!part||!expectedPaths.some(expected=>expected[index]===part))bindingChannels.push({path:`${fp}.addressBinding.path[${index}]`,observed:part,expected:expectedPaths.map(expected=>expected[index]),compare:()=>false,reason:'address path component cannot bind the independently requested typed leaf'});
   }
  }
  const bindingOK=checkedSources(bindingChannels);
  if(needsAddress){
   if(!admitted||!bindingOK||!pathMatches||P.address?.complete!==true||P.address.truncated===true||P.address?.href&&P.address.href!==currentAddress)unresolvedEcho=echoNeed('requested independent server echo is absent from the observed owning-summary inventory and no admitted exact address echo is available');
   else echo={role,label:f.label,value:addressValue,rawText:String(addressValue),nodeId:null,addressEcho:true};
  }
 }
 const ep=echo?(echo.addressEcho?`${fp}.addressBinding`:factPath(echo)??`${echoPath}[${arr(summary?.values).indexOf(echo)}]`):null;
 const sources=[[f,fp],...(echo?[[echo,ep]]:[])];
 let value=f.value,ev=echo?.value,want=O.want;
 const stateFacts=factScope(P,'guard:CLOSED',()=>corroborateControlState(f,{path:fp,requireCommitFlags:false,normalize:normWhole}));
 const failures=[...ownershipFailures,...stateFacts.failures],state=ownershipFailures.length===0&&stateFacts.proven&&f.documentId===P.documentId;
 const demand=(valid,path,observed,expected,reason)=>{if(!valid)failures.push(failure(path,observed,expected,reason));return valid;};
 demand(f.documentId===P.documentId,`${fp}.documentId`,f.documentId,P.documentId,'field belongs to the current document');
 let typed=true;
 if(O.kind==='DATEFIELD'){
  const encodingChecks=sources.map(([source])=>qualifiedSourceEncoding(P,source,['dateReadings']));
  failures.push(...encodingChecks.flatMap(check=>check.failures));typed=encodingChecks.every(check=>check.proven);
  for(const [source,path] of sources){
   const options=source===f?{context:'form'}:undefined;
   const parsed=strictDate(dateInput(source,{rawText:source.rawText??String(source.value)}),context.binding?.anchor,options),parsedValue=strictDate(dateInput(source,{rawText:String(source.value),datetime:undefined}),context.binding?.anchor,options);
   typed=demand(parsed?.strong===true&&parsed?.yearBearing===true,`${path}.rawText`,source.rawText,'strong year-bearing date under the bound anchor','visible source must have one strong date reading')&&typed;
   typed=demand(parsedValue?.day!==undefined&&parsedValue.day===parsed?.day,`${path}.value`,source.value,parsed?.date??'same strong date as visible text','typed date value must corroborate its visible source')&&typed;
   if(source===f)value=parsed?.date;else ev=parsed?.date;
  }
 }else if(O.kind==='COUNTFIELD'){
  for(const [source,path] of sources){
   typed=demand(Number.isInteger(source.value)&&source.value>=0,`${path}.value`,source.value,'nonnegative integer','count source must be a strict nonnegative integer')&&typed;
   typed=demand(strictNumber(source.rawText??source.value)===source.value,`${path}.rawText`,source.rawText,source.value,'visible count text must equal the typed count')&&typed;
  }
  typed=Number.isInteger(want)&&want>=0&&typed;
 }else if(O.kind==='LOCATION'){
  typed=typeof want==='string'&&typed;
  for(const [source,path] of sources){
   typed=demand(typeof source.value==='string',`${path}.value`,source.value,'string','location source must be a whole string')&&typed;
   typed=demand(whole(source.rawText,source.value),`${path}.rawText`,source.rawText,source.value,'visible location text must agree with location value')&&typed;
  }
  demand(f.combobox===false,`${fp}.combobox`,f.combobox,false,'location cannot remain an uncommitted combobox reading');
 }
 const compare=O.kind==='LOCATION'?whole:equal;
 const fieldEqual=demand(compare(value,want),`${fp}.value`,f.value,want,'committed field must equal the requested role-bound value');
 if(!echo){
  const diagnostics=summary?[]:summaryLookupFailures(P,list);
  if(!candidates.length){
   // Keep other role-bound echoes out of this consumer's failure set. A
   // unique retained role, reviewed label, or same-owner actual field value
   // can identify a diagnostic peer; none bypasses the original echo gates.
   const peers=lookup.diagnosticPeers;
   if(peers.length===1){
    const source=peers[0],path=factPath(source)??`${echoPath}[${arr(summary.values).indexOf(source)}]`;
    const operands=[
     ['role',source.role,role,source.role===role],
     ['label',source.label,roleLabels[role],arr(roleLabels[role]).includes(label(source.label))],
     ['serverOwned',source.serverOwned,true,source.serverOwned===true],
     ['documentId',source.documentId,P.documentId,source.documentId===P.documentId],
    ];
    for(const [key,observed,expected,agrees] of operands)if(!agrees)diagnostics.push(summarySourceFailure(`${path}.${key}`,observed,expected,'the independent server-echo search failed this source operand and no admitted address echo is available'));
   }
  }
  // Selector probes also occur under other field obligations. Attach these
  // contextual failures directly to this obligation and CLOSED instead of
  // marking the shared lookup operands invalid for every probing consumer.
  return {proven:false,refuted:false,failures:[...failures,...(unresolvedEcho?.failures??[]),...diagnostics],closedFailures:diagnostics};
 }
 const echoEqual=demand(compare(ev,want),echo.addressEcho?ep:`${ep}.value`,echo.addressEcho?f.addressBinding:echo.value,want,'independent echo must equal the requested role-bound value');
 const coherent=state&&typed&&(O.kind!=='LOCATION'||f.combobox===false);
 return {proven:coherent&&fieldEqual&&echoEqual,refuted:coherent&&compare(value,ev)&&!compare(value,want)&&(O.kind!=='LOCATION'||echo.serverOwned===true&&f.relatedSpelling===false),failures};
}

const sortLabels=[{values:['price low to high','lowest price','cheapest'],field:'price',direction:'asc'},
 {values:['price high to low','highest price'],field:'price',direction:'desc'},
 {values:['highest rated','top rated','rating high to low'],field:'rating',direction:'desc'},
 {values:['newest','latest','most recent'],field:'typed_date',direction:'desc'},
 {values:['oldest','date oldest first'],field:'typed_date',direction:'asc'}];
// Diagnostic peers never replace oneCell's strict role/mirror admission. They
// recover only operands of a failed comparison lookup, using the requested
// role and independently retained structural evidence rather than other cells
// merely belonging to the same member.
function unavailableComparisonSourceFailures(P,member,role){
 const nested=arr(member?.cells),flat=arr(P.cells),facts=[];
 const sources=[...nested.map((cell,index)=>({cell,path:`${factPath(member)}.cells[${index}]`})),
  ...flat.map((cell,index)=>({cell,path:`P.cells[${index}]`}))].filter(({cell})=>ownsCell(cell,member));
 for(const {cell,path} of sources){
  // Counterfactual classification is diagnostic only: the original source
  // must still fail its declared role; it is never returned as a numeric cell.
  const source=typeof cell.structuralSource==='object'?cell.structuralSource?.kind:cell.structuralSource;
  const labelledPeer=(source===undefined||['labelled_pair','exact_label'].includes(source))&&arr(roleLabels[role]).includes(label(cell.roleEvidence?.label??cell.label));
  const rolePeer=cell.role!==role&&(labelledPeer||structuralRole({...cell,role},role,member,P));
  if(cell.role!==role&&!rolePeer)continue;
  facts.push(...structuralCellFailures(cell,member,{role,path,requireOwnerId:member!==P.entity}));
  if(cell.structuralSource===undefined)facts.push(failure(`${path}.structuralSource`,undefined,
   {requestedRole:role,structuralSource:'reviewed classification'},'the requested comparison source lacks its structural classification operand'));
 }
 // Match existing inventory semantics only after that comparison lookup has
 // failed. A global mirror guard here would reject the reviewed optional flat
 // copy of an undisplayed trailing title, which is not a comparison source.
 const candidates=nested.filter(cell=>cell?.role===role&&ownsCell(cell,member));
 if(Array.isArray(P.cells)&&candidates.length===1){
  const peer=candidates[0],counterparts=flat.filter(cell=>typeof peer.nodeId==='string'&&cell?.nodeId===peer.nodeId||cell?.role===role&&ownsCell(cell,member));
  if(!counterparts.length)facts.push(failure(`P.cells[${flat.length}]`,undefined,{nodeId:peer.nodeId,role},
   'the supplied flat inventory lacks the independently observed comparison source at its absent boundary'));
 }
 return [...new Map(facts.map(fact=>[`${fact.path}|${canon(fact.expected)}|${fact.reason}`,fact])).values()];
}
function numericCell(P,member,role,anchor,{requireDimensions=true,failures=[],lookupRequests=[]}={}){
 if(['publication','event','modified','listing_added'].includes(role)&&!qualifiedDateSources(P,member,role,anchor,failures))return null;
 const c=oneCell(P,member,role);if(!c){lookupRequests.push({member,role});return null;}
 const values=cellSourceMirrors(P,member,c).map(source=>{
  if(['publication','event','modified','listing_added'].includes(role)){const date=strictDate(source,anchor);return date?.strong?{value:date.day,unit:'day',currency:null,basis:role,scale:null}:null;}
  const encoding=qualifiedSourceEncoding(P,source,['localeWitness','localeWitnesses']);failures.push(...encoding.failures);if(!encoding.proven)return null;
  const path=factPath(source),rawText=source.rawText,value=strictNumber(rawText),channels=[];
  channels.push({path:`${path}.rawText`,observed:rawText,expected:'complete finite numeric text',compare:()=>finite(value),reason:'numeric comparison must parse the entire displayed value without loss'});
  for(const key of ['unitMark','currency','unit'])if(source[key]!==undefined)channels.push({path:`${path}.${key}`,observed:source[key],expected:{compatibleWith:rawText},compare:mark=>{
   if(typeof mark!=='string'||!mark.trim()||!finite(value)||strictNumber(rawText,undefined,mark)!==value)return false;
   if(key!=='unitMark')return true;
   // Plain digits carry no visible currency to contradict an arbitrary mark.
   // Bind this optional spelling to the independently supplied page dimension.
   const canonical=value=>{if(typeof value!=='string'||!value.trim())return null;const token=value.normalize('NFKC').trim().toUpperCase();return {'$':'USD','US$':'USD','€':'EUR','£':'GBP','¥':'JPY','₹':'INR','₩':'KRW'}[token]??token;};
   const dimension=source.currency??source.unit;
   return canonical(dimension)!==null&&canonical(mark)===canonical(dimension);
  },reason:key==='unitMark'?'each supplied numeric mark must agree with both the displayed number and its independent canonical currency or unit':'each supplied numeric dimension must independently agree with the displayed numeric value'});
  if(source.typedValue!==undefined)channels.push({path:`${path}.typedValue`,observed:source.typedValue,expected:value,compare:actual=>finite(value)&&actual===value,reason:'typed value must equal the independently parsed whole displayed number'});
  if(requireDimensions)for(const key of ['unit','basis',...(role==='price'?['currency']:[]),...(role==='rating'?['scale']:[])])if(!present(source[key]))channels.push({path:`${path}.${key}`,observed:source[key],expected:'explicit comparison dimension',compare:()=>false,reason:'numeric comparison requires all role-specific page dimensions'});
  const checked=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],channels));failures.push(...checked.failures);if(!checked.proven)return null;
  return {value,unit:source.unit,currency:source.currency??null,basis:source.basis,scale:source.scale??null};
 });
 return values.length&&values.every(Boolean)?values[0]:null;
}
function sortFacts(O,contract,P,context,d){
 const s=P.sort;if(!s)return {failures:[failure('P.sort',s,'committed sort source','requested sort source is absent')]};const stateFacts=factScope(P,'guard:CLOSED',()=>corroborateControlState(s,{path:'P.sort',scalarValue:s.label,requireCommitFlags:false,normalize:normWhole}));
 const map=sortLabels.find(x=>x.values.includes(label(s.label)));if(!map)return {failures:[...stateFacts.failures,failure('P.sort.label',s.label,sortLabels.flatMap(x=>x.values),'sort label has no reviewed whole-value comparison class')]};
 const canonicalOrder={price_ascending:['price','asc'],price_descending:['price','desc'],rating_descending:['rating','desc'],typed_date_descending:['typed_date','desc'],typed_date_ascending:['typed_date','asc']}[contract.order?.kind];
 const field=O.field??O.want?.field??contract.order?.field??canonicalOrder?.[0];const direction=O.direction??O.want?.direction??contract.order?.direction??canonicalOrder?.[1];
 const actualField=map.field==='typed_date'?(s.dateRole??s.field):map.field;
 const requestField=field==='typed_date'?(O.role??s.dateRole):field;
 const exact=actualField===requestField&&map.direction===direction;
 const channels=[];
 const fieldDescriptor=map.field==='typed_date'?[map.field,actualField]:[map.field];
 const fieldMatches=value=>fieldDescriptor.includes(value);
 if(context.requireTerminalIdentity===true||Object.hasOwn(s,'field'))channels.push({path:'P.sort.field',observed:s.field,expected:fieldDescriptor.length===1?fieldDescriptor[0]:fieldDescriptor,compare:fieldMatches,reason:'declared sort field must agree with the closed label class and its typed date-role refinement'});
 if(context.requireTerminalIdentity===true||Object.hasOwn(s,'direction'))channels.push({path:'P.sort.direction',observed:s.direction,expected:map.direction,reason:'declared sort direction must agree with the committed visible sort label'});
 if(map.field==='typed_date'){
  const key=s.dateRole!==undefined?'dateRole':'field',dateRoles=['publication','event','modified','listing_added'];
  channels.push({path:`P.sort.${key}`,observed:s[key],expected:{oneOf:dateRoles,requestedRole:requestField},compare:value=>dateRoles.includes(value)&&value===requestField,reason:'typed date-role refinement must be a supported date role and agree with the requested comparison role'});
  if(key==='field'&&!dateRoles.includes(s.field))channels.push({path:'P.sort.dateRole',observed:s.dateRole,expected:{oneOf:dateRoles,requestedRole:requestField},compare:()=>false,reason:'the failed typed-date field fallback also requires its absent explicit date-role operand'});
 }
 const b=s.addressBinding;
 if(b!==undefined){
  const path='P.sort.addressBinding',sameSort=value=>{const alias=sortLabels.find(x=>x.values.includes(label(value)));return !!alias&&alias.field===map.field&&alias.direction===map.direction;};
  if(b?.role!==undefined)channels.push({path:`${path}.role`,observed:b.role,expected:'sort',reason:'supplied address role must bind the committed sort'});
  for(const key of ['value','label','rawText','text'].filter(key=>key==='value'||b?.[key]!==undefined))channels.push({path:`${path}.${key}`,observed:b?.[key],expected:s.label,compare:sameSort,reason:'supplied address value must agree with the committed visible sort'});
  if(b?.field!==undefined)channels.push({path:`${path}.field`,observed:b.field,expected:fieldDescriptor.length===1?fieldDescriptor[0]:fieldDescriptor,compare:fieldMatches,reason:'supplied address field must agree with the committed sort class and date-role refinement'});
  if(b?.direction!==undefined)channels.push({path:`${path}.direction`,observed:b.direction,expected:map.direction,reason:'supplied address direction must agree with the committed sort'});
  if(b?.type!==undefined)channels.push({path:`${path}.type`,observed:b.type,expected:'string',reason:'closed sort labels use an exact typed string address value'});
  const href=P.location?.href??P.address?.href,address=addressLeaves(href),matchingLeaves=address.leaves.filter(leaf=>equal(leaf.path,b?.path)&&whole(leaf.value,b?.value));
  if(b?.multiplicity!==undefined)channels.push({path:`${path}.multiplicity`,observed:b.multiplicity,expected:matchingLeaves.length,reason:'supplied address multiplicity must agree with the complete current URL leaf multiset'});
  if(b?.occurrence!==undefined){const occurrences=matchingLeaves.map(leaf=>leaf.occurrence);channels.push({path:`${path}.occurrence`,observed:b.occurrence,expected:occurrences.length===1?occurrences[0]:occurrences,compare:value=>Number.isSafeInteger(value)&&occurrences.includes(value),reason:'supplied address occurrence must identify the matching path and value in the current URL'});}
  const pathMatches=Array.isArray(b?.path)&&b.path.length>0&&exactTypedAddress(address,[{path:b.path,value:b?.value,type:'string',multiplicity:b?.multiplicity??1}]);
  channels.push({path:`${path}.path`,observed:b?.path,expected:{href,value:b?.value,type:'string',multiplicity:b?.multiplicity??1},compare:()=>pathMatches,reason:'supplied address path must carry exactly the committed sort value in the current URL'});
  const declaredPaths=arr(O.addressLeaves).filter(leaf=>leaf.type==='string'&&sameSort(leaf.value)&&Array.isArray(leaf.path)).map(leaf=>leaf.path);
  const expectedPaths=declaredPaths.length?declaredPaths:address.leaves.filter(leaf=>sameSort(leaf.value)).map(leaf=>leaf.path);
  channels.push(...addressPathFailures(`${path}.path`,b?.path,expectedPaths,pathMatches));
  for(const key of ['value','label','rawText','text','field','direction','type','multiplicity','occurrence'])if(b?.[key]!==undefined)rejectedScalarEncoding(channels,`${path}.${key}`,b[key]);
 }
 const coherence=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,b!==undefined?[{path:'P.sort.addressBinding',value:b}]:[],channels));
 const numericFailures=d.members.map(()=>[]),comparisonLookupRequests=[];
 const values=d.members.map((m,index)=>numericCell(P,m,actualField,context.binding?.anchor,{failures:numericFailures[index],lookupRequests:comparisonLookupRequests}));
 const allComparable=values.length>0&&values.every(Boolean)&&values.every(v=>equal({...v,value:0},{...values[0],value:0}));
 const comparisonFailures=numericFailures.flat();
 if(!exact)comparisonFailures.push(failure('P.sort.label',s.label,{field:requestField,direction},'committed sort class must exactly equal the requested field and direction'));
 const comparisonCells=d.members.map(m=>oneCell(P,m,actualField));
 for(const [index,v] of values.entries()){
  const cell=comparisonCells[index],path=factPath(cell)??`${listPath(P,d.list)}.members[${index}].cells`;
  if(!v&&cell&&!numericFailures[index].length)for(const key of ['rawText','typedValue','unit','currency','basis','scale','unitMark'].filter(key=>key==='rawText'||key==='unit'||key==='basis'||cell[key]!==undefined))comparisonFailures.push(failure(`${path}.${key}`,cell[key],{role:actualField,readableTypedComparison:true},'comparison value must have one complete compatible typed reading'));
  if(v)for(const key of ['unit','currency','basis','scale']){
   const peers=values.filter((peer,peerIndex)=>peer&&peerIndex!==index&&!equal(v[key],peer[key])&&v[key]!==peer[key]);
   if(peers.length)for(const source of cellSourceMirrors(P,d.members[index],cell))comparisonFailures.push(failure(`${factPath(source)}.${key}`,source[key],{agreeWithEveryPeer:peers.map(peer=>peer[key])},'comparison dimensions must agree symmetrically; the first peer is not an independent authority'));
  }
 }
 if(allComparable)for(const [index,member] of d.members.entries())for(const [key,expected] of [['materialised',true],['skeleton',false],['undrawn',false]])
  if(member[key]!==expected)comparisonFailures.push(failure(`${listPath(P,d.list)}.members[${index}].${key}`,member[key],expected,'every typed comparison peer must be completely materialized'));
 let inversions=0;if(allComparable)for(let i=0;i<values.length;i++)for(let j=i+1;j<values.length;j++)if(map.direction==='asc'?values[i].value>values[j].value:values[i].value<values[j].value){
 inversions++;
  for(const index of [i,j]){const cell=comparisonCells[index],path=factPath(cell)??`${listPath(P,d.list)}.members[${index}].cells`;for(const key of ['rawText','typedValue'].filter(key=>key==='rawText'||cell?.[key]!==undefined))comparisonFailures.push(failure(`${path}.${key}`,cell?.[key],{direction:map.direction,earlierValue:values[i].value,laterValue:values[j].value},'observed typed comparison pair is inverted under the committed order'));}
 }
 if(comparisonFailures.length)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],comparisonFailures.map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false}))));
 const sequenceRecords=arr(P.records).filter(r=>r.kind==='S1'&&r.listId===d.list?.id);
 const sequenceCoherence=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,sequenceRecords.map(r=>({path:factPath(r),value:r,requireComplete:true})),
  sequenceRecords.flatMap(r=>Object.entries({documentId:P.documentId,documentGeneration:P.read?.documentGeneration,field:actualField,direction:map.direction,memberIdentityTuples:d.members.map(identity)})
   .flatMap(([key,expected])=>[{path:`${factPath(r)}.${key}`,observed:r[key],expected},...(key==='memberIdentityTuples'?exactOperandDifferences(`${factPath(r)}.${key}`,r[key],expected):[])]))));
 const sequenceReceipt=sequenceRecords.length>0&&sequenceCoherence.proven;
 const allUnreadable=values.length>0&&values.every(v=>v===null);
 if(allUnreadable&&!sequenceRecords.length){
  const candidates=arr(P.records).filter(r=>r.listId===d.list?.id||r.kind==='S1');
  for(const record of candidates)for(const [key,expected] of [['kind','S1'],['listId',d.list?.id]])if(record[key]!==expected)
   sequenceCoherence.failures.push(failure(`${factPath(record)}.${key}`,record[key],expected,'unreadable comparison values require an independent S1 record for this list'));
  if(!candidates.length)sequenceCoherence.failures.push(failure('P.records',P.records,{kind:'S1',listId:d.list?.id},'unreadable comparison values have no independent S1 record'));
 }
 const comparableProof=d.list?.readComplete===true&&values.length>=3&&allComparable&&comparisonFailures.length===0&&inversions===0;
 const proven=stateFacts.proven&&coherence.proven&&sequenceCoherence.proven&&exact&&(comparableProof||(allUnreadable&&sequenceReceipt));
 const refuted=stateFacts.proven&&coherence.proven&&sequenceCoherence.proven&&!!b&&!exact;
 // Keep the admitted allUnreadable + S1 route byte-for-byte in the truth
 // predicate above. New diagnostic traversal and CLOSED facts occur only
 // after SORT has already failed; diagnostic candidates never supply proof.
 const lookupFailures=proven?[]:comparisonLookupRequests.flatMap(({member,role})=>unavailableComparisonSourceFailures(P,member,role));
 if(lookupFailures.length)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],lookupFailures.map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false}))));
 return {proven,refuted,allComparable,values,comparisonLookupRequests,comparisonFailuresByMember:numericFailures,field:actualField,direction:map.direction,failures:[...stateFacts.failures,...coherence.failures,...sequenceCoherence.failures,...(proven?[]:[...comparisonFailures,...lookupFailures])]};
}
function attrFacts(O,contract,P,context,d){
 const role=O.role,required=selection(contract).kind==='PICK'?d.answered:d.required,failures=[];
 if(!role||!required.length)return {failures:[failure(...populationOperand(P),{requiredRole:role},'requested attribute has no uniquely bound answer population')]};
 let proven=true,refuted=false;
 for(const member of required){
  const candidates=cellsOf(P,member).filter(c=>c.role===role),cell=oneCell(P,member,role),rows=arr(context.rows).filter(row=>sameTuple(row,member));
  // Structural role may reject the source before oneCell can return it. Preserve
  // the exact conflicting typed dimensions from that observed candidate.
  for(const logicalCell of candidates)for(const candidate of cellSourceMirrors(P,member,logicalCell)){
   const sourceFailures=structuralCellFailures(candidate,member,{role,requireOwnerId:true});
   if(sourceFailures.length){proven=false;failures.push(...sourceFailures);factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],sourceFailures.map(fact=>({...fact,compare:()=>false}))));}
   for(const path of cellDiagnosticPaths(P,candidate)){
   for(const key of ['unit','currency','basis','scale'])if(present(O[key])&&!(key==='scale'&&O[key]==='preserve_page_scale')&&!equal(O[key],candidate[key]))failures.push(failure(`${path}.${key}`,candidate[key],O[key],'owned attribute dimension must equal the requested dimension'));
   if(present(O.label)&&label(O.label)!==label(candidate.roleEvidence?.label??candidate.label))failures.push(failure(`${path}.roleEvidence.label`,candidate.roleEvidence?.label??candidate.label,O.label,'attribute label must equal the requested whole label'));
   if(!structuralRole(candidate,role,member,P)&&!sourceFailures.length&&!failures.some(f=>f.path.startsWith(path+'.')))failures.push(failure(`${path}.structuralSource`,candidate.structuralSource,{ownedRole:role},'candidate cell lacks the requested positive structural role'));
   }
  }
  if(!cell||rows.length!==1){proven=false;if(!candidates.length)failures.push(failure('P.cells',P.cells,{role,member:identity(member),count:1},'requested owned attribute cell is absent'));if(rows.length!==1)failures.push(failure('context.rows',rows,{member:identity(member),count:1},'requested member must have exactly one answer row'));continue;}
  const numeric=O.scale==='preserve_page_scale'||(['price','rating','exact_label'].includes(role)||role.startsWith('exact_label:'))&&['unit','currency','typedValue','unitMark','scale'].some(key=>Object.hasOwn(cell,key));
  if(numeric){const numericFailures=[];if(!numericCell(P,member,role,context.binding?.anchor,{requireDimensions:O.scale==='preserve_page_scale',failures:numericFailures})){proven=false;failures.push(...numericFailures);if(!numericFailures.length)for(const source of cellSourceMirrors(P,member,cell))for(const key of ['rawText','typedValue','unit','currency','basis','scale','unitMark'].filter(key=>key==='rawText'||source[key]!==undefined))failures.push(failure(`${factPath(source)}.${key}`,source[key],'complete typed value with page dimensions','requested numeric attribute dimensions cannot be preserved'));}}
  if(['unit','currency','basis','scale'].some(k=>present(O[k])&&!(k==='scale'&&O[k]==='preserve_page_scale')&&!equal(O[k],cell[k]))||present(O.label)&&label(O.label)!==label(cell.roleEvidence?.label??cell.label)){proven=false;}
  const slots=arr(rows[0].cells).filter(s=>s.role===role);
  if(slots.length!==1){proven=false;if(slots.length===0)refuted=true;failures.push(failure('context.rows',rows,{member:identity(member),role,count:1},'answer row must consume exactly one requested role'));continue;}
  const text=slots[0].text??slots[0].rawText;
  const collision=arr(P.cells).some(c=>c?.nodeId!==cell.nodeId&&normWhole(c?.rawText)===normWhole(cell.rawText)&&normWhole(c?.rawText,{caseSensitive:true})!==normWhole(cell.rawText,{caseSensitive:true}));
  for(const source of cellSourceMirrors(P,member,cell)){
   if(member===P.entity&&source.entitySectionId!==member.sectionId){proven=false;failures.push(failure(`${factPath(source)}.entitySectionId`,source.entitySectionId,member.sectionId,'every entity-owned attribute source must name the identified section'));}
   const equality=normWhole(text,{caseSensitive:collision})===normWhole(source.rawText,{caseSensitive:collision});
   if(!equality){proven=false;refuted=true;failures.push(failure(`${factPath(source)}.rawText`,source.rawText,text,'answer must equal the complete owned cell text'));}
  }
 }
 return {proven,refuted,failures};
}
export function phoneStructuralRole(cell){
 const source=typeof cell?.structuralSource==='object'?cell.structuralSource?.kind:cell?.structuralSource;
 return source==='tel_link'||source==='semantic_itemprop'&&cell?.roleEvidence?.itemprop==='telephone'||source==='labelled_pair'&&arr(roleLabels.phone).includes(label(cell?.roleEvidence?.label??cell?.label));
}
function phoneFacts(P,contract,d,failures=[],{requireTerminalIdentity=false}={}){
 const O=arr(contract.obligations).find(o=>o.kind==='ENTITY')??contract.entity;
 const identified=!!O&&entityIdentity(P.entity,O,arr(P.cells),{failures,requireTerminalIdentity});
 if(!identified)failures.push(failure('P.entity',P.entity,O,'phone requires the requested positively identified entity'));
 const e=P.entity;
 if(!e?.sectionId)return false;
 const candidates=arr(P.cells).filter(c=>c?.entitySectionId===e.sectionId&&c?.role==='phone');if(candidates.length!==1){failures.push(failure('P.cells',P.cells,{entitySectionId:e.sectionId,role:'phone',count:1},'phone requires one uniquely owned contact cell'));return false;}
 const logical=cellsOf(P,e).filter(cell=>cell.role==='phone');
 if(logical.length!==1){failures.push(failure('P.cells',P.cells,{entitySectionId:e.sectionId,role:'phone',count:1},'phone source mirrors must identify one consistent owned contact cell'));return false;}
 const checks=cellSourceMirrors(P,e,logical[0]).map(c=>{
 const failureStart=failures.length;
 const path=factPath(c)??`P.cells[${arr(P.cells).indexOf(c)}]`;
 const section=c.entitySectionId===e.sectionId;
 if(!section)failures.push(failure(`${path}.entitySectionId`,c.entitySectionId,e.sectionId,'every contact source must belong to the identified entity section'));
 const role=phoneStructuralRole(c);
 if(!role)failures.push(failure(`${path}.structuralSource`,c.structuralSource,'tel_link, telephone itemprop or labelled phone pair','phone cell lacks positive structural contact role'));
 const ownerChannels=[['contactOwnerId',c.contactOwnerId],['roleEvidence.contactOwnerId',c.roleEvidence?.contactOwnerId]].filter(([,v])=>v!==undefined);
 const ownerCheck=corroborateWitness({channels:ownerChannels.map(([key,observed])=>({path:`${path}.${key}`,observed,expected:e.sectionId}))});
 const contactOwned=ownerChannels.length>0&&ownerCheck.proven;failures.push(...ownerCheck.failures);
 if(!ownerChannels.length)for(const key of ['contactOwnerId','roleEvidence.contactOwnerId'])failures.push(failure(`${path}.${key}`,undefined,e.sectionId,'phone contact ownership is absent'));
 const vetoes=['call to book','call us','reservations','customer service','toll-free','toll free','support','sales','platform','booking'];
 let veto=false;
 for(const [key,value] of [['linkText',c.linkText],['label',c.label],['holdingSentence',c.holdingSentence],['owningContactBlock',c.owningContactBlock],['roleEvidence.label',c.roleEvidence?.label]]){
  const text=textLeaves(value).map(normWhole).join(' ');
  if(vetoes.some(v=>text.includes(v))){veto=true;failures.push(failure(`${path}.${key}`,value,'direct entity contact without reservation, booking or platform context','phone context explicitly denotes a prohibited contact purpose'));}
 }
 if(!c.nodeId)failures.push(failure(`${path}.nodeId`,c.nodeId,'nonempty source node','phone source identity is absent'));
 if(typeof c.rawText!=='string'||!c.rawText.trim())failures.push(failure(`${path}.rawText`,c.rawText,'nonempty whole phone text','phone source text is absent'));
 factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],failures.slice(failureStart).map(fact=>({...fact,compare:()=>false}))));
 return section&&role&&contactOwned&&c.nodeId&&typeof c.rawText==='string'&&!!c.rawText.trim()&&!veto;
 });
 return identified&&checks.length>0&&checks.every(Boolean);
}
function identitySourceFailures(source,path,expected,reason){
 const failures=[],tuple=source?.identityTuple;
 if(!tuple||typeof tuple!=='object')return [failure(`${path}.identityTuple`,tuple,expected,reason)];
 for(const key of ['kind','title',...(tuple.kind==='place'?['hrefs']:['identifier'])])failures.push(failure(`${path}.identityTuple.${key}`,tuple[key],expected,reason));
 for(const [key,want] of [['identityComplete',true],['truncated',false]])if(source[key]!==want)failures.push(failure(`${path}.${key}`,source[key],want,'identity source must be complete and untruncated'));
 return failures;
}
// This only explains an already-failed singleton identity join. It cannot
// admit an offer: singleton still uses normalizedIdentity/sameMember below.
function singletonIdentityFailures(source,path,members,memberPaths){
 const failures=[],tuple=source?.identityTuple,add=(suffix,value,expected,reason)=>failures.push(failure(`${path}${suffix}`,value,expected,reason));
 for(const [key,want] of [['identityComplete',true],['truncated',false]])if(source[key]!==want)add(`.${key}`,source[key],want,'offer identity must be complete and untruncated');
 for(const key of ['volatile','nonceHref'])if(source[key])add(`.${key}`,source[key],false,'volatile or nonce offer identity cannot bind the population');
 if(!tuple||typeof tuple!=='object')return [...failures,failure(`${path}.identityTuple`,tuple,'complete identity tuple','offer identity requires its observed tuple')];
 if(!['place','identifier'].includes(tuple.kind))add('.identityTuple.kind',tuple.kind,['place','identifier'],'offer identity requires a supported tuple kind');
 if(source.keyKind&&source.keyKind!==tuple.kind)add('.keyKind',source.keyKind,tuple.kind,'supplied offer key kind must agree with its identity tuple');
 if(tuple.truncated)add('.identityTuple.truncated',tuple.truncated,false,'offer identity tuple must not be truncated');
 if(!normWhole(tuple.title))add('.identityTuple.title',tuple.title,'nonempty whole title','offer identity requires its whole title');
 if(tuple.kind==='identifier'&&!normWhole(tuple.identifier,{caseSensitive:true}))add('.identityTuple.identifier',tuple.identifier,'nonempty stable identifier','offer identity requires its stable identifier');
 if(tuple.kind==='place'){
  if(!Array.isArray(tuple.hrefs)||!tuple.hrefs.length)add('.identityTuple.hrefs',tuple.hrefs,'nonempty complete href inventory','place offer identity requires its full href inventory');
  else for(const [index,href] of tuple.hrefs.entries()){
   let valid=typeof href==='string'&&href.length>0;
   if(valid)try{const url=new URL(href);valid=['http:','https:'].includes(url.protocol)&&!url.username&&!url.password;}catch{valid=false;}
   if(!valid)add(`.identityTuple.hrefs[${index}]`,href,'whole HTTP(S) href without credentials','place offer identity requires a valid whole href');
  }
 }
 // Ignore only the outer admission flags while diagnosing tuple comparisons;
 // their failed operands were retained above. A unique peer must agree on an
 // independently retained full title, stable identifier or complete href list.
 const actual=normalizedIdentity({identityTuple:tuple,identityComplete:true,truncated:false});
 const peers=actual?members.map((member,index)=>({member,index,identity:identity(member)})).filter(peer=>peer.identity?.kind===actual.kind&&
  (peer.identity.title===actual.title||actual.kind==='identifier'&&peer.identity.identifier===actual.identifier||actual.kind==='place'&&equal(peer.identity.hrefs,actual.hrefs))):[];
 if(peers.length===1){
  const peer=peers[0],expected=peer.identity,peerPath=memberPaths[peer.index];
  const difference=(key,left,right,observed,retained)=>{
   if(equal(left,right))return;
   add(`.identityTuple.${key}`,observed,right,'offer identity operand must agree with the independently identified population member');
   failures.push(failure(`${peerPath}.identityTuple.${key}`,retained,left,'population identity operand must agree with its independently identified offer'));
  };
  difference('kind',actual.kind,expected.kind,tuple.kind,peer.member.identityTuple.kind);
  difference('title',actual.title,expected.title,tuple.title,peer.member.identityTuple.title);
  if(actual.kind==='identifier')difference('identifier',actual.identifier,expected.identifier,tuple.identifier,peer.member.identityTuple.identifier);
  else for(let index=0;index<Math.max(actual.hrefs.length,expected.hrefs.length);index++)
   difference(`hrefs[${index}]`,actual.hrefs[index],expected.hrefs[index],tuple.hrefs[index],peer.member.identityTuple.hrefs[index]);
 }
 if(!failures.length)failures.push(failure(`${path}.identityTuple`,tuple,{oneOf:members.map(identity),unique:true},'offer identity must bind exactly one observed population member; no unique diagnostic peer is available'));
 return failures;
}
function comparisonSourceFailures(P,member,role,expected,reason,{valuesOnly=false}={}){
 const cells=[...arr(P.cells),...arr(member?.cells)].filter(c=>c?.role===role&&ownsCell(c,member));
 if(!cells.length)return [failure(`${factPath(member)??`P.lists[${arr(P.lists).findIndex(l=>arr(l.members).includes(member))}].members[${arr(P.lists).flatMap(l=>arr(l.members)).indexOf(member)}]`}.cells`,member?.cells,{role,readableTypedValue:true},reason)];
 const facts=[];
 for(const cell of cells)for(const path of cellDiagnosticPaths(P,cell)){
  const keys=['rawText',...(cell.typedValue!==undefined?['typedValue']:[])];
  if(!valuesOnly){
   if(['publication','event','modified','listing_added'].includes(role)){if(cell.datetime!==undefined)keys.push('datetime');for(const key of ['calendar','localeWitness','numberingSystem'])if(cell[key]!==undefined)keys.push(key);}
   else keys.push('unit','basis',...(role==='price'?['currency']:[]),...(role==='rating'?['scale']:[]));
  }
  for(const key of keys)facts.push(failure(`${path}.${key}`,cell[key],expected,reason));
 }
 return [...new Map(facts.map(f=>[`${f.path}|${canon(f.expected)}|${f.reason}`,f])).values()];
}
function singleton(contract,P,d,failures=[],rows,closedFailures=[]){
 if(!contract.singletonOfferRequired)return true;
 let valid=true,identityBindingsValid=true;const failureStart=failures.length;
 const demand=(condition,path,observed,expected,reason)=>{if(!condition){valid=false;failures.push(failure(path,observed,expected,reason));}return condition;};
 const universe=d.list,up=listPath(P,universe);
 if(!universe){demand(false,...populationOperand(P),'one fully observed offer population','singleton offer requires a uniquely bound population');}
 else {
  for(const [key,want] of [['universeComplete',true],['next',false],['more',false],['undrawn',false]])demand(universe[key]===want,`${up}.${key}`,universe[key],want,'singleton qualification requires the whole finite population');
  if(!(universe.total===d.members.length||universe.endMarker===true)){
   demand(false,`${up}.total`,universe.total,d.members.length,'singleton universe needs an exact total or positive end marker');
   demand(false,`${up}.endMarker`,universe.endMarker,true,'singleton universe needs an exact total or positive end marker');
  }
 }
 const offers=arr(P.offers),offerPaths=offers.map((offer,index)=>factPath(offer)??`P.offers[${index}]`),memberPaths=d.members.map((member,index)=>factPath(member)??`${up}.members[${index}]`);
 demand(offers.length>0,'P.offers',P.offers,'nonempty complete offer inventory','singleton offer inventory is absent or empty');
 demand(offers.length===d.members.length,'P.offers',P.offers,{count:d.members.length},'offer inventory must have exactly the observed member cardinality');
 const window=contract.population?.window??arr(contract.obligations).find(o=>o.kind==='WINDOW'),dateRole=window?.role??window?.dateRole;
 if(!d.allDecided){
  valid=false;
  for(const [index,member] of d.members.entries())if(!d.eligibility[index]?.decided){
   const mp=factPath(member)??`${up}.members[${index}]`,info=d.eligibility[index]?.organic;
   if(!info?.knownOrganic)for(const key of ['markers','ownerPathLabels','ownAttributes','text','ownerId','templateShape','badgeVariance'])if(member[key]!==undefined||['markers','ownerPathLabels','ownerId','templateShape','badgeVariance'].includes(key))failures.push(failure(`${mp}.${key}`,member[key],'positive decided organic eligibility','singleton qualification cannot omit a member with undecided organic eligibility'));
   if(dateRole)failures.push(...comparisonSourceFailures(P,member,dateRole,{allReadingsDecided:true},'singleton qualification requires a decided date for every observed member'));
  }
 }
 for(const [index,offer] of offers.entries()){
  const op=offerPaths[index];
  if(!offer||typeof offer!=='object'||Array.isArray(offer)){identityBindingsValid=false;demand(false,op,offer,'offer source object','singleton offer source is malformed');continue;}
  for(const key of ['scopeComplete','materialised'])demand(offer[key]===true,`${op}.${key}`,offer[key],true,'every observed offer must be completely scoped and materialized');
  const encoding=qualifiedSourceEncoding(P,offer,['dateFieldGeneration','qualifyingPredicate']);if(!encoding.proven){valid=false;failures.push(...encoding.failures);}
  const matches=d.members.filter(m=>sameMember(offer,m));
  if(!identity(offer)||matches.length!==1){valid=false;identityBindingsValid=false;failures.push(...singletonIdentityFailures(offer,op,d.members,memberPaths));}
  if(P.entity?.sectionId)demand(offer.entitySectionId===P.entity.sectionId,`${op}.entitySectionId`,offer.entitySectionId,P.entity.sectionId,'every offer must belong to the bound entity section');
  demand(offer.kind===contract.singletonOfferType,`${op}.kind`,offer.kind,contract.singletonOfferType,'every offer kind must equal the requested singleton type');
 }
 for(const [index,member] of d.members.entries()){
  const matched=offers.filter(offer=>sameMember(offer,member));
  if(matched.length!==1){valid=false;if(identityBindingsValid||matched.length>1){failures.push(...identitySourceFailures(member,memberPaths[index],{offerMatches:1},'every population member requires exactly one full-identity offer'));for(const offer of matched)failures.push(...identitySourceFailures(offer,offerPaths[offers.indexOf(offer)],{uniqueOfferFor:identity(member)},'duplicate offers cannot alias the same population member'));}}
 }
 const typedOffers=offers.filter(o=>o&&typeof o==='object'&&!Array.isArray(o));
 const types=typeWitness(contract.singletonOfferType,{members:typedOffers,allMembers:typedOffers,listId:d.list?.id,failures,memberPaths:typedOffers.map(o=>offerPaths[offers.indexOf(o)]),memberInventoryPath:'P.offers',memberInventoryValue:P.offers});if(!types)valid=false;
 const qualifying=offers.filter(o=>{const index=d.members.findIndex(m=>sameMember(o,m));return d.eligibility[index]?.strong===true;});
 if(qualifying.length!==1){
  valid=false;
  const candidates=qualifying.length?qualifying:offers;
  if(identityBindingsValid||qualifying.length>1)for(const offer of candidates){const index=d.members.findIndex(m=>sameMember(offer,m));failures.push(...identitySourceFailures(offer,offerPaths[offers.indexOf(offer)],{stronglyQualifyingOffers:1},'singleton requires exactly one strongly qualifying offer'));if(index>=0&&dateRole)failures.push(...comparisonSourceFailures(P,d.members[index],dateRole,{stronglyQualifyingOffers:1},'observed occurrence contributes to a non-singleton qualifying population'));}
 }
 if(d.answered.length!==1){
  // Cardinality is independent of the identity join. Carry the actual derived
  // row inventory directly; it is not a path in the projection membrane.
  const countFailure=failure('context.rows',rows,{exactly:1},'singleton answer binding requires exactly one independently bound row');
  failures.push(countFailure);closedFailures.push(countFailure);
 }
 const answerMatches=sameMember(qualifying[0],d.answered[0]);
 if(d.answered.length!==1||!answerMatches){
  valid=false;
  if(!answerMatches&&(identityBindingsValid||qualifying.length===1)){
   for(const offer of qualifying)failures.push(...identitySourceFailures(offer,offerPaths[offers.indexOf(offer)],{answerMustEqual:identity(offer)},'answer must consume the unique qualifying offer identity'));
   for(const member of d.answered)failures.push(...identitySourceFailures(member,factPath(member)??`${up}.members[${d.members.indexOf(member)}]`,{uniqueQualifyingIdentity:identity(qualifying[0])},'answer identity differs from the required singleton offer'));
  }
 }
 const sourceFailures=failures.slice(failureStart);
 if(sourceFailures.length)factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],sourceFailures.map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false}))));
 return valid;
}

function obligationSources(O,P){
 const sources=[];
 const add=(path,value)=>{if(value!==undefined&&value!==null)sources.push({path,value,requireComplete:path!=='P.entity'&&path!=='P.location'&&!/^P\.lists\[\d+\]$/u.test(path)});};
 const many=(path,values,predicate=()=>true)=>arr(values).forEach((value,i)=>{if(predicate(value))add(`${path}[${i}]`,value);});
 if(['FILTER','RANGE'].includes(O.kind)){
  many('P.controls',P.controls,c=>facetEqual(c.label??c.groupLabel,O.name));
  many('P.records',P.records,r=>facetEqual(r.role??r.label,O.name));
 }
 if(['DATEFIELD','COUNTFIELD','LOCATION'].includes(O.kind)){
  many('P.fields',P.fields,f=>f.role===(O.role??'location'));
  many('P.summary',P.summary);
  arr(P.summary).forEach((s,i)=>many(`P.summary[${i}].values`,s.values,v=>v.role===(O.role??'location')));
 }
 if(['ENTITY','PHONE'].includes(O.kind)){
  add('P.entity',P.entity);many('P.entity.identityNodes',P.entity?.identityNodes);many('P.entity.addressPairs',P.entity?.addressPairs);
 }
 if(['SECTION','TYPE'].includes(O.kind)){
  many('P.heading.h1',P.heading?.h1);many('P.title.segments',P.title?.segments);many('P.currentNav',P.currentNav);
 }
 if(['TYPE','QUERY'].includes(O.kind))many('P.summary',P.summary);
 if(O.kind==='QUERY')add('P.search',P.search);
 if(['SORT','PICK'].includes(O.kind))add('P.sort',P.sort);
 if(O.kind==='ORIGIN'){add('P.address',P.address);add('P.location',P.location);}
 if(['ATTR','WINDOW','PHONE','SORT','PICK'].includes(O.kind))many('P.cells',P.cells,c=>!O.role||c?.role===O.role);
 if(['FIRST','ANY','ATLEAST','ALL','PICK'].includes(O.kind))many('P.lists',P.lists);
 if(O.kind==='TYPE'){const population=populationWitness(P);arr(P.lists).forEach((l,i)=>{if(!population.stated||i===population.index)arr(l?.members).forEach((m,j)=>many(`P.lists[${i}].members[${j}].typeSources`,m?.typeSources));});}
 return sources;
}
function requiredFilterRoute(O,contract,P,context,d){
 const failures=[],wp=`contract.obligations[${arr(contract.obligations).indexOf(O)}].requiresFilterRoute`;
 const flag=corroborateWitness({channels:[{path:wp,observed:O.requiresFilterRoute,expected:'explicit boolean',compare:v=>typeof v==='boolean'}]});
 if(!flag.proven)return flag;
 if(contract.population?.window&&contract.population.window!==O){const mirror=corroborateWitness({channels:[{path:'contract.population.window.requiresFilterRoute',observed:contract.population.window.requiresFilterRoute,expected:O.requiresFilterRoute}]});if(!mirror.proven)return mirror;}
 const prescribed=contract.method==='prescribed_search_filters'||contract.method?.kind==='prescribed_search_filters';
 if(!O.requiresFilterRoute)return prescribed?corroborateWitness({channels:[{path:wp,observed:false,expected:true}]}):{proven:true,failures:[]};
 const controls=arr(P.controls).filter(c=>c.role===(O.role??O.dateRole)&&c.predicate?.kind==='date_range');
 if(!controls.length)return corroborateWitness({channels:[{path:'P.controls',observed:P.controls,expected:{role:O.role??O.dateRole,kind:'date_range'},compare:()=>false}]});
 const ranges=admittedWindowRanges(O,context.binding?.anchor);
 for(const c of controls){
  const f=controlFacts({id:ruleId(O,arr(contract.obligations).indexOf(O)),name:c.label??c.groupLabel,want:c.predicate},P,context,d.list);
  failures.push(...f.failures);
  if(!f.fresh||!['F-DOC','F-RESPONSE'].includes(context.freshness?.route))failures.push(failure('admission.predicateRoutes',context.freshness?.predicateRoutes,{obligationId:O.id,accepted:true},'required date filter needs admitted freshness'));
  const p=c.predicate,lo=dayOf(p.min),hi=dayOf(p.max);
  const inside=ranges&&lo!==null&&hi!==null&&lo<=hi&&typeof p.includeMin==='boolean'&&typeof p.includeMax==='boolean'&&ranges.every(r=>lo>r.lo+1&&(!Number.isFinite(r.hi)||hi<r.hi-1));
  if(!inside)failures.push(failure(`P.controls[${arr(P.controls).indexOf(c)}].predicate`,p,{insideEveryStrongReading:O.readings},'complete committed filter span is not inside every strong window'));
 }
 return corroborateWitness({failures});
}

/** Per-obligation complete inventory. Only positive witnesses prove or refute; no weak default. */
export function evaluateObligations(contract={},P={},context={}){
 P=factView(P);
 const obligations=arr(contract.obligations),ids=obligations.map((o,i)=>({o,id:ruleId(o,i)})).filter(({o})=>['FIRST','ANY','ATLEAST','ALL','PICK'].includes(o.kind)).map(({id})=>id),d=factScope(P,ids,()=>deriveProofMembers(contract,P,context)),guards=factScope(P,ids,()=>evaluateListGuards(contract,P,context));
 const g=id=>guards.some(r=>r.id===id&&r.proven);const selected=selection(contract);const answered=d.answered;
 const eligible=m=>d.eligibility[d.members.indexOf(m)];
 const fresh=context.freshness??{};
 const sortObligation=obligations.find(o=>o.kind==='SORT');const sort=sortObligation?sortFacts(sortObligation,contract,P,context,d):{};
 const windowObligation=obligations.find(o=>o.kind==='WINDOW')??contract.population?.window;
 const windowDates=windowObligation?windowMembers(d).map(m=>dateEligibility(P,m,windowObligation,context.binding?.anchor)):[];
 const windowRefuted=windowDates.some(e=>e.weakOutside);
 // Candidate inventory probes belong to CLOSED. Each field obligation then
 // consumes its selected sources, so a rejected echo's provenance cannot
 // poison an independent field merely because both searched the same array.
 const fieldLookups=factScope(P,'guard:CLOSED',()=>new Map(obligations.filter(O=>['DATEFIELD','COUNTFIELD','LOCATION'].includes(O.kind))
  .map(O=>[O,fieldLookup(O,P,d.list)])));
 return obligations.map((O,i)=>{
  const closedFailures=[];
  const outcome=factScope(P,ruleId(O,i),()=>{
  let proven=false,refuted=false,reason='required source witness unavailable',failures=[];
  const requireFact=(valid,path,observed,expected,why)=>{if(!valid)failures.push(failure(path,observed,expected,why));return valid;};
  // CERT8 (DR-131): a population demand whose operand is the lists (populationOperand), stated only where it fails.
  const requireLists=(valid,expected,why)=>{if(!valid)failures.push(failure(...populationOperand(P),expected,why));return valid;};
  const dependencyGuards=names=>{for(const name of names){const guard=guards.find(g=>g.id===name);if(!guard?.proven)failures.push(...guard?.needs.flatMap(n=>n.failures??[])??[]);}};
  const selectionFacts=(allDecided=true)=>{
   requireLists(d.complete,{uniqueRequiredMembers:true},'requested members must have one complete owned answer binding');
   if(allDecided)requireLists(d.allDecided,{allEligibilityDecided:true},'every candidate eligibility decision requires positive source witnesses');
  };
  switch(O.kind){
   case 'FILTER':case 'RANGE':{const f=controlFacts({...O,id:ruleId(O,i)},P,context,d.list);proven=f.base&&f.equals&&f.fresh;refuted=f.base&&f.equals===false;failures=f.failures;reason='exact committed predicate, independent record and admitted freshness required';break;}
   case 'DATEFIELD':case 'COUNTFIELD':case 'LOCATION':{const f=fieldFacts({...O,id:ruleId(O,i)},P,context,d.list,fieldLookups.get(O));proven=f.proven;refuted=f.refuted;failures=f.failures??[];closedFailures.push(...(f.closedFailures??[]));break;}
   case 'SECTION':{const f=sectionFacts(P,O.want??O.name);proven=f.proven;failures=f.failures;break;}
   case 'TYPE':{
    const sectionO=obligations.find(o=>o.kind==='SECTION');const section=sectionO&&sectionFacts(P,sectionO.want??sectionO.name).proven?{proven:true,name:sectionO.want??sectionO.name,listId:d.list?.id,sourceFacts:[...arr(P.heading?.h1).map((source,index)=>({path:`P.heading.h1[${index}].text`,observed:source.text})),...arr(P.title?.segments).map((source,index)=>({path:`P.title.segments[${index}].text`,observed:source.text}))]}:null;
    const summary=ownSummaryFor(P,d.list),summaryPath=factPath(summary)??`P.summary[${arr(P.summary).indexOf(summary)}]`;
    proven=typeWitness(O.want??O.noun,{members:d.required,allMembers:d.members,summary,controls:P.controls,section,listId:d.list?.id,failures,memberPaths:d.members.map(m=>factPath(m)??`${listPath(P,d.list)}.members[${d.members.indexOf(m)}]`),summaryPath,controlPaths:arr(P.controls).map((c,index)=>factPath(c)??`P.controls[${index}]`),memberInventoryPath:d.list?`${listPath(P,d.list)}.members`:'P.entity',memberInventoryValue:d.list?.members??P.entity});
    // CORE-4 (TYPE ruling): where the lists state rule R's facts and no page statement proves the type, the page's type
    // distinction decides (typeDistinctionRoute): discharged where the page offers none.
    // (The page's type choices are read whenever they are stated, so they are accounted for either way.)
    const routed=populationWitness(P).stated?typeDistinctionRoute(P,O,contract,d):null;
    if(!proven&&routed){if(routed.proven){proven=true;failures.length=0;reason='no type distinction on this page: every member is of the search\'s one kind';}else failures.push(...routed.failures);}
    // CERT9-a-4: an enclosing summary never proves TYPE (ownSummaryFor), but a noun it states must not contradict it.
    const bound=summaryFor(P,d.list);
    if(bound&&bound!==summary&&typeof bound.noun==='string'&&bound.noun.trim()){
     const bp=factPath(bound)??`P.summary[${arr(P.summary).indexOf(bound)}]`,wanted=O.want??O.noun;
     const agrees=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[{path:`${bp}.noun`,observed:bound.noun,expected:wanted,compare:v=>typeName(v)===typeName(wanted),
      reason:'a summary of the region enclosing the list must not contradict the requested type'}]));
     if(!agrees.proven){proven=false;failures.push(...agrees.failures);}
    }
    if(!proven){
     const diagnostics=summaryFor(P,d.list)?[]:summaryLookupFailures(P,d.list);
     if(summary?.complete===true&&summary.listId===d.list?.id&&d.list?.id&&(typeof summary.noun!=='string'||!summary.noun.trim()))
      diagnostics.push(summarySourceFailure(`${summaryPath}.noun`,summary.noun,O.want??O.noun,'no independent type route succeeded and the owning summary lacks its required positive noun'));
     const nounFailures=failures.filter(fact=>fact.path===`${summaryPath}.noun`);
     const checked=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[...diagnostics,...nounFailures].map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false}))));
     failures.push(...checked.failures);
    }
    break;
   }
   case 'ENTITY':proven=entityIdentity(P.entity,O,arr(P.cells),{failures,requireTerminalIdentity:context.requireTerminalIdentity===true});break;
   case 'ORIGIN':{const site=context.binding?.site??O.site,literal=O.literalDomain??contract.literalDomain??null;proven=siteIdentity(site,P.location?.href??P.address?.href,literal);if(!proven)for(const [path,href] of [['P.location.href',P.location?.href],['P.address.href',P.address?.href]])if(href!==undefined||path==='P.location.href')failures.push(failure(path,href,{site,literal},'current authority must equal an admitted whole hostname'));break;}
   case 'PHONE':proven=phoneFacts(P,contract,d,failures,context);break;
   case 'ATTR':{const f=attrFacts(O,contract,P,context,d);proven=f.proven;refuted=f.refuted;failures=f.failures??[];if(O.role==='phone'){const phone=phoneFacts(P,contract,d,failures,context);proven=proven&&phone;}break;}
   case 'QUERY':{
    // CORE-4 (ruling B): where the page states no search source of its own (P.search absent), the engine's own
    // observation is the evidence: the address carries the query as one exact leaf, the population is the list R
    // selects (L1), and every page fact that is stated must agree (an owning summary's quoted or highlighted query,
    // its count against N, a fallback or substitution notice). A stated search source keeps the route below.
    if(!P.search&&populationWitness(P).stated){
     const routed=queryAddressRoute(P,O),s=summaryFor(P,d.list),sp=factPath(s)??'P.summary';
     const channels=[{path:'P.address.href',observed:routed.href,expected:{query:O.want,oneExactQueryLeaf:true},compare:()=>routed.proven===true,
      reason:'the current address must carry the requested query as exactly one exact query-string leaf'}];
     if(s){
      if(present(s.count))channels.push({path:`${sp}.count`,observed:s.count,expected:{integerAtLeast:minimum(contract)},compare:v=>Number.isInteger(v)&&v>=minimum(contract),reason:'a stated owning count must not contradict the requested cardinality'});
      for(const key of ['notices','quotedQuery','highlightedQuery'])if(s[key]!==undefined)channels.push({path:`${sp}.${key}`,observed:s[key],expected:key==='notices'?'no fallback or substitution notice':O.want,
       compare:v=>key==='notices'?!hasNotice(v):whole(v,O.want),reason:'a stated summary must not contradict the observed query'});
      for(const key of ['text','rawText'])if(typeof s[key]==='string')channels.push({path:`${sp}.${key}`,observed:s[key],expected:'no fallback or substitution notice',compare:v=>!hasNotice(v),reason:'a stated summary must not announce a fallback or substitution'});
      // CERT9 lane a (DR-146 read 3): the owning summary the route reads stands in the main region and states its
      // notice inventory (an unavailable inventory cannot show the absence of a fallback notice).
      channels.push({path:`${sp}.inMain`,observed:s.inMain,expected:true,compare:v=>v===true,reason:'the owning summary must stand in the main region'});
      if(s.notices===undefined)channels.push({path:`${sp}.notices`,observed:undefined,expected:'observed notice inventory',compare:()=>false,reason:'the owning summary\'s notice inventory is unavailable'});
      // CERT9 lane b (DR-157): the count and the query the summary's text states, read as the reader reads them, must
      // not contradict the requested cardinality or the observed query either, shown or not.
      for(const r of summaryReads(s)){
       if(r.count!==null)channels.push({path:`${sp}.${r.key}`,observed:s[r.key],expected:{integerAtLeast:minimum(contract)},compare:()=>r.count>=minimum(contract),reason:'a count the summary\'s text states must not contradict the requested cardinality'});
       if(r.query!==null)channels.push({path:`${sp}.${r.key}`,observed:s[r.key],expected:O.want,compare:()=>whole(r.query,O.want),reason:'a query the summary\'s text names must not contradict the observed query'});
      }
     }
     const coherence=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],channels));failures=[...coherence.failures];
     const prescribed=['search','prescribed_search','prescribed_search_filters'].includes(contract.method)||contract.method?.kind==='search'||contract.method?.prescribed===true||O.prescribed===true;
     if(!prescribed)failures.push(failure('contract.method',contract.method,'prescribed search route','QUERY requires the prescribed method'));
     if(!g('L1'))failures.push(...guards.find(guard=>guard.id==='L1')?.needs.flatMap(n=>n.failures??[])??[]);
     proven=coherence.proven&&routed.proven&&prescribed&&g('L1');
     reason='the address must carry the query as one exact leaf, the population must be witnessed, and no stated page fact may contradict';break;
    }
    const q=P.search,s=ownSummaryFor(P,d.list),binding=q?.addressBinding;
    const addressBound=binding?.role==='query'&&Array.isArray(binding.path);
    const pathMatches=Array.isArray(binding?.path)&&binding.path.length>0&&exactTypedAddress(P.location?.href??P.address?.href,[{path:binding.path,value:O.want,type:'string'}]);
    const address=addressBound&&pathMatches;
    const echoes=[s?.quotedQuery,s?.highlightedQuery].filter(present);
    const controlState=q&&(present(q.native)||present(q.aria)||present(q.stateFrom)||Object.hasOwn(q,'predicate')||Object.hasOwn(q,'checked'))?factScope(P,'guard:CLOSED',()=>corroborateControlState(q,{path:'P.search',scalarValue:q.value,requireCommitFlags:false,normalize:normWhole})):{proven:true,failures:[]};failures=[...controlState.failures];
    const queryChannels=['value','rawText','text'].filter(key=>key==='value'||key==='rawText'||present(q?.[key])).map(key=>({path:`P.search.${key}`,observed:q?.[key],expected:O.want,compare:whole}));
    if(binding)for(const key of ['value','rawText','text'])if(present(binding[key]))queryChannels.push({path:`P.search.addressBinding.${key}`,observed:binding[key],expected:O.want,compare:whole});
    if(!binding)queryChannels.push({path:'P.search.addressBinding',observed:binding,expected:{role:'query',path:'exact current URL leaf'},compare:()=>false});
    else {
     queryChannels.push({path:'P.search.addressBinding.role',observed:binding.role,expected:'query'});
     queryChannels.push({path:'P.search.addressBinding.path',observed:binding.path,expected:{query:O.want,currentURL:P.location?.href??P.address?.href},compare:()=>pathMatches});
     const declaredPaths=arr(O.addressLeaves).filter(leaf=>leaf.type==='string'&&whole(leaf.value,O.want)&&Array.isArray(leaf.path)).map(leaf=>leaf.path);
     const expectedPaths=declaredPaths.length?declaredPaths:addressLeaves(P.location?.href??P.address?.href).leaves.filter(leaf=>whole(leaf.value,O.want)).map(leaf=>leaf.path);
     queryChannels.push(...addressPathFailures('P.search.addressBinding.path',binding.path,expectedPaths,pathMatches));
     for(const key of ['value','rawText','text'])if(binding[key]!==undefined)rejectedScalarEncoding(queryChannels,`P.search.addressBinding.${key}`,binding[key]);
    }
    queryChannels.push({path:'P.search.committed',observed:q?.committed,expected:true});
    const sp=factPath(s)??'P.summary';
    if(!s)queryChannels.push(...summaryLookupFailures(P,d.list).map(fact=>({...fact,observed:fact.absent?undefined:fact.observed,compare:()=>false})));
    queryChannels.push({path:`${sp}.count`,observed:s?.count,expected:{integerAtLeast:minimum(contract)},compare:v=>Number.isInteger(v)&&v>=minimum(contract)});
    for(const [source,path] of [[q,'P.search'],[s,sp]])for(const key of ['notices','quotedQuery','highlightedQuery'])if(source?.[key]!==undefined)queryChannels.push({path:`${path}.${key}`,observed:source[key],expected:key==='notices'?'no fallback or substitution notice':O.want,compare:v=>key==='notices'?!hasNotice(v):whole(v,O.want)});
    const queryCoherence=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],queryChannels));failures.push(...queryCoherence.failures);
    const prescribed=['search','prescribed_search','prescribed_search_filters'].includes(contract.method)||contract.method?.kind==='search'||contract.method?.prescribed===true||O.prescribed===true;
    if(!prescribed)failures.push(failure('contract.method',contract.method,'prescribed search route','QUERY requires the prescribed method'));
    if(!g('L1'))failures.push(...guards.find(guard=>guard.id==='L1')?.needs.flatMap(n=>n.failures??[])??[]);
    proven=queryCoherence.proven&&controlState.proven&&prescribed&&q?.committed===true&&whole(q.value,O.want)&&address&&g('L1')&&Number.isInteger(s?.count)&&s.count>=minimum(contract)&&!hasNotice([s?.notices,q?.notices])&&echoes.every(e=>whole(e,O.want));
    refuted=controlState.proven&&q?.committed===true&&addressBound&&typeof q.value==='string'&&!whole(q.value,O.want)&&exactTypedAddress(P.location?.href??P.address?.href,[{path:binding.path,value:q.value,type:'string'}]);break;
   }
   case 'SORT':{const f=sortFacts(O,contract,P,context,d);proven=f.proven;refuted=f.refuted;failures=f.failures??[];break;}
   case 'PICK':{
    failures=[...(sort.failures??[])];dependencyGuards(['L2','L3','L4']);
    requireFact(answered.length===1,'context.rows',context.rows,{exactly:1},'PICK requires exactly one answer member');
    requireLists(d.complete,{completeAnswerBinding:true},'PICK requires one complete answer binding');
    requireFact(d.members.length>=4,`${listPath(P,d.list)}.members`,d.members,{atLeast:4},'PICK requires at least four typed comparison peers');
    const a=answered[0],idx=d.members.indexOf(a),v=sort.values??[];
    const better=(lhs,rhs)=>sort.direction==='asc'?lhs<rhs:lhs>rhs;
    const organic=d.members.filter(m=>organicInfo(d.list,m,d.l1,populationDialect(P)).knownOrganic);
    if(!sort.proven&&!sort.failures?.length)requireFact(false,'P.sort',P.sort,{field:O.field??O.want?.field,direction:O.direction??O.want?.direction,committed:true},'PICK needs a proven committed comparison order');
    // Each unavailable peer keeps its own failed parser/lookup operands.
    // An unrelated sort-source failure cannot suppress another peer's exact
    // needs, and a readable peer does not acquire a generic missing-value need.
    if(!sort.allComparable)for(const [index,member] of d.members.entries())if(!sort.values?.[index]){
     const peerFailures=[...(sort.comparisonFailuresByMember?.[index]??[])],lookupRequests=(sort.comparisonLookupRequests??[]).filter(request=>request.member===member);
     // An absent or unrecognized sort source returns before values are read.
     // PICK is already refused, but its independent requested comparison still
     // needs each damaged peer source. This diagnostic parse never supplies
     // sort.values, sort.proven or the optimum truth predicate below.
     if(!sort.values&&numericCell(P,member,sort.field??O.field??O.want?.field,context.binding?.anchor,{failures:peerFailures,lookupRequests}))continue;
     const exact=[...peerFailures,...lookupRequests.flatMap(({role})=>unavailableComparisonSourceFailures(P,member,role))];
     failures.push(...(exact.length?exact:comparisonSourceFailures(P,member,sort.field??O.field??O.want?.field,{allPeersComparable:true},'PICK requires readable typed values for every comparison peer; an S1 sequence alone cannot prove the optimum')));
    }
    if(organic[0]!==a){
     for(const member of [organic[0],a].filter(Boolean))failures.push(...identitySourceFailures(member,factPath(member)??`${listPath(P,d.list)}.members[${d.members.indexOf(member)}]`,{firstOrganicIdentity:identity(organic[0])},'PICK answer must be the first organic member in the committed comparison order'));
     if(!organic.length)for(const [index,member] of d.members.entries())for(const key of ['markers','ownerPathLabels','ownerId','templateShape','badgeVariance'])failures.push(failure(`${factPath(member)??`${listPath(P,d.list)}.members[${index}]`}.${key}`,member[key],'positive organic first member','PICK has no positively organic first member'));
    }
    for(const [index,peer] of v.entries())if(peer&&v[idx]&&better(peer.value,v[idx].value)){
     for(const member of [d.members[index],a])failures.push(...comparisonSourceFailures(P,member,sort.field,{direction:sort.direction,peerValue:peer.value,answerValue:v[idx].value},'PICK answer is worse than an observed comparable peer',{valuesOnly:true}));
    }
    proven=answered.length===1&&d.complete&&sort.proven&&sort.allComparable&&d.members.length>=4&&organic[0]===a&&g('L2')&&g('L3')&&g('L4')&&v.every(x=>x&&!better(x.value,v[idx]?.value));
    refuted=answered.length===1&&g('L2')&&g('L3')&&organicInfo(d.list,a??{},d.l1,populationDialect(P)).knownOrganic&&v[idx]&&d.members.slice(0,idx).some((m,j)=>organicInfo(d.list,m,d.l1,populationDialect(P)).knownOrganic&&v[j]&&equal({...v[j],value:0},{...v[idx],value:0})&&better(v[j].value,v[idx].value));break;
   }
   case 'FIRST':{
    const n=O.N;dependencyGuards(['L1','L2','L3','L4','L5']);selectionFacts();
    requireFact(Number.isInteger(n)&&n>0&&n<=12,`contract.obligations[${i}].N`,n,{integer:1,atMost:12},'FIRST cardinality must be a reviewed positive bounded integer');
    requireFact(d.required.length===n,`${listPath(P,d.list)}.members`,d.members,{requiredCount:n},'FIRST requires the complete requested prefix');
    requireFact(answered.length===n,'context.rows',context.rows,{exactly:n},'FIRST answer cardinality must equal its requested prefix');
    requireFact(answered.every((m,j)=>sameMember(m,d.required[j])),'context.rows',context.rows,{orderedIdentities:d.required.map(identity)},'FIRST answers must match every requested prefix member in order');
    requireLists(d.selectionInvariant,{selectionInvariant:true},'FIRST selection must agree under every admitted reading');
    requireFact(fresh.rankingRoute===true,'admission.rankingRoute',fresh.rankingRoute,true,'FIRST requires admitted ranking freshness');
    // DR-164: the first results are the list's first positions only where no range the bound summary states starts later.
    const statedRange=summaryRangeStartFailures(P,d.list,'FIRST requires a range the bound summary states to start at the first result');failures.push(...statedRange);
    proven=Number.isInteger(n)&&n>0&&n<=12&&d.complete&&['L1','L2','L3','L4','L5'].every(g)&&d.required.length===n&&answered.length===n&&answered.every((m,j)=>sameMember(m,d.required[j]))&&d.allDecided&&d.selectionInvariant&&fresh.rankingRoute===true&&!statedRange.length;
    const qualifying=d.members.filter(m=>eligible(m)?.strong);
    refuted=!windowRefuted&&['L1','L2','L3','L4','L5'].every(g)&&d.allDecided&&answered.some(m=>qualifying.indexOf(m)>=n)&&qualifying.slice(0,n).some(m=>!answered.some(a=>sameMember(a,m)));break;
   }
   case 'ANY':case 'ATLEAST':{
    const cardinality=O.kind==='ANY'?answered.length===O.N:answered.length>=O.N;
    dependencyGuards(['L1','L3','L4','L5']);selectionFacts(false);
    requireFact(Number.isInteger(O.N)&&O.N>0&&O.N<=12,`contract.obligations[${i}].N`,O.N,{integer:1,atMost:12},'selection cardinality must be a reviewed positive bounded integer');
    requireFact(cardinality,'context.rows',context.rows,O.kind==='ANY'?{exactly:O.N}:{atLeast:O.N},'answer cardinality must satisfy the requested selection');
    requireLists(answered.every(m=>eligible(m)?.strong),{answeredMembersStronglyEligible:true},'every answer requires positive eligibility');
    requireFact(fresh.eligibilityRoute===true,'admission.eligibilityRoute',fresh.eligibilityRoute,true,'selection requires admitted eligibility freshness');
    const singletonProven=singleton(contract,P,d,failures,context.rows,closedFailures);
    proven=Number.isInteger(O.N)&&O.N>0&&O.N<=12&&d.complete&&cardinality&&['L1','L3','L4','L5'].every(g)&&answered.every(m=>eligible(m)?.strong)&&fresh.eligibilityRoute===true&&singletonProven;break;
   }
   case 'ALL':{
    dependencyGuards(['L1','L3','L4','L5']);selectionFacts();
    requireFact(context.closure?.proven===true,'admission.closure',context.closure,{proven:true},'ALL requires complete population closure');
    requireFact(d.members.length<=12,`${listPath(P,d.list)}.members`,d.members,{atMost:12},'ALL population must fit the reviewed complete extent');
    requireLists(d.selectionInvariant,{selectionInvariant:true},'ALL selection must agree under every admitted reading');
    requireFact(answered.length===d.required.length&&answered.every((m,j)=>sameMember(m,d.required[j])),'context.rows',context.rows,{orderedIdentities:d.required.map(identity)},'ALL must consume every required member exactly once');
    const list=d.list,path=listPath(P,list),statedTotal=list?.total!==undefined;
    const totalMatches=list?.total===d.members.length;
    if(statedTotal&&!totalMatches)failures.push(failure(`${path}.total`,list.total,d.members.length,'count_not_total: stated total must equal the materialized member count'));
    for(const [key,expected] of [['universeComplete',true],['next',false],['more',false],['undrawn',false]])
     if(list?.[key]!==expected)failures.push(failure(`${path}.${key}`,list?.[key],expected,'ALL requires a positively complete population with no further or undrawn members'));
    if(!totalMatches&&list?.endMarker!==true){
     if(!statedTotal)failures.push(failure(`${path}.total`,list?.total,d.members.length,'without an exact total, ALL requires a positive end marker'));
     failures.push(failure(`${path}.endMarker`,list?.endMarker,true,'without an exact total, ALL requires a positive end marker'));
    }
    const startProven=totalMatches||g('L2');if(!startProven)dependencyGuards(['L2']);
    proven=failures.length===0&&startProven&&d.complete&&['L1','L3','L4','L5'].every(g)&&context.closure?.proven===true&&d.members.length<=12&&d.allDecided&&list?.universeComplete===true&&list.next===false&&list.more===false&&list.undrawn===false&&(list.total===d.members.length||list.endMarker===true)&&d.selectionInvariant&&answered.length===d.required.length&&answered.every((m,j)=>sameMember(m,d.required[j]));
    refuted=d.members.some(m=>eligible(m)?.strong&&m.ownerId===list?.ownerId&&!answered.some(a=>sameMember(a,m)));break;
   }
   case 'WINDOW':{
    const dates=windowMembers(d).map(m=>dateEligibility(P,m,O,context.binding?.anchor));
    const selectionOK=(!['FIRST','ALL','PICK'].includes(selected.kind)&&O.selectionInvariantRequired!==true)||d.selectionInvariant;
    const route=requiredFilterRoute(O,contract,P,context,d);failures=[...route.failures,...windowOriginFailures(O,`contract.obligations[${i}]`)];
    const observedWindowMembers=windowMembers(d),diagnosticMembers=observedWindowMembers.length?observedWindowMembers:d.members;
    for(const member of diagnosticMembers){const eligibility=dateEligibility(P,member,O,context.binding?.anchor);if(!eligibility.strong){
     if(eligibility.failures?.length){failures.push(...eligibility.failures);continue;}
     const role=O.role??O.dateRole,cell=oneCell(P,member,role);
     if(!cell)failures.push(...unavailableComparisonSourceFailures(P,member,role),failure('P.cells',P.cells,{member:identity(member),role},'required window occurrence has no unique structural date cell'));
     else for(const path of cellDiagnosticPaths(P,cell))for(const key of ['rawText','datetime'].filter(key=>key==='rawText'||cell[key]!==undefined))failures.push(failure(`${path}.${key}`,cell[key],{insideEveryReading:O.readings,anchor:context.binding?.anchor},'occurrence date must lie strongly inside every bound window reading'));
    }}
    if(!selectionOK){
     // A failed date lookup can remove its own member from the selected set.
     // Recover that exact source only on the already-failed selection route;
     // optional nonselected occurrences never acquire a new admission guard.
     for(const member of d.members)if(!diagnosticMembers.includes(member)){
      const role=O.role??O.dateRole;if(!oneCell(P,member,role))failures.push(...unavailableComparisonSourceFailures(P,member,role));
     }
     failures.push(failure(...populationOperand(P),{selectionInvariant:true},'all admitted date readings must select the same required members'));
    }
    proven=dates.length>0&&dates.every(date=>date.strong)&&selectionOK&&route.proven;
    refuted=dates.some(date=>date.weakOutside);reason='each occurrence requires an explicit date role, year, compatible locale/calendar and strong bound-zone window; ordered selection must agree under every reading';break;
   }
   default:reason='obligation kind has no reviewed proof rule';
  }
  const corroboration=corroborateProjection(P,fieldLookups.get(O)?.sources??obligationSources(O,P));
  failures.push(...corroboration.failures);proven=proven&&corroboration.proven;refuted=refuted&&corroboration.proven;
  return result(O,i,!!proven,!!refuted,reason,failures);
  });
  return closedFailures.length?{...outcome,closedFailures}:outcome;
 });
}

/** Exact constraint sources for the terminal's value-bearing historical/presentation chain.
 * A missing node, owner or full text remains an incomplete receipt requirement; caller
 * supplied mandatoryRecords never enter this set. No positional cell aliases are minted.
 */
export function deriveMandatoryRecords(contract={},P={},context={}){
 P=factView(P);
 const d=deriveProofMembers(contract,P,context),records=[];let currentRequirementId;
 const add=(source,role,ownerId,predicate,predicateFromSource=false,sourceTextFallback=null)=>{
  if(!source||typeof source!=='object'||Array.isArray(source)){records.push({nodeId:null,ownerId:ownerId??null,rawText:null,role,predicate:predicate??null,complete:false});return;}
  const sourcePath=factPath(source),ownerKey=source.ownerId!==undefined?'ownerId':source.entitySectionId!==undefined?'entitySectionId':'ownerId';
  const displayedOwners=arr(P.presentation?.receipts).filter(r=>r.nodeId===(source.nodeId??source.id)&&r.role===role).map(r=>r.ownerId);
  if(sourcePath)corroborateProjection(P,[],[{path:`${sourcePath}.${ownerKey}`,observed:source[ownerKey],expected:displayedOwners.length?displayedOwners:'observed source owner',compare:v=>typeof v==='string'&&v.length>0&&displayedOwners.every(owner=>owner===v),reason:'presentation ownership must be observed on the source and agree with displayed ownership, not inferred from the requested population'}]);
  const rawText=source.rawText??sourceTextFallback?.value??source.text??source.label??(typeof source.value==='string'?source.value:undefined);
  const record={nodeId:source.nodeId??source.id,ownerId:source.ownerId??source.entitySectionId,rawText,role,predicate:predicate??source.predicate??null,complete:source.complete===true&&typeof rawText==='string'&&!!rawText.trim()&&!!(source.nodeId??source.id)&&!!(source.ownerId??source.entitySectionId)};
  if(sourcePath){
   record.sourcePath=sourcePath;
   record.sourceFactPaths={nodeId:[`${sourcePath}.nodeId`,`${sourcePath}.id`],ownerId:[`${sourcePath}.ownerId`,`${sourcePath}.entitySectionId`],rawText:[`${sourcePath}.rawText`,...(sourceTextFallback?.path?[sourceTextFallback.path]:[]),`${sourcePath}.text`,`${sourcePath}.label`,`${sourcePath}.value`],complete:[`${sourcePath}.complete`]};
   if(predicateFromSource)record.sourceFactPaths.predicate=[`${sourcePath}.predicate`];
   for(const key of ['entitySectionId','memberIdentityTuple','listId','frameId','documentId'])record.sourceFactPaths[key]=[`${sourcePath}.${key}`];
   record.requirementIds=currentRequirementId?[currentRequirementId]:[];
  }
  for(const key of ['entitySectionId','memberIdentityTuple','listId','frameId','documentId'])if(Object.hasOwn(source,key))record[key]=source[key];
  const existing=records.find(r=>r.nodeId===record.nodeId&&r.role===role);
  if(!existing)records.push(record);else {const semantic=record=>Object.fromEntries(Object.entries(record).filter(([key])=>!['sourcePath','sourceFactPaths','requirementIds'].includes(key)));if(!equal(semantic(existing),semantic(record)))existing.complete=false;else if(record.requirementIds)existing.requirementIds=[...new Set([...(existing.requirementIds??[]),...record.requirementIds])];}
 };
 const summary=summaryFor(P,d.list);
 for(const [obligationIndex,O] of arr(contract.obligations).entries()){
  currentRequirementId=ruleId(O,obligationIndex);
  if(['FILTER','RANGE'].includes(O.kind)){
   const controls=controlFacts(O,P,context,d.list).controls??[];if(!controls.length)add(null,`constraint:${O.kind}`,d.list?.ownerId);for(const c of controls)add(c,`constraint:${O.kind}`,c?.ownerId,c?.predicate,true);
   for(const r of arr(P.records).filter(r=>facetEqual(r.role??r.label,O.name)&&r.listId===d.list?.id))add(r,`constraint:${O.kind}`,d.list?.ownerId,r.predicate,true);
  }else if(['DATEFIELD','COUNTFIELD','LOCATION'].includes(O.kind)){
   const role=O.role??'location';for(const f of arr(P.fields).filter(f=>f.role===role&&arr(roleLabels[role]).includes(label(f.label))))add(f,`constraint:${role}`,d.list?.ownerId,{value:f.value});
   for(const e of arr(summary?.values).filter(e=>e.role===role))add(e,`echo:${role}`,d.list?.ownerId,{value:e.value});
  }else if(O.kind==='QUERY'){
   // CORE-4 (ruling B): where the page states no search source (the address route proves QUERY), only the page
   // sources that route used must be shown: an owning summary, if the page states one; the address is no display.
   if(P.search||!populationWitness(P).stated){add(P.search,'query',d.list?.ownerId,{kind:'QUERY',value:O.want});add(summary,'query-summary',d.list?.ownerId,{kind:'QUERY',value:O.want});}
   else if(summary)add(summary,'query-summary',d.list?.ownerId,{kind:'QUERY',value:O.want});
  }else if(O.kind==='TYPE'){
   // CERT9-a-5 (lane a round-2 review C): TYPE's display records follow the summary that may PROVE it (ownSummaryFor,
   // CERT9-a-4). An enclosing summary's noun never proves TYPE, so it never replaces the members' displayed type sources.
   const typeSummary=ownSummaryFor(P,d.list);
   if(typeSummary?.complete===true&&typeSummary.noun)add(typeSummary,'type-summary',d.list?.ownerId,{kind:'TYPE',value:O.want});else{const before=records.length;
   // CERT8 (the director's ruling DR-125): an itemtype source is an attribute record, never a displayed one, so it is
   // no mandatory PRESENTATION record; TYPE's own witness reads it (complete, owned by its member, matching the noun).
   // Where EVERY required member states an owned complete itemtype standing on the member or inside it (its raw text,
   // where stated, its value), no displayed type record is demanded either. Any other type source is displayed and
   // stays a mandatory record, as before.
   let attributed=d.required.length>0;
   for(const m of d.required){let owned=false;for(const t of arr(m.typeSources)){
    if(record(t)&&t.kind==='itemtype'){const owner=t.ownerId,node=t.nodeId;if(t.complete===true&&typeof owner==='string'&&owner.length>0&&[m.rootNodeId,m.id].includes(owner)
     &&typeof node==='string'&&(node===owner||node.startsWith(`${owner}/`))&&(t.rawText===undefined||t.rawText===t.value))owned=true;continue;}
    add(t,'type',m.rootNodeId,{kind:'TYPE',value:O.want});}if(!owned)attributed=false;}
   for(const c of arr(P.controls).filter(c=>c.listId===d.list?.id&&c.complete===true&&c.committed===true&&(label(c.label)==='type'||c.role==='tab')))add(c,'type-control',c.ownerId,{kind:'TYPE',value:O.want});if(records.length===before&&!attributed){const sectionO=arr(contract.obligations).find(o=>o.kind==='SECTION');const section=sectionO&&sectionFacts(P,sectionO.want??sectionO.name);if(section?.proven){for(const witness of section.witnesses){const sources=witness.kind==='h1'?arr(P.heading?.h1):witness.kind==='nav'?arr(P.currentNav):witness.kind==='title'?arr(P.title?.segments):[];const source=sources.find(s=>s.nodeId===witness.nodeId);if(source)add(source,'type-section',d.list?.ownerId,{kind:'TYPE',value:O.want});}}if(records.length===before&&!(populationWitness(P).stated&&typeDistinctionRoute(P,O,contract,d).proven))add(null,'type',d.list?.ownerId,{kind:'TYPE',value:O.want});}}
  }else if(O.kind==='SORT'||O.kind==='PICK')add(P.sort,'sort',d.list?.ownerId,{field:P.sort?.field,direction:P.sort?.direction});
  else if(O.kind==='SECTION'){
   const witnesses=sectionFacts(P,O.want??O.name).witnesses;
   for(const w of witnesses){let source;if(w.kind==='h1')source=arr(P.heading?.h1).find(h=>h.nodeId===w.nodeId);if(w.kind==='nav')source=arr(P.currentNav).find(h=>h.nodeId===w.nodeId);if(w.kind==='title')source=arr(P.title?.segments).find(h=>h.nodeId===w.nodeId);if(source)add(source,'section',d.list?.ownerId,{kind:'SECTION',value:O.want??O.name});}
  }else if(O.kind==='ENTITY'){
   const predicate={kind:'ENTITY',name:O.name,disambiguators:O.disambiguators};
   for(const h of arr(P.entity?.identityNodes))add(h,'entity',P.entity?.sectionId,predicate);
   for(const a of [...arr(P.entity?.addressPairs),...arr(P.entity?.itempropAddress)])add(a,`entity:${a?.role}`,P.entity?.sectionId,predicate);
   if(P.entity?.titleOwnership)factScope(P,['guard:PRESENTATION',currentRequirementId],()=>add(P.entity.titleOwnership,'entity:title',P.entity.sectionId,predicate,false,{value:P.entity.titleSegment,path:'P.entity.titleSegment'}));
  }
  else if(O.kind==='WINDOW'){
   for(const m of windowMembers(d)){const c=oneCell(P,m,O.role??O.dateRole);add(c,`window:${O.role??O.dateRole}`,m.rootNodeId,{kind:'WINDOW',role:O.role??O.dateRole,readings:O.readings});}
   if(O.requiresFilterRoute===true)for(const c of arr(P.controls).filter(c=>c.role===(O.role??O.dateRole)&&c.predicate?.kind==='date_range')){add(c,'constraint:WINDOW',c.ownerId,c.predicate,true);for(const r of arr(P.records).filter(r=>facetEqual(r.role??r.label,c.label??c.groupLabel)))add(r,'constraint:WINDOW',d.list?.ownerId,r.predicate,true);}
  }
 }
 return records;
}
