import { rangeValueTextEqual, numericValueEqual } from './task-proof-schema.mjs';
import { corroborateFacts, factPath } from './task-proof-access.mjs';
import { corroborateWitness } from './task-proof-corroboration.mjs';
import { typeNoun } from './pure/task-type-noun.mjs';
/** Native/ARIA corroboration shared by obligation and closure consumers.
 * PROOF-SPEC O-FILTER/O-RANGE, closureAccount: every observed state channel
 * and every duplicate must agree before a predicate or neutrality is proven.
 * Dependency-free: callers supply the reviewed normalizer when needed.
 */
const present=value=>value!==undefined&&value!==null;
const object=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const arr=value=>Array.isArray(value)?value:[];
const defaultNormalize=value=>typeof value==='string'?value.normalize('NFKC').toLowerCase().replace(/\s+/gu,' ').trim():value;
export const TYPE_FORMS = Object.freeze([['article','articles'],['event','events'],['movie','movies'],['webinar','webinars','webinar events'],['resort','resorts'],['hotel','hotels'],['health clinic','health clinics'],['training','trainings']].map(Object.freeze));
// DR-121 R3: the canonical singular comes from the pure module (any common noun;
// the eight closed forms keep their canonical rows; anything else stays itself).
export function typeName(value,normalize=defaultNormalize){
 if(typeof value!=='string')return null;
 const text=normalize(value);
 return typeNoun({op:'canonical',noun:text}).singular??text;
}
export function corroborateControlState(control,options={}) {
 const {path:requestedPath='P.controls[0]',populationScope,requireCommitFlags=true,normalize=defaultNormalize}=options;
 const path=factPath(control)??requestedPath;
 const failures=[];
 const fail=(suffix,observed,expected,reason)=>{failures.push({path:`${path}${suffix}`,observed:observed===undefined?null:observed,...(observed===undefined?{absent:true}:{}),expected,reason});};
 const rejectEncoding=(suffix,value,expected,reason)=>{
  const rejectedPath=`${path}${suffix}`,channels=[];
  const visit=(tail,observed)=>{
   const detail=tail===suffix?reason:`supplied descendant belongs to unsupported encoding at ${rejectedPath}: ${reason}`;
   fail(tail,observed,expected,detail);channels.push({path:`${path}${tail}`,expected,compare:()=>false,reason:detail});
   if(observed!==null&&typeof observed==='object')for(const [key,child] of Object.entries(observed)){
    const part=Array.isArray(observed)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
    visit(`${tail}${part}`,child);
   }
  };
  visit(suffix,value);corroborateFacts(control,channels);
 };
 if(!object(control)){fail('',control,'complete control source','control source is absent');return {proven:false,failures};}
 const c=control,p=c.predicate,scalarSource=Object.hasOwn(options,'scalarValue');
 if(Object.hasOwn(c,'predicate')){
  if(scalarSource&&!object(p))rejectEncoding('.predicate',p,'complete scalar predicate object','a supplied scalar-source predicate must use the reviewed object encoding');
  else {
  // The three form-field tags use the reviewed scalar source/echo consumer;
  // other declared kinds cannot fall through to an unrelated state alias.
  const reviewedKinds=['TYPE','boolean','scalar','set','range','date_range','DATEFIELD','COUNTFIELD','LOCATION'];
  const expectedKind=scalarSource?'scalar':reviewedKinds,compare=kind=>scalarSource?kind==='scalar':reviewedKinds.includes(kind),reason='supplied control predicate kind requires a reviewed semantic consumer';
  corroborateFacts(control,[{path:`${path}.predicate.kind`,expected:expectedKind,compare,reason}]);
  if(!compare(p?.kind))fail('.predicate.kind',p?.kind,expectedKind,reason);
  }
 }
 if(p?.kind==='TYPE'&&options.requestedType!==undefined){
  const compare=(actual,expected)=>!!typeName(expected,normalize)&&typeName(actual,normalize)===typeName(expected,normalize),reason='supplied TYPE predicate must corroborate the independently requested whole type';
  corroborateFacts(control,[{path:`${path}.predicate.want`,expected:options.requestedType,compare,reason}]);
  if(!compare(p.want,options.requestedType))fail('.predicate.want',p.want,options.requestedType,reason);
 }
 const validatePredicateEncoding=(predicate,suffix)=>{
  if(!object(predicate))return;
  const dimensions={
   boolean:['kind','operator','value'],scalar:['kind','operator','value'],set:['kind','operator','values'],
   range:['kind','operator','min','max','lower','upper','includeMin','includeMax','includeLower','includeUpper','unit','currency','basis'],
   date_range:['kind','operator','min','max','lower','upper','includeMin','includeMax','includeLower','includeUpper','unit','currency','basis'],
   TYPE:['kind','want'],DATEFIELD:['kind','role','want'],COUNTFIELD:['kind','role','want'],LOCATION:['kind','role','want'],
  };
  const allowed=scalarSource&&predicate===p?dimensions.scalar:typeof predicate.kind==='string'&&Object.hasOwn(dimensions,predicate.kind)?dimensions[predicate.kind]:['kind'];
  for(const [key,value] of Object.entries(predicate)){
   if(!allowed.includes(key)){rejectEncoding(`${suffix}.${key}`,value,{reviewedDimensions:allowed},'supplied dimension has no reviewed comparator in this typed predicate');continue;}
   if(key==='values'&&Array.isArray(value)){
    let unsupported=false;
    for(const [index,item] of value.entries())if(!(typeof item==='string'||typeof item==='number'&&Number.isFinite(item))){unsupported=true;rejectEncoding(`${suffix}.values[${index}]`,item,'string or finite number predicate member','typed predicate multiset members must use the reviewed scalar encoding');}
    if(unsupported){
     const source=`${suffix}.values`,expected='array of strings or finite numbers',reason='the complete predicate multiset contains a member without a reviewed scalar encoding';
     corroborateFacts(control,[{path:`${path}${source}`,expected,compare:()=>false,reason}]);fail(source,value,expected,reason);
    }
   }else if(value!==null&&typeof value==='object')rejectEncoding(`${suffix}.${key}`,value,'reviewed primitive predicate operand','structured operand has no reviewed comparator for this typed predicate dimension');
  }
 };
 validatePredicateEncoding(p,'.predicate');
 if(object(c.addressBinding)&&Object.hasOwn(c.addressBinding,'predicate'))validatePredicateEncoding(c.addressBinding.predicate,'.addressBinding.predicate');
 if(Object.hasOwn(c,'selectedOptions')&&!Array.isArray(c.selectedOptions))fail('.selectedOptions',c.selectedOptions,'explicit selected-option array','supplied selection inventory cannot be coerced into an empty collection');
 if(Array.isArray(c.selectedOptions)&&c.selectedOptions.some(value=>value===null||Array.isArray(value)||!['object','string','number','boolean'].includes(typeof value)||typeof value==='number'&&!Number.isFinite(value)))fail('.selectedOptions',c.selectedOptions,'complete scalar values or selected-option records','supplied selection inventory contains an unavailable or malformed option');
 if(!['native','aria'].includes(c.stateFrom))fail('.stateFrom',c.stateFrom,['native','aria'],'semantic state source is unavailable');
 if(c.complete!==true)fail('.complete',c.complete,true,'control source is incomplete');
 if(c.truncated===true)fail('.truncated',c.truncated,false,'control source is truncated');
 if(c.committed!==true)fail('.committed',c.committed,true,'control is not positively committed');
 for(const key of ['staged','awaitingGo','indeterminate'])if(requireCommitFlags?c[key]!==false:present(c[key])&&c[key]!==false)fail(`.${key}`,c[key],false,'control has unresolved or uncommitted state');
 if(present(populationScope)){
  corroborateFacts(control,[{path:`${path}.populationScope`,expected:populationScope,reason:'control must be bound to the independently selected population'}]);
  if(c.populationScope!==populationScope)fail('.populationScope',c.populationScope,populationScope,'control is not bound to this population');
 }
 const scalarEqual=(actual,expected)=>typeof expected==='number'?numericValueEqual(actual,expected):typeof expected==='boolean'?actual===expected:typeof actual==='string'&&typeof expected==='string'&&normalize(actual)===normalize(expected);
 // A labelled TYPE selector is distinct from an ordinary selected multiset.
 // The direct TYPE API supplies the independent request even without a raw
 // predicate; an explicit different predicate never inherits that authority.
 const typeSelector=!scalarSource&&(options.requestedType!==undefined||p?.kind==='TYPE')&&
  (!Object.hasOwn(c,'predicate')||p?.kind==='TYPE')&&normalize(c.label,{label:true})==='type'&&c.role!=='tab';
 const optionValues=selections=>arr(selections).filter(o=>{
  if(!object(o))return true;
  if(Object.hasOwn(o,'selected')&&typeof o.selected!=='boolean'){
   const optionPath=factPath(o);
   failures.push({path:optionPath?`${optionPath}.selected`:`${path}.selectedOptions`,observed:o.selected,expected:'explicit boolean selected state',reason:'supplied option selected state cannot use a truthy string or number'});
   if(optionPath)corroborateFacts(control,[{path:`${optionPath}.selected`,expected:'explicit boolean selected state',compare:value=>typeof value==='boolean'}]);
  }
  return o.selected!==false;
 }).map(o=>{
  if(!object(o))return o;
  if(Object.hasOwn(o,'label')){
   const optionPath=factPath(o);
   // TYPE option values are native choice keys. The displayed label is a
   // distinct tuple component and must prove the requested whole type.
   const typed=typeSelector;
   const labelExpected=typed?(options.requestedType??p?.want):o.value;
   const compare=typed?(actual,expected)=>!!typeName(expected,normalize)&&typeName(actual,normalize)===typeName(expected,normalize):scalarEqual;
   const reason=typed?'selected option whole label must corroborate the requested TYPE':'supplied option label must losslessly corroborate its selected value';
   if(optionPath)corroborateFacts(control,[{path:`${optionPath}.label`,expected:labelExpected,compare,reason}]);
   if(!compare(o.label,labelExpected))failures.push({path:optionPath?`${optionPath}.label`:`${path}.selectedOptions`,observed:o.label,expected:labelExpected,reason});
   if(typed)for(const channel of ['native','aria'])if(present(c[channel]?.value)){
    const expectedValue=c[channel].value,reason='selected TYPE option choice key must equal the independently observed native/ARIA choice';
    if(optionPath)corroborateFacts(control,[{path:`${optionPath}.value`,expected:expectedValue,compare:scalarEqual,reason}]);
    if(!scalarEqual(o.value,expectedValue))failures.push({path:optionPath?`${optionPath}.value`:`${path}.selectedOptions`,observed:o.value===undefined?null:o.value,...(o.value===undefined?{absent:true}:{}),expected:expectedValue,reason});
   }
  }
  return o.value;
 });
 const multisetEqual=(actual,expected)=>Array.isArray(actual)&&Array.isArray(expected)&&actual.length===expected.length&&actual.map(v=>typeof v==='string'?normalize(v):v).sort().every((v,i)=>v===expected.map(v=>typeof v==='string'?normalize(v):v).sort()[i]);
 // A false alternative is diagnostic only when its value is still required
 // after matching every selected occurrence; unrelated false alternatives agree.
 const excludedRequiredSelection=(selections,suffix,remaining)=>{
  if(!remaining.length)return;
  for(const [index,option] of arr(selections).entries()){
   if(!object(option)||option.selected!==false)continue;
   const value=option.value;
   if(!remaining.some(want=>typeof value==='string'&&typeof want==='string'?normalize(value)===normalize(want):value===want))continue;
   const source=`${suffix}[${index}].selected`,reason='this explicitly excluded option holds an occurrence still required by the complete selected multiset';
   corroborateFacts(control,[{path:`${path}${source}`,expected:true,reason}]);fail(source,false,true,reason);
  }
 };
 if(scalarSource&&object(p))for(const [key,expected] of [['operator','equals'],['value',options.scalarValue]]){
  const compare=key==='value'?scalarEqual:(actual,want)=>actual===want,reason='supplied scalar predicate operand must corroborate the independently observed source value';
  corroborateFacts(control,[{path:`${path}.predicate.${key}`,expected,compare,reason}]);
  if(!compare(p[key],expected))fail(`.predicate.${key}`,p[key],expected,reason);
 }
 let category,expected;
 if(scalarSource){
  category='scalar';expected=options.scalarValue;
  if(Object.hasOwn(c,'checked'))rejectEncoding('.checked',c.checked,'reviewed scalar source state','a projected checkbox claim has no reviewed comparator for the query or sort value');
 }
 else if(p?.kind==='boolean'){
  category='checked';if(!['positive','negative'].includes(c.polarity))fail('.polarity',c.polarity,['positive','negative'],'boolean predicate requires an explicit polarity');
  expected=c.polarity==='negative'?!p.value:p.value;
 }else if(p?.kind==='scalar'){category='scalar';expected=p.value;}
 else if(p?.kind==='set'){category='set';expected=p.values;if(c.optionUniverseComplete!==true)fail('.optionUniverseComplete',c.optionUniverseComplete,true,'selected options need a complete option universe');}
 else if(['range','date_range'].includes(p?.kind)){category='range';expected=p;}
 else if(['DATEFIELD','COUNTFIELD','LOCATION'].includes(p?.kind)){
  category='scalar';expected=c.value;
  if(Object.hasOwn(c,'checked'))rejectEncoding('.checked',c.checked,'reviewed scalar field state',
   'a projected checkbox claim has no reviewed comparator for a date, count or location field');
 }
 else if(typeof c.checked==='boolean'){category='checked';expected=c.checked;}
 else if(c.polarity==='include-group'||Array.isArray(c.selectedOptions)&&c.selectedOptions.length){category='set';expected=optionValues(c.selectedOptions);}
 else if(present(c.value)||present(options.fallbackValue)){category='scalar';expected=c.value??options.fallbackValue;}
 else if(typeof c.selected==='boolean'){category='selected';expected=c.selected;}
 else if(c.role==='tab'){category='selected';expected=c[c.stateFrom]?.selected;if(typeof expected!=='boolean')fail(`.${c.stateFrom}.selected`,expected,'boolean selected state','tab selection is unavailable');}
 else {fail('.predicate',p,'a predicate or explicit value/checked/selected state','no semantic state is available to corroborate');}
 if(Object.hasOwn(c,'value')&&category==='set'&&typeSelector){
  const selections=arr(c.selectedOptions),selected=selections.filter(option=>object(option)&&option.selected===true);
  const scalarKey=value=>typeof value==='string'||typeof value==='number'&&Number.isFinite(value);
  if(c.optionUniverseComplete!==true||selected.length!==1||!selections.every(option=>object(option)&&typeof option.selected==='boolean')||
   !scalarKey(c.value)||!scalarKey(selected[0]?.value)){
   rejectEncoding('.value',c.value,{oneExplicitSelectedTypeChoice:true,completeOptionUniverse:true,scalarKey:true},
    'a projected TYPE choice value requires one explicitly selected scalar choice in a complete option universe');
  }else{
   // Use the same reviewed scalar-key equality as the option/native comparison:
   // normalized string keys or lossless numeric values, never whole-type label
   // equivalence. The displayed label remains a separate requested-type fact.
   const checkProjected=(want,reason)=>{
    corroborateFacts(control,[{path:`${path}.value`,expected:want,compare:scalarEqual,reason}]);
    if(!scalarEqual(c.value,want))fail('.value',c.value,want,reason);
   };
   checkProjected(selected[0].value,'projected TYPE choice key must corroborate the sole explicitly selected option');
   for(const channel of ['native','aria'])if(present(c[channel]?.value))
    checkProjected(c[channel].value,'projected TYPE choice key must corroborate each independently observed native/ARIA value');
  }
 }else if(Object.hasOwn(c,'value')&&category!=='scalar')rejectEncoding('.value',c.value,{requiredSemanticCategory:category},'supplied projected value has no reviewed comparator for this non-scalar semantic state');
 else if(present(c.value)&&(object(c.value)||Array.isArray(c.value)))rejectEncoding('.value',c.value,'reviewed scalar projected control value','structured projected control value has no reviewed semantic comparator');
 if(category==='set'){
  if(Object.hasOwn(c,'polarity')&&c.polarity!=='include-group')fail('.polarity',c.polarity,'include-group','set predicate polarity must denote the selected inclusion set');
  if(Object.hasOwn(c,'optionUniverse')){
   const universe=c.optionUniverse;
   const normalized=Array.isArray(universe)?universe.map(v=>typeof v==='string'?normalize(v):v):[];
   const counts=new Map();for(const value of normalized)counts.set(value,(counts.get(value)??0)+1);
   const containsMultiset=arr(expected).every(v=>{const value=typeof v==='string'?normalize(v):v,count=counts.get(value)??0;if(!count)return false;counts.set(value,count-1);return true;});
   if(!Array.isArray(universe)||!universe.length||universe.some(v=>!['string','number','boolean'].includes(typeof v))||!containsMultiset)
    fail('.optionUniverse',universe,'a complete scalar option universe containing the selected predicate multiset','supplied option universe must corroborate the selected set');
   if(Array.isArray(universe)&&!containsMultiset)for(const [index,value] of universe.entries()){
    const suffix=`.optionUniverse[${index}]`,reason='observed universe member participates in the complete inventory that lacks the required selected multiset';
    corroborateFacts(control,[{path:`${path}${suffix}`,expected:{containsSelectedMultiset:expected},compare:()=>false,reason}]);fail(suffix,value,{containsSelectedMultiset:expected},reason);
   }
   if(Array.isArray(universe))for(const [index,value] of universe.entries())if(!['string','number','boolean'].includes(typeof value)||typeof value==='number'&&!Number.isFinite(value))rejectEncoding(`.optionUniverse[${index}]`,value,'string, finite number or boolean option-universe member','option-universe member has no reviewed scalar encoding');
  }
 }
 if(category==='set'&&!multisetEqual(optionValues(c.selectedOptions),expected)){
  fail('.selectedOptions',c.selectedOptions,expected,'selected options disagree with the complete predicate multiset');
  const remaining=arr(expected).slice();
  for(const [index,option] of arr(c.selectedOptions).entries()){
   if(object(option)&&option.selected===false)continue;
   const value=object(option)?option.value:option,match=remaining.findIndex(want=>typeof value==='string'&&typeof want==='string'?normalize(value)===normalize(want):value===want);
   if(match>=0){remaining.splice(match,1);continue;}
   const suffix=`.selectedOptions[${index}]${object(option)?'.value':''}`,reason='selected option has no matching occurrence in the complete requested multiset';
   corroborateFacts(control,[{path:`${path}${suffix}`,expected,compare:()=>false,reason}]);fail(suffix,value,expected,reason);
  }
  excludedRequiredSelection(c.selectedOptions,'.selectedOptions',remaining);
 }
 if(category==='checked'&&present(c.checked)&&c.checked!==expected)fail('.checked',c.checked,expected,'projected checked state contradicts the predicate');
 if(category==='scalar'&&present(c.value)&&!scalarEqual(c.value,expected))fail('.value',c.value,expected,'projected value contradicts the predicate');
 for(const channel of ['native','aria']){
  const state=c[channel];if(!present(state)&&c.stateFrom!==channel)continue;
  if(!object(state)){fail(`.${channel}`,state,'semantic state object','selected or observed state source is unavailable');continue;}
  for(const key of ['value','valueText','valueNow']){
   if(Object.hasOwn(state,key)&&(['checked','selected'].includes(category)||category==='set'&&key!=='value')){
    rejectEncoding(`.${channel}.${key}`,state[key],{requiredSemanticCategory:category},'supplied native/ARIA value alias has no reviewed comparator for this checked state, selected state or selected multiset');
   }else if(object(state[key])||Array.isArray(state[key])){
    if(key==='value'&&category==='set'&&Array.isArray(state[key]))continue;
    rejectEncoding(`.${channel}.${key}`,state[key],category==='range'?'reviewed lossless range value alias':'reviewed scalar native/ARIA value','structured native/ARIA value has no reviewed semantic comparator');
   }
  }
  let witnessed=false;
  const check=(key,want,compare=scalarEqual,required=false)=>{
   if(!present(state[key])){
    if(required){const reason='required native/ARIA value channel is explicitly absent or unavailable';corroborateFacts(control,[{path:`${path}.${channel}.${key}`,expected:want,compare:()=>false,reason}]);fail(`.${channel}.${key}`,state[key],want,reason);}
    return;
   }
   witnessed=true;corroborateFacts(control,[{path:`${path}.${channel}.${key}`,expected:want,compare}]);failures.push(...corroborateWitness({channels:[{path:`${path}.${channel}.${key}`,observed:state[key],expected:want,compare,reason:'observed native/ARIA state contradicts the predicate'}]}).failures);
   // Typed fields compare native/ARIA state directly with the projected value.
   // Preserve both actual operands of that failed relation in the diagnostic;
   // the projected value can still agree independently with the task and echo.
   if(category==='scalar'&&!scalarSource&&['DATEFIELD','COUNTFIELD','LOCATION'].includes(p?.kind)&&!compare(state[key],want))
    fail('.value',c.value,state[key],'projected field value and observed native/ARIA state disagree; both comparison operands are required');
  };
  const checkSet=(key,records=false)=>{
   const compare=(actual,want)=>multisetEqual(records?optionValues(actual):actual,want);
   check(key,expected,compare);
   if(!Array.isArray(state[key])||compare(state[key],expected))return;
   const remaining=arr(expected).slice();
   for(const [index,entry] of state[key].entries()){
    if(records&&object(entry)&&entry.selected===false)continue;
    const value=records&&object(entry)?entry.value:entry,match=remaining.findIndex(want=>typeof value==='string'&&typeof want==='string'?normalize(value)===normalize(want):value===want);
    if(match>=0){remaining.splice(match,1);continue;}
    const suffix=`.${channel}.${key}[${index}]${records&&object(entry)?'.value':''}`,reason='observed selection member has no matching occurrence in the required complete multiset';
    corroborateFacts(control,[{path:`${path}${suffix}`,expected,compare:()=>false,reason}]);fail(suffix,value,expected,reason);
   }
   if(records)excludedRequiredSelection(state[key],`.${channel}.${key}`,remaining);
   if(remaining.length&&state[key].length<arr(expected).length){
    const suffix=`.${channel}.${key}[${state[key].length}]`,reason='observed selection lacks an occurrence required by the complete multiset';
    corroborateFacts(control,[{path:`${path}${suffix}`,expected:remaining,compare:()=>false,reason}]);fail(suffix,undefined,remaining,reason);
   }
  };
  if(category==='checked'){check('checked',expected,scalarEqual,true);}
  else if(category==='selected'){check('selected',expected,scalarEqual,true);}
  else if(category==='scalar'){for(const key of ['value','valueText','valueNow'])check(key,expected);}
  else if(category==='set'){
   for(const key of ['selectedOptions','values'])checkSet(key,true);
   if(Array.isArray(state.value))checkSet('value');
   else if(Object.hasOwn(state,'value')){
    if(expected?.length===1&&!object(state.value)&&state.value!==null)check('value',expected[0]);
    else {corroborateFacts(control,[{path:`${path}.${channel}.value`,expected,compare:()=>false,reason:'set value alias requires a complete multiset or exact singleton scalar'}]);fail(`.${channel}.value`,state.value,expected,'supplied set value alias cannot represent the complete selected multiset');}
   }
  }else if(category==='range'){
   for(const key of ['value','valueNow','valueText'])if(Object.hasOwn(state,key)){
    const compare=(actual,want)=>key==='valueText'&&rangeValueTextEqual(actual,want);
    corroborateFacts(control,[{path:`${path}.${channel}.${key}`,expected:p,compare,reason:'supplied range value alias must be losslessly corroborated'}]);
    if(!compare(state[key],p))fail(`.${channel}.${key}`,state[key],p,'supplied range value alias lacks an agreeing reviewed lossless comparison');
   }
   let endpoints=0;for(const key of ['min','max']){if(present(state[key]))endpoints++;check(key,p[key],scalarEqual,true);}
   if(endpoints!==2)fail(`.${channel}`,state,{min:p.min,max:p.max},'both committed range endpoints must be observed');
   for(const key of ['includeMin','includeMax','unit','currency','basis','operator'])if(present(state[key]))check(key,p[key]);
  }
  if(category&&!witnessed){
   fail(`.${channel}`,state,category==='range'?{min:p.min,max:p.max}:expected,'observed state source has no corroborating semantic value');
   for(const key of category==='scalar'?['value','valueText','valueNow']:category==='set'?['value','values','selectedOptions']:[])check(key,expected,scalarEqual,true);
  }
  for(const key of ['indeterminate','staged','awaitingGo'])if(present(state[key])&&state[key]!==false)fail(`.${channel}.${key}`,state[key],false,'native/ARIA source has unresolved state');
 }
 // Supplemental states remain facts even when the predicate's primary value is scalar.
 for(const key of ['checked','selected']){
  const observations=[['',c[key]],['.native',c.native?.[key]],['.aria',c.aria?.[key]]].filter(([,value])=>present(value));
  for(const [source,value] of observations)if(typeof value!=='boolean')fail(`${source}.${key}`,value,'boolean semantic state','semantic state is not a complete boolean');
  if(['checked','selected'].includes(key)&&['scalar','set','range'].includes(category))for(const [source,value] of observations)if(value!==true)fail(`${source}.${key}`,value,true,'a selected-state channel on the required committed predicate must affirm its selection');
  const first=observations[0];if(first)for(const [source,value] of observations.slice(1))if(value!==first[1])fail(`${source}.${key}`,value,first[1],'supplemental native/ARIA and projected state disagree');
 }
 return corroborateWitness({failures});
}
