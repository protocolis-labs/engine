export { evaluateTaskDoneProtocol } from './task-done-battery-protocol.mjs';
// R4 orchestration only: never infers proof from legacy holds or finish.ok.
import { taskAnswerName, taskDoneRecordTyped, TASK_DONE_TYPED_VALUE_NEED } from './task-done-audit.mjs';
import { taskDonePorts } from './task-done-ports.mjs';
import { deepFreeze, taskDigest } from './task-binding.mjs';
import { TASK_DONE_NEED_IDS, TASK_DONE_CLAUSE_IDS, TASK_DONE_ADMISSION_ONLY } from './task-done-catalogue.mjs';
import { TASK_DONE_DEFAULTS } from './task-done-settings.mjs';
import { boundTaskDone, boundOpenTaskDone, cutTaskDoneText, measureTaskDone, TASK_DONE_STATUS, TASK_DONE_OPEN_BOUND, taskDoneTier } from './task-reply-codec.mjs';
import { createTaskContractProtocol, taskContractAdmission, taskContractName, validTaskDoneCertificate, taskDoneReceiptSummary } from './task-contract-protocol.mjs';
const bindingNeed={requirementId:'BINDING',id:'N-HOST',kind:'check',obligationKind:'BINDING',need:'a host-bound task',
  clause:'BINDING',why:'host binding absent',check:'BINDING: the integrator must bind this task on the host endpoint before APC can certify it'};
const conflictNeed={...bindingNeed,id:'N-BINDING-CONFLICT',why:'binding generation changed or conflicted',
  check:'BINDING: integrator must resolve the binding; this finish belongs to an invalidated generation'};
const finishNeed={requirementId:'FINISH',id:'N-VERIFY',kind:'step',obligationKind:'FINISH',need:'a finish',
  clause:'ST-VERIFY',why:'verify never certifies',check:'ST-VERIFY: no finish proof for this batch',do:{op:'finish'}};
const exceptionNeed={requirementId:'proof:exception',id:'N-EXCEPTION',kind:'check',obligationKind:'CURRENT',need:'an available proof',
  clause:'TERMINAL',why:'proof unavailable',check:'TERMINAL: proof exception or missing integration; confirm every task clause independently'};
// D-327: the engine's event-prefix reading is admissible, but no chronological
// date-basis proof rule exists yet. Displayed order cannot supply that rule.
const eventOrderNeed=deepFreeze({requirementId:'proof:event-order',id:'N-EVENT_ORDER',kind:'check',obligationKind:'EVENT_ORDER',
  need:'the required event ordering',clause:'O-EVENT_ORDER',why:'not provable by the engine yet',
  check:'O-EVENT_ORDER: event order admitted; no chronological date-basis proof rule; confirm it yourself'});
const admissionOnlyNeeds=contract=>contract?.family==='F-B' && contract.selection?.kind==='FIRST'
  && contract.population?.window?.role==='event' && ['site_displayed','chronological'].includes(contract.order?.kind)
  ? [eventOrderNeed] : [];
const isAdmissionOnlyNeed=need=>TASK_DONE_ADMISSION_ONLY[need.obligationKind]
  && (need.requirementId.startsWith('obligation:') || need.requirementId===eventOrderNeed.requirementId);
const asNeeds=c=>[...(c?.obligations??[]),...(c?.unconsumed??[]),...(c?.guards??[])];
const isNeed=item=>typeof item?.requirementId==='string' && !!item.requirementId && typeof item.need==='string' && !!item.need;
const unique=items=>[...new Map(items.map(n=>[n.requirementId,n])).values()];
const rawAnswer=command=>command.text!==undefined?command.text:command.answer ?? null;
// Compiler diagnostics are not proof obligations. Adapt only the known open
// contract diagnostics, retaining source identities and duplicate occurrences.
const refusalInventory=needs=>{
  const occurrences=new Map();
  return needs.map(need=>{
    const out={...need};
    if(out.obligationKind===undefined && ['N-OPEN','N-CONTRACT','N-CONTRADICTION'].includes(out.id))
      out.obligationKind='UNCONSUMED';
    if(out.requirementId===undefined){
      const digest=taskDigest(Object.fromEntries(['id','clause','kind','need','check','page','why']
        .map(key=>[key,out[key]??null])));
      const occurrence=(occurrences.get(digest)??0)+1;occurrences.set(digest,occurrence);
      out.requirementId=`refusal:${digest}:${occurrence}`;
    }else if(out.id==='N-CONTRADICTION' && /^contract:\d+$/u.test(out.requirementId)){
      // The protocol owns contract:<attempt>. Keep its ask alongside every
      // contradiction from a proposed contract, including the second one.
      out.sourceRequirementId=out.requirementId;
      out.requirementId=`refusal:${out.requirementId}`;
    }
    return out;
  });
};
// Admission descriptors name requirements, never observations or proof. Keep
// their release limitation explicit even when the clause sidecar is absent.
function admissionCheck(o,subtype) {
  const item=o.requirement??o.page??o.semantics??(o.kind==='ENTITY_PREDICATE'?o.predicate:o);
  let value=item.value??item.values??item.name??item.role??item.kind??item.target;
  let confirm;
  const literal=v=>typeof v==='string'?v:JSON.stringify(v);
  if(o.kind==='SEARCH_REQUIREMENT') {
    const confirmations={
      result_publisher:()=>`each answered page is a ${value} page`,
      link_publisher:()=>`each answered link is published by ${value}`,
      query_match:()=> 'each answered result matches the requested query and kind',
      link_target_type:()=>`each answered link leads to a ${value}`,
      link_target_site:()=>`each answered link leads to ${value}`,
      link_source_site:()=>`each answered link comes from ${value}`,
      display_literal:()=> 'each answer reproduces the result exactly as displayed',
      documentation_version:()=>`the documentation is the ${value} version`,
      excluded_type:()=>`no selected result is a ${value}`,
      selected_result_type:()=>`each selected result is a ${value}`,
      visible_results:()=> 'each answered result is visible on the results page',
      organic_results:()=> 'each selected result is an organic listing',
      excluded_sponsored:()=> 'sponsored results were excluded before selection',
      distinct_results:()=>`results were deduplicated by ${value.identity} before selection`,
      result_scope:()=>`each result belongs to the ${value} results`,
      result_language:()=>`each result is in language ${value}`,
      unlocalized_search:()=> 'the search did not select a local store',
      source_book:()=>`each result comes from the book ${value}`,
    };
    confirm=confirmations[subtype]?.();
  } else if(o.kind==='PUBLIC_LISTING') {
    value=item.role??item.sourcePageKind??item.target;
    confirm=item.target==='population'?'the selected population is publicly listed'
      :item.target==='attribute'?`the ${item.role} is publicly listed`
      :item.target==='source_page'?`the ${item.sourcePageKind} page is publicly listed`:'the search is public';
  } else if(o.kind==='CALENDAR_CONSTRAINT') {
    const confirmations={
      type_any_of:()=>`each selected event is one of ${item.values.join(' or ')}`,
      publicly_advertised:()=> 'each selected event is publicly advertised',
      public_access:()=>`each selected event is ${item.explicitLabel?'explicitly marked ':''}open to the public`,
      team:()=>`each selected game or fixture belongs to ${item.name}`,
      team_scope:()=>`each selected game or fixture belongs to the ${value}`,
      branch:()=>`each selected event is at the ${value.name} branch`,
      named_location:()=>`each selected event is ${value.relation??'at'} ${value.name} ${value.kind}`,
      audience:()=>`each selected event is for ${value}`,
      geography:()=>`each selected event is ${value.relation} ${value.name}`,
    };
    confirm=confirmations[subtype]?.();
  } else if(o.kind==='ENTITY_PREDICATE') {
    const confirmations={
      branch:()=>`the selected entity is its ${value.raw??value.name??value.kind}`,
      direct_contact:()=> 'the phone number contacts the selected entity directly',
      geography:()=>`the selected entity is ${value.relation} ${value.name}`,
      attribute_authority:()=>`the ${value.role} is official`,
      attribute_selection:()=>`the ${value.role} is the ${value.selection} one`,
      anaphor_binding:()=>`the referenced ${value.entityType} is ${value.entityName}`,
      exclusions:()=>`the selected entity excludes ${literal(value)}`,
      reference:()=>`the selected entity matches the description ${literal(value)}`,
    };
    confirm=confirmations[subtype]?.();
  } else if(o.kind==='ATTRIBUTE_QUALIFIER') {
    confirm=item.qualifier==='schedule_basis'?`the ${item.role} are the selected entity's ${value} schedule`
      :`the ${item.role} number is the selected entity's ${value} ${item.role} number`;
  } else if(o.kind==='SOURCE_PAGE') {
    value=item.kind==='one_of'?item.alternatives:item.kind;
    confirm=item.scope==='population'?`the selected population comes from the ${literal(value)} page`
      :`the requested attributes are published on the ${literal(value)} page`;
    if(item.owner?.name)confirm+=` owned by ${item.owner.name}`;
  } else if(o.kind==='SOURCE_AUTHORITY') {
    value=item.sourcePageKind??item.role??item.target;
    confirm=`the ${value}${item.target==='source_page'?' page':''} is an official source of ${item.owner?.name??item.site?.hostname}`;
  } else if(o.kind==='SELECTION_SEMANTICS') {
    value={min:item.min,max:item.max,shortfall:item.shortfall,absenceProof:item.absenceProof};
    confirm=`the answer is an ordered prefix of ${item.min} to ${item.max} items; a shortfall is allowed and absence is not proven`;
  } else if(o.kind==='UPTO') {
    value=o.N;confirm=`the answer contains no more than ${value} items`;
  }
  confirm??=`the requested ${subtype} equals ${literal(value)}`;
  return `O-${o.kind} ${subtype} '${literal(value)}': admitted; APC has no proof rule for it in this release; confirm it yourself: ${confirm}`;
}
// CERT r7. A finish of a bound task whose certificate could not be ATTEMPTED (no proof was asked) answers NOT
// VERIFIED with ONE need: this name, and in plain words the stage that stopped it and what the agent can do.
// The host states the stage as one of these words (task-proof-host.mjs: `certificateStage`); the journal's
// task.done.v1 row carries the word as `stage` beside its unchanged needs list. No clause, no contract JSON and
// no row per obligation or guard: those appear only when a proof ran and failed on them. `time` with a read
// that ran out of its budget keeps CERT r4's need (it names the read) as the one row.
export const TASK_DONE_STAGE_NEED='page proof not attempted';
export const TASK_DONE_STAGES=Object.freeze({
  finish:'the finish was refused; resolve what it says, then finish again',
  answer:'the answer is not the text values the task asks for; finish with text, one string per value',
  continued:'the answer was continued over several replies; give the whole answer in one finish',
  time:'the finish had no time left to read the page; finish again',
  loading:'the page was still loading; finish again when it is still',
  moved:'the page changed while it was read; finish again when it is still',
  covered:'a dialog or overlay is in the way; close it, then finish again',
  list:'this list does not mark each result\'s title, so its rows cannot be proven; confirm the answer yourself',
  page:'the page cannot be read whole (its size, a frame or a closed part); confirm the answer yourself',
  lane:'this browser has no page proof; confirm the answer yourself',
  unavailable:'the page could not be read for it; finish again, or confirm the answer yourself',
});
// CORE-3 item 6 (director's ruling). A proof that RAN and failed answers in words, inside the bound of
// task-reply-codec.mjs (TASK_DONE_OPEN_BOUND): one row per clause it failed on, the obligation in words and what
// the proof found against it (its first stated reason, at most 120 bytes); never the clause JSON, never a row of
// the consumption ledger (those are counted in `more`). An obligation's clause is worded here (the proof names
// it by its kind: FIRST, ATTR title); a guard keeps the proof's own name for it (task-proof.mjs guardNames: "the
// full population scope", "the answer cells"), cut to 60 bytes.
export const TASK_DONE_OPEN_WORDS=Object.freeze({
  'O-ORIGIN':'the page is on the asked site',
  'O-QUERY':'the results are for the asked query',
  'O-TYPE':'the results are of the asked type',
  'O-SECTION':'the results are in the asked section',
  'O-FIRST':'the answer is the first results, in the page\'s order',
  'O-ATLEAST':'the answer has at least the asked number of results',
  'O-ANY':'the answer is one of the results',
  'O-ALL':'the answer is all of the results',
  'O-PICK':'the answer is the asked result',
  'O-ATTR':'each answer is the asked field of its result',
  'O-FILTER':'the asked filter is applied',
  'O-RANGE':'the asked range is applied',
  'O-SORT':'the asked order is applied',
  'O-WINDOW':'the results are in the asked dates',
  'O-LOCATION':'the results are for the asked place',
  'O-DATEFIELD':'the asked date of each result',
  'O-COUNTFIELD':'the asked count of each result',
  'O-ENTITY':'the page is about the asked thing',
  'O-PHONE':'the asked phone number',
});
const proofRow=n=>n?.check!==null && typeof n?.check==='object';
const ledgerRow=n=>proofRow(n) && (n.check.clause==='CONSUMPTION' || n.clause==='CONSUMPTION' || /^P(?:[.[]|$)/u.test(`${n.need}`));
// Words only: a reason that goes on into quoted data ("unclaimed address:[[...") ends where the data begins.
const wordsOnly=text=>typeof text==='string'?text.replace(/[:\s]*[[{][\s\S]*$/u,'').replace(/[\]}]/gu,'').trim():'';
const proofWords=n=>TASK_DONE_OPEN_WORDS[n.check?.clause] ?? TASK_DONE_OPEN_WORDS[n.clause]
  ?? cutTaskDoneText(wordsOnly(n.need)||'a requirement of the proof',TASK_DONE_OPEN_BOUND.need);
const proofFound=n=>{
  let reason=null;
  try{const facts=JSON.parse(n.check.page_fact);reason=(Array.isArray(facts)?facts:[facts]).find(fact=>wordsOnly(fact?.reason))?.reason??null;}catch{reason=null;}
  return cutTaskDoneText(wordsOnly(reason)||wordsOnly(n.page)||wordsOnly(n.why)||'not proven',TASK_DONE_OPEN_BOUND.found);
};
// A check is delivered as it is worded, except the one that only quotes the contract's own JSON for an
// obligation ("O-FIRST: confirm {...}"): that is no words an agent can act on.
const plainCheck=check=>typeof check==='string' && !/^O-[A-Z_]+: confirm [{[]/u.test(check);
// A row of the admitted contract's own inventory (an obligation or a guard, as admitted): when a member has more rows
// than the bound lists, these give way to the rows that say why (a budget, a typed value, a conflict, a rule the
// engine does not have).
const genericRow=n=>!proofRow(n) && /^(?:obligation|guard):/u.test(`${n.requirementId}`) && !isAdmissionOnlyNeed(n) && n.do===undefined;
// Pure PRE-GATE. Unknown slot/guard facts abstain; no driver calls here.
export function taskDonePreGate(contract,command,runtimeFacts) {
  const values=typeof command.text==='string'?[command.text]:command.text;
  if(!Array.isArray(values) || !values.length || !values.every(v=>typeof v==='string' && v.trim() && v.length<=200)
    || command.refs!==undefined || command.ref!==undefined || command.what!==undefined)return false;
  const attributes=contract.attributes?.length, selection=contract.selection;
  const rows=selection?.kind==='ENTITY'?1:selection?.N;
  if(!Number.isSafeInteger(attributes) || attributes<1 || !Number.isSafeInteger(rows) || rows<1 || rows>12)return false;
  const slots=attributes*rows;
  if(selection.kind==='UPTO') {
    if(values.length%attributes!==0 || values.length>slots)return false;
  } else if(selection.kind==='ATLEAST' ? values.length<slots || values.length>12*attributes : values.length!==slots)return false;
  return ['busy','wall','blocking','navigationPending'].every(k=>runtimeFacts?.[k]===false);
}
// now: the clock the proof itself is timed on, read only for a finish whose facts carry the host's
// certificate budget (a measured finish of a bound task); nothing else reads it.
export function createTaskDone({binding,settings=()=>TASK_DONE_DEFAULTS,ports=taskDonePorts,journal=()=>{},audit=()=>{},now=()=>performance.now(),scrub=value=>value}={}) {
  // CERT r5: `scrub` is the owner's typed-value scrub, the one every reply passes. The taskDone member is
  // attached after the reply was scrubbed and is exempt from every later rewrite, so it is scrubbed here:
  // a certificate the scrub would change is withheld (below); a NOT VERIFIED member is delivered masked.
  // A scrub that fails is treated as one that found a typed value.
  const typed=member=>{try{return JSON.stringify(scrub(member))!==JSON.stringify(member);}catch{return true;}};
  // CERT r6: the same rule for what the certificate rests on. The private audit record of the finish (the
  // command, the facts with their projection, the verdict with its ledger) is written masked; a certificate
  // whose record the scrub would change is withheld as well, so a masked record is always a refused finish's.
  const typedRecord=candidate=>{try{return taskDoneRecordTyped(scrub,candidate);}catch{return true;}};
  let generation=null, compiled=null, calls=0, offered=new Set(), previous=null, lastDone=null, finishRetry=false, engaged=false;
  const reset=token=> {generation=token;compiled=null;calls=0;offered=new Set();previous=null;finishRetry=false;protocol.reset(token);};
  const sync=()=> {const token=binding.capture();if(token)engaged=true;if(token!==generation)reset(token);return token;};
  // No switch: this feature serves a host that bound a task and is absent for a host that bound
  // none. The host file only says how much a NOT VERIFIED reply offers.
  const items=()=>{try{const level=settings()?.items;return ['full','fixes','names'].includes(level)?level:TASK_DONE_DEFAULTS.items;}catch{return TASK_DONE_DEFAULTS.items;}};
  const compile=(text,context)=>{
    try {
      const contract=ports.compile(text,context),known=[];
      let invalid=!contract || typeof contract.closed!=='boolean';
      for(const key of ['obligations','unconsumed','guards']) {
        const items=contract?.[key];
        if(items===undefined)continue;
        if(!Array.isArray(items)){invalid=true;continue;}
        for(const item of items) {
          if(isNeed(item))known.push(item);
          else invalid=true;
        }
      }
      return deepFreeze(invalid?{closed:false,obligations:[...known,exceptionNeed]}:contract);
    }catch{return {closed:false,obligations:[exceptionNeed]};}
  };
  const admit=(token,input=token.binding)=>{
    if(typeof ports.admit!=='function'){
      const contract=compile(token.binding.text);
      return {contract,inventory:asNeeds(contract)};
    }
    try {
      const result=ports.admit(input);
      if(result?.admitted!==true)return {contract:{closed:false},inventory:result?.needs?.length?refusalInventory(result.needs):[exceptionNeed],
        completeRefusal:result?.inventoryComplete===true,reasons:result?.reasons??[],sidecar:result?.sidecar};
      const contract=deepFreeze(result.contract);
      if(contract?.schema!=='apc-task-contract.v1'||contract.closed!==true)throw Error('invalid admitted contract');
      const inventory=[...contract.obligations.map((o,i)=>{
        const admissionOnly=TASK_DONE_ADMISSION_ONLY[o.kind];
        const clause=admissionOnly?result.sidecar?.obligationSources?.find(s=>s.index===i)?.clauses?.[0]?.clause:null;
        const subtype=o.requirement?.kind??o.page?.kind??o.semantics?.kind
          ??(o.kind==='ENTITY_PREDICATE'?o.predicate?.kind:o.predicate)??o.qualifier??o.target??o.kind;
        return {requirementId:`obligation:${i}`,id:`N-${o.kind}`,
          kind:'check',obligationKind:o.kind,need:admissionOnly
            ?typeof clause==='string'&&clause.trim()?clause.trim().split(/\s+/u).slice(0,8).join(' '):`${admissionOnly.field}: ${subtype}`
            :`the required ${o.kind.toLowerCase()}`,clause:`O-${o.kind}`,
          why:admissionOnly?'not provable by the engine yet':'page evidence not yet proven',
          check:admissionOnly?admissionCheck(o,subtype):`O-${o.kind}: confirm ${JSON.stringify(o)}`};
      }),
        ...contract.guards.map(g=>({requirementId:`guard:${g}`,id:g.startsWith('L')?`N-${g}`:'N-CURRENT',kind:'check',
          obligationKind:g,need:`the required ${g.toLowerCase()}`,clause:g,why:'page evidence not yet proven'})),
        ...admissionOnlyNeeds(contract)];
      return {contract,inventory,...taskContractAdmission(token,result)};
    }catch{return {contract:{closed:false},inventory:[exceptionNeed]};}
  };
  const render=(inventory,entry,why,omitted=0)=>{
    const level=items(), left=entry.token?entry.token.binding.budget-calls:null;
    const low=left!==null && left<=3;
    let count=0,more=omitted,hidden=0;
    // CORE-3 item 6: a failed proof's rows are listed once per clause, in words; its ledger rows and the
    // repeats of a clause are counted (hidden), never listed. Every other row is listed as before.
    const rows=unique(inventory);
    const ran=rows.some(proofRow), worded=new Set();
    let listed=[];
    for(const n of rows){
      if(!proofRow(n) || entry.completeRefusal){listed.push(n);continue;}
      const words=proofWords(n);
      if(ledgerRow(n) || worded.has(words)){hidden++;continue;}
      worded.add(words);listed.push(n);
    }
    // More rows than the bound lists: the rows that say why are kept before the inventory's generic rows; the
    // rows that are listed keep the inventory's order.
    const keepWithin=most=>{
      const special=listed.filter(n=>!genericRow(n)).slice(0,most), generic=listed.filter(genericRow).slice(0,Math.max(0,most-special.length));
      const kept=new Set([...special,...generic]);
      hidden+=listed.length-kept.size;listed=listed.filter(n=>kept.has(n));
    };
    if(!entry.completeRefusal && listed.length>TASK_DONE_OPEN_BOUND.rows)keepWithin(TASK_DONE_OPEN_BOUND.rows);
    const draft=()=>{count=0;more=omitted;
    const needs=listed.map(n=>{
      if(proofRow(n) && !entry.completeRefusal)return {need:proofWords(n),why:proofFound(n)};
      const check=n.check??`${n.clause}: ${n.page??n.why??'required page fact unavailable'}; independently confirm`;
      const out={need:n.need,...(n.page!==undefined?{page:n.page}:{why:n.why??why??'not observed'}),
        ...(entry.completeRefusal || plainCheck(check)?{check}:{})};
      const action=n.do, retry=action==='finish again';
      const safe=(!entry.token || binding.isCurrent(entry.token)) && action!==undefined && (n.kind==='step' || n.kind==='fix' && n.refuted===true)
        && (typeof action==='string' || action?.op && action.op!=='verify')
        && (!retry || n.id==='N-STEP-FRESH' && !finishRetry && !entry.repeated && why!=='proof budget');
      const allowed=!low && level!=='names' && (level==='full' || n.id==='N-CONTRACT' || n.kind==='fix' && n.answerChange===true)
        && safe && !offered.has(n.requirementId);
      if(allowed){if(count<3){out.do=action;count++;}else more++;}
      return out;
    });
    const reply={status:TASK_DONE_STATUS.open,needs,...(low?{why:'calls left'}:why?{why}:{}),...(more?{more}:{}),...(entry.repeated?{repeat:true}:{})};
    // C-OPEN / INT r7: complete compiler refusals retain every clause and page
    // fact. The refusal-specific byte allowance keeps this inventory deliverable.
    // CORE-3 item 6: every NOT VERIFIED member but the compiler's complete refusal leaves inside the bound.
    return {needs,result:entry.completeRefusal?reply:boundOpenTaskDone(boundTaskDone(reply,{items:level}),{items:level,hidden,ran})};};
    let {needs,result}=draft();
    // Over the bytes of this level the bound drops rows from the end: instead, rows give way one at a time, the
    // inventory's generic rows first, and the member is drafted again.
    while(!entry.completeRefusal && listed.length>1 && result.needs.length<needs.length){keepWithin(listed.length-1);({needs,result}=draft());}
    // Match instances, not just names: distinct obligations may have identical
    // names/actions. Rerenders replace proposals; only the final emission counts.
    const retained=new Map(),key=n=>JSON.stringify([n.need,n.do]);
    for(const n of result.needs)if(n.do!==undefined)retained.set(key(n),(retained.get(key(n))??0)+1);
    entry.proposedActions=[];
    for(const [i,n] of needs.entries())if(n.do!==undefined && retained.get(key(n))>0){
      retained.set(key(n),retained.get(key(n))-1);
      entry.proposedActions.push({requirementId:listed[i].requirementId,retry:n.do==='finish again'});
    }
    return result;
  };
  // CERT r7: the one need of a finish whose certificate could not be attempted. A read that ran out of its
  // budget keeps CERT r4's need and its `why`; the items level and the calls-left line keep their meaning.
  const renderStage=(entry,stage,inventory,why)=>{
    const left=entry.token?entry.token.binding.budget-calls:null, low=left!==null && left<=3;
    const budget=stage==='time'?inventory.find(n=>n.requirementId==='BUDGET'):null;
    const row=budget?{need:budget.need,page:budget.page,check:budget.check}:{need:TASK_DONE_STAGE_NEED,why:TASK_DONE_STAGES[stage]};
    entry.proposedActions=[];
    return boundOpenTaskDone(boundTaskDone({status:TASK_DONE_STATUS.open,needs:[row],...(low?{why:'calls left'}:budget&&why?{why}:{}),
      ...(entry.repeated?{repeat:true}:{})},{items:items()}),{items:items()});
  };
  const commitOffers=entry=>{
    if(!entry.offersCommitted && (!entry.token || binding.isCurrent(entry.token))){
      entry.offersCommitted=true;
      for(const action of entry.proposedActions??[]){offered.add(action.requirementId);if(action.retry)finishRetry=true;}
    }
  };
  const protocol=createTaskContractProtocol({binding,items,sync,admit,getCompiled:()=>compiled,setCompiled:value=>{compiled=value;},
    echo:taskDonePorts.echo,render,commitOffers});
  return Object.freeze({
    attach:protocol.attach,taskContract:protocol.taskContract,helpTaskContract:protocol.helpTaskContract,
    taskReport:()=>({...protocol.report(),lastDone}),
    reset:()=>reset(binding.capture()),
    noteCall(command){sync();if(generation && !['hello','taskReport'].includes(command?.op))calls++;},
    line(){return generation ? `▸ ${Math.max(0,generation.binding.budget-calls)} calls left` : null;},
    lastDone:()=>lastDone,
    // A host that bound a task in this session, even one it has since released or replaced: its report keeps the
    // delivered history. A host that never bound one has no task-done surface at all (no-bound-task identity).
    engaged:()=>engaged,
    begin(command){
      if(!command || typeof command!=='object')return null;
      const token=sync();
      // No task bound by the host: the feature is absent and every reply is the baseline.
      if(!token)return null;
      if(!compiled)compiled=admit(token);
      const inventory=protocol.inventory(compiled,token,command);
      return {token,command,...compiled,inventory,capturedInventory:inventory,completed:false};
    },
    complete(entry,baseline,facts={}) {
      if(!entry)return baseline;
      const op=entry.command.op;
      // D-302: only finish/verify may add information, inside taskDone.
      if(!['finish','verify'].includes(op))return protocol.navigate(entry,baseline);
      if(entry.completed)return entry.result;
      entry.completed=true;
      let inventory=[...entry.inventory], projected=null, verdict=null, why, renderForm=null, stated=null;
      if(!binding.isCurrent(entry.token))inventory.push(conflictNeed);
      const preGate=op==='finish' && baseline?.ok===true && facts.refused!==true
        && entry.token && binding.isCurrent(entry.token) && entry.contract.closed===true
        && (typeof entry.command.text==='string' && entry.command.text.trim() || Array.isArray(entry.command.text) && entry.command.text.length>0)
        && taskDonePreGate(entry.contract,entry.command,facts.runtimeFacts)
        && facts.projection!=null && facts.budgetExceeded!==true;
      // CERT r7: the host states why no proof can be asked (`certificateStage`, a word or null) for a finish of a
      // closed contract. Without its statement (no host join, a refused command) the inventory answers as before.
      const hostStaged=op==='finish' && facts.refused!==true && Object.hasOwn(facts,'certificateStage')
        && !!entry.token && binding.isCurrent(entry.token) && entry.contract.closed===true;
      let stage=hostStaged && !preGate?(Object.hasOwn(TASK_DONE_STAGES,facts.certificateStage)?facts.certificateStage:'unavailable'):null;
      // CERT r4: the certificate's total time ceiling (the host states what the reads and its join spent).
      // The proof is timed here, where it runs; past the ceiling nothing certifies and the need names the stage.
      const ceiling=facts.certificateBudget, timed=preGate && Number.isFinite(ceiling?.spentMs) && Number.isFinite(ceiling?.ceilingMs);
      const proofStarted=timed?now():null;
      let budgetStage=facts.budgetExceeded===true && typeof facts.budgetStage==='string' && facts.budgetStage?facts.budgetStage:null;
      if(preGate){
        try{
          verdict=ports.prove(entry.contract,entry.token.binding,facts.projection,facts.freshnessFacts??null,
            {...facts.runtimeFacts,generation:entry.token.generation,bindingHash:entry.token.hash,rawAnswer:rawAnswer(entry.command),admissionTier:entry.admission?.tier,
              ...(entry.sourceRecord?{sourceRecord:entry.sourceRecord}:{})});
          if(binding.isCurrent(entry.token))projected=ports.projectDone(verdict);
          stated=projected??null;
          if(projected!==null && projected!==undefined && !validTaskDoneCertificate(projected,verdict,entry.admission))throw Error('invalid proof tier');
          if(taskDoneTier(projected?.status) && entry.admission && typeof projected.proof==='string' && projected.proof.trim()){
            // The certificate names the contract it verified: by its echo when
            // that fits the certificate's byte bound, else by the admitted
            // contract's name (the admission reply carries the same name and the
            // echo; the audit record keeps both). A name that is not this
            // contract's own digest never certifies.
            const echo=taskDonePorts.echo(entry.contract),echoed={...projected,proof:`${echo}; ${projected.proof}`};
            entry.contractEcho=echo;
            if(measureTaskDone(echoed).pass){projected=echoed;renderForm='echo';}
            else {
              // The comparison is of whole digests; the name is display only.
              const name=taskContractName(entry.admission);
              if(!name || taskDigest(entry.contract)!==entry.admission.contractSha256)throw Error('contract digest mismatch');
              projected={...projected,proof:`contract ${name}; ${projected.proof}`};renderForm='name';
              if (!measureTaskDone(projected).pass) {
                // Canonical JSON of the admitted values, in their answer order.
                // Preserve the full rows in the private audit before replacing
                // their reply representation. Status and proof stay verbatim.
                const values = projected.answer.flat();
                const admitted = typeof rawAnswer(entry.command) === 'string'
                  ? [rawAnswer(entry.command)] : rawAnswer(entry.command);
                const answerSha256 = taskDigest(values);
                const answerName = taskAnswerName(answerSha256, admitted);
                entry.answerRows = structuredClone(projected.answer);
                entry.answerSha256 = answerSha256;
                projected = {...projected, answer: [[answerName]]};
                renderForm = 'answer-name';
              }
            }
          }
          if(verdict?.inventoryComplete===true){
            if(!Array.isArray(verdict.outstanding) || !verdict.outstanding.every(isNeed))throw Error('invalid proof inventory');
            // A proof port cannot discharge a requirement for which this release
            // has no rule. Preserve the admitted item by its exact obligation
            // identity, including when a complete verdict omits or rewrites it.
            const required=new Map(entry.capturedInventory.filter(isAdmissionOnlyNeed)
              .map(n=>[n.requirementId,n]));
            inventory=verdict.outstanding.map(n=>required.get(n.requirementId)??n);
            const present=new Set(inventory.map(n=>n.requirementId));
            inventory.push(...[...required.values()].filter(n=>!present.has(n.requirementId)));
          }
        }catch{projected=null;inventory=[...entry.capturedInventory,...inventory,exceptionNeed];why='proof unavailable';
          // The proof was asked and stated nothing: no obligation failed.
          if(hostStaged)stage='unavailable';}
      }
      let overCeiling=false;
      if(timed){
        const spentMs=ceiling.spentMs+(now()-proofStarted);
        entry.certificateSpentMs=spentMs;
        if(spentMs>ceiling.ceilingMs){overCeiling=true;projected=null;budgetStage??='proof';if(hostStaged)stage='time';}
      }
      if(facts.budgetExceeded || overCeiling){why='proof budget';inventory=inventory.map(n=>
        isAdmissionOnlyNeed(n)
          ?n:{...n,page:'not read in time',why,do:undefined});
        // The need names the stage that ran out of its time when the host states one.
        inventory.push({requirementId:'BUDGET',id:'N-BUDGET',kind:'check',obligationKind:'PROOF-BUDGET',need:'proof within budget',
          clause:'BUDGET',page:budgetStage?`not read in time: ${budgetStage}`:'not read in time',why,
          check:budgetStage?`BUDGET: ${budgetStage} ran out of its time; independently confirm the named requirements`
            :'BUDGET: projection discarded; independently confirm the named requirements'});}
      if(op==='verify')inventory.push(finishNeed);
      if(entry.token && !binding.isCurrent(entry.token)){projected=null;inventory=[...entry.capturedInventory,...inventory,conflictNeed];}
      // R2 alone brands passing verdicts. Raw passing objects are never accepted.
      if(!validTaskDoneCertificate(projected,verdict,entry.admission) || op!=='finish' || !binding.isCurrent(entry.token)
        || !Array.isArray(projected.answer) || !projected.answer.length || !projected.answer.every(row=>Array.isArray(row)&&row.length>0)
        || typeof projected.proof!=='string' || !projected.proof.trim() || /[\r\n]/u.test(projected.proof)
        || Object.keys(projected).some(k=>!['status','answer','proof'].includes(k)))projected=null;
      // CERT r5: a typed value (one typed through the secret path) in an answer row or in the proof line, as the
      // proof port stated them (`stated`: before a long answer is named by its digest) or as they would leave.
      // The certificate is withheld: NOT VERIFIED with a need; never the value, a masked certificate or a name
      // derived from the value.
      const auditFacts=typeof entry.contractEcho==='string'?{...facts,contractEcho:entry.contractEcho}:facts;
      if(projected && (typed(projected) || typed(stated) || typedRecord({...entry,verdict,facts:auditFacts}))){projected=null;why='typed value';
        inventory=[...entry.capturedInventory,...inventory,{...exceptionNeed,need:TASK_DONE_TYPED_VALUE_NEED,why:'typed value'}];}
      // Reassert at the terminal boundary: neither a complete proof inventory
      // nor a passing projector may erase or recast an admission-only need.
      const unprovable=unique([...entry.capturedInventory.filter(isAdmissionOnlyNeed),...admissionOnlyNeeds(entry.contract)]);
      if(unprovable.length){projected=null;inventory=unique([...inventory,...unprovable]);}
      if(!projected && !inventory.length)inventory=[...entry.capturedInventory,exceptionNeed];
      const signature=taskDigest({contract:entry.contract,answer:rawAnswer(entry.command),facts:facts.semantic??null,
        revision:facts.revision??null,settings:{items:items()},status:projected?.status??TASK_DONE_STATUS.open,needs:inventory.map(n=>n.requirementId)});
      entry.repeated=previous===signature;previous=signature;
      let taskDone=projected?boundTaskDone({...projected,...(entry.repeated?{repeat:true}:{})}):null;
      // One render class per finish the proof port certified: its certificate
      // reached the reply with the contract's echo, with the contract's name,
      // with the answer values named by their full-checked digest, or not at
      // all because no form fits. Status and proof are never shortened.
      entry.render=!projected||!renderForm?null:taskDone?.status===TASK_DONE_STATUS.open?'not-rendered-size':renderForm;
      if(taskDone?.status===TASK_DONE_STATUS.open){
        // Oversized certificates abstain without losing the task's inventory.
        inventory=[...entry.capturedInventory,...inventory,{...exceptionNeed,need:'a bounded proof certificate'}];
        taskDone=render(inventory,entry,'certificate exceeds reply bounds',1);
      }
      entry.stage=!projected && stage && binding.isCurrent(entry.token)?stage:null;
      if(!taskDone && entry.stage)taskDone=renderStage(entry,entry.stage,inventory,why);
      taskDone??=render(inventory,entry,why);
      // CERT r5: a NOT VERIFIED member may quote what the page showed: it leaves masked. (A certificate was
      // withheld above; one that still held a typed value here is replaced as well.)
      if(typed(taskDone)){
        let masked=null;try{masked=scrub(taskDone);}catch{masked=null;}
        taskDone=masked?.status===TASK_DONE_STATUS.open && Array.isArray(masked.needs) && !typed(masked)?masked
          :render([{...exceptionNeed,need:TASK_DONE_TYPED_VALUE_NEED,why:'typed value'}],entry,'typed value');
      }
      let reply=baseline;
      if(op==='verify'){const {status,caveats,conditions,unchecked,next,...display}=baseline;reply=display;}
      // The private audit record keeps the full contract echo beside the facts.
      entry.inventory=unique(inventory);entry.result={...reply,taskDone};entry.verdict=verdict;
      entry.facts=auditFacts;
      return entry.result;
    },
    emission(entry,reply){
      if(!entry || !reply.taskDone)return reply;
      if(entry.token && !binding.isCurrent(entry.token)){entry.inventory=unique([...entry.capturedInventory,...entry.inventory,conflictNeed]);entry.stage=null;reply={...reply,taskDone:render(entry.inventory,entry)};}
      if(!entry.recorded && entry.command.op==='finish'){
        entry.recorded=true;
        // The record states the render class (a code, no value) of a finish
        // the proof port certified: echo, name or answer-name when delivered,
        // not-rendered-size when it could not be delivered within the reply
        // bound. A finish that ends otherwise carries none.
        // CERT r7: and the stage that stopped the certificate before any proof (one enumerated word), while the
        // reply is that one need (a later re-render with the whole inventory, below, states none).
        const classed=row=>{
          const {render:stale,stage:staleStage,...plain}=row;
          const out=entry.render&&(plain.tier?entry.render!=='not-rendered-size':entry.render==='not-rendered-size')?{...plain,render:entry.render}:plain;
          return entry.stage?{...out,stage:entry.stage}:out;
        };
        const summary=deepFreeze(classed(taskDoneReceiptSummary({schema:'task.done.v1',
          bindingHash:entry.token?.hash??null,proofMs:Number.isFinite(entry.facts?.proofMs)?entry.facts.proofMs:0,
          proofComputed:entry.verdict!==null && entry.verdict!==undefined,
        },reply.taskDone,entry.inventory,entry.admission,TASK_DONE_NEED_IDS,TASK_DONE_CLAUSE_IDS)));
        // Private audit failure cannot produce a certificate; never journal values.
        try{audit({entry,reply,summary});}catch{entry.inventory=unique([...entry.capturedInventory,...entry.inventory,exceptionNeed]);entry.stage=null;reply={...reply,taskDone:render(entry.inventory,entry,'audit unavailable')};}
        if(entry.token && !binding.isCurrent(entry.token)){entry.inventory=unique([...entry.capturedInventory,...entry.inventory,conflictNeed]);entry.stage=null;reply={...reply,taskDone:render(entry.inventory,entry)};}
        const summarize=()=>classed(taskDoneReceiptSummary(summary,reply.taskDone,entry.inventory,entry.admission,TASK_DONE_NEED_IDS,TASK_DONE_CLAUSE_IDS));
        let finalSummary=summarize();
        try{journal(finalSummary);}catch{
          entry.inventory=unique([...entry.capturedInventory,...entry.inventory,exceptionNeed]);
          entry.stage=null;reply={...reply,taskDone:render(entry.inventory,entry,'journal unavailable')};finalSummary=summarize();
        }
        if(entry.token && !binding.isCurrent(entry.token)){
          entry.inventory=unique([...entry.capturedInventory,...entry.inventory,conflictNeed]);
          entry.stage=null;reply={...reply,taskDone:render(entry.inventory,entry)};finalSummary=summarize();
        }
        if(!entry.token || binding.isCurrent(entry.token))lastDone=deepFreeze(finalSummary);
      }
      commitOffers(entry);
      return reply;
    },
    finalize(entry,baseline,facts={}) {
      if(!entry)return baseline;
      entry.baseline=baseline;
      try { if(typeof facts==='function')facts=facts(); }
      catch { facts={refused:true}; }
      return this.emission(entry,this.complete(entry,baseline,facts??{}));
    },
  });
}
