// Detached R2 proof core: no owner, page reader, settings/env read or reply wiring.
// R0A clauses TERMINAL, ST-CATALOGUE, ST-VERIFY, BINDING, ANCHOR, PRE-GATE,
// BUDGET and all O/L guards. It certifies only a family its registry lists; the
// shipped registry lists the families that passed their gates and nothing else.
import { TASK_PROOF_REGISTRY, taskProofFamily, taskProofRule, taskProofFamilyDefinition } from './task-proof-registry.mjs';
import { normWhole, normalizedIdentity, strictDate } from './task-proof-values.mjs';
import { deriveProofMembers, evaluateObligations, evaluateListGuards, deriveMandatoryRecords, populationWitness, populationOtherListOf } from './task-proof-obligations.mjs';
import { canonical, closureAccount, frameAccount, rowBijection, historicalChainFacts, finishFlags, strictRevision, submissionMatch } from './task-proof-projection.mjs';
import { createFreshnessInterface } from './task-proof-freshness-interface.mjs';
import { corroborateWitness, corroborateProjection } from './task-proof-corroboration.mjs';
import { proofFact, proofLeaves, proofDifferenceFacts } from './task-proof-facts.mjs';
import { createFactAccess, factStatesKey, factSourceMismatchPaths } from './task-proof-access.mjs';

const branded=new WeakSet();
const emissionGuards=new WeakMap();
// TDW2 r2 (latency): the accessor's sealed ledger is a fresh deep-frozen copy.
// Walking it again per verdict changes nothing; every other value is walked.
const sealedLedgers=new WeakSet();
const freeze=v=>{if(v&&typeof v==='object'&&!sealedLedgers.has(v)){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;};
const array=Array.isArray;
const same=(a,b)=>a!==undefined&&b!==undefined&&canonical(a)===canonical(b);
const kind=o=>String(o?.kind??'').replace(/^O-/u,'');
const guardNames={L1:'the owning results population',L2:'the logical list start',L3:'the displayed reading order',L4:'the organic result members',L5:'the complete required extent',CLOSED:'the full population scope',ROW:'the answer cells',PRESENTATION:'the shown values and evidence',CURRENT:'the current complete page',REVISION:'the same document and revision',FRESHNESS:'results after the last input',BUDGET:'proof within its read budget',ANCHOR:'the bound date and zone',BINDING:'the integrator bound task',REGISTRY:'the enabled task family','PRE-GATE':'explicit finish values','ST-VERIFY':'finish with the answer values','C-OPEN':'the complete task wording',EXCEPTION:'the unavailable proof facts'};
function need(clause,requirementId,why,wording,facts,factsText){return {requirementId,need:wording??guardNames[clause]??clause,why,check:{clause,page_fact:facts?.length?factsText??JSON.stringify(facts):why,text:'Confirm the named requirement and page fact independently.'}};}
const oid=(o,i)=>o.id??`${kind(o)||'UNKNOWN'}:${i}`;
const availabilityKeys=new Set(['pageId','documentId','frameId','documentGeneration','inputGeneration','strictRevision',
 'complete','readable','current','available','trusted','unique','truncated','capsHit','parseLoss']);
function consumeAvailability(access,projection,contract){
 if(!projection||typeof projection!=='object'||!Object.hasOwn(projection,'availability'))return;
 // A supplied projection-wide availability claim covers every required fact.
 // The accessor checks its known flags/stamps; unknown encodings fail closed.
 access.scope(['guard:CURRENT',...(contract?.obligations??[]).map(oid)],()=>{
  const {value}=access.read(['availability']);
  if(!value||typeof value!=='object'||Array.isArray(value)){
   access.check([{path:'P.availability',expected:'reviewed availability metadata object',compare:()=>false,
    reason:'supplied availability has an unknown or unavailable encoding'}]);
   return;
  }
  for(const key of Object.keys(value))if(!availabilityKeys.has(key))access.check([{
   path:`P.availability[${JSON.stringify(key)}]`,expected:'reviewed availability field',compare:()=>false,
   reason:'unknown availability claim cannot establish current complete evidence',
  }]);
 });
}
function applicableGuards(contract,proven={}){return [...new Set([...(contract?.obligations?.some(o=>kind(o)==='ALL')&&proven.allStartByTotal!==true?['L2']:[]),...(taskProofFamilyDefinition(contract?.family)?.requiredGuards??(['ENTITY'].includes(contract?.selection?.kind)?[]:['L1','L2','L3','L4','L5'])),...(Array.isArray(contract?.guards)?contract.guards:[])])].filter(g=>!['CLOSED','FRESHNESS','ROW','PRESENTATION','CURRENT','REVISION','ANCHOR','BINDING','REGISTRY','PRE-GATE','BUDGET'].includes(g));}

/** Complete inventory even without a usable projection; executable actions are R4's job. */
export function outstandingNeeds(contract,proven={}) {
  const needs=[];
  for(const [i,o] of (array(contract?.obligations)?contract.obligations:[]).entries()){
    const key=oid(o??{},i);
    if(proven.obligations?.[key]!==true){
      const detail=o?.role??o?.name??o?.want??o?.value??'';
      const wording=`${kind(o)||'unknown'} ${typeof detail==='object'?canonical(detail):detail}`.trim();
      needs.push(need(`O-${kind(o)||'UNKNOWN'}`,key,proven.reasons?.[key]??`required owned source witness for ${canonical(o)} not proven`,wording,proven.obligationFacts?.[key]));
    }
  }
  for(const [i,clause] of (array(contract?.unconsumed)?contract.unconsumed:[]).entries())needs.push(need('C-OPEN',`unconsumed:${i}`,'unconsumed task clause',String(clause?.text??clause),[proofFact(`contract.unconsumed[${i}]`,clause)]));
  for(const g of [...applicableGuards(contract,proven),'CLOSED','FRESHNESS','ROW','PRESENTATION','CURRENT','REVISION','ANCHOR','BINDING','REGISTRY','PRE-GATE','BUDGET']){
    if(proven.guards?.[g]!==true)needs.push(need(g,`guard:${g}`,proven.guardReasons?.[g]??`${g} not proven`,undefined,proven.guardFacts?.[g]??[proofFact('P',undefined,'current usable projection',`${g} not evaluated`)]));
  }
  if(contract?.closed!==true)needs.push(need('C-OPEN','guard:C-OPEN','contract is not closed',undefined,[proofFact('contract.closed',contract?.closed,true)]));
  return needs;
}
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
function anchorValid(binding){
 const a=binding?.anchor;
 if(!a||typeof a.date!=='string'||typeof a.zone!=='string')return false;
 if(!formattableZone(a.zone))return false;
 return !!strictDate({rawText:a.date,datetime:a.date,role:'anchor'},a);
}
function validSourceBytes(binding){
 if(typeof binding.textUTF8Hex!=='string'||!/^(?:[0-9a-f]{2})+$/u.test(binding.textUTF8Hex))return false;
 try{
  const bytes=Uint8Array.from(binding.textUTF8Hex.match(/../g),v=>parseInt(v,16));
  const decoded=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
  return decoded===binding.text&&Array.from(new TextEncoder().encode(binding.text),b=>b.toString(16).padStart(2,'0')).join('')===binding.textUTF8Hex;
 }catch{return false;}
}
function bindingSchema(binding){
 const keys=(object,names)=>object&&typeof object==='object'&&!array(object)&&same(Object.keys(object).sort(),[...names].sort());
 const strings=v=>array(v)&&v.every(s=>typeof s==='string'&&!!s)&&new Set(v).size===v.length;
 return keys(binding,['schema','id','text','textUTF8Hex','site','anchor','budget','boundAt'])
   &&keys(binding.site,['hostname','registrableDomain','permittedHosts','regionalDomains'])
   &&typeof binding.site.hostname==='string'&&!!binding.site.hostname&&typeof binding.site.registrableDomain==='string'&&!!binding.site.registrableDomain
   &&strings(binding.site.permittedHosts)&&strings(binding.site.regionalDomains)&&keys(binding.anchor,['date','zone'])
   &&binding.schema==='apc-task-binding.v1'&&typeof binding.id==='string'&&!!binding.id&&typeof binding.text==='string'&&!!binding.text
   &&validSourceBytes(binding)
   &&Number.isSafeInteger(binding.budget)&&binding.budget>0&&typeof binding.boundAt==='string'
   &&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/u.test(binding.boundAt)&&Number.isFinite(Date.parse(binding.boundAt))
   &&new Date(binding.boundAt).toISOString().slice(0,19)===binding.boundAt.slice(0,19);
}
function hostBinding(binding,r){
 return bindingSchema(binding)
   &&r?.hostBound===true&&r.conflict===false&&typeof r.generationAtEntry==='string'&&!!r.generationAtEntry
   &&r.generationAtEntry===r.generationAtProof&&r.generationAtEntry===r.generationAtEmission
   &&same(binding,r.bindingAtEntry)&&same(binding,r.bindingAtProof)&&same(binding,r.bindingAtEmission);
}
function familyShape(c,family){
 if(!family||c?.schema!=='apc-task-contract.v1'||!array(c.obligations)||!c.obligations.length||!array(c.attributes)||!c.attributes.length)return false;
 const kinds=c.obligations.map(kind),keys=c.obligations.map(oid);
 if(new Set(keys).size!==keys.length||!kinds.every(k=>family.allowedObligations.includes(k)))return false;
 const has=k=>kinds.includes(k);
 if(c.family==='F-A')return ['ORIGIN','QUERY','TYPE','FIRST','ATTR'].every(has)&&c.selection?.kind==='FIRST'
   &&Number.isInteger(c.selection.N)&&c.selection.N>0&&c.selection.N<=12&&['search','site-search','prescribed_search','prescribed_search_filters'].includes(c.method);
 if(c.family==='F-B')return ['ORIGIN','SECTION','TYPE','WINDOW','ATTR'].every(has)&&['ALL','ATLEAST'].includes(c.selection?.kind)&&has(c.selection.kind);
 if(c.family==='F-C'){
   const dates=['check_in','check_out'].map(role=>c.obligations.filter(o=>kind(o)==='DATEFIELD'&&o.role===role));
   const literal=o=>o?.want??o?.value;
   return ['ORIGIN','ENTITY','DATEFIELD','ATTR'].every(has)&&dates.every(d=>d.length===1)
     &&/^\d{4}-\d{2}-\d{2}$/u.test(literal(dates[0][0]))&&/^\d{4}-\d{2}-\d{2}$/u.test(literal(dates[1][0]))&&literal(dates[1][0])>literal(dates[0][0])
     &&c.obligations.filter(o=>kind(o)==='ATTR').every(o=>(typeof o.label==='string'||o.role?.startsWith('exact_label:'))&&(typeof o.basis==='string'||o.role?.split(':').length===3));
 }
 return false;
}
function initialRows(contract,P,raw){
 const attrs=(contract.attributes??[]).map(a=>typeof a==='string'?a:a.role);
 if(!attrs.length||!array(raw)||raw.length%attrs.length)return [];
 // CORE-4: where the lists state rule R's facts, an answer row can only be a member of the selected population.
 const population=contract.selection?.kind==='ENTITY'?null:populationWitness(P);
 const linkTexts=factStatesKey(P,'cells','linkText');
 const members=contract.selection?.kind==='ENTITY'?[P.entity]:population.stated?(array(population.list?.members)?population.list.members:[]):(array(P.lists)?P.lists:[]).flatMap(l=>array(l?.members)?l.members:[]),rows=[];
 // CERT8 (DR-131, latency): each member's and each cell's normalized identity is computed once, at its first use, with
 // the reads of that first use in their order; a later use re-read only facts this same scope already consumed. The
 // comparison is the same canonical equality.
 const memberIds=new Map(),cellIds=new Map();
 const memberId=m=>{let id=memberIds.get(m);if(id===undefined){const value=normalizedIdentity(m);id={value,text:canonical(value)};memberIds.set(m,id);}return id;};
 const cellId=c=>{let id=cellIds.get(c);if(id===undefined){id=canonical(normalizedIdentity({identityTuple:c.memberIdentityTuple,identityComplete:c.complete,truncated:c.truncated??false}));cellIds.set(c,id);}return id;};
 // CERT9 lane d (latency): the cells of a role keyed by their identity text, built by the first scan of that role,
 // which reads exactly what (P.cells??[]).filter(c=>c&&typeof c==='object'&&!array(c)&&c.role===role&&cellId(c)===text)
 // read for the first member it ran for, in that order (cellId is computed for every cell of the role whatever the
 // member); a later member's scan re-read only facts this same scope already consumed. The same cells, in order.
 const byRole=new Map();
 const cellsFor=(role,text)=>{
   let index=byRole.get(role);
   if(index===undefined){index=new Map();for(const c of (P.cells??[]))if(c&&typeof c==='object'&&!array(c)&&c.role===role){const key=cellId(c),list=index.get(key);if(list)list.push(c);else index.set(key,[c]);}byRole.set(role,index);}
   return index.get(text)??[];
 };
 for(let start=0;start<raw.length;start+=attrs.length){
   const matches=members.filter(m=>m&&memberId(m).value&&attrs.every((role,j)=>{
     const cells=cellsFor(role,memberId(m).text);
     // CORE-4 (title-value ruling): or its node's one link's whole text, where some cell states one.
     return cells.length===1&&(normWhole(cells[0].rawText)===normWhole(raw[start+j])||linkTexts&&role==='title'&&typeof cells[0].linkText==='string'&&normWhole(cells[0].linkText)===normWhole(raw[start+j]));
   }));
   if(matches.length!==1)return [];
   rows.push({memberKey:matches[0].key,memberIdentityTuple:normalizedIdentity(matches[0]),cells:[]});
 }
 return rows;
}
function result(value){const verdict=freeze(value);branded.add(verdict);return verdict;}
function notVerified(needs,consumptionLedger=[]){return result({status:'NOT VERIFIED',needs:needs.length?needs:[need('EXCEPTION','guard:EXCEPTION','no complete proof inventory')],consumptionLedger});}

// R4 owns these immutable raw pre-Set batches and exact owner-returned next tokens.
// An independent finish replaces the chain. No projection-supplied chain is read.
function answerValues(r,P){
 const f=r.finish,current=f?.rawAnswer;
 const batchOK=b=>array(b)&&b.length>0&&b.length<=10&&b.every(v=>typeof v==='string'&&v.normalize('NFKC').replace(/\s+/gu,' ').trim().length<=200);
 if(typeof f?.id!=='string'||!f.id||!batchOK(current))return null;
 if(!f.answerChain)return {raw:current,finishIds:[f.id]};
 const chain=f.answerChain,batches=chain.batches;
 if(chain.source!=='owner.finish'||chain.complete!==true||chain.generation!==r.generationAtEntry||!array(batches)||!batches.length||batches.length>20)return null;
 if(batches.at(-1).finishId!==f.id||!same(batches.at(-1).rawValues,current))return null;
 for(const [i,b] of batches.entries()){
   if(typeof b.finishId!=='string'||!b.finishId||!batchOK(b.rawValues)||!strictRevision(b.revision,P?.revisionAfter)||b.inputGeneration!==P?.inputGeneration)return null;
   if(i>0&&(typeof batches[i-1].next!=='string'||!batches[i-1].next||b.continuationOf!==batches[i-1].next))return null;
 }
 const finishIds=batches.map(b=>b.finishId),raw=batches.flatMap(b=>b.rawValues);
 return raw.length<=20&&new Set(finishIds).size===finishIds.length?{raw,finishIds}:null;
}

export function createTaskProof({registry=TASK_PROOF_REGISTRY,admitFreshness}={}) {
 const registrySnapshot=freeze(structuredClone(registry));
 const freshnessBridge=createFreshnessInterface(admitFreshness);
 return Object.freeze({proveTask(contract,binding,rawProjection,freshnessFacts,runtimeFacts){
  let inventory,access,projection;
  try{
   inventory=outstandingNeeds(contract);
   const liveBinding=binding,liveRuntime=runtimeFacts,liveContract=contract;
   contract=freeze(structuredClone(contract));binding=freeze(structuredClone(binding));access=createFactAccess(rawProjection);projection=access.read().value;freshnessFacts=freeze(structuredClone(freshnessFacts));
   const r=freeze(structuredClone(runtimeFacts??{})),family=taskProofFamily(contract?.family,registrySnapshot),guards={},obligations={},reasons={},guardFacts={},guardReasons={},obligationFacts={};
   const capturedBinding=canonical(binding),capturedGeneration=r.generationAtEntry;
   guards.BINDING=hostBinding(binding,r);guards.ANCHOR=anchorValid(binding);
   guards.REGISTRY=family?.enabled===true&&typeof family.version==='string'&&!!family.version&&typeof family.fixturesDigest==='string'&&!!family.fixturesDigest
     &&familyShape(contract,family)&&contract.obligations.every(o=>taskProofRule(`O-${kind(o)}`,registrySnapshot)?.enabled===true);
   const answerInput=answerValues(r,projection),raw=answerInput?.raw;
   guards['PRE-GATE']=r.op==='finish'&&guards.BINDING&&guards.ANCHOR&&guards.REGISTRY
     &&contract?.closed===true&&['text-list','single-text'].includes(r.finish?.path)&&r.finish?.explicitValues===true
     &&!!answerInput
     &&r.runtimeVetoes?.clear===true&&r.kernel==='chromium';
   guards.BUDGET=projection?.read?.budgetOverrun===false&&projection.read.complete===true
     &&Number.isFinite(r.proofMs)&&Number.isFinite(r.budgetMs)&&r.proofMs>=0&&r.proofMs<=r.budgetMs;
   const check=(g,path,actual,expected)=>{if(!same(actual,expected))(guardFacts[g]??=[]).push(proofFact(path,actual,expected));};
   if(!guards.BINDING)guardFacts.BINDING=[...proofLeaves('binding',binding),...proofLeaves('runtime.bindingAtEntry',r.bindingAtEntry),...proofLeaves('runtime.bindingAtProof',r.bindingAtProof),...proofLeaves('runtime.bindingAtEmission',r.bindingAtEmission),...['hostBound','conflict','generationAtEntry','generationAtProof','generationAtEmission'].flatMap(k=>proofLeaves(`runtime.${k}`,r[k]))];
   if(!guards.ANCHOR)guardFacts.ANCHOR=proofLeaves('binding.anchor',binding?.anchor);
   if(!guards.REGISTRY)guardFacts.REGISTRY=[...proofLeaves(`registry.families.${contract?.family}`,family),...proofLeaves('contract',contract),...contract?.obligations?.flatMap(o=>proofLeaves(`registry.rules.O-${kind(o)}`,taskProofRule(`O-${kind(o)}`,registrySnapshot)))??[]];
   for(const [path,actual,expected] of [['runtime.op',r.op,'finish'],['runtime.finish.explicitValues',r.finish?.explicitValues,true],['runtime.runtimeVetoes.clear',r.runtimeVetoes?.clear,true],['runtime.kernel',r.kernel,'chromium'],['contract.closed',contract?.closed,true]])check('PRE-GATE',path,actual,expected);
   if(!['text-list','single-text'].includes(r.finish?.path))(guardFacts['PRE-GATE']??=[]).push(proofFact('runtime.finish.path',r.finish?.path,['text-list','single-text']));
   if(!answerInput)(guardFacts['PRE-GATE']??=[]).push(...proofLeaves('runtime.finish',r.finish));
   for(const g of ['BINDING','ANCHOR','REGISTRY'])if(!guards[g])(guardFacts['PRE-GATE']??=[]).push(...guardFacts[g]);
   check('BUDGET','P.read.budgetOverrun',projection?.read?.budgetOverrun,false);check('BUDGET','P.read.complete',projection?.read?.complete,true);
   if(!Number.isFinite(r.proofMs)||!Number.isFinite(r.budgetMs)||r.proofMs<0||r.proofMs>r.budgetMs)(guardFacts.BUDGET??=[]).push(proofFact('runtime.proofMs',r.proofMs,{min:0,max:r.budgetMs??null}),proofFact('runtime.budgetMs',r.budgetMs,'finite budget'));
   const blocked=[...guardFacts['PRE-GATE']??[],...guardFacts.BUDGET??[]];
   if(projection?.schema!=='apc-task-proof-projection.v1')blocked.push(proofFact('P.schema',projection?.schema,'apc-task-proof-projection.v1'));
   for(const g of [...applicableGuards(contract),'CLOSED','FRESHNESS','ROW','PRESENTATION','CURRENT','REVISION'])guardFacts[g]=blocked;
   const usable=guards['PRE-GATE']&&guards.BUDGET&&projection?.schema==='apc-task-proof-projection.v1';
   let rows={complete:false,rows:[]},freshness={},mandatory=[],statedLists=new Set();
   if(usable){
    const P=projection;
    // CERT8 (the director's ruling DR-131, P3-2): where the lists state rule R's facts and R selects the population,
    // every other list that states whether any member is titled is consumed by that statement and its member count,
    // ONE consumption per list, before any rule reads: no rule (nor a diagnostic) reads its members' own facts, so an
    // untitled member of such a list is no provenance failure. The population's members keep every demand.
    statedLists=access.scope('guard:CLOSED',()=>{
     // Read only where some list states the statement (told from the snapshot's shape): otherwise nothing changes.
     const lists=new Set(),witness=factStatesKey(P,'lists','membersTitled')?populationWitness(P):null;
     if(witness?.stated&&witness.list)for(let index=0;index<P.lists.length;index++){
      const list=P.lists[index];
      if(index===witness.index||typeof list.membersTitled!=='boolean')continue;
      access.state(['lists',index,'members'],{count:list.population.members,titled:list.membersTitled});lists.add(index);
     }
     return lists;
    });
    const submission=submissionMatch(freshnessFacts?.submissionDispatch,freshnessFacts?.submissionCandidates);
    // CORE-4 (ruling B): the host's record of this task's ops on the document: complete, and every op only watched or showed it.
    const marks=freshnessFacts?.inputDispatches?.marks,untouched=freshnessFacts?.inputDispatches?.completeForTask===true&&Array.isArray(marks)&&marks.every(mark=>mark?.effect==='extent-only');
    const closure=access.scope('guard:CLOSED',()=>closureAccount(contract,P,submission,{untouched}));guardFacts.CLOSED=closure.failures;guards.CLOSED=closure.complete&&closure.unclaimed.length===0&&closure.unknown.length===0;
    const context={binding,requireTerminalIdentity:true,rows:initialRows(contract,P,raw),closure:{...closure,proven:guards.CLOSED},untouched};
    const members=deriveProofMembers(contract,P,context);
    const allStartByTotal=access.scope('guard:L2',()=>!!members.list&&members.list.total===members.members.length);
    rows=rowBijection(raw,contract,P,members.required);
    context.rows=rows.rows;
    // Native frame facts require obligation-owned source consumption before
    // request scope can be derived. This prepass supplies no verdict/admission;
    // the ordinary evaluation below still judges every obligation independently.
    // Which frame entries state a native identity is read from the snapshot's shape alone, through the
    // fact view (as the frame account's own stated-facts question is): the raw entry argument is never read.
    const nativeFrames=access.scope('guard:CLOSED',()=>{
      const frames=P.frames,coverage=P.coverage;
      return Array.isArray(frames)&&factSourceMismatchPaths(frames,coverage!==null&&typeof coverage==='object'?coverage:P)
        .some(path=>path.length===2&&typeof path[0]==='number'&&(path[1]==='frameId'||path[1]==='targetId'));
    });
    if(nativeFrames){
      evaluateObligations(contract,P,{...context,freshness:{}});
      access.scope('guard:CLOSED',()=>frameAccount(contract,P));
    }
    freshness=freshnessBridge.evaluate({P,facts:freshnessFacts,contract,binding,generation:r.generationAtEntry});context.freshness=freshness;guardFacts.FRESHNESS=freshness.failures??[...proofLeaves('facts.readLedger',freshnessFacts?.readLedger),...proofLeaves('facts.inputDispatches',freshnessFacts?.inputDispatches)];guardReasons.FRESHNESS=freshness.why;
    guards.FRESHNESS=family.freshnessRoutes.includes(freshness.route)
      &&(freshness.rankingRoute===true||(['ANY','ATLEAST'].includes(contract.selection?.kind)&&freshness.eligibilityRoute===true));
    if(!guards.FRESHNESS&&!guardFacts.FRESHNESS?.length)guardFacts.FRESHNESS=[proofFact('admission.route',freshness.route,family.freshnessRoutes),proofFact('admission.rankingRoute',freshness.rankingRoute,true),proofFact('admission.eligibilityRoute',freshness.eligibilityRoute)];
    for(const o of evaluateObligations(contract,P,context)){
      obligations[o.id]=o.proven===true;obligationFacts[o.id]=o.needs?.flatMap(n=>n.failures??[])??[];
      // Internally derived or consumer-local failures also belong to CLOSED.
      // Keep them out of the shared projection fact ledger.
      if(o.closedFailures?.length){guards.CLOSED=false;guardFacts.CLOSED=[...guardFacts.CLOSED,...o.closedFailures];}
      reasons[o.id]=o.needs?.[0]?.reason??'required source witness unavailable';
      if(o.kind==='WINDOW')reasons[o.id]+=`; bound anchor ${binding.anchor.date} ${binding.anchor.zone}`;
    }
    for(const g of evaluateListGuards(contract,P,context)){guards[g.id]=g.proven===true&&taskProofRule(g.id,registrySnapshot)?.enabled===true;guardFacts[g.id]=g.failures??g.needs?.flatMap(n=>n.failures??[])??[];guardReasons[g.id]=g.needs?.[0]?.reason;if(!guardFacts[g.id]?.length&&!guards[g.id])guardFacts[g.id]=proofLeaves('P.lists',P.lists);}
    guards.ROW=rows.complete;guardFacts.ROW=rows.failures;guardReasons.ROW=rows.why;
    mandatory=deriveMandatoryRecords(contract,P,context);
    const flags=finishFlags(r.finish.receipt);
    const history=historicalChainFacts(P,rows.rows,mandatory,answerInput.finishIds);
    // Failed historical source searches do not make optional source inventories
    // globally unavailable to independent obligations that already read them.
    if(history.closedFailures?.length){guards.CLOSED=false;guardFacts.CLOSED=[...guardFacts.CLOSED,...history.closedFailures];}
    // TDW2 r2 (lane C): stated frame facts are judged last, against what the obligations above read.
    const frames=access.scope('guard:CLOSED',()=>frameAccount(contract,P,closure));if(!frames.proven){guards.CLOSED=false;guardFacts.CLOSED=[...new Set([...guardFacts.CLOSED,...frames.failures])];}
    if(nativeFrames){
      // The final account includes all subsequently consumed sources. If it
      // expands the related scope, freshness must satisfy those requests too.
      const finalFreshness=freshnessBridge.evaluate({P,facts:freshnessFacts,contract,binding,generation:r.generationAtEntry});
      const finalAccepted=family.freshnessRoutes.includes(finalFreshness.route)
        &&(finalFreshness.rankingRoute===true||(['ANY','ATLEAST'].includes(contract.selection?.kind)&&finalFreshness.eligibilityRoute===true));
      guards.FRESHNESS&&=finalAccepted;
      if(!guards.FRESHNESS){
        guardFacts.FRESHNESS=[...(finalFreshness.failures??guardFacts.FRESHNESS??[]),
          ...access.scope('guard:FRESHNESS',()=>proofLeaves('P.frames',P.frames))];
        guardReasons.FRESHNESS=finalFreshness.why??guardReasons.FRESHNESS;
      }
    }
    // These failed joins are generated only from the internally derived
    // mandatory records. A shared source identity remains usable by another
    // role whose independent display receipt already matches.
    for(const failed of history.requirementFailures??[])for(const id of failed.requirementIds??[])if(Object.hasOwn(obligations,id)){
      obligations[id]=false;obligationFacts[id]=[...(obligationFacts[id]??[]),...failed.failures];
      reasons[id]='mandatory source lacks a matching displayed receipt for its required role';
    }
    guards.PRESENTATION=!!flags&&Object.values(flags).every(x=>x===false)&&P.presentation?.finishId===r.finish.id&&history.proven;
    guardFacts.PRESENTATION=[...history.failures];
    if(!flags||Object.values(flags).some(Boolean))guardFacts.PRESENTATION.push(...proofLeaves('runtime.finish.receipt',r.finish.receipt));
    if(P.presentation?.finishId!==r.finish.id)guardFacts.PRESENTATION.push(proofFact('P.presentation.finishId',P.presentation?.finishId,r.finish.id));
    guards.CURRENT=access.scope('guard:CURRENT',()=>P.current?.settled===true&&P.current.busy===false&&P.current.wall===false&&P.current.blockingLayer===false&&P.read.coherentComplete===true);
    guardFacts.CURRENT=[];
    for(const [k,v] of Object.entries({settled:true,busy:false,wall:false,blockingLayer:false}))check('CURRENT',`P.current.${k}`,P.current?.[k],v);
    check('CURRENT','P.read.coherentComplete',P.read?.coherentComplete,true);
    guards.REVISION=access.scope('guard:REVISION',()=>typeof P.pageId==='string'&&!!P.pageId&&typeof P.documentId==='string'&&!!P.documentId
      &&P.read.pageId===P.pageId&&P.read.documentGeneration===P.revisionAfter?.documentGeneration
      &&strictRevision(P.revisionBefore,P.revisionAfter)&&strictRevision(P.revisionAfter,P.revisionAtProof)
      &&P.revisionAfter.url===P.address?.href&&corroborateProjection(P).proven);
    guardFacts.REVISION=[...corroborateProjection(P).failures];
    for(const k of ['pageId','documentId'])if(typeof P[k]!=='string'||!P[k])guardFacts.REVISION.push(proofFact(`P.${k}`,P[k],'nonempty identity'));
    check('REVISION','P.read.pageId',P.read?.pageId,P.pageId);check('REVISION','P.read.documentGeneration',P.read?.documentGeneration,P.revisionAfter?.documentGeneration);
    for(const name of ['revisionBefore','revisionAtProof'])if(!strictRevision(P[name],P.revisionAfter)){
      const reason='strict revision equality requires the same supplied operands on both sides';
      const differences=proofDifferenceFacts(`P.${name}`,P[name],'P.revisionAfter',P.revisionAfter,(a,b)=>canonical(a)===canonical(b),reason);
      guardFacts.REVISION.push(...differences);
      if(!differences.length)for(const key of [name,'revisionAfter']){
        const value=P[key];
        if(!value||typeof value!=='object')guardFacts.REVISION.push(proofFact(`P.${key}`,value,'strict revision tuple',reason));
        else for(const [dimension,valid,expected] of [
          ['url',v=>typeof v==='string'&&v.length>0,'nonempty URL string'],
          ['documentGeneration',Number.isInteger,'integer document generation'],
          ['navigationEpoch',Number.isInteger,'integer navigation epoch'],
        ])if(!valid(value[dimension]))guardFacts.REVISION.push(proofFact(`P.${key}.${dimension}`,value[dimension],expected,reason));
      }
    }
    check('REVISION','P.address.href',P.address?.href,P.revisionAfter?.url);
    guards.BINDING=hostBinding(liveBinding,liveRuntime)&&canonical(liveBinding)===capturedBinding&&liveRuntime.generationAtEntry===capturedGeneration
      &&canonical(liveContract)===canonical(contract);
    for(const g of Object.keys(guards)){
      const corroboration=corroborateWitness({channels:[{path:`guard.${g}`,observed:guards[g],expected:true}],failures:guards[g]?[]:guardFacts[g]??[]});
      guards[g]=corroboration.proven;
      if(!guards[g]&&!guardFacts[g]?.length)guardFacts[g]=corroboration.failures;
      const rule=g==='FRESHNESS'?freshness.route:g==='PRE-GATE'?'PRE-GATE':g;
      if(rule&&taskProofRule(rule,registrySnapshot)?.enabled!==true){guards[g]=false;(guardFacts[g]??=[]).push(proofFact(`registry.rules.${rule}.enabled`,taskProofRule(rule,registrySnapshot)?.enabled,true));}
    }
    if(!guards.BINDING)guardFacts.BINDING=[...proofLeaves('binding',liveBinding),...proofLeaves('runtime.bindingAtProof',liveRuntime?.bindingAtProof),...proofLeaves('runtime.bindingAtEmission',liveRuntime?.bindingAtEmission),...['hostBound','conflict','generationAtEntry','generationAtProof','generationAtEmission'].flatMap(k=>proofLeaves(`runtime.${k}`,liveRuntime?.[k])),...proofLeaves('contract',liveContract)];
    inventory=outstandingNeeds(contract,{obligations,guards,reasons,guardFacts,guardReasons,obligationFacts,allStartByTotal});
    // CERT8 (DR-131, latency): every closure need states the same facts; their text is serialized once (the same bytes).
    let closureText;const closureFacts=()=>closureText??=closure.failures?.length?JSON.stringify(closure.failures):undefined;
    for(const source of closure.unclaimed)inventory.push(need('CLOSED',`scope:${source.id}`,'unclaimed population restriction',source.text,closure.failures,closureFacts()));
    for(const source of closure.unknown)inventory.push(need('CLOSED',`unknown:${source}`,source,undefined,closure.failures,closureFacts()));
   }else {for(const [i,o] of (contract?.obligations??[]).entries())obligationFacts[oid(o,i)]=blocked;inventory=outstandingNeeds(contract,{obligations,guards,guardFacts,guardReasons,obligationFacts});}
   if(r.op!=='finish')inventory.push(need('ST-VERIFY','guard:finish','only finish can issue the certificate',undefined,[proofFact('runtime.op',r.op,'finish')]));
   // Seal only after every output value has been read through the accessor.
   const answer=rows.rows.map(row=>({member:structuredClone(row.memberIdentityTuple),cells:row.cells.map((c,j)=>({role:c.role,value:row.values?row.values[j]:c.rawText}))}));
   const snapshotEnd=projection?.read?.b;
   consumeAvailability(access,projection,contract);
   // CORE-4 (the unrelated-list rule, on the model of frameAccount): where the lists state rule R's facts and R
   // selects the population, every other list below whose members no rule read a fact is unrelated.
   const unrelated=[],beyond=[];
   if(guards['PRE-GATE']&&guards.BUDGET&&projection?.schema==='apc-task-proof-projection.v1')access.scope('guard:CLOSED',()=>{
    const population=populationWitness(projection);
    if(population.stated&&population.list){
     const lists=new Set();
     // CERT8 (DR-131): a list consumed by its statement is unrelated whatever the statement's own read left below it.
     for(let index=0;index<projection.lists.length;index++)if(index!==population.index&&(statedLists.has(index)||!access.readBelow(['lists',index,'members']))){lists.add(index);unrelated.push(['lists',index]);}
     // A cell of an unrelated list is part of that list's inventory: its unread leaves are accounted for with it.
     if(Array.isArray(projection.cells))for(let index=0;index<projection.cells.length;index++)if(lists.has(populationOtherListOf(projection,population,projection.cells[index])))unrelated.push(['cells',index]);
     // CORE-4 (the director's FRESHNESS ruling): where the final read covers the requested FIRST prefix of the
     // population, each member after it (and each cell it owns) is past the prefix: its unread leaves are excused.
     // CERT8 (DR-131): whatever the member count. A list within the core's sequence bound of twelve keeps its whole
     // read (its freshness stays demanded whole, every identity in order); a whole read of every member of the
     // population covers the requested prefix as well, so the members after the prefix are past it, as on a longer list.
     const extent=projection.read?.extent,n=contract?.selection?.kind==='FIRST'?contract.selection.N:null,members=population.list.members;
     const covers=extent?.kind==='prefix'&&extent.count===n||extent?.kind==='whole'&&Array.isArray(members)&&extent.count===members.length;
     if(Number.isSafeInteger(n)&&n>0&&Number.isSafeInteger(extent?.count)&&covers&&projection.read?.listId===population.list.id){
      const past=new Set();
      for(let index=n;index<members.length;index++){beyond.push(['lists',population.index,'members',index]);
       for(const owner of [members[index]?.rootNodeId,members[index]?.id,members[index]?.key])if(typeof owner==='string'&&owner)past.add(owner);}
      if(Array.isArray(projection.cells))for(let index=0;index<projection.cells.length;index++){const owner=projection.cells[index]?.ownerId;if(typeof owner==='string'&&past.has(owner))beyond.push(['cells',index]);}
     }
    }
   });
   const consumption=access.seal({requirements:['guard:CLOSED','guard:CURRENT',...(contract?.obligations??[]).map(oid)],unrelated,beyond});
   sealedLedgers.add(consumption.entries);
   // A failed enclosing source can affect many consumed descendants. Collect
   // its exact facts once per requirement, preserving their first-seen order,
   // instead of repeatedly parsing and serializing the growing primary need.
   const needById=new Map(),factsByNeed=new Map();
   // TDW2 r2 (latency): the sealed failure channels are frozen and shared by
   // many failed entries; their canonical key and JSON text are computed once.
   // The joined text is exactly JSON.stringify of the same list of objects.
   const factKeys=new Map(),factTexts=new Map();
   const factKey=fact=>{let key=factKeys.get(fact);if(key===undefined){key=canonical(fact);factKeys.set(fact,key);}return key;};
   const factText=fact=>{let text=factTexts.get(fact);if(text===undefined){text=JSON.stringify(fact);factTexts.set(fact,text);}return text;};
   const listText=facts=>facts.every(fact=>fact!==null&&typeof fact==='object'&&typeof fact.toJSON!=='function'&&typeof factText(fact)==='string')
     ?`[${facts.map(factText).join(',')}]`:JSON.stringify(facts);
   for(const item of inventory)if(!needById.has(item.requirementId))needById.set(item.requirementId,item);
   for(const failed of consumption.failures){
    const facts=failed.channels;
    const sourceNeed=need('CONSUMPTION',`fact:${failed.path}`,'consumed fact is unavailable or inconsistent',failed.path,facts,facts.length?listText(facts):undefined);
    inventory.push(sourceNeed);if(!needById.has(sourceNeed.requirementId))needById.set(sourceNeed.requirementId,sourceNeed);
    const keyedFacts=facts.map(fact=>[factKey(fact),fact]);
    for(const id of failed.consumers){
      let existing=needById.get(id);
      if(!existing){existing=need('CONSUMPTION',id,'dependent supplied fact is unavailable or inconsistent',id,[]);inventory.push(existing);needById.set(id,existing);}
      if(!factsByNeed.has(existing)){
       let previous=[];try{previous=JSON.parse(existing.check.page_fact);}catch{}
       factsByNeed.set(existing,new Map((Array.isArray(previous)?previous:[]).map(fact=>[factKey(fact),fact])));
      }
      const collected=factsByNeed.get(existing);for(const [key,fact] of keyedFacts)collected.set(key,fact);
    }
   }
   for(const [item,facts] of factsByNeed)item.check.page_fact=listText([...facts.values()]);
   if(inventory.length||!consumption.corroborated)return notVerified(inventory,consumption.entries);
   // One terminal certificate producer. Copies sever references to mutable source facts.
   const proof=`Bound task ${JSON.stringify(binding.text)}; anchor ${binding.anchor.date} ${binding.anchor.zone}; obligations ${canonical(contract.obligations)}; selection ${canonical(contract.selection)}; observed ${freshness.route}; snapshot ${snapshotEnd}.`;
   const verdict=result({status:'VERIFIED-DONE',answer,proof,needs:[],consumptionLedger:consumption.entries});
   const contractSnapshot=structuredClone(contract);
   emissionGuards.set(verdict,{contract:contractSnapshot,facts:()=>[...proofLeaves('binding',liveBinding),...proofLeaves('runtime.bindingAtEmission',liveRuntime?.bindingAtEmission),...['hostBound','conflict','generationAtEntry','generationAtProof','generationAtEmission'].flatMap(k=>proofLeaves(`runtime.${k}`,liveRuntime?.[k])),...proofLeaves('contract',liveContract)],current:()=>hostBinding(liveBinding,liveRuntime)&&canonical(liveBinding)===capturedBinding
     &&liveRuntime.generationAtEntry===capturedGeneration&&canonical(liveContract)===canonical(contractSnapshot)});
   return verdict;
  }catch(error){const facts=[proofFact('proof.exception',String(error?.message??error)),proofFact('P.schema',projection?.schema)];const base=inventory?.length?inventory:outstandingNeeds(contract);const failed=access?.seal();if(failed)sealedLedgers.add(failed.entries);const needs=base.map(n=>({...n,check:{...n.check,page_fact:JSON.stringify(facts)}}));for(const e of failed?.failures??[])needs.push(need('CONSUMPTION',`fact:${e.path}`,'consumed fact is unavailable or inconsistent',e.path,e.channels));return notVerified(needs,failed?.entries??[]);}
 }});
}
const defaultCore=createTaskProof();
export function proveTask(contract,binding,projection,freshnessFacts,runtimeFacts){return defaultCore.proveTask(contract,binding,projection,freshnessFacts,runtimeFacts);}

// TDW2 r2 (latency): a check whose own fields are all primitives copies
// exactly as structuredClone copies it; any other shape keeps structuredClone.
const copyCheck=check=>{
 if(check&&typeof check==='object'&&Object.getPrototypeOf(check)===Object.prototype&&Object.getOwnPropertySymbols(check).length===0
   &&Object.keys(check).every(key=>key!=='__proto__'&&(check[key]===null||!['object','function','symbol'].includes(typeof check[key]))))return {...check};
 return structuredClone(check);
};
/** Wire projection accepts only this terminal's frozen verdicts (no JSON forgery). */
export function projectDone(verdict){
 if(!verdict||!branded.has(verdict))throw new TypeError('Unbranded task proof verdict');
 if(verdict.status==='VERIFIED-DONE'){
   const guard=emissionGuards.get(verdict);let current=false;try{current=guard?.current()===true;}catch{ /* invalidated */ }
   if(!current){const facts=guard?.facts?.()??[proofFact('emission.binding',undefined,'unchanged live binding')];const needs=outstandingNeeds(guard?.contract).map(n=>({...n,check:{...n.check,page_fact:JSON.stringify(facts)}}));return projectDone(notVerified(needs));}
   return {status:verdict.status,answer:structuredClone(verdict.answer),proof:verdict.proof};
 }
 return {status:'NOT VERIFIED',needs:verdict.needs.map(({need,why,check})=>({need,why,check:copyCheck(check)}))};
}

export { evaluateTaskDoneRule } from './task-proof-battery-adapter.mjs';
