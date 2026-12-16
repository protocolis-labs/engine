// Copied from api-cloud-kit-v3/kit/client/core.mjs receipt validator.
import { isDeepStrictEqual } from 'node:util';
const validRunId=id=>typeof id==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(id);
const fail=(code)=>Object.assign(new Error(code),{code});
const canonicalMode=x=>x==='adaptive-lean'?'lean':x;
const isLean=x=>canonicalMode(x)==='lean';
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const fields=(o,keys)=>obj(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const count=x=>x===null||Number.isSafeInteger(x)&&x>=0;
const amount=x=>x===null||typeof x==='number'&&Number.isFinite(x)&&x>=0;
const RECEIPT_LABEL_PATTERN=/^[A-Za-z0-9][A-Za-z0-9:._+/-]{0,255}$/.source;
const RECEIPT_MODES=Object.freeze(['standard','adaptive','lean']);
const STEP_KINDS=Object.freeze(['navigate','observe','read','find','click','fill','press','scroll','wait','verify','finish','handback','model','unknown']);
const label=x=>x===null||typeof x==='string'&&new RegExp(RECEIPT_LABEL_PATTERN).test(x);
const tokens=x=>fields(x,['input','output','reasoning','cached'])&&Object.values(x).every(count);
const aggregate=x=>fields(x,['modelCalls','tokens','costUsd'])&&count(x.modelCalls)&&tokens(x.tokens)&&amount(x.costUsd);
const ends=new Set(['finish_passed','final_unverified','finish_reported','fast_answer','handback','cancelled','engine_unavailable','engine_timeout','accounting_failed','budget_exhausted','invalid_model','owner_quarantined','route_unsupported','not_implemented','engine_failed','continuation_expired','engine_answer_missing','engine_output_invalid','invalid_command','revoked','owner_revoked','document_changed','look_unavailable','agent_look_refused','relay_call_cap','agent_chat_error','agent_budget_exhausted','low_confidence','blocked','max_steps','budget']);
const END_REASONS=Object.freeze([...ends]);
const receiptKeys=['schema','runId','outcome','answer','verified','endReason','seconds','timingBoundary','steps','modelCalls','tokens','costUsd','byRole','model','mode','agentMode','finalGear','engineVersion','calls','callsComplete'];
const callKeys=['callId','gear','role','model','billTo','tokens','costUsd','upstreamMs','reservationMs','accountingMs'];
const apiKeys=['taskId','attemptKind','proxyMode','initializationMs'];
const costKeys=['knownCostUsd','unpricedCalls','costStatus'];
const costStates=new Set(['final','estimated','unknown']);
function pricedSummary(calls,complete){
 const priced=calls.filter(c=>c.costUsd!==null),unpricedCalls=calls.length-priced.length;
 const sum=priced.reduce((n,c)=>n+c.costUsd,0),rounded=Math.round(sum*1e9)/1e9;
 const knownCostUsd=(!priced.length&&(calls.length||!complete))||!Number.isFinite(rounded)?null:rounded;
 const costUsd=complete&&!unpricedCalls?knownCostUsd:null;
 const costStatus=costUsd===null?'unknown':priced.some(c=>c.costStatus==='estimated')?'estimated':'final';
 return {knownCostUsd,unpricedCalls,costUsd,costStatus};
}
// Legacy reads gain a derived cost view; disk bytes stay immutable. New summaries must match call facts.
function canonicalReceipt(r){
 const modern=costKeys.some(k=>Object.hasOwn(r??{},k)),extended=apiKeys.some(k=>Object.hasOwn(r??{},k));
 if(extended&&(!apiKeys.every(k=>Object.hasOwn(r,k))||!validRunId(r.taskId)||!['task','operation'].includes(r.attemptKind)||r.proxyMode!=='off'||!amount(r.initializationMs)||r.attemptKind==='task'&&r.taskId!==r.runId||r.attemptKind==='operation'&&r.taskId===r.runId))throw fail('receipt_invalid',502);
 if(!fields(r,[...receiptKeys,...(modern?costKeys:[]),...(extended?apiKeys:[])])||r.schema!=='protocolis.run-receipt.v1'||!validRunId(r.runId)||!['done','failed','cancelled','handback'].includes(r.outcome)||!(r.answer===null||typeof r.answer==='string'&&r.answer.length<=262144)||![null,true,false].includes(r.verified)||!(r.endReason===null||ends.has(r.endReason))||!amount(r.seconds)||!count(r.steps)||!count(r.modelCalls)||!tokens(r.tokens)||!amount(r.costUsd)||!label(r.model)||!label(r.engineVersion)||![null,'standard','adaptive','lean'].includes(canonicalMode(r.mode))||![null,true,false].includes(r.agentMode)||![null,1,2,3].includes(r.finalGear)||!fields(r.byRole,['chooser','writer','agent'])||!Object.values(r.byRole).every(aggregate)||!Array.isArray(r.calls)||r.calls.length>10000||typeof r.callsComplete!=='boolean')throw fail('receipt_invalid',502);
 if (r.endReason === 'finish_reported' && r.verified !== false) throw fail('receipt_invalid',502);
 const boundary=r.outcome==='done'?(r.attemptKind==='operation'?'accepted_to_result':'accepted_to_answer'):r.outcome==='handback'?'accepted_to_handback':'accepted_to_failure';
 if(r.timingBoundary!==boundary||r.outcome==='handback'&&(r.answer!==null||r.finalGear!==null||(isLean(r.mode)?r.verified!==false&&!(r.mode==='adaptive-lean'&&r.verified===null):r.verified!==null))||['failed','cancelled'].includes(r.outcome)&&(r.verified!==false||r.finalGear!==null)||isLean(r.mode)&&r.outcome!=='handback'&&r.verified!==false||r.verified===true&&(r.outcome!=='done'||typeof r.answer!=='string'||!r.answer.trim()))throw fail('receipt_invalid',502);
 const seen=new Set();for(const c of r.calls){if(!obj(c)||Object.keys(c).some(k=>![...callKeys,'relayMs','unexplainedMs','costStatus'].includes(k))||!callKeys.every(k=>Object.hasOwn(c,k))||['relayMs','unexplainedMs'].some(k=>Object.hasOwn(c,k)&&!count(c[k]))||!(c.callId===null||validRunId(c.callId))||![null,1,2,3].includes(c.gear)||c.role!==({1:'chooser',2:'writer',3:'agent'}[c.gear]??null)||!label(c.model)||![null,'platform','buyer'].includes(c.billTo)||!tokens(c.tokens)||!amount(c.costUsd)||![c.upstreamMs,c.reservationMs,c.accountingMs].every(count)||c.callId!==null&&seen.has(c.callId)||r.callsComplete&&c.callId===null)throw fail('receipt_invalid',502);if(c.callId!==null)seen.add(c.callId);}
 const calls=r.calls.map(c=>{
  const status=Object.hasOwn(c,'costStatus')?c.costStatus:c.costUsd===null?'unknown':'final';
  if(!costStates.has(status)||(c.costUsd===null)!==(status==='unknown')||modern&&!Object.hasOwn(c,'costStatus'))throw fail('receipt_invalid',502);
  return {...c,costStatus:status};
 });
 const summary=pricedSummary(calls,r.callsComplete);
 if(r.costUsd!==summary.costUsd)throw fail('receipt_invalid',502);
 if(modern&&(!amount(r.knownCostUsd)||!Number.isSafeInteger(r.unpricedCalls)||r.unpricedCalls<0||!costStates.has(r.costStatus)||Object.entries(summary).some(([k,v])=>r[k]!==v)))throw fail('receipt_invalid',502);
 if(Buffer.byteLength(JSON.stringify(r))>1048576)throw fail('receipt_too_large',502);
 return {...structuredClone(r),...summary,calls:structuredClone(calls),mode:canonicalMode(r.mode),...(isLean(r.mode)&&r.outcome==='handback'?{verified:false}:{})};
}
export function validateReceipt(receipt,{runId,taskId,attemptKind}={}){
 let r;try{r=canonicalReceipt(receipt);}catch{throw Error('invalid terminal receipt');}
 if(runId!==undefined&&r.runId!==runId||taskId!==undefined&&r.taskId!==taskId||attemptKind!==undefined&&r.attemptKind!==attemptKind)throw Error('invalid terminal receipt binding');
 if(['failed','cancelled'].includes(r.outcome)&&r.answer!==null||r.finalGear!==null&&(r.outcome!=='done'||typeof r.answer!=='string'||!r.answer.trim()))throw Error('invalid terminal receipt');
 const aggregateOf=(calls,complete)=>{
  const sum=(get,integer=false)=>{let n=0;for(const c of calls){const v=get(c);if(v===null)return null;n+=v;}if(!Number.isFinite(n)||integer&&!Number.isSafeInteger(n))return null;return integer?n:Math.round(n*1e9)/1e9;};
  if(!complete)return {modelCalls:null,tokens:{input:null,output:null,reasoning:null,cached:null},costUsd:null};
  return {modelCalls:calls.length,tokens:Object.fromEntries(['input','output','reasoning','cached'].map(k=>[k,sum(c=>c.tokens[k],true)])),costUsd:sum(c=>c.costUsd)};
 };
 const overall=aggregateOf(r.calls,r.callsComplete);if(!isDeepStrictEqual({modelCalls:r.modelCalls,tokens:r.tokens,costUsd:r.costUsd},overall))throw Error('invalid terminal receipt totals');
 const complete=r.callsComplete&&r.calls.every(c=>c.role!==null);
 for(const role of ['chooser','writer','agent'])if(!isDeepStrictEqual(r.byRole[role],aggregateOf(r.calls.filter(c=>c.role===role),complete)))throw Error('invalid terminal receipt role totals');
 return r;
}

// Current buyer wire: totals have no call facts or receipt-local identity. Keep
// this separate from the full validator above; never invent those missing facts.
const totalsKeys=['seconds','steps','modelCalls','costUsd','knownCostUsd','unpricedCalls','costStatus','tokens'];
export function validateTotalsReceipt(r){
 if(!fields(r,totalsKeys)||!amount(r.seconds)||!count(r.steps)||!count(r.modelCalls)||!tokens(r.tokens)
  ||!amount(r.costUsd)||!amount(r.knownCostUsd)||!count(r.unpricedCalls)
  ||!costStates.has(r.costStatus)||(r.costUsd===null)!==(r.costStatus==='unknown')
  ||r.costUsd!==null&&(r.knownCostUsd!==null&&r.costUsd!==r.knownCostUsd||r.unpricedCalls!==null&&r.unpricedCalls!==0)
  ||r.modelCalls!==null&&r.unpricedCalls!==null&&r.unpricedCalls>r.modelCalls)throw Error('invalid terminal receipt totals');
 return structuredClone(r);
}
const pollKeys=['runId','state','answer','verified','receipt'];
export function validateCloudPoll(value,{runId,taskId,attemptKind='task',legacy=false}={}){
 if(!obj(value)||!validRunId(runId)||value.runId!==runId
  ||!['running','done','handback','failed','cancelled','lost'].includes(value.state)
  ||!Object.hasOwn(value,'receipt'))throw Error('Invalid poll envelope');
 const head=Object.hasOwn(value,'answer')||Object.hasOwn(value,'verified');
 if(['running','lost'].includes(value.state)){
  // A gateway may send running totals with a task still in flight (13 Nov 2026: the live one does); nothing in them is used until the end.
  if(value.state==='lost'&&value.receipt!==null||head&&(!fields(value,pollKeys)||value.answer!==null||value.verified!==null))throw Error('Invalid poll envelope');
  return value;
 }
 if(fields(value.receipt,totalsKeys)){
  // These task replies cannot authorize a linked operation or continuation.
  // The old full contract keeps its taskId/attemptKind proof below.
  if(!fields(value,pollKeys)||attemptKind!=='task'||taskId!==undefined&&taskId!==runId
   ||!(value.answer===null||typeof value.answer==='string'&&value.answer.length<=262144)
   ||![null,true,false].includes(value.verified))throw Error('Invalid terminal receipt binding');
  validateTotalsReceipt(value.receipt);
  if(['failed','cancelled'].includes(value.state)&&(value.answer!==null||value.verified!==false)
   ||value.state==='handback'&&(value.answer!==null||value.verified===true)
   ||value.verified===true&&(value.state!=='done'||typeof value.answer!=='string'||!value.answer.trim()))throw Error('Invalid terminal receipt binding');
  return value;
 }
 // Older gateways still return full, independently checked call/role totals.
 const receipt=validateReceipt(value.receipt,legacy?{runId}:{runId,taskId,attemptKind});
 if(receipt.endReason==='finish_reported' && Object.hasOwn(value,'verified') && value.verified!==false)throw Error('Invalid terminal receipt binding');
 if(receipt.outcome!==value.state||value.taskId!==undefined&&value.taskId!==receipt.taskId)throw Error('Invalid terminal receipt binding');
 return value;
}
