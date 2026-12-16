// Generation-scoped data attachment. Nothing here binds, releases or proves a task.
import { deepFreeze, taskDigest } from './task-binding.mjs';
import { TASK_DONE_STATUS, TASK_DONE_TIERS, TASK_DONE_OPEN_BOUND, taskDoneTier, validateTaskDoneRecord } from './task-reply-codec.mjs';
import { TASK_CONTRACT_FORMAT_TEXT } from './task-contract-format.mjs';
export { TASK_CONTRACT_FORMAT_SHA256 } from './task-contract-format.mjs';

export const TASK_CONTRACT_ASK=Object.freeze({op:'taskContract',format:'apc-task-contract.v1'});
export const taskContractPhrase=tier=>tier==='task'?'against the task':tier==='contract'?'against your contract':null;
export const helpTaskContract=()=>TASK_CONTRACT_FORMAT_TEXT;
const object=value=>value!==null && Object.getPrototypeOf(value)===Object.prototype;
export function validTaskContractCommand(command) {
  return object(command) && command.op==='taskContract' && Object.hasOwn(command,'contract')
    && Object.keys(command).every(key=>['op','contract','claims'].includes(key))
    && (command.claims===undefined || object(command.claims));
}
const short=(text,limit)=>{let out='';for(const char of text){if(Buffer.byteLength(out+char)>limit)break;out+=char;}return out;};
// The admitted contract's name on the wire: the leading 16 hex digits of its
// canonical digest (the journal and the audit record keep the whole digest).
// The admission reply states it, and a certificate whose contract echo cannot
// fit the certificate's byte bound names its contract by the same string.
export const taskContractName=admission=>typeof admission?.contractSha256==='string'
  && /^[0-9a-f]{64}$/u.test(admission.contractSha256)?admission.contractSha256.slice(0,16):null;
const named=admission=>{const name=taskContractName(admission);return name?{contract:name}:{};};
export function taskContractAdmission(token,result) {
  if(!TASK_DONE_TIERS.includes(result.tier))throw new TypeError('invalid admission tier');
  return {admission:deepFreeze({route:result.route??'host',tier:result.tier,contractSha256:taskDigest(result.contract)}),
    sourceRecord:deepFreeze({...result.sourceRecord,bindingHash:token.hash,originalTaskUTF8Hex:token.binding.textUTF8Hex}),
    ...(result.contractGate?{contractGate:deepFreeze(result.contractGate)}:{})};
}
export function validTaskDoneCertificate(projected,verdict,admission) {
  return !!admission && TASK_DONE_TIERS.includes(admission.tier) && verdict?.tier===admission.tier
    && projected?.status===TASK_DONE_STATUS[admission.tier];
}
export function taskDoneReceiptSummary(summary,done,inventory,admission,needIds,clauseIds) {
  const {tier:oldTier,contractSha256:oldDigest,more:oldMore,...base}=summary;
  const tier=taskDoneTier(done.status);
  // CORE-3 item 6: the row lists at most TASK_DONE_OPEN_BOUND.journalNeeds needs (in the inventory's order) and
  // counts the rest in `more`; the whole inventory is in the private audit record.
  const listed=tier?[]:inventory.map(n=>({id:needIds.has(n.id)?n.id:'N-EXCEPTION',clause:clauseIds.has(n.clause)?n.clause:'TERMINAL'}));
  const record={...base,status:done.status,...(tier?{tier,contractSha256:admission?.contractSha256}:{}),
    needs:listed.slice(0,TASK_DONE_OPEN_BOUND.journalNeeds),
    ...(listed.length>TASK_DONE_OPEN_BOUND.journalNeeds?{more:listed.length-TASK_DONE_OPEN_BOUND.journalNeeds}:{}),
    counts:{needs:done.needs?.length??0,answerRows:done.answer?.length??0}};
  if(!validateTaskDoneRecord(record) || tier && tier!==admission?.tier)throw new TypeError('invalid task done record');
  return record;
}
export function createTaskContractProtocol({binding,items,sync,admit,getCompiled,setCompiled,echo,render,commitOffers}) {
  let attempts=0,registered=false;
  const initialize=token=>{if(token && !getCompiled())setCompiled(admit(token));return getCompiled();};
  const competing=result=>(result?.reasons??[]).some(r=>r.code==='competing_derivations'||r.code==='competing readings')
    || result?.inventory?.some(n=>n.why==='competing readings');
  const ask=result=>{
    const competingRefusal=attempts>0&&competing(result),blocked=attempts>=2||competingRefusal;
    const words=(result?.sidecar?.claims??[]).map(c=>c.clause).filter(x=>typeof x==='string').join(' ');
    return {requirementId:`contract:${attempts}`,id:'N-CONTRACT',clause:'C-CONTRACT',kind:'step',
      obligationKind:'CONTRACT',need:'a task contract',why:competingRefusal?'competing readings':'APC cannot read the task',
      check:blocked?'supply the contract through the host':`APC read: ${short(words,48)||'nothing'}`,
      ...(!blocked?{do:TASK_CONTRACT_ASK}:{})};
  };
  const refusal=(why,token,result=getCompiled())=>{
    const entry={token,command:{op:'taskContract'},completeRefusal:true};
    const inventory=result?inventoryFor(result,token):[];
    const needs=render([...inventory,{requirementId:'contract:refusal',id:'N-CONTRACT',clause:'C-CONTRACT',
      kind:'check',obligationKind:'CONTRACT',need:'a task contract',why,check:why}],entry,why).needs;
    commitOffers(entry);
    return {ok:false,taskContract:{status:'refused',needs}};
  };
  const inventoryFor=(result,token,command)=>{
    if(!token)return result.inventory;
    if(!result.admission)return [ask(result),...result.inventory];
    if(command?.op==='verify' && items()!=='names')return [{requirementId:'contract:admitted',id:'N-CONTRACT',
      clause:'C-CONTRACT',kind:'check',obligationKind:'CONTRACT',need:`admitted: ${taskContractPhrase(result.admission.tier)}`,
      why:'page evidence not yet proven',check:'Every admitted obligation still requires page proof'},...result.inventory];
    return result.inventory;
  };
  const attach=(contract,options={})=>{
    const token=sync();
    if(!token||!binding.isCurrent(token))return refusal('a current host binding is required',null,null);
    if(!object(options)||Object.keys(options).some(k=>k!=='claims')||options.claims!==undefined&&!object(options.claims))
      return refusal('invalid taskContract',token,null);
    const current=initialize(token);
    if(current?.admission)return refusal('already admitted',token,current);
    if(attempts>=2||competing(current)&&attempts>0)return refusal('supply the contract through the host',token,current);
    attempts++;
    let result;
    try {
      const candidate=JSON.parse(JSON.stringify(contract));
      result=admit(token,{...token.binding,contract:candidate,...(options.claims?{claims:structuredClone(options.claims)}:{})});
    }catch {return refusal('invalid proposed contract',token,current);}
    if(!binding.isCurrent(token))return refusal('binding generation changed',null,null);
    setCompiled(result);
    if(!result.admission)return refusal('contract refused',token,result);
    registered=true;
    return {ok:true,taskContract:{status:`admitted (${taskContractPhrase(result.admission.tier)})`,verifies:short(echo(result.contract),150),
      ...named(result.admission)}};
  };
  return Object.freeze({
    reset(token){attempts=token&&Object.hasOwn(token.binding,'contract')?1:0;registered=false;},
    inventory:inventoryFor,
    navigate(entry,baseline){
      if(entry.command.op!=='navigate'||!entry.token||registered||!binding.isCurrent(entry.token))return baseline;
      registered=true;
      const task=entry.admission?{bound:true,verifies:short(echo(entry.contract),150),admitted:taskContractPhrase(entry.admission.tier),
        ...named(entry.admission)}
        :{bound:true,verifies:null,need:'a task contract',...(!ask(entry).do||items()==='names'?{}:{do:TASK_CONTRACT_ASK})};
      return {...baseline,task};
    },
    attach,
    taskContract(command){return validTaskContractCommand(command)?attach(command.contract,{...(command.claims?{claims:command.claims}:{})})
      :{ok:false,taskContract:{status:'refused',needs:[{need:'a task contract',why:'invalid taskContract',check:'invalid taskContract'}]}};},
    report(){const token=sync(),result=token?initialize(token):null;
      return {attempts,...(result?.admission?{admission:result.admission}:{})};},
    helpTaskContract,
  });
}
