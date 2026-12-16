// task-reply.v2: lossless JSON-tree encoding. Tags distinguish strings/arrays/
// objects, so page-authored tag-shaped arrays and prototype keys cannot collide.
const size=value=>Buffer.byteLength(JSON.stringify(value));
const bytes=value=>Buffer.byteLength(value);
// D-321a: these strings are the verdict, never a presentation abbreviation.
export const TASK_DONE_STATUS=Object.freeze({task:'VERIFIED-DONE (against the task)',
  contract:'VERIFIED-DONE (against your contract)',open:'NOT VERIFIED'});
export const TASK_DONE_TIERS=Object.freeze(['task','contract']);
export const taskDoneTier=status=>TASK_DONE_TIERS.find(tier=>TASK_DONE_STATUS[tier]===status)??null;
export function parseTaskDoneStatus(status) {
  const tier=taskDoneTier(status);
  if(tier)return {status,tier};
  if(status===TASK_DONE_STATUS.open)return {status};
  throw new TypeError('invalid task done status');
}
export function validateTaskDoneRecord(record) {
  try {const parsed=parseTaskDoneStatus(record?.status);return parsed.tier===record.tier;}catch{return false;}
}
const invalidCertificate=()=>({status:TASK_DONE_STATUS.open,needs:[{need:'an available proof',
  why:'proof unavailable',check:'TERMINAL: invalid certificate status; confirm every task clause independently'}]});
export function encodeTaskReply(reply) {
  const strings=[], indices=new Map();
  const intern=s=>{if(!indices.has(s)){indices.set(s,strings.length);strings.push(s);}return indices.get(s);};
  const visit=v=> {
    if(typeof v==='string') return [0,intern(v)];
    if(Array.isArray(v)) return [1,...v.map(visit)];
    if(v && typeof v==='object') return [2,...Object.entries(v).flatMap(([k,val])=>[intern(k),visit(val)])];
    if(v===null || typeof v==='boolean' || typeof v==='number' && Number.isFinite(v)) return v;
    throw new TypeError('task-reply.v2 requires JSON values');
  };
  const tree=visit(reply);
  const interned={schema:'task-reply.v2',strings,tree};
  const plain={schema:'task-reply.v2',value:reply};
  const encoded=size(interned)<size(plain)?interned:plain;
  // Tiny receipts cannot pay for a wire envelope. A reserved-schema object
  // remains escaped so decoding a page-authored codec-shaped object is lossless.
  return reply?.schema!=='task-reply.v2' && size(reply)<=size(encoded)?reply:encoded;
}
export function decodeTaskReply(wire) {
  if(wire?.schema!=='task-reply.v2') return wire;
  const fail=()=>{throw new TypeError('invalid task-reply.v2');};
  if(Object.hasOwn(wire,'value')) {
    if(Object.keys(wire).length!==2) fail();
    // Validate without coercing or changing any JSON field.
    encodeTaskReply(wire.value); return wire.value;
  }
  if(Object.keys(wire).length!==3 || !Array.isArray(wire.strings) || !wire.strings.every(s=>typeof s==='string')) fail();
  const string=i=> Number.isSafeInteger(i) && i>=0 && i<wire.strings.length ? wire.strings[i] : fail();
  const visit=(v,depth=0)=>{
    if(depth>256) fail();
    if(!Array.isArray(v)) return v===null || typeof v==='boolean' || typeof v==='number' && Number.isFinite(v) ? v : fail();
    if(v[0]===0 && v.length===2) return string(v[1]);
    if(v[0]===1) return v.slice(1).map(x=>visit(x,depth+1));
    if(v[0]===2 && v.length%2===1){const out={};for(let i=1;i<v.length;i+=2){const k=string(v[i]);if(Object.hasOwn(out,k))fail();Object.defineProperty(out,k,{value:visit(v[i+1],depth+1),enumerable:true,writable:true,configurable:true});}return out;}
    return fail();
  };
  return visit(wire.tree);
}
export function renderTaskDone(done) {
  const quote=x=>JSON.stringify(x);
  if(taskDoneTier(done?.status)) return `${done.status}\nanswer: ${quote(done.answer)}\nproof: ${quote(done.proof)}`;
  if(done?.status!==TASK_DONE_STATUS.open)done=invalidCertificate();
  return [TASK_DONE_STATUS.open,...(done.needs??[]).map(n=>`- ${quote(n.need)}`
    +(n.page!==undefined?`: ${quote(n.page)}`:n.why!==undefined?`: ${quote(n.why)}`:'')
    +(n.check!==undefined?` | check: ${quote(n.check)}`:'')+(n.do!==undefined?` | next: ${quote(n.do)}`:'')),
    ...(done.more>0?[`+${done.more} more`]:[]),...(done.why?[`Why: ${quote(done.why)}`]:[]),...(done.repeat?['repeat:true']:[])].join('\n');
}
// INT r7: 640/520 remain measurement targets, not refusal delivery ceilings.
// A finite refusal ceiling cannot preserve an arbitrary complete inventory.
export const TASK_DONE_LIMITS=Object.freeze({answerProof:160,name:48,actions:3,action:120,raw:640,compact:520,refusalRaw:Infinity,refusalCompact:Infinity});
const actionValid=action=>typeof action==='string' || action && typeof action==='object' && !Array.isArray(action) && typeof action.op==='string';
const nameValid=name=>typeof name==='string' && name.length>0;
export function measureTaskDone(done) {
  const raw=size(done),compact=bytes(renderTaskDone(done));
  if(taskDoneTier(done?.status)) {
    const valuesValid=Array.isArray(done.answer)&&typeof done.proof==='string';
    // Count the bytes the receiver actually gets, including JSON escaping;
    // compact includes its answer/proof labels, but not the status line.
    const answerProofRaw=valuesValid?size(done.answer)+size(done.proof):Infinity;
    const answerProofCompact=valuesValid?bytes(renderTaskDone(done).split('\n').slice(1).join('\n')):Infinity;
    const shapePass=valuesValid && done.answer.length>0 && done.answer.every(row=>Array.isArray(row)&&row.length>0)
      && done.proof.trim().length>0 && !/[\r\n]/u.test(done.proof)
      && Object.keys(done).every(k=>['status','answer','proof','repeat'].includes(k));
    const rawPass=shapePass&&answerProofRaw<=TASK_DONE_LIMITS.answerProof;
    const compactPass=shapePass&&answerProofCompact<=TASK_DONE_LIMITS.answerProof;
    return {raw,compact,answerProofRaw,answerProofCompact,rawPass,compactPass,pass:rawPass&&compactPass};
  }
  const needsPass=done.status===TASK_DONE_STATUS.open && Array.isArray(done.needs) && done.needs.every(n=>nameValid(n?.need));
  const actions=Array.isArray(done.needs)?done.needs.filter(n=>n?.do!==undefined).map(n=>n.do):[];
  const actionsPass=actions.length<=TASK_DONE_LIMITS.actions && actions.every(a=>actionValid(a)&&size(a)<=TASK_DONE_LIMITS.action);
  const shapePass=needsPass&&actionsPass && (done.more===undefined||Number.isSafeInteger(done.more)&&done.more>0);
  const rawPass=shapePass&&raw<=TASK_DONE_LIMITS.refusalRaw,compactPass=shapePass&&compact<=TASK_DONE_LIMITS.refusalCompact;
  return {raw,compact,needsPass,actionsPass,rawWithinTarget:raw<=TASK_DONE_LIMITS.raw,
    compactWithinTarget:compact<=TASK_DONE_LIMITS.compact,rawPass,compactPass,pass:rawPass&&compactPass};
}
// Refusal items and facts are lossless regardless of byte size. Only optional
// action offers follow their separate count/shape policy; certificates retain
// their existing hard limit. Missing/invalid inventory remains an explicit error.
export function boundTaskDone(done,{items='full'}={}) {
  if(taskDoneTier(done?.status)) {
    if(measureTaskDone(done).pass)return done;
    return {status:TASK_DONE_STATUS.open,needs:[{need:'a bounded proof certificate'}],why:'certificate exceeds reply bounds',more:1};
  }
  if(done?.status!==TASK_DONE_STATUS.open)return invalidCertificate();
  let omitted=Number.isSafeInteger(done?.more)&&done.more>0?done.more:0,actions=0,inventoryRefused=false;
  const out={status:TASK_DONE_STATUS.open,needs:[]};
  if(typeof done?.why==='string'&&done.why)out.why=done.why;
  if(done?.repeat===true)out.repeat=true;
  if(!Array.isArray(done?.needs)) {
    out.needs.push({need:'a complete needs inventory'});inventoryRefused=true;omitted++;
  } else for(const need of done.needs) {
    if(!nameValid(need?.need)){inventoryRefused=true;omitted++;continue;}
    const item={need:need.need};
    for(const key of ['page','why','check','do'])if(need[key]!==undefined){
      if(items==='names' && key==='do'){omitted++;continue;}
      if(key==='do') {
        if(actions>=TASK_DONE_LIMITS.actions||!actionValid(need.do)||size(need.do)>TASK_DONE_LIMITS.action){omitted++;continue;}
        actions++;
      }
      item[key]=need[key];
    }
    out.needs.push(item);
  }
  const counter=()=>{if(omitted>0)out.more=omitted;else delete out.more;};
  if(inventoryRefused)out.why='inventory exceeds reply bounds';
  counter();
  return out;
}
// CORE-3 item 6 (director's ruling). THE BOUND ON A NOT VERIFIED MEMBER, at the one place such a member is
// rendered (task-done.mjs render and renderStage; the contract compiler's complete refusal alone keeps INT r7's
// lossless delivery). At most `rows` rows; at most `bytes[items]` bytes of JSON; what is not listed is counted
// once in `more`. A member still over its bytes with one row left is not emitted: it is replaced by one row that
// says how many requirements are open (the hard stop), so no page shape can exceed the bound. The whole inventory
// goes to the private audit record as before; the journal row lists at most `journalNeeds` needs and counts the rest.
export const TASK_DONE_OPEN_BOUND=Object.freeze({rows:7,need:60,found:120,
  bytes:Object.freeze({full:1200,fixes:1000,names:800}),journalNeeds:64});
/** `text` cut to at most `most` UTF-8 bytes on a character boundary, with an ellipsis when cut. */
export function cutTaskDoneText(text,most) {
  text=String(text??'');
  if(bytes(text)<=most)return text;
  let out='';
  for(const character of text){if(bytes(out)+bytes(character)>most-3)break;out+=character;}
  return `${out.trimEnd()}\u2026`;
}
/** hidden: rows of the inventory that are not in `done.needs` (counted, never listed); ran: a proof ran and failed. */
export function boundOpenTaskDone(done,{items='full',hidden=0,ran=false}={}) {
  if(done?.status!==TASK_DONE_STATUS.open||!Array.isArray(done.needs))return done;
  const cap=TASK_DONE_OPEN_BOUND.bytes[items]??TASK_DONE_OPEN_BOUND.bytes.full;
  const offered=Number.isSafeInteger(done.more)&&done.more>0?done.more:0, all=done.needs;
  const member=rows=>{
    const more=offered+hidden+(all.length-rows.length), out={status:TASK_DONE_STATUS.open,needs:rows};
    if(typeof done.why==='string'&&done.why)out.why=done.why;
    if(more>0)out.more=more;
    if(done.repeat===true)out.repeat=true;
    return out;
  };
  let rows=all.slice(0,TASK_DONE_OPEN_BOUND.rows),out=member(rows);
  while(size(out)>cap&&rows.length>1){rows=rows.slice(0,-1);out=member(rows);}
  if(size(out)<=cap)return out;
  // The hard stop: one row, the count of everything open.
  return {status:TASK_DONE_STATUS.open,needs:[{need:`${ran?'the proof ran and did not hold':'not verified'}; ${all.length+hidden} requirements open`}],
    ...(done.repeat===true?{repeat:true}:{})};
}
export function measureTaskReply(op, baseline, candidate, render, controlRender=render) {
  const exempt=['finish','verify'].includes(op);
  const withoutDone=reply=>exempt&&reply&&typeof reply==='object'?Object.fromEntries(Object.entries(reply).filter(([k])=>k!=='taskDone')):reply;
  const control=withoutDone(baseline),current=withoutDone(candidate);
  const controlRaw=size(control),candidateRaw=size(encodeTaskReply(current));
  const controlCompact=bytes(controlRender(op,control)),candidateCompact=bytes(render(op,current));
  const fields=[...new Set([...Object.keys(control??{}),...Object.keys(current??{})])].map(field=>{
    const before=Object.hasOwn(control,field),after=Object.hasOwn(current,field);
    const old=before?{[field]:control[field]}:null,next=after?{[field]:current[field]}:null;
    const controlRaw=before?size(old):0,candidateRaw=after?size(next):0;
    const controlCompact=before?bytes(controlRender(op,old)):0,candidateCompact=after?bytes(render(op,next)):0;
    return {field,controlRaw,candidateRaw,controlCompact,candidateCompact,rawPass:candidateRaw<=controlRaw,compactPass:candidateCompact<=controlCompact};
  });
  const taskDone=exempt&&candidate?.taskDone?measureTaskDone(candidate.taskDone):null;
  const rawPass=candidateRaw<=controlRaw&&fields.every(f=>f.rawPass)&&(taskDone?.rawPass??true);
  const compactPass=candidateCompact<=controlCompact&&fields.every(f=>f.compactPass)&&(taskDone?.compactPass??true);
  return {op,controlRaw,candidateRaw,controlCompact,candidateCompact,fields,...(taskDone?{taskDone}:{}),rawPass,compactPass,onBlocked:!rawPass||!compactPass};
}
