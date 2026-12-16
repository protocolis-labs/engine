// Pure protocol conformance seam. This module neither reads host settings nor
// emits certificates. It exercises binding, rendering and measured gate inputs.
import { createHash } from 'node:crypto';
import { createTaskBinding, canonicalTaskJSON } from './task-binding.mjs';
import { renderTaskDone } from './task-reply-codec.mjs';
const list = value => Array.isArray(value) ? value : [];
const same = (a,b) => canonicalTaskJSON(a) === canonicalTaskJSON(b);
const guardNeed = {CLOSED:'N-CLOSURE',ROW:'N-ANSWER',PRESENTATION:'N-PRESENTATION',CURRENT:'N-CURRENT',REVISION:'N-CURRENT',BUDGET:'N-BUDGET'};
// One reviewed map between the proof core's requirement clauses and the battery's needs
// catalogue kinds. The core names an outstanding requirement by its clause (check.clause);
// the battery names it by a catalogue id. This translates names only: it never adds, drops
// or merges a requirement, and a clause with no catalogue kind returns undefined so an
// unaligned requirement stays visible to the caller instead of being coerced.
const clauseNeedKind = Object.freeze({...guardNeed,'PRE-GATE':'N-PREGATE',ANCHOR:'N-ANCHOR',REGISTRY:'N-FAMILY',
 BINDING:'N-BINDING-CONFLICT',FRESHNESS:'N-FRESHNESS','ST-VERIFY':'N-VERIFY','C-OPEN':'N-OPEN',TERMINAL:'N-EXCEPTION'});
export function taskDoneBatteryNeedKind(need,{hostBound=true}={}) {
 const clause=typeof need==='string'?need:need?.check?.clause??need?.clause;
 if(typeof clause!=='string')return undefined;
 if(clause==='CONSUMPTION') {
  // The core files a dependent-fact need under the identity of the requirement that
  // consumed the fact. A bare fact path names no catalogue requirement.
  const id=String(need?.requirementId??''),guard=id.match(/^guard:(.+)$/u)?.[1];
  if(guard)return taskDoneBatteryNeedKind(guard,{hostBound});
  const obligation=id.match(/^([A-Z]+):\d+$/u)?.[1];
  return obligation?`N-${obligation}`:undefined;
 }
 if(clause==='BINDING'&&!hostBound)return 'N-HOST';
 if(/^O-[A-Z]+$/u.test(clause))return `N-${clause.slice(2)}`;
 if(/^L[1-5]$/u.test(clause))return `N-${clause}`;
 return clauseNeedKind[clause];
}
function needsReply(input) {
 const contract=input.contract??{}, needs=[], ids=[];
 const add=(kind,id)=>{needs.push(kind);ids.push(id);};
 for(const [index,o] of list(contract.obligations).entries())add(`N-${o.kind}`,o.id??`${o.kind}:${index}`);
 for(const guard of list(input.guards??contract.guards))add(guardNeed[guard]??`N-${guard}`,guard);
 for(const residue of list(contract.unsupportedSpans??contract.unsupported))add('N-OPEN',`unsupported:${residue.start}:${residue.end}`);
 if(input.protocol==='verify'||input.op==='verify')add('N-VERIFY','finish');
 const dates=list(contract.obligations).some(o=>o.kind==='WINDOW');
 return {status:'NOT VERIFIED',needs,needsRequirementIds:ids,agentConditionStatuses:[],journalConditionStatuses:input.conditionStatuses??[],dateZoneNamed:dates,dateFixOffered:false};
}
function bindingProtocol(input) {
 const binding=createTaskBinding(),tokens=new Map();let initial=null,idempotent=false,tokenValid=false;
 for(const event of list(input.events)) {
  if(event.op==='bindTask') {const previous=binding.read();try {const result=binding.bind(event.record);initial??=result.binding;idempotent=!!previous.binding&&result.ok&&previous.generation===result.generation;}catch { /* Binding rejects invalid source data. */ }}
  if(event.op==='releaseTask')binding.release();
  if(event.op==='finishEntry')tokens.set(event.token,binding.capture());
  if(event.op==='proof'||event.op==='emit')tokenValid=binding.isCurrent(tokens.get(event.entryToken));
 }
 const current=binding.read();
 return {conflict:current.conflict,idempotent,bindingUnchanged:!!initial&&!!current.binding&&same(initial,current.binding),tokenValid,certificateEmitted:false};
}
export function evaluateTaskDoneProtocol(input={}) {
 const protocol=input.protocol;
 if(protocol==='binding')return bindingProtocol(input);
 if(protocol==='needs'||protocol==='verify')return needsReply(input);
 if(protocol==='render') {
  const text=renderTaskDone(input.reply?.taskDone),lines=text.split('\n');
  return {text,firstLine:lines[0],needLineCount:lines.filter(line=>line.startsWith('- ')).length,rawTaskDoneAppendCount:0,
   moreLine:lines.find(line=>line.startsWith('+'))??null,escapedPageText:!list(input.reply?.taskDone?.needs).some(need=>typeof need.page==='string'&&need.page.includes('\n')&&text.includes(need.page))};
 }
 if(protocol==='wire') {
  const {taskDone,...baseline}=input.candidateDecoded??{};
  const decoderExactDeepEquality=same(baseline,input.baseline)&&same(taskDone,input.taskDone);
  const G5Pass=list(input.measurements).every(row=>row.candidateRawBytes<=row.baselineRawBytes&&row.candidateCompactBytes<=row.baselineCompactBytes);
  return {decoderExactDeepEquality,G5Pass,ONBlocked:!decoderExactDeepEquality||!G5Pass};
 }
 if(protocol==='prereg') {
  const freezes=list(input.events).filter(event=>event.kind==='freeze'&&typeof event.digest==='string'&&list(event.fields).length);
  const publications=list(input.events).filter(event=>['publishAdmissionMatrix','evaluateFreshSet'].includes(event.kind));
  return {publicationGatePass:publications.length>0&&publications.every(event=>freezes.some(freeze=>freeze.at<event.at))};
 }
 if(protocol==='calibration') {const calibrationPass=input.frozenProcedure?.source==='same-engine-AA'&&list(input.calibrationRows).length>0&&input.calibrationRows.every(row=>row.arm===input.frozenProcedure.source&&Number.isFinite(row.difference));return {calibrationPass,ONBlocked:!calibrationPass};}
 if(protocol==='roundTrips') {const addedRoundTrips=list(input.candidateCalls).length-list(input.baselineCalls).length;return {addedRoundTrips,G5Pass:addedRoundTrips<=0,ONBlocked:addedRoundTrips>0};}
 if(protocol==='custody'){const custodyPass=!list(input.changes).length;return {custodyPass,ONBlocked:!custodyPass,overlapPending:input.receipt?.overlapCheck==='pending',compositionPending:input.receipt?.familyComposition==='pending'};}
 if(protocol==='yield'){const shortfall=Object.fromEntries(Object.entries(input.target??{}).map(([key,value])=>[key,Math.max(0,value-(input.observed?.[key]??0))]));return {shortfall,ONBlocked:Object.values(shortfall).some(Boolean),mayGenerateReplacementTasks:false};}
 if(protocol==='plan'){const rounds=list(input.rounds),out={totalMin:rounds.reduce((sum,row)=>sum+row.min,0),totalMax:rounds.reduce((sum,row)=>sum+row.max,0),spentHours:input.spentHours??null};for(const row of rounds)out[`${row.id}Ready`]=list(row.dependsOn).every(id=>rounds.some(dependency=>dependency.id===id&&dependency.complete===true));return out;}
 if(protocol==='coveragePublication'){const matrix=list(input.events).filter(event=>event.kind==='publishMatrix');return {publicationPass:list(input.events).filter(event=>event.kind==='quoteAdmittedRange').every(event=>matrix.some(row=>row.at<event.at)),strongHistoricalCell:null,weakHistoricalCell:null};}
 if(protocol==='coverageDenominators')return {f_answer:input.certificates/input.answeringRuns,allJudgedConversion:input.certificates/input.judgedRuns,pooledCorrectFraction:input.certificates/input.judgedCorrectRuns};
 if(protocol==='cardPin'){const contentBytes=Buffer.byteLength(input.content??''),sha256=createHash('sha256').update(input.content??'').digest('hex');return {contentBytes,sha256,pinMatches:contentBytes===input.claimedBytes&&sha256===input.claimedSha256};}
 if(protocol==='source1Replay')return {certificateCountable:!!input.newLabel&&input.newLabel.correct===true&&input.newLabel.complete===true,requiresNewTwoPartLabel:true,originalVerdictContextOnly:true};
 if(protocol==='reportProvenance'){const rows=[...list(input.reports)].sort((a,b)=>a.sequence-b.sequence),last=rows.at(-1);return {reportedPassed:last?.passed,reportedTotal:last?.total,evidenceKind:list(input.currentRunReceipts).length?'current receipt':'historical report',currentRerunClaim:list(input.currentRunReceipts).length>0};}
 if(protocol==='workerAttach'){const enabled=list(input.commands).some(command=>command.method==='Target.setAutoAttach'&&command.params?.autoAttach===true&&command.params.flatten===true&&command.params.waitForDebuggerOnStart===true);return {attachGatePass:enabled,claimsWorkerSilence:enabled&&Object.values(input.coverage??{}).length>0&&Object.values(input.coverage).every(value=>value===true)};}
 return {unsupportedProtocol:protocol??input.domain??null,status:'NOT VERIFIED',needs:['N-EXCEPTION']};
}
