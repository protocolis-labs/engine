// Rule observations share the exact proof predicates. This seam never enables a
// registry, fills absent witnesses, or creates branded terminal certificates.
import { strictDate, exactTypedAddress, siteIdentity, keyComparable, entityIdentity, typeWitness, strictNumber } from './task-proof-values.mjs';
import { canonical, submissionMatch, closureAccount, historicalChainFacts, rowBijection } from './task-proof-projection.mjs';
import { evaluateObligations, evaluateListGuards } from './task-proof-obligations.mjs';
const list=value=>Array.isArray(value)?value:[];
const owns=(value,key)=>value!==null&&typeof value==='object'&&Object.hasOwn(value,key);
// Renamed containers are lossless aliases only. An explicit null/undefined or a
// contradictory mirror stays adverse; no fallback can replace an observed gap.
function alias(...sources) {
 const supplied=sources.filter(([value,key])=>owns(value,key)).map(([value,key])=>value[key]);
 if(supplied.slice(1).some(value=>canonical(value)!==canonical(supplied[0])))throw new TypeError('conflicting rule input aliases');
 return supplied[0];
}
function typeFacts(source) {
 if(source===null||typeof source!=='object'||Array.isArray(source))return source;
 const members=alias([source,'members'],[source,'requiredMembers']);
 return {...source,...(owns(source,'members')||owns(source,'requiredMembers')?{members}:{})};
}
export function evaluateTaskDoneRule(clauses,input={}) {
 const facts=input.facts??{},rule=input.rule;
 try {
 const contract=alias([input,'contract'],[facts,'contract']),P=alias([input,'P'],[facts,'P']);
 const binding=alias([input,'binding'],[facts,'binding']);
 if(rule==='strictDate')return {S:strictDate(facts.cell,alias([facts,'anchor'],[binding,'anchor']))?.strong===true};
 if(rule==='strictNumber'){const value=strictNumber(facts.rawText,facts.localeWitness,facts.unit);return {S:value!==null,value};}
 if(rule==='exactTypedAddress')return {S:facts.parseLoss!==true&&facts.address?.parseLoss!==true&&exactTypedAddress(owns(facts,'address')?facts.address:{complete:facts.complete,leaves:facts.leaves},owns(facts,'expectedLeaves')?facts.expectedLeaves:[facts.wanted])};
 if(rule==='siteIdentity')return {S:siteIdentity(owns(binding,'site')?binding.site:binding,alias([facts,'location'],[P?.location,'href']),facts.literalDomain)};
 if(rule==='keyComparable'){
  // The provisional battery spells the dispatch inventory as a direct array;
  // the real predicate accepts the same records under marks. Absence is not [].
  const dispatches=Array.isArray(facts.inputDispatches)?{marks:facts.inputDispatches}:facts.inputDispatches;
  return {S:dispatches!==undefined&&keyComparable(facts.reads,dispatches)};
 }
 if(rule==='entityIdentity')return {S:entityIdentity(facts.entity,facts.target,facts.cells)};
 if(rule==='typeWitness')return {S:typeWitness(facts.requestedType,typeFacts(owns(facts,'witnesses')?facts.witnesses:facts))};
 if(rule==='submissionMatch'){
  const matching=list(facts.requests).filter(request=>submissionMatch(facts.dispatch,[request]));
  return {S:!!submissionMatch(facts.dispatch,facts.requests),matchingRequestIds:matching.map(request=>request.requestId),matchCount:matching.length};
 }
 if(rule==='historicalChain'){
  const result=historicalChainFacts(P,facts.rows,facts.mandatoryRecords,facts.finishIds);
  return {S:result.proven===true,failures:result.failures};
 }
 if(rule==='rowBijection'){const result=rowBijection(facts.rawAnswer,contract,P,facts.requiredMembers);return {...result,S:result.complete===true};}
 if(contract&&P){
  const suppliedContext=alias([input,'context'],[facts,'context']);
  const context=suppliedContext===undefined?{binding}:suppliedContext,rules={};
  for(const result of [...evaluateObligations(contract,P,context),...evaluateListGuards(contract,P,context)]){
   const id=result.kind?`O-${result.kind}`:result.id;rules[id]=(rules[id]??true)&&result.proven===true;
  }
  const closure=closureAccount(contract,P,facts.submission);
  rules.CLOSED=closure.complete===true&&closure.unclaimed.length===0&&closure.unknown.length===0;
  return {rules,clauses:Object.fromEntries(Object.entries(rules).map(([id,S])=>[id,{S}])),S:list(clauses).length>0&&clauses.every(id=>rules[id]===true)};
 }
 return {S:false,rules:{},unsupportedRule:rule??null};
 }catch(error){return {S:false,rules:{},unavailable:true,reason:String(error?.message??error)};}
}
