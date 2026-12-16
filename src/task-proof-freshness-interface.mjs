// F-RESPONSE-D / P2-E: R3c owns the full admission predicate. R2 retains its
// exact admitted transition and refuses later sequence/input/binding drift.
// A projection boolean or a serialized "admission" cannot replace the adapter.
import { normalizedIdentity, normWhole } from './task-proof-values.mjs';
import { canonical } from './task-proof-projection.mjs';
import { proofFact, proofLeaves, proofDifferenceFacts } from './task-proof-facts.mjs';
import { factView, corroborateFacts } from './task-proof-access.mjs';

const same=(a,b)=>a!==undefined&&b!==undefined&&canonical(a)===canonical(b);
const seq=r=>{
  if(r?.complete!==true||!Array.isArray(r.sequence)||!r.sequence.length||r.sequence.length>12)return null;
  const ids=r.sequence.map(normalizedIdentity);
  return ids.every(Boolean)&&new Set(ids.map(canonical)).size===ids.length?ids:null;
};
const empty=(why,failures)=>({rankingRoute:false,eligibilityRoute:false,predicateRoutes:[],route:null,why,failures});
const freeze=v=>{if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;};

function comparedReadFacts(path,observed,peerPath,retained,reason) {
  if(same(observed,retained))return [];
  const differences=proofDifferenceFacts(path,observed,peerPath,retained,(a,b)=>canonical(a)===canonical(b),reason);
  // The mandatory mirror comparison also rejects two absent operands.
  return differences.length?differences:[proofFact(path,observed,retained,reason),proofFact(peerPath,retained,observed,reason)];
}

// Diagnostic form of seq/normalizedIdentity's existing rejection grammar.
// It is used only after seq failed, never as a substitute acceptance predicate.
function sequenceFailureFacts(read,path) {
  if(seq(read))return [];
  if(!read||typeof read!=='object')return [proofFact(path,read,'complete sequence-bearing read')];
  const failures=[],add=(suffix,value,expected,reason)=>failures.push(proofFact(`${path}${suffix}`,value,expected,reason));
  if(read.complete!==true)add('.complete',read.complete,true,'a sequence must come from a complete read');
  const sequence=read.sequence;
  if(!Array.isArray(sequence)||!sequence.length||sequence.length>12){
    add('.sequence',sequence,'one to twelve complete unique identities','the declared read sequence must have its required inventory shape and extent');return failures;
  }
  const identities=[];
  for(const [index,member] of sequence.entries()){
    const prefix=`.sequence[${index}]`,tuple=member?.identityTuple;
    if(!member||typeof member!=='object'){add(prefix,member,'complete identity record','a sequence entry must supply its identity operands');continue;}
    if(member.identityComplete!==true)add(`${prefix}.identityComplete`,member.identityComplete,true,'read identity must be positively complete');
    if(member.truncated!==false)add(`${prefix}.truncated`,member.truncated,false,'read identity must be positively untruncated');
    for(const key of ['volatile','nonceHref'])if(member[key])add(`${prefix}.${key}`,member[key],false,'volatile or nonce identity evidence is unavailable');
    if(!tuple||typeof tuple!=='object'){add(`${prefix}.identityTuple`,tuple,'whole place or identifier tuple','read identity requires its complete source tuple');continue;}
    if(!['place','identifier'].includes(tuple.kind))add(`${prefix}.identityTuple.kind`,tuple.kind,['place','identifier'],'read identity must declare its supported whole identity kind');
    if(member.keyKind&&member.keyKind!==tuple.kind)add(`${prefix}.keyKind`,member.keyKind,tuple.kind,'supplied key kind must agree with the identity tuple');
    if(tuple.truncated)add(`${prefix}.identityTuple.truncated`,tuple.truncated,false,'a truncated identity tuple is unavailable');
    if(!normWhole(tuple.title))add(`${prefix}.identityTuple.title`,tuple.title,'nonempty whole normalized title','read identity requires the whole title');
    if(tuple.kind==='identifier'&&!normWhole(tuple.identifier,{caseSensitive:true}))
      add(`${prefix}.identityTuple.identifier`,tuple.identifier,'nonempty stable identifier','identifier identity requires its whole stable identifier');
    if(tuple.kind==='place'){
      if(!Array.isArray(tuple.hrefs)||!tuple.hrefs.length)add(`${prefix}.identityTuple.hrefs`,tuple.hrefs,'nonempty complete href inventory','place identity requires its complete hrefs');
      else for(const [hrefIndex,href] of tuple.hrefs.entries()){
        let valid=typeof href==='string'&&href.length>0;
        if(valid)try{const url=new URL(href);valid=['http:','https:'].includes(url.protocol)&&!url.username&&!url.password;}catch{valid=false;}
        if(!valid)add(`${prefix}.identityTuple.hrefs[${hrefIndex}]`,href,'whole HTTP(S) href without credentials','place identity requires an available whole href');
      }
    }
    const identity=normalizedIdentity(member);if(identity)identities.push({index,key:canonical(identity)});
  }
  for(const {index,key} of identities)if(identities.filter(identity=>identity.key===key).length>1)
    add(`.sequence[${index}].identityTuple`,sequence[index].identityTuple,'unique complete identity','the observed sequence repeats this normalized identity');
  return failures;
}

// keyComparable / orderedReadBracket: a retained sequence is evidence only for
// the same clock domain and the actual final materialized extent. A prefix is
// not the whole result universe; later materialized boundary members may remain
// outside that declared prefix.
function currentReadCoherence(P,reads,contract) {
  P=factView(P);
  const failures=[],checks=[];
  const check=(path,observed,expected,compare=same,reason='current read source disagrees with its declared extent')=>{
    checks.push({path,expected,compare,reason});
    if(!compare(observed,expected))failures.push(proofFact(path,observed,expected,reason));
  };
  // fixture_schema_refinements.owned_mirrors: P.read aliases one retained
  // final record, so matching sequence/scope alone cannot excuse different
  // bracket endpoints or completion flags under the same ID. Core temporal
  // fields are mandatory; every other supplied record field must also agree.
  const current=P.read,finals=reads.map((read,index)=>({read,index})).filter(({read})=>read?.id===current.id);
  check('P.read.id',current.id,{retainedMatches:1},id=>typeof id==='string'&&id.length>0&&finals.length===1,'final read ID must identify exactly one retained ledger record');
  check('facts.readLedger.reads',reads,{finalReadId:current.id,retainedMatches:1},()=>typeof current.id==='string'&&current.id.length>0&&finals.length===1,'final read ID must be unique in the retained ledger, including identical copies');
  if(finals.length===1){
    const {read:final,index}=finals[0],path=`facts.readLedger.reads[${index}]`;
    const core=['id','a','b','clock','pageId','documentGeneration','inputGeneration','listId','extent','sequence','complete'];
    // These projection-side additions are independently checked by the fact
    // accessor against its resolved current source. They may enrich a record
    // whose temporal ledger omits them; supplied values on both sides still
    // must agree. No arbitrary temporal field receives this exception, and a
    // ledger-only provenance assertion cannot replace accessor validation.
    const enrichment=new Set(['frameId','documentId','provenance','revision','strictRevision','capsHit','truncated','available','readable','current','stale','trusted','unique','parseLoss']);
    for(const key of new Set([...core,...Object.keys(current),...Object.keys(final)])){
      if(!core.includes(key)&&enrichment.has(key)&&Object.hasOwn(current,key)&&!Object.hasOwn(final,key))continue;
      const reason='canonical final read field must equal the retained record bearing the same ID';
      const sourcePath=`P.read.${key}`,peerPath=`${path}.${key}`,observed=current[key],retained=final[key];
      const differences=comparedReadFacts(sourcePath,observed,peerPath,retained,reason);
      failures.push(...differences);
      checks.push({path:sourcePath,expected:retained,compare:same,reason});
      for(const fact of differences)if(fact.path.startsWith('P.'))checks.push({path:fact.path,expected:fact.expected,compare:()=>false,reason:fact.reason});
    }
  }
  const sameClock=(path,read)=>check(`${path}.clock`,read?.clock,'host-monotonic-ms',same,'read brackets require the same explicitly declared host monotonic clock');
  const countMatches=(path,read)=>check(`${path}.extent.count`,read?.extent?.count,read?.sequence?.length,
    (count,length)=>Number.isSafeInteger(count)&&count>0&&count===length,'complete read extent count must equal its recorded identity sequence length');
  sameClock('P.read',P.read);countMatches('P.read',P.read);
  for(const [index,read] of reads.entries())if(read?.pageId===P.pageId&&read?.listId===P.read.listId){
    sameClock(`facts.readLedger.reads[${index}]`,read);
    countMatches(`facts.readLedger.reads[${index}]`,read);
  }
  const count=P.read.extent?.count,kind=P.read.extent?.kind;
  const allowedKinds=contract?.selection?.kind==='ENTITY'?['entity']:['prefix','whole'];
  check('P.read.extent.kind',kind,allowedKinds,(observed,allowed)=>allowed.includes(observed),'current read extent kind must match the contract entity or list selection');
  if(Number.isSafeInteger(count)&&count>0){
    // Predicate-unit adapter fixtures can omit the materialized projection.
    // At the terminal CLOSED supplies P.lists and ENTITY supplies P.entity;
    // whenever either source is present it must match, never fall back to the
    // admitted sequence as a substitute for the current page population.
    if(kind==='entity'&&P.entity!==undefined){
      const expected=seq({complete:true,sequence:[P.entity]});
      check('P.read.sequence',P.read.sequence,expected,(observed,want)=>!!want&&same(seq({complete:true,sequence:observed}),want),'final entity identity must equal the current owned entity');
    }else if(kind!=='entity'&&P.lists!==undefined){
      const lists=Array.isArray(P.lists)?P.lists:[],matches=lists.map((list,index)=>({list,index})).filter(({list})=>list?.id===P.read.listId);
      check('P.lists',P.lists,{listId:P.read.listId,matchingLists:1},()=>matches.length===1,'final read must bind exactly one current materialized list');
      if(matches.length===1){
        const {list,index}=matches[0],members=list.members,path=`P.lists[${index}].members`;
        const extent={kind,count};
        check(path,members,extent,observed=>Array.isArray(observed)&&(kind==='prefix'?observed.length>=count:observed.length===count),'current materialized member inventory must contain exactly the declared whole extent or at least the declared prefix');
        if(Array.isArray(members)){
          const expected=seq({complete:true,sequence:kind==='prefix'?members.slice(0,count):members});
          check('P.read.sequence',P.read.sequence,expected,(observed,want)=>!!want&&same(seq({complete:true,sequence:observed}),want),'final read identities and order must match the current materialized declared extent');
        }
      }
    }
  }
  corroborateFacts(P,checks);
  return failures;
}

export function createFreshnessInterface(admit) {
  let retained=null;
  const unavailable=(why,failures)=>{retained=null;return empty(why,failures);};
  return Object.freeze({
    invalidate(){retained=null;},
    peek(){return retained;},
    evaluate(input){
      try{
        const {facts,contract,binding,generation}=input??{};const P=factView(input?.P);
        const reads=facts?.readLedger?.reads,marks=facts?.inputDispatches?.marks;
        if(typeof admit!=='function'||!P||!contract||!binding||!generation
          ||facts?.readLedger?.complete!==true||facts?.inputDispatches?.completeForTask!==true
          ||!Array.isArray(reads)||!Array.isArray(marks)||!seq(P.read)){
          const failures=[];
          if(typeof admit!=='function')failures.push(proofFact('admitFreshness',undefined,'qualified code adapter'));
          if(!P)failures.push(proofFact('P',P,'complete projection'));
          if(!contract||!binding||!generation)failures.push(proofFact('binding',binding),proofFact('contract',contract),proofFact('runtime.generationAtEntry',generation));
          if(facts?.readLedger?.complete!==true)failures.push(proofFact('facts.readLedger.complete',facts?.readLedger?.complete,true));
          if(facts?.inputDispatches?.completeForTask!==true)failures.push(proofFact('facts.inputDispatches.completeForTask',facts?.inputDispatches?.completeForTask,true));
          if(!Array.isArray(reads))failures.push(proofFact('facts.readLedger.reads',reads,'complete reads'));
          if(!Array.isArray(marks))failures.push(proofFact('facts.inputDispatches.marks',marks,'complete dispatches'));
          if(!seq(P?.read)){
            failures.push(...sequenceFailureFacts(P?.read,'P.read'));
            // The raw final mirror remains independently identifiable by its
            // unique retained ID even if the current sequence is malformed.
            // This diagnostic join never authorizes admission or a fallback.
            const current=P?.read,finals=Array.isArray(reads)&&typeof current?.id==='string'&&current.id.length>0?
              reads.map((read,index)=>({read,index})).filter(({read})=>read?.id===current.id):[];
            if(finals.length===1){
              const {read:final,index}=finals[0],path=`facts.readLedger.reads[${index}]`;
              failures.push(...comparedReadFacts('P.read.sequence',current.sequence,`${path}.sequence`,final.sequence,
                'canonical final read sequence must equal the independently retained record bearing the same ID'));
              failures.push(...sequenceFailureFacts(final,path));
            }
            corroborateFacts(P,failures.filter(fact=>fact.path.startsWith('P.')).map(fact=>({path:fact.path,expected:fact.expected,compare:()=>false,reason:fact.reason})));
          }
          return unavailable('freshness source or admission unavailable',failures);
        }
        const coherence=currentReadCoherence(P,reads,contract);
        if(coherence.length)return unavailable('current read clock or materialized extent is inconsistent',coherence);
        const context=canonical({contract,binding,generation});
        // A trusted code adapter receives immutable leaves, never projection-derived predicates.
        const admission=admit(Object.freeze({P,...freeze(structuredClone({facts,contract,binding,generation}))}));
        if(admission?.complete!==true||!['F-RESPONSE','F-DOC','F-MEMBERS'].includes(admission.route)
          ||!Array.isArray(admission.obligationIds)||admission.obligationIds.length===0)return unavailable('adapter did not admit a complete route',proofLeaves('admission',admission));
        if(reads.some(r=>r.pageId===P.pageId&&r.listId===P.read.listId&&(!Number.isFinite(r.a)||!Number.isFinite(r.b)||r.b<r.a||!seq(r))))return unavailable('incomplete or unordered ledger read',reads.flatMap((r,i)=>r.pageId===P.pageId&&r.listId===P.read.listId&&(!Number.isFinite(r.a)||!Number.isFinite(r.b)||r.b<r.a||!seq(r))?proofLeaves(`facts.readLedger.reads[${i}]`,r):[]));
        const candidates=reads.filter(r=>r.id===admission.transitionReadId);
        if(candidates.length!==1)return unavailable('admitted transition is not uniquely recorded',[proofFact('admission.transitionReadId',admission.transitionReadId),proofFact('facts.readLedger.reads',reads,'one exact transition id')]);
        const transition=candidates[0],sequence=seq(transition),scope=['pageId','documentGeneration','inputGeneration','listId','extent'];
        if(!sequence||scope.some(k=>!same(transition[k],P.read[k]))||transition.pageId!==P.pageId
          ||transition.documentGeneration!==P.revisionAfter?.documentGeneration||transition.inputGeneration!==P.inputGeneration
          ||!Number.isFinite(transition.a)||!Number.isFinite(transition.b)||transition.b<transition.a
          ||!Number.isFinite(P.read.a)||!Number.isFinite(P.read.b)||P.read.a<transition.a||P.read.b<P.read.a)return unavailable('transition scope or read bracket differs',[...proofLeaves(`facts.readLedger.reads[${reads.indexOf(transition)}]`,transition),...proofLeaves('P.read',P.read),proofFact('P.pageId',P.pageId),proofFact('P.revisionAfter.documentGeneration',P.revisionAfter?.documentGeneration),proofFact('P.inputGeneration',P.inputGeneration)]);
        const invalidDispatches=marks.flatMap((m,i)=>m.pageId===P.pageId&&m.listId===transition.listId&&m.effect!=='extent-only'
          &&(!Number.isFinite(m.dispatchedAtMs)||(m.dispatchedAtMs>=transition.a&&m.dispatchedAtMs<=P.read.b))?proofLeaves(`facts.inputDispatches.marks[${i}]`,m):[]);
        if(invalidDispatches.length)return unavailable('later list-defining input invalidates transition',[
          ...invalidDispatches,
          proofFact('admission.transitionReadId',admission.transitionReadId,transition.id,'the invalidated interval belongs to this exact admitted transition'),
          ...(marks.some(m=>m.pageId===P.pageId&&m.listId===transition.listId&&m.effect!=='extent-only'&&Number.isFinite(m.dispatchedAtMs)
            &&m.dispatchedAtMs>=transition.a&&m.dispatchedAtMs<=P.read.b)?[
            proofFact(`facts.readLedger.reads[${reads.indexOf(transition)}].a`,transition.a,'inclusive admitted interval start','a finite list-defining dispatch at or after this transition boundary invalidates its admission'),
            proofFact('P.read.b',P.read.b,'inclusive final read boundary','the finite invalidating dispatch lies within the retained transition-to-final-read interval'),
          ]:[]),
        ]);
        if(reads.some(r=>r.pageId===P.pageId&&r.listId===transition.listId&&r.a>=transition.a&&r.a<=P.read.b
          &&(scope.some(k=>!same(r[k],transition[k]))||!seq(r)||!same(seq(r),sequence))))return unavailable('later ledger identity or scope differs',reads.flatMap((r,i)=>r.pageId===P.pageId&&r.listId===transition.listId&&r.a>=transition.a&&r.a<=P.read.b&&(scope.some(k=>!same(r[k],transition[k]))||!seq(r)||!same(seq(r),sequence))?proofLeaves(`facts.readLedger.reads[${i}]`,r):[]));
        if(!same(seq(P.read),sequence))return unavailable('final full tuple sequence differs',[proofFact('P.read.sequence',P.read.sequence,transition.sequence)]);
        // Keep the original admitted identity, not an arbitrary latest stable read.
        const token={context,route:admission.route,transitionReadId:transition.id,sequence,scope:Object.fromEntries(scope.map(k=>[k,transition[k]]))};
        if(retained?.context===context&&retained.transitionReadId===transition.id&&!same(token,retained))return unavailable('retained transition identity changed',[proofFact('admission.transition',token,retained)]);
        retained=freeze(structuredClone(token));
        const ids=new Set(admission.obligationIds),all=(contract.obligations??[]).every((o,i)=>ids.has(o.id??`${o.kind}:${i}`));
        const ranking=all&&['F-RESPONSE','F-DOC'].includes(admission.route);
        return {rankingRoute:ranking,eligibilityRoute:all,predicateRoutes:(contract.obligations??[]).map((o,i)=>({obligationId:o.id??`${o.kind}:${i}`,accepted:ids.has(o.id??`${o.kind}:${i}`)})),route:admission.route,admittedTransition:retained,...(!all?{why:'adapter omitted obligation admission',failures:[proofFact('admission.obligationIds',admission.obligationIds,(contract.obligations??[]).map((o,i)=>o.id??`${o.kind}:${i}`))]}:{})};
      }catch(error){return unavailable('freshness adapter or source failed',[proofFact('admitFreshness.exception',String(error?.message??error))]);}
    }
  });
}
