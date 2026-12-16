import { corroborateProjection, corroboratePagingWitness, corroborateWitness } from './task-proof-corroboration.mjs';
// R2: pure source-fact consumers. R3 alone produces the projection/receipts.
// PROOF-SPEC: CLOSED, C-SUBMISSION, C-SHADOW, ROW, PRESENTATION, REVISION.
import { normWhole, normalizedIdentity, addressLeaves, exactTypedAddress } from './task-proof-values.mjs';
import { structuralRole, structuralCellFailures, phoneStructuralRole, facetLabelEqual, exactPredicate, populationWitness, populationOtherListOf, queryAddressRoute, searchFormLeaves, formLeafParameterPath } from './task-proof-obligations.mjs';
import { corroborateControlState } from './task-proof-controls.mjs';
import { proofFact, proofLeaves } from './task-proof-facts.mjs';
import { factView, factPath, factScope, factSourceEqual, factSourceMismatchPaths, factLedger, factStatesKey, factMemo } from './task-proof-access.mjs';
import { numericValueEqual } from './task-proof-schema.mjs';

export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  return `{${Object.keys(value).sort().map(k=>`${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
}
const eq=(a,b)=>a!==undefined&&b!==undefined&&canonical(a)===canonical(b);
const array=Array.isArray;
const empty=v=>array(v)&&v.length===0;
const kind=o=>String(o?.kind??'').replace(/^O-/u,'');
// CERT9 lane d (latency): a member's normalized identity is derived once per fact path and scope stack (factMemo:
// the same reads, so the same ledger); every caller receives its own copy.
const copyIdentity=v=>v!==null&&typeof v==='object'?{...v,...(array(v.hrefs)?{hrefs:[...v.hrefs]}:{})}:v;
const id=m=>copyIdentity(factMemo(m,'normalizedIdentity',()=>normalizedIdentity(m)));
const sameMember=(a,b)=>!!id(a)&&!!id(b)&&eq(id(a),id(b));
const identityOfCell=c=>({identityTuple:c?.memberIdentityTuple,identityComplete:c?.complete,truncated:false});
// sameCellMember(cell,member) by canonical texts, each derived once per path and scope stack: the cell's
// identity first, and the member's only when the cell has one (the same reads, in the same order).
const cellIdentityText=c=>factMemo(c,'projection.cellIdentityText',()=>{const v=normalizedIdentity(identityOfCell(c));return v===null?null:canonical(v);});
const memberIdentityText=m=>factMemo(m,'projection.identityText',()=>{const v=normalizedIdentity(m);return v===null?null:canonical(v);});
const sameCellMember=(c,m)=>{const a=cellIdentityText(c);if(a===null)return false;const b=memberIdentityText(m);return b!==null&&a===b;};
const text=v=>normWhole(v,{caseSensitive:true});
const object=v=>v!==null&&typeof v==='object';
const own=(v,k)=>object(v)&&Object.hasOwn(v,k);
const nonempty=v=>typeof v==='string'&&v.length>0;
const entries=v=>array(v)?v:[];
const childPath=(path,key,container)=>array(container)&&/^(?:0|[1-9]\d*)$/u.test(String(key))?`${path}[${key}]`:
  /^[A-Za-z_$][\w$]*$/u.test(String(key))?`${path}.${key}`:`${path}[${JSON.stringify(key)}]`;

// Failed closed-grammar comparisons report their actual differing operands.
// Visiting a malformed subtree is a refusal, never a semantic consumption pass.
function rejectedEncoding(path,value,reason){
  const checks=[{path,observed:value,expected:'reviewed source encoding for this consumer',compare:()=>false,reason}];
  if(object(value))for(const [key,child] of Object.entries(value))checks.push(...rejectedEncoding(childPath(path,key,value),child,reason));
  return checks;
}
const normalizedPredicate=(value,key)=>typeof value==='string'&&!['unit','currency','basis'].includes(key)?normWhole(value):
  array(value)?value.map(v=>normalizedPredicate(v)).sort((a,b)=>String(canonical(a)).localeCompare(String(canonical(b)))):
  object(value)?Object.fromEntries(Object.keys(value).sort().map(k=>[k,normalizedPredicate(value[k],k)])):value;
const predicateOperandEqual=(a,b,key)=>canonical(normalizedPredicate(a,key))===canonical(normalizedPredicate(b,key));
function predicateMismatches(path,actual,expected,key){
  if(predicateOperandEqual(actual,expected,key))return [];
  const reason='supplied closure-source predicate operand must equal the independently requested full predicate';
  if(object(actual)&&object(expected)&&array(actual)===array(expected)){
    const keys=[...new Set([...Object.keys(actual),...Object.keys(expected)])];
    const checks=keys.flatMap(k=>predicateMismatches(childPath(path,k,actual),actual[k],expected[k],k));
    return checks.length?checks:[{path,observed:actual,expected,compare:()=>false,reason}];
  }
  if(object(actual)&&!object(expected))return rejectedEncoding(path,actual,reason);
  return [{path,observed:actual,expected,compare:()=>false,reason}];
}
function sourceAliasChecks(source,path,{required=false,idFallback=false}={}){
  const checks=[],hasId=own(source,'id'),hasNode=own(source,'nodeId');
  if(idFallback&&!hasNode&&hasId)return [{path:`${path}.id`,observed:source.id,expected:'nonempty source identity',compare:nonempty,reason:'the reviewed id-only server echo must retain an independent source identity'}];
  if(idFallback&&required&&!hasNode&&!hasId)checks.push({path:`${path}.id`,observed:undefined,expected:'nonempty source id or nodeId',compare:()=>false,reason:'neither reviewed server echo identity alternative is present'});
  if(required||hasNode||hasId)checks.push({path:`${path}.nodeId`,observed:source?.nodeId,expected:'nonempty source node identity',compare:nonempty,reason:'supplied source node identity must be usable'});
  if(hasId){
    const agrees=nonempty(source.id)&&nonempty(source.nodeId)&&source.id===source.nodeId;
    for(const [key,other] of [['id','nodeId'],['nodeId','id']])checks.push({path:`${path}.${key}`,observed:source[key],expected:source[other],compare:()=>agrees,reason:'supplied source id and nodeId must identify the same observed source'});
  }
  return checks;
}
// CERT8 (DR-139): whether a current-navigation source is the selected link of a `links`/`endpoint` type choice: it
// stands inside the choice's group and its text is the choice's one selected text. Facts only.
function endpointChoiceLink(P,source){
  if(!object(source)||array(source)||typeof source.nodeId!=='string')return false;
  // The chooser holding the link is found first; the link's own text channels are read only where one holds it (a
  // page without an endpoint chooser leaves them inert, as before).
  const choosers=entries(P?.typeChoices).filter(c=>object(c)&&!array(c)&&c.kind==='links'&&c.scope==='endpoint'&&typeof c.nodeId==='string'&&c.nodeId.length>0
    &&source.nodeId.startsWith(`${c.nodeId}/`)&&Array.isArray(c.selected)&&c.selected.length===1&&typeof c.selected[0]==='string');
  if(!choosers.length||source.complete!==true)return false;
  const label=source.rawText??source.label??source.text;
  if(typeof label!=='string'||normWhole(label)==='')return false;
  const held=choosers.some(c=>normWhole(c.selected[0])===normWhole(label));
  // The accounted link is the guard's inventory: every fact it states is read here (as a neutral control's are).
  if(held){const touch=value=>{if(object(value))for(const key of Object.keys(value))touch(value[key]);};touch(source);}
  return held;
}
function independentPopulation(P,contract){
  if(contract?.selection?.kind==='ENTITY')return {entity:P.entity,list:null};
  // CORE-4: where the lists state rule R's facts, the independently selected population is the list R selects.
  const witness=populationWitness(P);
  if(witness.stated)return {list:witness.list,entity:null};
  const lists=entries(P.lists).filter(list=>array(list?.members)&&list.members.length>0);
  return {list:lists.length===1?lists[0]:null,entity:lists.length?null:P.entity};
}
function populationChecks(source,path,P,contract,{required=false}={}){
  const {list,entity}=independentPopulation(P,contract),checks=[];
  const listId=list?.id,section=list?.sectionId??entity?.sectionId,owner=list?.ownerId??entity?.sectionId;
  const hasList=own(source,'listId'),hasSection=own(source,'entitySectionId');
  const validScope=hasList&&nonempty(listId)&&source.listId===listId||hasSection&&nonempty(section)&&source.entitySectionId===section;
  for(const [key,expected] of [['listId',listId],['entitySectionId',section]])if(own(source,key)){
    checks.push({path:`${path}.${key}`,observed:source[key],expected:expected??'independently selected population',compare:(actual,want)=>nonempty(expected)&&nonempty(actual)&&actual===want,reason:'supplied semantic scope must match the independently selected population, not a repeated presentation claim'});
    if(!nonempty(expected))checks.push({path:key==='listId'?'P.lists':list?`${factPath(list)}.sectionId`:'P.entity.sectionId',observed:key==='listId'?P.lists:list?.sectionId??entity?.sectionId,expected:'independent nonempty population identity',compare:()=>false,reason:'the supplied semantic scope has no independent canonical population witness'});
  }
  if(required||own(source,'ownerId')){
    const agrees=nonempty(source?.ownerId)&&(validScope||nonempty(owner)&&source.ownerId===owner);
    checks.push({path:`${path}.ownerId`,observed:source?.ownerId,expected:validScope?'nonempty independently scoped source owner':owner??'canonical population owner',compare:()=>agrees,reason:'a form or panel owner is permitted only with independent semantic scope; otherwise ownership must bind the selected population'});
    if(!agrees&&!hasList&&!hasSection)for(const [key,expected] of [['listId',listId],['entitySectionId',section]])if(nonempty(expected))checks.push({path:`${path}.${key}`,observed:undefined,expected,compare:()=>false,reason:'a noncanonical owner needs a separately observed semantic population binding'});
  }
  return checks;
}
function requestedSourcePredicate(o){
  if(o.predicate)return o.predicate;
  if(array(o.want))return {kind:'set',operator:'in',values:o.want};
  if(object(o.want))return kind(o)==='RANGE'?{kind:'range',operator:'between',...o.want}:o.want;
  if(typeof o.want==='boolean')return {kind:'boolean',operator:'equals',value:o.want};
  return {kind:'scalar',operator:'equals',value:o.want};
}
function closureRecordFacts(P,contract,source,path,requirements=[]){
  const obligations=contract?.obligations??[],matches=obligations.filter(o=>['FILTER','RANGE'].includes(kind(o))&&(
    ['label','groupLabel','role'].some(key=>facetLabelEqual(source?.[key],o.name))||exactPredicate(requestedSourcePredicate(o),source?.predicate)));
  const owners=[...requirements,...matches.map(o=>o.id??`${kind(o)}:${obligations.indexOf(o)}`)];
  const checks=[...sourceAliasChecks(source,path,{required:true}),...populationChecks(source,path,P,contract,{required:true})];
  for(const o of matches){
    const want=requestedSourcePredicate(o);
    for(const key of ['label','groupLabel','role'])if(own(source,key))checks.push({path:`${path}.${key}`,observed:source[key],expected:o.name,compare:facetLabelEqual,reason:'every supplied closure-source facet alias must identify the requested whole facet'});
    if(!exactPredicate(want,source.predicate))checks.push(...predicateMismatches(`${path}.predicate`,source.predicate,want));
    const value=source.value;
    const actual=['range','date_range'].includes(want?.kind)?value:want?.kind==='set'&&array(value)?{kind:'set',operator:want.operator,values:value}:
      ['boolean','scalar'].includes(want?.kind)?{kind:want.kind,operator:want.operator,value}:null;
    if(own(source,'value')&&!exactPredicate(want,actual)){
      const expected=['range','date_range'].includes(want?.kind)?want:want?.kind==='set'?want.values:want?.value;
      checks.push(...predicateMismatches(`${path}.value`,value,expected));
    }
    const peers=[...entries(P.controls),...entries(P.records)].filter(peer=>peer!==source&&peer.complete===true&&
      ['label','groupLabel','role'].some(key=>facetLabelEqual(peer[key],o.name))&&exactPredicate(want,peer.predicate));
    const texts=peers.map(peer=>peer.rawText??peer.text).filter(value=>typeof value==='string');
    for(const key of ['rawText','text'])if(own(source,key))checks.push({path:`${path}.${key}`,observed:source[key],expected:texts,
      compare:value=>typeof value==='string'&&texts.length>0&&texts.every(expected=>normWhole(value)===normWhole(expected)),reason:'a closure-source display value must corroborate the independently requested matching source text'});
  }
  return factScope(P,owners,()=>corroborateProjection(P,[],checks));
}
function neutralClosureFacts(P,source,path,peerSources,requirements){
  const checks=[],label=source.label??source.groupLabel??source.role;
  for(const key of ['label','groupLabel','role'])if(own(source,key))checks.push({path:`${path}.${key}`,observed:source[key],expected:label,
    compare:(actual,want)=>nonempty(actual)&&nonempty(want)&&facetLabelEqual(actual,want),reason:'neutral source facet aliases must identify one nonempty duplicate group'});
  const peers=peerSources.filter(peer=>facetLabelEqual(peer.label??peer.groupLabel??peer.role,label));
  let agreement=peers.length>0;
  for(const peer of peers){
    const state=corroborateControlState(peer,{normalize:normWhole});
    if(!state.proven){agreement=false;checks.push(...state.failures.map(f=>({path:f.path,observed:f.absent?undefined:f.observed,expected:f.expected,compare:()=>false,reason:f.reason})));}
    if(peer===source)continue;
    for(const key of ['polarity','checked','selected','selectedOptions','optionUniverse','optionUniverseComplete'])if(own(source,key)||own(peer,key)){
      if(!predicateOperandEqual(source[key],peer[key],key)){
        agreement=false;
        checks.push(...predicateMismatches(`${path}.${key}`,source[key],peer[key],key),
          ...predicateMismatches(`${factPath(peer)}.${key}`,peer[key],source[key],key));
      }
    }
  }
  checks.push({path:`${path}.duplicatesAgree`,observed:source.duplicatesAgree,expected:{claim:true,computedAgreement:agreement},
    compare:actual=>actual===true&&agreement,reason:'neutrality requires observed duplicate state and option agreement, not a projected agreement flag'});
  const selected=source.selectedOptions,scalar=array(selected)&&selected.length===1&&
    ['string','number','boolean'].includes(typeof selected[0])?selected[0]:undefined;
  const nativeValues=[source.native?.value,source.aria?.value].filter(value=>value!==undefined);
  const scalarEqual=(actual,expected)=>typeof expected==='number'?numericValueEqual(actual,expected):
    typeof expected==='boolean'?actual===expected:typeof actual==='string'&&typeof expected==='string'&&normWhole(actual)===normWhole(expected);
  const singleton=scalar!==undefined&&nativeValues.length>0&&nativeValues.every(value=>scalarEqual(value,scalar));
  for(const key of ['rawText','text'])if(own(source,key)){
    if(!singleton)checks.push(...rejectedEncoding(`${path}.${key}`,source[key],'neutral display text has a reviewed comparator only for one scalar selection corroborated by native or ARIA value'));
    else checks.push({path:`${path}.${key}`,observed:source[key],expected:scalar,
      compare:value=>typeof value==='string'&&(typeof scalar==='number'?numericValueEqual(value,scalar):normWhole(value)===normWhole(String(scalar))),
      reason:'neutral singleton display text must whole-equal its independently observed scalar selection'});
  }
  return factScope(P,requirements,()=>corroborateProjection(P,[],checks));
}

export function strictRevision(a,b) {
  return !!a&&!!b&&typeof a.url==='string'&&a.url.length>0
    &&Number.isInteger(a.documentGeneration)&&Number.isInteger(a.navigationEpoch)
    &&eq(a,b);
}

function multiset(leaves) {
  if(!array(leaves)||leaves.length>1000)return null;
  const counts=new Map();
  for(const l of leaves){
    if(!array(l?.path)||!l.path.length||l.path.some(x=>typeof x!=='string')||l.value===undefined
      ||!['string','number','boolean'].includes(l.type)||typeof l.value!==l.type
      ||(l.type==='number'&&!Number.isFinite(l.value))||!Number.isInteger(l.occurrence)||!Number.isInteger(l.multiplicity)||l.multiplicity<1)return null;
    const key=canonical({path:l.path,type:l.type,value:l.value});counts.set(key,(counts.get(key)??0)+1);
  }
  for(const l of leaves)if(counts.get(canonical({path:l.path,type:l.type,value:l.value}))!==l.multiplicity)return null;
  // Occurrences preserve repeated values; duplicate occurrence IDs are parse loss.
  if(new Set(leaves.map(l=>canonical([l.path,l.occurrence]))).size!==leaves.length)return null;
  return [...counts].sort(([a],[b])=>a.localeCompare(b));
}

export function submissionMatch(dispatch,candidates) {
  const fields=['documentId','frameId','formId','action','method','submitterId','inputGeneration'];
  if(dispatch?.complete!==true||!array(candidates)||!multiset(dispatch.successfulControls)
    ||fields.some(k=>dispatch[k]===undefined||dispatch[k]===null||dispatch[k]===''))return null;
  const matches=candidates.filter(r=>r?.available===true&&r.complete===true&&r.truncated===false&&r.parseLoss===false
    &&r.unsupportedEncoding===false&&r.finiteCompleted===true&&r.redirectChainComplete===true
    &&typeof r.requestId==='string'&&fields.every(k=>eq(r[k],dispatch[k]))
    &&multiset(r.transmissionMultiset)&&eq(multiset(r.transmissionMultiset),multiset(dispatch.successfulControls)));
  return matches.length===1?matches[0]:null;
}

function sourceRequested(source,obligations) {
  if(source.complete!==true||!source.predicate)return false;
  return obligations.some(o=>{
    if(kind(o)==='WINDOW'&&o.requiresFilterRoute===true&&source.role===(o.role??o.dateRole)&&source.predicate.kind==='date_range')return true;
    if(['FILTER','RANGE'].includes(kind(o)))return facetLabelEqual(source.label??source.groupLabel??source.role,o.name)&&exactPredicate(requestedSourcePredicate(o),source.predicate);
    if(['DATEFIELD','COUNTFIELD','LOCATION'].includes(kind(o))&&source.role!==o.role)return false;
    return eq(source.predicate,o.predicate??Object.fromEntries(Object.entries(o).filter(([k])=>!['id','source','sourceSpan','addressLeaves'].includes(k))));
  });
}
function neutralControl(c,contract) {
  if(!corroborateControlState(c,{normalize:normWhole}).proven)return false;
  if(c.complete!==true||c.duplicatesAgree!==true||c.indeterminate!==false||c.staged!==false||c.awaitingGo!==false)return false;
  const universe=c.optionUniverse,selected=c.selectedOptions;
  if(c.polarity==='include'&&c.checked===true)return true;
  if(c.polarity==='exclude'&&c.checked===false)return true;
  if(c.polarity==='only'&&c.checked===false)return true;
  if(c.polarity==='include-group'&&c.optionUniverseComplete===true&&array(universe)&&universe.length&&array(selected)
    &&eq([...universe].sort(),[...selected].sort()))return true;
  if(c.role==='sort'&&contract.method==='site-search'&&!contract.obligations.some(o=>kind(o)==='SORT')
    &&['relevance','best match','most relevant'].includes(normWhole(c.value)))return true;
  // Names alone never establish presentation/unrestricted semantics.
  return false;
}
function neutralLeaf(leaf,P,contract) {
  const name=leaf.path?.length===1?leaf.path[0]:null;
  if(name&&(/^(?:utm_)/u.test(name)||['gclid','fbclid','msclkid'].includes(name)))return true;
  if(['page','offset','cursor'].includes(name)){
    const slices=[...entries(P.address.sliceFacts),...entries(P.lists).flatMap(l=>entries(l?.addressSlice))].filter(s=>s?.role===name&&eq(s.path,leaf.path));
    if(slices.length&&slices.every((s,i)=>corroboratePagingWitness(P,s,`P.address.pagingSources[${i}]`,exactTypedAddress,addressLeaves).proven))return true;
  }
  if(name==='sort'&&contract.method==='site-search'&&!contract.obligations.some(o=>kind(o)==='SORT')
    &&['relevance','best match','most relevant'].includes(normWhole(leaf.value)))return true;
  return false;
}

// Supplied supplemental channels remain evidence even outside the answer prefix.
// Compare them to the independently selected owner/classification; reading a
// decorative alias without checking it would merely hide an unconsumed channel.
function supplementalProjectionFacts(contract,P) {
  const failures=[],obligations=contract?.obligations??[];
  const entries=value=>array(value)?value:[];
  const requirementIds=predicate=>obligations.flatMap((o,i)=>predicate(o)?[o.id??`${kind(o)}:${i}`]:[]);
  const ids=kinds=>requirementIds(o=>kinds.includes(kind(o)));
  const own=(source,key)=>source&&typeof source==='object'&&Object.hasOwn(source,key);
  const nonempty=value=>typeof value==='string'&&value.length>0;
  const check=(requirements,channels)=>{
    if(!channels.length)return;
    const result=factScope(P,requirements,()=>corroborateProjection(P,[],channels));
    failures.push(...result.failures);
  };
  // A wholly unsupported encoding has no reviewed operands: every supplied
  // descendant is itself rejected. This is deliberately limited to grammar
  // refusals, not a blanket expansion of arbitrary failed comparisons.
  const rejectEncoding=(channels,path,value,reason)=>{
    channels.push({path,observed:value,expected:'reviewed source encoding for this consumer',compare:()=>false,reason});
    if(value&&typeof value==='object')for(const [key,child] of Object.entries(value)){
      const suffix=array(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
      rejectEncoding(channels,`${path}${suffix}`,child,reason);
    }
  };
  const aliases=(source,path,requirements)=>{
    check(requirements,sourceAliasChecks(source,path));
  };
  if(own(P.current,'blocking'))check(['guard:CURRENT'],[{path:'P.current.blocking',observed:P.current.blocking,expected:false,
    compare:value=>typeof value==='boolean'&&value===false,
    reason:'the supplied blocking alias must independently confirm an unblocked current page; canonical blockingLayer and settled observations remain required'}]);
  // CORE-4: where the lists state rule R's facts, the cells read here are the population's and those of no list;
  // a cell of another list is that list's inventory (the unrelated-list rule decides it at the seal).
  const witness=populationWitness(P);
  const members=[...(witness.stated?entries(witness.list?.members):entries(P.lists).flatMap(list=>entries(list?.members))),...(P.entity?[P.entity]:[])].filter(member=>object(member)&&!array(member));
  const cells=[...entries(P.cells).map((cell,index)=>({cell,path:`P.cells[${index}]`})).filter(({cell})=>!witness.stated||populationOtherListOf(P,witness,cell)<0),
    ...members.flatMap(member=>entries(member?.cells).map((cell,index)=>({cell,path:`${factPath(member)}.cells[${index}]`})))];
  const seenPaths=new Set(),linkTexts=factStatesKey(P,'cells','linkText');
  for(const {cell,path} of cells){
    if(seenPaths.has(path))continue;seenPaths.add(path);
    // CORE-4 (title-value ruling): a stated link text is a title cell's second candidate value; it must be a nonempty
    // part of the cell's own whole text (the link stands inside the title node).
    if(linkTexts&&object(cell)&&!array(cell)&&own(cell,'linkText'))check(ids(['ATTR']),[{path:`${path}.linkText`,observed:cell.linkText,expected:{partOf:cell.rawText,role:'title'},
      compare:value=>cell.role==='title'&&typeof value==='string'&&!!normWhole(value)&&typeof cell.rawText==='string'&&normWhole(cell.rawText).includes(normWhole(value)),
      reason:'a title cell\'s link text is the whole text of the one link inside its title node'}]);
    if(!object(cell)||array(cell)){
      check(ids(['ATTR','WINDOW','PHONE','SORT','PICK',...(P.entity?['ENTITY']:[])]),[
        {path,observed:cell,expected:'cell source object',compare:()=>false,reason:'every supplied cell inventory element must be an observed source object'},
      ]);
      continue;
    }
    const hasTuple=own(cell,'memberIdentityTuple');
    // O-PHONE permits an owned entity contact with no result-member tuple.
    // A supplied tuple remains mandatory corroboration; memberKey below still
    // requires both channels rather than using contact ownership as a shortcut.
    const owners=members.filter(member=>(!hasTuple||sameCellMember(cell,member))
      &&[member.rootNodeId,member.id,member.key,member.sectionId].filter(Boolean).includes(cell.ownerId??cell.entitySectionId));
    const member=owners.length===1?owners[0]:null;
    // A failed tuple/owner comparison must retain its actual member operand.
    // An independently retained nested node identifies a diagnostic peer only;
    // it never replaces the strict tuple-and-owner admission above.
    const diagnosticMembers=member?[]:members.filter(candidate=>nonempty(cell.nodeId)&&entries(candidate.cells).some(source=>source?.nodeId===cell.nodeId&&source?.role===cell.role));
    const ownerPeers=member?[]:members.filter(candidate=>[candidate.rootNodeId,candidate.id,candidate.key,candidate.sectionId].filter(Boolean).includes(cell.ownerId??cell.entitySectionId));
    const tuplePeers=member||!hasTuple?[]:members.filter(candidate=>sameCellMember(cell,candidate));
    const retainedPeers=[...new Set([...(ownerPeers.length===1?ownerPeers:[]),...(tuplePeers.length===1?tuplePeers:[])])];
    const diagnosticMember=member??(diagnosticMembers.length===1?diagnosticMembers[0]:retainedPeers.length===1?retainedPeers[0]:null);
    const structuralOperands=structuralCellFailures(cell,diagnosticMember,{path,compareMember:!!diagnosticMember});
    const requirements=requirementIds(o=>['ATTR','WINDOW','PHONE','SORT','PICK'].includes(kind(o))
      &&(o.role===undefined||o.role===cell.role));
    const channels=[];
    if(!member&&!diagnosticMember){
      // Failed joint admission is itself a failed comparison. Do not silently
      // drop supplied custody claims because no trustworthy diagnostic peer
      // survived, and do not invent a member counterpart or former origin.
      const expected={uniqueTupleAndOwnerBoundMember:true,matchingMembers:owners.length};
      for(const key of ['ownerId','entitySectionId'])if(own(cell,key))channels.push({path:`${path}.${key}`,observed:cell[key],expected,compare:()=>false,
        reason:'the supplied owner and identity tuple do not jointly identify one independently observed member; no diagnostic member counterpart is inferred'});
      if(hasTuple)channels.push({path:`${path}.memberIdentityTuple`,observed:cell.memberIdentityTuple,expected,compare:()=>false,
        reason:'the supplied whole identity tuple has no unique joint member binding with its owner; no diagnostic member counterpart is inferred'});
    }
    if(member&&member===P.entity&&own(cell,'entitySectionId'))check([...requirements,...ids(['ENTITY'])],[{
      path:`${path}.entitySectionId`,observed:cell.entitySectionId,expected:member.sectionId,
      reason:'every supplied entity-cell section alias, including supplemental cells, must corroborate the independently identified owner section',
    }]);
    if(own(cell,'memberKey'))channels.push({path:`${path}.memberKey`,observed:cell.memberKey,expected:diagnosticMember?.key??'one tuple-and-owner-bound member key',compare:(actual)=>hasTuple&&!!diagnosticMember&&(!!member||structuralOperands.length>0)&&nonempty(actual)&&actual===diagnosticMember.key,reason:'cell memberKey must agree with its independently identified member; a diagnostic peer cannot discharge a failed custody or identity operand'});
    // Tuple/owner admission cannot discharge another failed source conjunct.
    // Emit each actual structural failure once, independent of admission and
    // optional memberKey/structuralSource aliases.
    if(!own(cell,'structuralSource'))channels.push(...structuralOperands.map(f=>({path:f.path,observed:f.absent?undefined:f.observed,expected:f.expected,compare:()=>false,reason:f.reason})));
    if(own(cell,'roleEvidence')&&(!cell.roleEvidence||typeof cell.roleEvidence!=='object'||array(cell.roleEvidence)))channels.push({path:`${path}.roleEvidence`,observed:cell.roleEvidence,expected:'reviewed structural role evidence object',compare:()=>false,reason:'supplied role evidence must have the reviewed object encoding'});
    if(own(cell,'structuralSource')){
      const structural=!!member&&(cell.role==='phone'?phoneStructuralRole(cell):structuralRole(cell,cell.role,member,P));
      if(!structural&&phoneStructuralRole(cell))channels.push({path:`${path}.role`,observed:cell.role,expected:'phone',compare:()=>false,reason:'the observed telephone structure must agree with its independently supplied role'});
      const operands=structuralOperands;
      if(operands.length)channels.push(...operands.map(f=>({path:f.path,observed:f.absent?undefined:f.observed,expected:f.expected,compare:()=>false,reason:f.reason})));
      else channels.push({path:`${path}.structuralSource`,observed:cell.structuralSource,expected:'reviewed structural source for the observed owned cell role',compare:()=>structural,reason:'every supplied cell classification must establish its observed role, including cells outside the answer prefix'});
      const source=typeof cell.structuralSource==='object'?cell.structuralSource?.kind:cell.structuralSource;
      if(source==='literal_displayed'&&own(cell.roleEvidence,'kind'))channels.push({path:`${path}.roleEvidence.kind`,observed:cell.roleEvidence.kind,expected:'title_field',compare:value=>cell.role==='title'&&value==='title_field',reason:'the reviewed literal title-field alias must agree with its title cell; other encodings need a reviewed comparator'});
    }
    check(requirements,channels);
  }
  if(P.search){
    const requirements=ids(['QUERY']);aliases(P.search,'P.search',requirements);
    check(requirements,populationChecks(P.search,'P.search',P,contract,{required:true}));
    if(own(P.search,'prescribed')){
      const method=contract.method;
      const prescribed=['search','prescribed_search','prescribed_search_filters'].includes(method)||method?.kind==='search'||method?.prescribed===true
        ||obligations.some(o=>kind(o)==='QUERY'&&o.prescribed===true);
      check(requirements,[{path:'P.search.prescribed',observed:P.search.prescribed,expected:prescribed,reason:'supplied search prescription must corroborate the bound task method'}]);
    }
  }
  if(P.sort){
    const requirements=ids(['SORT','PICK']);aliases(P.sort,'P.sort',requirements);
    check(requirements,populationChecks(P.sort,'P.sort',P,contract,{required:true}));
  }
  for(const [i,segment] of entries(P.title?.segments).entries()){
    const path=`P.title.segments[${i}]`,requirements=ids(['SECTION','TYPE']);
    check(requirements,[...sourceAliasChecks(segment,path,{required:true}),...populationChecks(segment,path,P,contract,{required:true})]);
  }
  for(const group of ['chips','scopes'])for(const [i,source] of entries(P[group]).entries())if(object(source)&&!array(source))
    failures.push(...closureRecordFacts(P,contract,source,`P.${group}[${i}]`).failures);
  // A repeated display receipt cannot establish the independent population
  // addressed by a heading or selected navigation source.
  for(const [group,sources] of [['P.heading.h1',P.heading?.h1],['P.currentNav',P.currentNav]])
    for(const [i,source] of entries(sources).entries()){
      const path=`${group}[${i}]`,requirements=ids(['SECTION','TYPE']);
      // CERT8 (the director's ruling DR-139): the current link of the endpoint chooser (a `links`/`endpoint` type
      // choice holding it, its text the choice's one selected text) is TYPE's business (CORE-4 ruling B: the page's
      // alternatives to the address's endpoint), no population restriction: its owner is read, not bound.
      const endpoint=group==='P.currentNav'&&endpointChoiceLink(P,source);
      check(requirements,[...sourceAliasChecks(source,path,{required:true}),...(endpoint
        ?[{path:`${path}.ownerId`,observed:source.ownerId,expected:'nonempty owner of the endpoint chooser\'s current link',compare:nonempty,reason:'the current link of the endpoint chooser is accounted for by TYPE\'s distinction route'}]
        :populationChecks(source,path,P,contract,{required:true}))]);
    }
  // DR-164: whether any summary states a range start, asked without reading a fact (a projection stating none is read
  // exactly as before).
  const rangeStated=factStatesKey(P,'summary','rangeStart');
  // DR-166 (item small 2): the same for a stated shown count.
  const shownStated=factStatesKey(P,'summary','shownCount');
  for(const [i,summary] of entries(P.summary).entries()){
    const requirements=ids(['QUERY','TYPE','FIRST','ATLEAST','ANY','ALL','DATEFIELD','COUNTFIELD','LOCATION']);
    aliases(summary,`P.summary[${i}]`,requirements);
    // DR-164 (CERT9 final review): the start of a range of positions a summary states is a whole number, whichever list
    // it is bound to (L2 and FIRST compare the bound summary's start with the first position).
    if(rangeStated&&own(summary,'rangeStart'))check(requirements,[{path:`P.summary[${i}].rangeStart`,observed:summary.rangeStart,expected:'a whole number: the first position of a range the summary states',
      compare:value=>Number.isSafeInteger(value)&&value>=0,reason:'a stated range start is a whole number'}]);
    // DR-166 (item small 2): the number of results a single "Showing N of M" says the page shows is a whole number,
    // whichever list the summary is bound to (L5 compares the bound summary's, on screen, with the answers given).
    if(shownStated&&own(summary,'shownCount'))check(requirements,[{path:`P.summary[${i}].shownCount`,observed:summary.shownCount,expected:'a whole number: the results a "Showing N of M" summary says the page shows',
      compare:value=>Number.isSafeInteger(value)&&value>=0,reason:'a stated shown count is a whole number'}]);
    // Receipt custody corroborates this observed summary; it cannot supply the
    // independent population to which a claimed list or section must belong.
    if(own(summary,'listId')||own(summary,'entitySectionId'))
      check(requirements,populationChecks(summary,`P.summary[${i}]`,P,contract));
    // CERT9 lane a (DR-146 read 2): a summary bound to the selected list is also corroborated against the list's own
    // claim: where the list states the summary it claims, that is this summary.
    if(own(summary,'listId')){
      const {list}=independentPopulation(P,contract);
      if(object(list)&&own(list,'summaryId'))check(requirements,[{path:`${factPath(list)??'P.lists'}.summaryId`,observed:list.summaryId,expected:summary.id,
        compare:(actual,want)=>nonempty(actual)&&nonempty(want)&&actual===want,reason:'the list\'s own summary claim must name the summary bound to it'}]);
    }
    for(const [j,echo] of entries(summary?.values).entries()){
      const path=`P.summary[${i}].values[${j}]`;
      if(!object(echo)||array(echo))check(requirements,[{
        path,observed:echo,expected:'independent server echo source object',compare:()=>false,
        reason:'every supplied summary echo inventory element must be an observed source object',
      }]);
      else {
        const echoRequirements=requirementIds(o=>['DATEFIELD','COUNTFIELD','LOCATION'].includes(kind(o))&&o.role===echo.role);
        const channels=[...sourceAliasChecks(echo,path,{required:true,idFallback:true}),
          ...(own(echo,'listId')||own(echo,'entitySectionId')?populationChecks(echo,path,P,contract):[])];
        for(const key of ['predicate','roleEvidence','groupLabel','combobox'])if(own(echo,key))channels.push(...rejectedEncoding(`${path}.${key}`,echo[key],'this supplied server echo alias has no reviewed comparator in the role-bound scalar echo grammar'));
        if(object(echo.value))channels.push(...rejectedEncoding(`${path}.value`,echo.value,'server echo values use the reviewed scalar count, date, or location grammar'));
        check(echoRequirements,channels);
      }
    }
  }
  for(const [i,offer] of entries(P.offers).entries())for(const [j,source] of entries(offer?.typeSources).entries())
    if(!object(source)||array(source))check(ids(['TYPE','ANY','ALL','ATLEAST','PICK']),[{
      path:`P.offers[${i}].typeSources[${j}]`,observed:source,expected:'owned offer type source object',compare:()=>false,
      reason:'every supplied offer type-source inventory element must be an observed source object',
    }]);
  for(const [i,field] of entries(P.fields).entries())if(own(field,'combobox')){
    const requirements=requirementIds(o=>['DATEFIELD','COUNTFIELD','LOCATION'].includes(kind(o))&&o.role===field.role);
    check(requirements,[{path:`P.fields[${i}].combobox`,observed:field.combobox,expected:false,reason:'the reviewed direct field encoding has no unresolved combobox selection; supplied true or unknown encoding requires a committed-selection comparator'}]);
  }
  const controls=entries(P.controls);
  for(const [i,control] of controls.entries()){
    // TYPE's tab/option variants have their own semantic consumers. Here role
    // is the independently supplied facet-name alias in FILTER/RANGE sources.
    const matching=obligations.filter(o=>['FILTER','RANGE'].includes(kind(o))
      &&(facetLabelEqual(control.label,o.name)||facetLabelEqual(control.groupLabel,o.name)));
    const requirements=requirementIds(o=>matching.includes(o)),path=`P.controls[${i}]`,channels=[];
    if(matching.length){
      for(const key of ['label','groupLabel','role'])if(own(control,key))channels.push({
        path:`${path}.${key}`,observed:control[key],expected:matching.map(o=>o.name),
        compare:(actual,wants)=>wants.every(want=>facetLabelEqual(actual,want)),
        reason:'every supplied facet-name alias must corroborate the independently requested whole facet name',
      });
      // A presentation receipt repeats source identity; it cannot establish
      // the independent population to which a control's scope alias refers.
      if(own(control,'listId')||own(control,'entitySectionId')){
        const lists=entries(P.lists).filter(list=>nonempty(control.populationScope)&&list?.id===control.populationScope);
        const list=lists.length===1?lists[0]:null;
        if(own(control,'listId'))channels.push({path:`${path}.listId`,observed:control.listId,expected:list?.id,compare:(actual,expected)=>nonempty(actual)&&nonempty(expected)&&actual===expected,reason:'supplied list scope must corroborate the independently resolved control population'});
        if(own(control,'entitySectionId')){
          const entity=!list&&P.entity?.sectionId===control.populationScope?P.entity:null;
          const section=list?.sectionId??entity?.sectionId;
          channels.push({path:`${path}.entitySectionId`,observed:control.entitySectionId,expected:section,compare:(actual,expected)=>nonempty(actual)&&nonempty(expected)&&actual===expected,reason:'supplied entity section must corroborate an independent population section, not the filter panel DOM owner'});
          if(!nonempty(section))channels.push({path:list?`${factPath(list)}.sectionId`:'P.entity.sectionId',observed:section,expected:'independently observed population section identity',compare:nonempty,reason:'a supplied control entity section requires an independent canonical section witness'});
        }
      }
      // This consumer proves typed address leaves plus a full predicate. The
      // single-leaf and sort-label dialects require their own lossless rule.
      for(const key of ['text','rawText','value','path','type','multiplicity','occurrence','field','direction','label'])if(own(control.addressBinding,key))rejectEncoding(
        channels,`${path}.addressBinding.${key}`,control.addressBinding[key],
        'supplied control address alias has no reviewed comparator in the typed-leaves binding dialect');
    }
    if(own(control,'records'))rejectEncoding(channels,`${path}.records`,control.records,
      'nested control records have no reviewed semantic consumer; the independent flat record route does not consume this supplied encoding');
    if(own(control,'duplicatesAgree')){
      const peers=controls.filter(peer=>facetLabelEqual(peer.label??peer.groupLabel,control.label??control.groupLabel));
      const stateAgrees=peers.length>0&&peers.every(peer=>{
        if(!corroborateControlState(peer,{normalize:normWhole}).proven)return false;
        if(peer===control)return true;
        // Multiple predicate-free controls need a separately reviewed state
        // comparator. A singleton can establish its own native/ARIA agreement.
        if(!control.predicate||!peer.predicate)return false;
        const typed=['boolean','scalar','set','range','date_range'].includes(control.predicate.kind);
        if(!(typed?exactPredicate(control.predicate,peer.predicate):eq(control.predicate,peer.predicate)))return false;
        if(control.populationScope!==peer.populationScope)return false;
        // Boolean checked state is already interpreted through each control's
        // polarity. Opposite raw checked flags can encode the same predicate.
        for(const key of control.predicate.kind==='boolean'?['selected']:['checked','selected']){
          const states=source=>[source[key],source.native?.[key],source.aria?.[key]].filter(value=>value!==undefined&&value!==null);
          const left=states(control),right=states(peer);
          if(left.length&&right.length&&left.some(value=>right.some(other=>value!==other)))return false;
        }
        return true;
      });
      channels.push({path:`${path}.duplicatesAgree`,observed:control.duplicatesAgree,expected:{claim:true,computedAgreement:stateAgrees},
        compare:(actual,expected)=>actual===true&&expected.computedAgreement===true,reason:'supplied duplicate agreement must be true and corroborate every full predicate and observed native/ARIA state in its facet group'});
    }
    check(requirements,channels);
  }
  return failures;
}

// TDW2 r2 (lane C, director ruling; owner: structural facts only). A proof depends only on the regions
// and documents its obligations read. The producer may state each frame element as a frame fact:
// {nodeId, rendered, notRendered?, within}: whether the element is rendered and, when it is not, the
// reason "no-box" (no layout box) or "hidden" (computed visibility hidden or collapse); within lists
// the ids of the projection entities that contain the element. No size or position is stated or read.
// The producer still states every frame element as an opaque region (kind "frame", or
// "frame-not-rendered" with the same reason) and still computes relevantFramesRead as true only for a
// document without frame elements. Relevance is derived here, never taken from the producer: a frame is
// unrelated when it is not rendered, or when no obligation of this contract read an entity that contains
// it and no obligation quantifies over the whole document. Every other frame is related and must be read
// and complete. The opaque region of an unrelated frame no longer blocks; every other opaque region does.
// An entry that states none of these facts is of the earlier dialect and is judged exactly as before:
// excluded only by its own stated relevance "unrelated", under the stated flag, with no opaque region.
// Proof-local accounts are keyed by the core's immutable fact view. Neither
// producer JSON nor a serialized relevance flag can populate this account.
const frameRequestAccounts=new WeakMap();
export function unrelatedFrameRequest(P,entry,scope={}){
  P=factView(P);
  const rows=frameRequestAccounts.get(P);
  if(!rows||entry?.initiatorKind!=='document'||entry.mainFrame===true
    ||entry.frameId===scope.frameId)return false;
  const known=value=>typeof value==='string'&&value.length>0&&value!=='unavailable';
  // The document session is also an embedding session. Its target alone can
  // never excuse an unbound request; a child needs its exact native frame id.
  if(!known(entry.frameId)&&entry.targetId===scope.targetId)return false;
  const matches=rows.filter(row=>(known(entry.frameId)&&row.frameId===entry.frameId)
    ||(known(entry.targetId)&&row.targetId===entry.targetId));
  if(matches.length!==1||!matches[0].unrelated)return false;
  const row=matches[0];
  // A target match cannot contradict a separately stated native frame id.
  return !known(entry.frameId)||!known(row.frameId)||entry.frameId===row.frameId;
}
const FRAME_FACT_KEYS=Object.freeze(['within','rendered','notRendered']);
const FRAME_NOT_RENDERED=Object.freeze(['no-box','hidden']);
const FRAME_OPAQUE_KINDS=Object.freeze(['frame','frame-not-rendered']);
const FRAME_UNREAD_REASON='no_same_measurement_frame_binding';
// ALL is the one obligation whose own rule requires complete population closure: a claim about every
// member, which unread content anywhere in the document can falsify.
const DOCUMENT_WIDE_OBLIGATIONS=Object.freeze(['ALL']);
const ENTITY_ID_KEYS=Object.freeze(['id','nodeId','rootNodeId','ownerId','regionId','listId','sectionId','entitySectionId','summaryId','populationScope']);
// Which entries state frame facts, read from the snapshot's shape alone: an entry of the earlier
// dialect gains no ledger entry and no consumer from this question.
function statedFrameFacts(P){
  const frames=P?.frames,stated=new Map();
  if(!array(frames))return stated;
  for(const path of factSourceMismatchPaths(frames,object(P.coverage)?P.coverage:P))if(path.length===2&&typeof path[0]==='number'&&FRAME_FACT_KEYS.includes(path[1])){
    if(!stated.has(path[0]))stated.set(path[0],new Set());
    stated.get(path[0]).add(path[1]);
  }
  return stated;
}
/** Derived frame relevance. Runs after every obligation and guard has read the page, because "an
 * entity an obligation read" is taken from the consumption ledger, not from a producer claim. What it
 * refuses is added to the closure account it is given. */
export function frameAccount(contract,P,closure=null){
  P=factView(P);
  const stated=statedFrameFacts(P),failures=[],unknown=[];
  if(!stated.size)return {proven:true,failures,unknown};
  const obligations=contract?.obligations??[];
  const obligationIds=new Set(obligations.flatMap((o,i)=>[o?.id??`${kind(o)}:${i}`,o?.id??`${o?.kind}:${i}`]));
  const documentWide=obligations.flatMap((o,i)=>DOCUMENT_WIDE_OBLIGATIONS.includes(kind(o))?[o.id??`${kind(o)}:${i}`]:[]);
  const check=checks=>failures.push(...corroborateProjection(P,[],checks).failures);
  // A producer can retain the native form identity after its control has been
  // adapted into another state source. This inventory states identity only;
  // it gives no obligation a population witness or a frame relevance claim.
  if(own(P,'formOwners')){
    const owners=P.formOwners,seen=new Set(),checks=[];
    if(!array(owners))checks.push(...rejectedEncoding('P.formOwners',owners,'form owners must be a structural identity inventory'));
    else for(const [index,owner] of owners.entries()){
      const path=`P.formOwners[${index}]`;
      if(!object(owner)||array(owner)){checks.push(...rejectedEncoding(path,owner,'a form owner states only its node identity'));continue;}
      for(const key of Object.keys(owner))if(key!=='nodeId')checks.push(...rejectedEncoding(childPath(path,key,owner),owner[key],'a form owner states only its node identity'));
      const nodeId=owner.nodeId;
      checks.push({path:`${path}.nodeId`,observed:nodeId,expected:'unique nonempty native form identity',compare:value=>nonempty(value)&&!seen.has(value),
        reason:'every retained form owner has one stated native node identity'});
      // Corroborate while the preceding identities alone are in seen.
      check(checks.splice(0));
      if(nonempty(nodeId))seen.add(nodeId);
    }
    if(checks.length)check(checks);
    if(failures.length)unknown.push('formOwners');
  }
  const ledger=factLedger(P),byPath=new Map(ledger.map(entry=>[JSON.stringify(entry.parts),entry]));
  const idAt=parts=>{const entry=byPath.get(JSON.stringify(parts)),value=entry?.usage==='value'?entry.channels?.[0]?.observed:undefined;return nonempty(value)?value:null;};
  // Every identity an entity of this projection is known by, and those of the entities an obligation
  // read: each identity field on the path from the root to any fact an obligation consumed.
  const known=new Set(),read=new Map();
  for(const entry of ledger){
    if(entry.parts[0]==='frames'||entry.parts[0]==='coverage'&&entry.parts[1]==='remainingOpaque')continue;
    if(ENTITY_ID_KEYS.includes(entry.parts.at(-1))){const value=idAt(entry.parts);if(value)known.add(value);}
    const reader=entry.consumers.find(id=>obligationIds.has(id));
    if(reader===undefined)continue;
    for(let n=1;n<=entry.parts.length;n++)for(const key of ENTITY_ID_KEYS){const value=idAt([...entry.parts.slice(0,n),key]);if(value&&!read.has(value))read.set(value,reader);}
  }
  const facts=new Map(),repeated=new Set();let index=-1,derivedComplete=true,hasRelated=false;
  for(const frame of P.frames){
    index++;
    if(!stated.has(index))continue;
    const path=`P.frames[${index}]`,keys=stated.get(index),checks=[];let valid=true;
    const refuse=(suffix,observed,expected,reason)=>{valid=false;checks.push({path:`${path}${suffix}`,observed,expected,compare:()=>false,reason});};
    const nodeId=frame.nodeId,isRendered=frame.rendered,within=frame.within;
    for(const key of ['frameId','targetId'])if(own(frame,key)&&(!nonempty(frame[key])||frame[key]==='unavailable'))
      refuse(`.${key}`,frame[key],'nonempty native protocol identity','a supplied native frame or target identity must be stated exactly');
    if(!nonempty(nodeId))refuse('.nodeId',nodeId,'nonempty frame element identity','a frame fact must identify its frame element');
    else if(facts.has(nodeId)){repeated.add(nodeId);refuse('.nodeId',nodeId,'one frame fact per frame element','two frame facts name the same frame element');}
    if(typeof isRendered!=='boolean')refuse('.rendered',isRendered,'boolean','a frame fact must state whether the frame element is rendered');
    if(!array(within)){valid=false;checks.push(...rejectedEncoding(`${path}.within`,within,'a frame fact must state the projection entities that contain the frame element as a list of their ids'));}
    else for(const [position,entity] of within.entries())if(!nonempty(entity)||!known.has(entity))refuse(`.within[${position}]`,entity,'id of an entity of this projection','every entity said to contain a frame element must be an entity this projection states');
    let cause;
    if(isRendered===false){
      cause=frame.notRendered;
      if(!FRAME_NOT_RENDERED.includes(cause)){refuse('.notRendered',cause,FRAME_NOT_RENDERED,'a frame that is not rendered must give one of the reviewed structural reasons');cause=undefined;}
    }else if(keys.has('notRendered'))refuse('.notRendered',frame.notRendered,'no reason on a rendered frame','a not-rendered reason is stated only for a frame that is not rendered');
    const inside=array(within)?[...within].filter(entity=>read.has(entity)):[];
    const related=cause===undefined&&(documentWide.length>0||inside.length>0);
    const supplied=frame.relevance,complete=frame.complete,readable=frame.readable;
    hasRelated ||= valid&&related;
    derivedComplete &&= valid&&(!related||complete===true&&readable===true);
    if(valid&&supplied!==undefined&&supplied!==(related?'relevant':'unrelated'))checks.push({path:`${path}.relevance`,observed:supplied,expected:related?'relevant':'unrelated',compare:()=>false,
      reason:'a stated frame relevance must equal the relevance derived from the frame facts and the entities the obligations read'});
    if(valid&&related){
      const because=documentWide.length?{obligationsOverTheWholeDocument:documentWide}:{containedBy:inside.map(entity=>({entity,readBy:read.get(entity)}))};
      for(const [key,value] of [['complete',complete],['readable',readable]])if(value!==true)checks.push({path:`${path}.${key}`,observed:value,expected:{frame:nodeId,[key]:true,...because},compare:()=>false,
        reason:'a rendered frame inside what this proof read must itself be read and complete'});
    }else if(valid){
      for(const [key,value] of [['complete',complete],['readable',readable]])if(value!==undefined&&typeof value!=='boolean')checks.push({path:`${path}.${key}`,observed:value,expected:'boolean frame observation',compare:()=>false,
        reason:'an unrelated frame may be unread, never in an unreviewed encoding'});
    }
    if(nonempty(nodeId)&&!facts.has(nodeId))facts.set(nodeId,{rendered:isRendered,cause,unrelated:valid&&!related&&checks.length===0,
      ...(own(frame,'frameId')?{frameId:frame.frameId}:{}),...(own(frame,'targetId')?{targetId:frame.targetId}:{})});
    if(checks.length){check(checks);unknown.push(`frame ${nonempty(nodeId)?nodeId:'unknown'}`);}
  }
  // The opaque region of a frame element is excused only by that element's own frame fact.
  const opaque=P.coverage?.remainingOpaque;let blocked=false;
  if(opaque!==undefined&&!array(opaque)){blocked=true;check(rejectedEncoding('P.coverage.remainingOpaque',opaque,'the opaque regions are stated as a list'));}
  let position=-1;
  for(const region of entries(opaque)){
    position++;
    const path=`P.coverage.remainingOpaque[${position}]`,checks=[];
    const block=(suffix,observed,expected,reason)=>checks.push({path:`${path}${suffix}`,observed,expected,compare:()=>false,reason});
    if(!object(region)||array(region))checks.push(...rejectedEncoding(path,region,'an opaque region is stated as an object naming its kind'));
    else if(!FRAME_OPAQUE_KINDS.includes(region.kind))block('.kind',region.kind,FRAME_OPAQUE_KINDS,'only the opaque region of a frame element can be excused, by its frame fact; every other opaque region leaves closure unproven');
    else{
      const nodeId=region.nodeId,fact=nonempty(nodeId)&&!repeated.has(nodeId)?facts.get(nodeId):undefined,reason=region.reason;
      if(!fact)block('.nodeId',nodeId,[...facts.keys()],'an opaque frame region must be the region of exactly one stated frame element');
      else if((region.kind==='frame')!==(fact.rendered===true))block('.kind',region.kind,fact.rendered===true?'frame':'frame-not-rendered','the opaque region and the frame fact disagree on whether the frame element is rendered');
      else if(region.kind==='frame'?reason!==undefined&&reason!==FRAME_UNREAD_REASON:reason!==fact.cause)block('.reason',reason,region.kind==='frame'?FRAME_UNREAD_REASON:fact.cause??FRAME_NOT_RENDERED,'the opaque region of a frame element must give the reviewed reason, the same one as its frame fact');
      else if(!fact.unrelated)block('.nodeId',nodeId,{frame:nodeId,relevance:'unrelated'},'this frame element is not derived unrelated: its unread region leaves closure unproven');
    }
    if(checks.length){blocked=true;check(checks);}
  }
  if(blocked)unknown.push('coverage.remainingOpaque');
  // The stated flag is the producer's own count of frame elements; with frame facts it is derived above.
  const flag=P.coverage?.relevantFramesRead;
  if(flag!==undefined&&typeof flag!=='boolean'){check([{path:'P.coverage.relevantFramesRead',observed:flag,expected:'boolean',compare:()=>false,reason:'a stated relevantFramesRead is a boolean'}]);unknown.push('coverage.relevantFramesRead');}
  // DR-12 Q3: frame facts plus the stated read coverage determine completeness.
  // A producer claim never overrides an unread related frame or an opaque loss.
  if(P.availability?.complete!==undefined){
    const expected=derivedComplete&&!blocked&&(!hasRelated||flag===true);
    if(P.availability.complete!==expected){
      check([{path:'P.availability.complete',observed:P.availability.complete,expected,compare:()=>false,
        reason:'availability completeness must agree with the derived frame coverage'}]);
      unknown.push('availability.complete');
    }
  }
  frameRequestAccounts.set(P,[...facts].filter(([nodeId])=>!repeated.has(nodeId)).map(([,fact])=>fact));
  if(closure&&failures.length){closure.unknown.push(...unknown);closure.failures.push(...failures);}
  return {proven:failures.length===0,failures,unknown};
}

// TDW2 r2 (lane C). A path segment is the requested section exactly when the
// SECTION rule counts it as that section's path witness: the field the contract
// carries (want, else name), whole-normalised with its spaces as hyphens, equal
// to the whole-normalised segment. Nothing is matched by containment, and the
// displayed record predicate's own `value` field is not a contract field.
const sectionSegment=(o,segment)=>{
  const wanted=normWhole(o?.want??o?.name)?.replaceAll(' ','-');
  return typeof segment==='string'&&typeof wanted==='string'&&wanted.length>0&&normWhole(segment)===normWhole(wanted);
};

// CORE-4 (the director's ruling B): a control the engine observed unchanged. Neutral when no op of this task changed
// the document (`observed.untouched`: the host's record says every op on it only watched or showed the page), the
// control is in its document-load state (the reader's `loadState` from its own native defaults) and the address
// carries no leaf but the query's one exact leaf. Anything else keeps the page-stated rules.
// CORE-4 (the director's ruling 2, 11 Oct 2026). A form that submits to another endpoint than this document's, holds a
// credential field (the reader leaves its region unread), and holds no control holding an address value of the query is
// not a restriction on the results: CLOSED does not count it, and its region stays unread for every other purpose (the
// adapter states no control or field of it; it states the form's facts in P.credentialForms). Here each stated form is
// held to those facts and to holding no population member or cell, no displayed answer and no search control: a form
// that fails any of them refuses (its controls were not stated). Only where the lists state rule R's facts.
export function credentialFormFailures(P,contract){
  P=factView(P);
  if(!factStatesKey(P,'lists','population')||P.credentialForms===undefined)return [];
  const forms=P.credentialForms,failures=[];
  if(!array(forms))return [proofFact('P.credentialForms',forms,'an inventory of credential forms','credential forms are stated as an inventory')];
  const witness=populationWitness(P);
  const inside=(id,form)=>typeof id==='string'&&(id===form||id.startsWith(`${form}/`));
  for(const [index,f] of forms.entries()){
    const path=`P.credentialForms[${index}]`;
    if(!object(f)||array(f)||!nonempty(f.nodeId)){failures.push(proofFact(path,f,'a credential form {nodeId, credential, here, holdsAddressValue}','a credential form is stated in the reviewed encoding'));continue;}
    for(const [key,want] of [['credential',true],['here',false],['holdsAddressValue',false]])if(f[key]!==want)
      failures.push(proofFact(`${path}.${key}`,f[key],want,'an unread form is no restriction only when it holds a credential field, submits elsewhere and holds no address value'));
    const form=f.nodeId;
    if(!witness.stated||!witness.list)failures.push(proofFact('P.lists',null,'a witnessed population','a credential form is excluded only beside a witnessed population'));
    for(const [at,m] of entries(witness.list?.members).entries())if(inside(m?.rootNodeId,form))failures.push(proofFact(`${factPath(witness.list)}.members[${at}].rootNodeId`,m.rootNodeId,{outside:form},'an unread form holds a population member'));
    for(const [at,c] of entries(P.cells).entries())if(inside(c?.nodeId,form))failures.push(proofFact(`P.cells[${at}].nodeId`,c.nodeId,{outside:form},'an unread form holds a cell'));
    for(const [at,r] of entries(P.presentation?.receipts).entries())if(inside(r?.nodeId,form))failures.push(proofFact(`P.presentation.receipts[${at}].nodeId`,r.nodeId,{outside:form},'an unread form holds a displayed answer'));
    if(P.search&&inside(P.search.nodeId,form))failures.push(proofFact('P.search.nodeId',P.search.nodeId,{outside:form},'an unread form holds the search control'));
  }
  return failures;
}
function loadStateNeutral(source,P,contract,observed,memo={}){
  // Only on a projection that states rule R's facts (the reader that also states load states); nothing is read otherwise.
  // The document-level conditions are the same for every control: decided once per closure account (memo).
  // CERT8 lane C (DR-122, C1): the document's address may carry the submitting form's own leaves beside the query's
  // one exact leaf; every other leaf keeps the gate closed (a paging, offset or cursor leaf matches no form control).
  if(observed?.untouched!==true)return false;
  if(memo.verdicts?.has(source))return memo.verdicts.get(source);
  if(memo.gate===undefined){
    const query=(contract?.obligations??[]).find(o=>kind(o)==='QUERY');
    const route=query?queryAddressRoute(P,query):{proven:false};
    memo.gate=populationWitness(P).stated&&route.proven===true&&Array.isArray(route.path)
      &&addressLeaves(P?.address?.href).leaves.every(leaf=>eq(leaf.path,route.path)||formOwnLeaf(leaf,P,contract,memo))?query:null;
    memo.verdicts=new Map();
  }
  const query=memo.gate;
  if(!query)return false;
  const agentLeftNoState=agentStateUnchanged(P,memo);
  const verdict=(()=>{
  if(source?.complete!==true)return false;
  const controlKind=source.controlType;
  if(typeof controlKind!=='string')return false;
  // CORE-4 (the director's ruling 3, 11 Oct 2026): a text or search field whose current value equals the proven query
  // character for character is neutral whatever its load state (pages fill the search box by script).
  const holdsQuery=['text','search'].includes(controlKind)&&typeof source.native?.value==='string'&&typeof query.want==='string'&&source.native.value===query.want;
  // CERT8 (the director's ruling DR-143): a control whose state is read from ARIA (a switch, tab, checkbox or radio
  // by role on another element) states no DOM default, so the reader's load state is unknown; the load-time witness
  // (P.loadWitnessHeld) is the host's statement that no control changed since the load, so such a control holding no
  // text is in its load state, and neutral under the gate as a choice control is.
  // DR-159: only where the host states the agent issued no state-changing op before this document (agentStateUnchanged).
  const ariaInLoadState=agentLeftNoState&&source.stateFrom==='aria'&&source.loadState==='unknown'&&P?.loadWitnessHeld===true
    &&typeof source.native?.value==='string'&&normWhole(source.native.value)==='';
  if(source.loadState!=='default'&&!holdsQuery&&!ariaInLoadState)return false;
  // A choice control (checkbox, radio, select) or a stateless button is neutral in its load state; a text field only
  // when it holds the search's own query (CERT r4: other author text fields stay unclaimed restrictions).
  // CORE-4 (the director's ruling C): a hidden input too. The gate above admits only an address whose leaves are the
  // query's and the submitting form's own: a hidden filter the page submitted would stand in the address as a leaf of its own.
  // DR-159 (17 Oct 2026): a control that holds a state (a checkbox, radio, select or hidden input) is in the SITE's load
  // state only where the host states the agent issued no state-changing op before this document: a site may keep a choice
  // the agent made on an earlier document and render it as this one's DOM default. A stateless button holds nothing.
  const choice=(agentLeftNoState&&['checkbox','radio','select','hidden'].includes(controlKind))||['button','submit','reset'].includes(controlKind)||ariaInLoadState;
  // CERT8 (the director's ruling DR-136): a text, search or textarea field whose value is empty in its load state restricts
  // nothing: an empty filter filters nothing, and a filter the page had applied would stand in the address as a leaf
  // of its own, which the gate above refuses. A non-empty author text field stays an unclaimed restriction.
  // DR-159: an empty field may stand beside a filter the site restored from the agent's earlier choice (kept in session):
  // neutral only where the host states the agent issued no state-changing op before this document.
  const emptyText=agentLeftNoState&&['text','search','textarea'].includes(controlKind)&&source.loadState==='default'&&typeof source.native?.value==='string'&&normWhole(source.native.value)==='';
  if(!choice&&!emptyText&&!(typeof source.native?.value==='string'&&normWhole(source.native.value)!==''&&normWhole(source.native.value)===normWhole(query.want)))return false;
  // The neutral control is the closure guard's inventory: every fact it states is read here, with its provenance.
  const touch=value=>{if(object(value))for(const key of Object.keys(value))touch(value[key]);};
  touch(source);
  return true;
  })();
  memo.verdicts.set(source,verdict);
  return verdict;
}
// DR-159 (the director's ruling, 17 Oct 2026): the host's statement (P.agentStateUnchanged, from the owner's own record of
// the task's ops since it was bound) that the agent issued no state-changing op before this document, so no state of a
// control in its load state can be one the agent chose earlier and the site restored. Read once per closure account; its
// encoding is the closure guard's (closureAccount corroborates it wherever it is stated).
function agentStateUnchanged(P,memo={}){
  if(memo.agentStateUnchanged===undefined)memo.agentStateUnchanged=P?.agentStateUnchanged===true;
  return memo.agentStateUnchanged;
}
// CERT8 lane C (DR-122, C1): whether an address leaf is the submitting form's own leaf (its name and value equal one
// of the form's stated leaves: a hidden input, a select's, a radio's, a checkbox's current value). Facts only; the
// leaf's claim and its control's neutrality are decided by the callers. Memoized per closure account.
function ownFormLeaves(P,contract,memo={}){
  if(memo.ownLeaves===undefined){
    // Told from the snapshot's shape, never by a consuming read: the leaves are stated only where the lists state
    // rule R's facts, and a projection of the earlier dialect reads nothing here.
    memo.ownLeaves=factStatesKey(P,'lists','population')?(()=>{
      const own=searchFormLeaves(P,contract);
      return own?own.leaves.flatMap(f=>{
        const path=formLeafParameterPath(f.name);
        return path&&typeof f.value==='string'?[{path,value:f.value,kind:f.kind,nodeId:typeof f.nodeId==='string'?f.nodeId:null}]:[];
      }):[];
    })():[];
  }
  return memo.ownLeaves;
}
function formOwnLeaf(leaf,P,contract,memo={}){
  if(!object(leaf))return null;
  return ownFormLeaves(P,contract,memo).find(f=>leaf.value===f.value&&eq(leaf.path,f.path))??null;
}
// CERT8 lane C (DR-122, C3): a select or radio group of the search form (the submitting form's own leaves name the
// control) whose selected option is the one the load-time witness recorded (P.loadWitnessHeld: the host's record
// states the witness held for this finish, so the control's current selection is its load-time one), or, with no
// witness, whose native value equals its DOM-stated default (defaultSelected for a select, defaultChecked for a
// radio), is neutral for CLOSED. A control with neither witness nor default facts refuses as today. The neutral
// control is the closure guard's inventory: every fact it states is read here.
function optionUniverseNeutral(source,P,contract,observed,memo={}){
  if(observed?.untouched!==true)return false;
  if(memo.optionUniverse?.has(source))return memo.optionUniverse.get(source);
  if(memo.optionUniverse===undefined)memo.optionUniverse=new Map();
  const verdict=(()=>{
    if(source?.complete!==true)return false;
    const kind=source.controlType;
    if(!['select','radio'].includes(kind))return false;
    if(!ownFormLeaves(P,contract,memo).some(f=>f.nodeId!==null&&f.nodeId===source.nodeId))return false;
    // DR-159: the witness and the DOM default state the selection the document LOADED with; that is the site's own only
    // where the host states the agent issued no state-changing op before this document.
    if(!agentStateUnchanged(P,memo))return false;
    // The touch below makes the neutral control the closure guard's inventory (every fact it states is read).
    const touch=()=>{const visit=value=>{if(object(value))for(const key of Object.keys(value))visit(value[key]);};visit(source);};
    // The witness route first: the DOM defaults are the control's optional statement, read only where the rule
    // needs them (an absent optional leaf is never consumed).
    if(P?.loadWitnessHeld===true){touch();return true;}
    const defaults=kind==='select'
      ?typeof source.native?.value==='string'&&source.defaultSelected===source.native.value
      :typeof source.native?.checked==='boolean'&&source.defaultChecked===source.native.checked;
    if(!defaults)return false;
    touch();
    return true;
  })();
  memo.optionUniverse.set(source,verdict);
  return verdict;
}
export function closureAccount(contract,P,submission=null,observed=null) {
  P=factView(P);
  const loadMemo={};
  const unclaimed=[],unknown=[],failures=[],obligations=contract?.obligations??[],coverage=P?.coverage;
  let complete=!!coverage;
  const supplemental=supplementalProjectionFacts(contract,P);
  if(supplemental.length){complete=false;failures.push(...supplemental);}
  // The stated frames flag and the opaque regions stand as before for a projection of the earlier
  // dialect. Where frame facts are stated, both are decided from them once the obligations have read the
  // page (frameAccount); until the frame entries are seen below, each keeps its place in the list.
  const deferred=[];
  for(const k of ['documentComplete','allRegionsRead','addressComplete','queryOccurrencesComplete','hiddenControlsRead',
    'openShadowRootsRead','relevantFramesRead','relevantClosedRootsResolved'])if(coverage?.[k]!==true){if(k==='relevantFramesRead'){deferred.push([unknown.length,`coverage.${k}`]);continue;}complete=false;unknown.push(`coverage.${k}`);}
  for(const k of ['capsHit','parserLosses','remainingOpaque'])if(!empty(coverage?.[k])){if(k==='remainingOpaque'){deferred.push([unknown.length,`coverage.${k}`]);continue;}complete=false;unknown.push(`coverage.${k}`);}
  const roots=coverage?.closedRootPresence;
  const rootPath='P.coverage.closedRootPresence';
  let rootsValid=!!roots;
  if(!roots)failures.push(proofFact(rootPath,roots,'current complete document-bound root presence','a current root-presence observation is required'));
  else{
    // These are independent required conjuncts of the original scan gate.
    // Diagnose each failed operand, including absence, without enumerating
    // the agreeing fields of the surrounding observation.
    const rootCheck=(key,expected,valid,reason)=>{
      const observed=roots[key];if(valid(observed))return;
      rootsValid=false;failures.push(proofFact(`${rootPath}.${key}`,observed,expected,reason));
    };
    for(const key of ['available','complete'])rootCheck(key,true,value=>value===true,'root-presence evidence must be available and complete');
    rootCheck('scanFailure',false,value=>value===false,'root-presence scanning must finish without a failure');
    rootCheck('capsHit',[],empty,'root-presence evidence must be uncapped');
    for(const [key,expected] of [['pageId',P?.pageId],['documentGeneration',P?.revisionAfter?.documentGeneration],['atRead',P?.read?.id]])
      rootCheck(key,expected,value=>value===expected,'root-presence evidence must bind the current page, document generation and final read');
    rootCheck('hosts','observed root inventory',array,'root-presence evidence must include the observed host inventory');
  }
  if(!rootsValid){complete=false;unknown.push('current complete document-bound root presence');}
  for(const [index,h] of entries(roots?.hosts).entries()){
    const valid=!!h&&typeof h.nodeId==='string'&&['none','open','closed'].includes(h.rootType)&&['relevant','unrelated'].includes(h.relevance)
      &&!(h.rootType==='closed'&&h.relevance!=='unrelated');
    if(valid)continue;
    complete=false;unknown.push(`opaque root ${h?.nodeId??'unknown'}`);
    const path=`${rootPath}.hosts[${index}]`;
    if(!object(h)){failures.push(proofFact(path,h,'observed root source','a root inventory entry must supply its node identity, root type and relevance'));continue;}
    if(typeof h.nodeId!=='string')failures.push(proofFact(`${path}.nodeId`,h.nodeId,'string node identity','an observed root must identify its node'));
    if(!['none','open','closed'].includes(h.rootType))failures.push(proofFact(`${path}.rootType`,h.rootType,['none','open','closed'],'an observed root must use its reviewed root type'));
    if(!['relevant','unrelated'].includes(h.relevance))failures.push(proofFact(`${path}.relevance`,h.relevance,['relevant','unrelated'],'an observed root must state its reviewed relevance'));
    if(h.rootType==='closed'&&h.relevance!=='unrelated'){
      failures.push(proofFact(`${path}.rootType`,h.rootType,{relevance:h.relevance,requires:'not an unresolved relevant closed root'},'the observed closed root has not been independently excluded as unrelated'),
        proofFact(`${path}.relevance`,h.relevance,'unrelated for an observed closed root','the observed closed root remains relevant or unclassified'));
    }
  }
  for(const k of ['controls','fields','chips','scopes','lists','frames','shadowHosts'])if(!array(P?.[k])){complete=false;unknown.push(`missing ${k}`);}
  const framesStated=statedFrameFacts(P);let frameIndex=-1;
  for(const f of P?.frames??[]){frameIndex++;if(framesStated.has(frameIndex))continue;if(f.relevance!=='unrelated'&&(f.complete!==true||f.readable!==true)){complete=false;unknown.push(`frame ${f.id??'unknown'}`);}}
  if(framesStated.size===0)for(const [offset,[at,name]] of deferred.entries()){complete=false;unknown.splice(at+offset,0,name);}
  const sourceEntries=[],sectionRequirements=obligations.flatMap((o,i)=>['SECTION','TYPE'].includes(kind(o))?[o.id??`${kind(o)}:${i}`]:[]);
  const restrictionRequirements=obligations.flatMap((o,i)=>['FILTER','RANGE'].includes(kind(o))?[o.id??`${kind(o)}:${i}`]:[]);
  const recordFailures=(requirements,checks)=>{
    const checked=factScope(P,requirements,()=>corroborateProjection(P,[],checks));
    if(!checked.proven)complete=false;failures.push(...checked.failures);
  };
  // Unrelated frame declarations are observed inventory, not usable child
  // witnesses. Their supplied identity and exclusion flags still have typed
  // meaning; false readability/completeness does not certify a consumed frame.
  for(const [index,frame] of entries(P?.frames).entries())if(!framesStated.has(index)&&frame?.relevance==='unrelated'){
    const path=`P.frames[${index}]`,checks=[];
    for(const key of ['id','frameId','documentId'])if(own(frame,key))checks.push({path:`${path}.${key}`,observed:frame[key],expected:'nonempty frame inventory identity',compare:nonempty,
      reason:'a supplied unrelated-frame identity must retain its observed nonempty source encoding'});
    if(own(frame,'documentGeneration'))checks.push({path:`${path}.documentGeneration`,observed:frame.documentGeneration,expected:'nonnegative safe-integer frame document generation',compare:value=>Number.isSafeInteger(value)&&value>=0,
      reason:'an unrelated child document has its own observed generation, not the enclosing document generation'});
    for(const key of ['complete','readable'])if(own(frame,key))checks.push({path:`${path}.${key}`,observed:frame[key],expected:'boolean unrelated-frame observation',compare:value=>typeof value==='boolean',
      reason:'unrelated frame exclusion permits observed false completeness/readability, never an unavailable or truthy encoding'});
    if(own(frame,'id')&&own(frame,'frameId'))for(const [key,other] of [['id','frameId'],['frameId','id']])checks.push({path:`${path}.${key}`,observed:frame[key],expected:frame[other],compare:eq,
      reason:'supplied frame identity aliases must name the same observed frame even when excluded from the task'});
    recordFailures([],checks);
  }
  // CERT9 lane d (latency): the observed open and closed roots, their ids and the roots of each id are derived once, at
  // the first shaped shadow source, with exactly the reads that source's own derivation made, in their order; every
  // later source re-read only facts this same scope already consumed (recordFailures' empty scope keeps the stack).
  let observedShadow=null;
  const observedOf=()=>{
    if(observedShadow)return observedShadow;
    const observedRoots=entries(roots?.hosts).filter(root=>object(root)&&!array(root)&&['open','closed'].includes(root.rootType));
    const observedIds=observedRoots.map(root=>root.nodeId).filter(nonempty),byId=new Map();
    for(const root of observedRoots){const key=root.nodeId,list=byId.get(key);if(list)list.push(root);else byId.set(key,[root]);}
    return observedShadow={observedRoots,observedIds,byId};
  };
  for(const [index,host] of entries(P?.shadowHosts).entries()){
    const path=`P.shadowHosts[${index}]`,shaped=object(host)&&!array(host);
    if(!shaped){recordFailures([],rejectedEncoding(path,host,'a supplied shadow source must be an object identifying an independently observed root'));continue;}
    recordFailures([],[{path,observed:host,expected:'shadow source object',compare:value=>object(value)&&!array(value),reason:'shadow host inventory entries must have the reviewed source-record shape'}]);
    const {observedIds,byId}=observedOf(),hostId=host.id,matches=[...(byId.get(hostId)??[])];
    recordFailures([],[{path:`${path}.id`,observed:host.id,expected:observedIds,
      compare:value=>nonempty(value)&&observedIds.includes(value),reason:'a supplied shadow identity must bind an independently observed open or closed root in the complete current root inventory'},
     {path:`${path}.relevance`,observed:host.relevance,expected:matches.length?matches.map(root=>root.relevance):['relevant','unrelated'],
      compare:value=>['relevant','unrelated'].includes(value)&&(!matches.length||matches.every(root=>root.relevance===value)),reason:'shadow source relevance must use the reviewed scope class and agree with every observed matching root'}]);
    const independentlyUnrelated=host.relevance==='unrelated'&&matches.length>0&&matches.every(root=>root.relevance==='unrelated');
    if(!independentlyUnrelated||own(host,'readable'))recordFailures([],[{path:`${path}.readable`,observed:host.readable,
      expected:independentlyUnrelated?'boolean readability observation':true,
      compare:value=>typeof value==='boolean'&&(independentlyUnrelated||value===true),reason:'a relevant or unclassified shadow root must be readable; unreadability is allowed only for an independently corroborated unrelated root'}]);
    // This is the failed remaining-relevant-opacity condition, not symmetric
    // blame for a scope mismatch. An observed unrelated root remains valid
    // when only the supplied shadow scope is wrong. A relevant observed root
    // plus its unreadable source must expose both actual failed operands.
    if(host.readable!==true)for(const [rootIndex,root] of entries(roots?.hosts).entries()){
      if(!matches.includes(root)||root.relevance!=='relevant')continue;
      recordFailures([],[{path:`P.coverage.closedRootPresence.hosts[${rootIndex}].relevance`,observed:root.relevance,
        expected:'unrelated while its matched shadow source is unreadable',compare:value=>value==='unrelated',
        reason:'this independently observed relevant root remains opaque because its identity-matched shadow source is unreadable'}]);
    }
    if(own(host,'strictRevision')&&object(host.strictRevision)&&!array(host.strictRevision))for(const [key,value] of Object.entries(host.strictRevision)){
      if(!['url','documentGeneration','navigationEpoch'].includes(key))recordFailures([],rejectedEncoding(childPath(`${path}.strictRevision`,key,host.strictRevision),value,
        'a shadow source strictRevision is a closed URL/document-generation/navigation-epoch tuple; additional or recursive metadata is unsupported'));
    }
  }
  const collect=(path,items,requirements=[])=>{
    if(items===undefined)return;
    if(!array(items)){
      unknown.push(`malformed source inventory ${path}`);
      recordFailures(requirements,rejectedEncoding(path,items,'a supplied closure-source inventory must be an array of complete source records'));return;
    }
    for(const [i,source] of items.entries()){
      const sourcePath=`${path}[${i}]`;
      if(!object(source)||array(source)){
        unknown.push(`malformed source ${sourcePath}`);
        recordFailures(requirements,rejectedEncoding(sourcePath,source,'each supplied closure-source entry must have the reviewed source-record encoding'));
      }else sourceEntries.push({path:sourcePath,source,requirements});
    }
  };
  for(const key of ['controls','fields','chips','scopes'])collect(`P.${key}`,P?.[key],['chips','scopes'].includes(key)?restrictionRequirements:[]);
  const credentialFailures=credentialFormFailures(P,contract);
  if(credentialFailures.length){complete=false;failures.push(...credentialFailures);unknown.push('credential form');}
  // CERT8 lane C (DR-122): the new page-level facts of the CLOSED rules, stated only where the lists state rule R's
  // facts. Their encoding is the guard's own inventory here (every supplied field read), so a page that states them
  // and certifies consumes them; the rules below read what they claim. Told from the snapshot's shape, never by a
  // consuming read: a projection of the earlier dialect reads nothing here.
  if(factStatesKey(P,'formLeaves','form')){
    if(!array(P.formLeaves)){complete=false;unknown.push('malformed source inventory P.formLeaves');
      recordFailures([],rejectedEncoding('P.formLeaves',P.formLeaves,'the search form\'s own leaves are stated as an inventory of {form, name, value, kind, nodeId}'));}
    else for(const [index,leaf] of P.formLeaves.entries()){
      const path=`P.formLeaves[${index}]`,nonemptyString=value=>typeof value==='string'&&value.length>0;
      const checks=[
        {path:`${path}.form`,observed:leaf?.form,expected:'nonempty form identity',compare:nonemptyString,reason:'a form leaf names the form whose request would submit it'},
        {path:`${path}.name`,observed:leaf?.name,expected:'nonempty control name',compare:nonemptyString,reason:'a form leaf names its control by its submitted name'},
        {path:`${path}.value`,observed:leaf?.value,expected:'string current value',compare:value=>typeof value==='string',reason:'a form leaf states its control\'s current value'},
        {path:`${path}.kind`,observed:leaf?.kind,expected:['hidden','select','radio','checkbox'],compare:(value,want)=>want.includes(value),reason:'a form leaf states its control\'s reviewed kind'},
        {path:`${path}.nodeId`,observed:leaf?.nodeId,expected:'nonempty control identity',compare:nonemptyString,reason:'a form leaf names its control'},
      ];
      const checked=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],checks));
      if(!checked.proven)complete=false;failures.push(...checked.failures);
    }
  }
  if(factStatesKey(P,'lists','population')&&P?.loadWitnessHeld!==undefined){
    const checked=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[{path:'P.loadWitnessHeld',observed:P.loadWitnessHeld,expected:true,
      reason:'the load-time witness fact is the host\'s statement that the witness held for this finish'}]));
    if(!checked.proven)complete=false;failures.push(...checked.failures);
  }
  // DR-159: the host's statement that the agent issued no state-changing op before this document, read wherever it is
  // stated (the adapter states it only as true; any other value refuses).
  if(factStatesKey(P,'lists','population')&&P?.agentStateUnchanged!==undefined){
    const checked=factScope(P,'guard:CLOSED',()=>corroborateProjection(P,[],[{path:'P.agentStateUnchanged',observed:P.agentStateUnchanged,expected:true,
      reason:'the agent-state fact is the host\'s statement that the agent issued no state-changing operation before this document since the task was bound'}]));
    if(!checked.proven)complete=false;failures.push(...checked.failures);
  }
  for(const [i,list] of entries(P?.lists).entries())collect(`P.lists[${i}].scopeStatements`,list?.scopeStatements);
  if(array(P?.summary))for(const [i,summary] of P.summary.entries())collect(`P.summary[${i}].scopeStatements`,summary?.scopeStatements);
  else collect('P.summary.scopeStatements',P?.summary?.scopeStatements);
  collect('P.heading.scopeStatements',P?.heading?.scopeStatements);
  for(const [i,heading] of (P?.heading?.h1??[]).entries())collect(`P.heading.h1[${i}].scopeStatements`,heading.scopeStatements);
  for(const [i,segment] of entries(P.title?.segments).entries())collect(`P.title.segments[${i}].scopeStatements`,segment?.scopeStatements,sectionRequirements);
  for(const [i,nav] of entries(P.currentNav).entries())collect(`P.currentNav[${i}].scopeStatements`,nav?.scopeStatements,sectionRequirements);
  const sourceIds=new Map();
  for(const [i,c] of (P?.controls??[]).entries()){
    // CERT8 lane C: the load-state and option-universe rules decide a control's neutrality from its own facts
    // BEFORE the state corroboration runs. A neutral control is the guard's inventory (the rule touches every fact
    // it states); the corroboration's state channels belong to a control that refuses, whose failures then name it.
    const state=loadStateNeutral(c,P,contract,observed,loadMemo)||optionUniverseNeutral(c,P,contract,observed,loadMemo)
      ?{proven:true,failures:[]}:corroborateControlState(c,{path:`P.controls[${i}]`});
    if(!state.proven){complete=false;failures.push(...state.failures);}
  }
  for(const entry of sourceEntries)factScope(P,entry.requirements,()=>{
    const {source,path}=entry;
    if(path.includes('.scopeStatements[')){
      const checked=closureRecordFacts(P,contract,source,path,entry.requirements);
      if(!checked.proven)complete=false;failures.push(...checked.failures);
      if(!source.predicate){
        const neutral=neutralClosureFacts(P,source,path,sourceEntries.map(entry=>entry.source),entry.requirements);
        if(!neutral.proven)complete=false;failures.push(...neutral.failures);
      }
    }
    if(!source||typeof source.id!=='string'||source.id.length===0||source.complete!==true){
      unknown.push(typeof source?.id==='string'?source.id:'incomplete source');
      const checks=[];
      if(typeof source.id!=='string'||source.id.length===0)checks.push({path:`${path}.id`,observed:source.id,expected:'nonempty source identity',compare:()=>false,reason:'closure requires positive source identity'});
      if(source.complete!==true)checks.push({path:`${path}.complete`,observed:source.complete,expected:true,reason:'closure requires a complete source'});
      recordFailures(entry.requirements,checks);return;
    }
    if(sourceIds.has(source.id)&&!factSourceEqual(sourceIds.get(source.id),source)){unknown.push(`conflicting source ${source.id}`);failures.push(...sourceEntries.filter(entry=>entry.source?.id===source.id).flatMap(entry=>proofLeaves(entry.path,entry.source)));return;}
    sourceIds.set(source.id,source);
    if(!sourceRequested(source,obligations)
      &&!(/^P\.(?:controls|fields)\[\d+\]$/u.test(path)&&(loadStateNeutral(source,P,contract,observed,loadMemo)||optionUniverseNeutral(source,P,contract,observed,loadMemo)))
      &&!neutralControl(source,{...contract,obligations})){
      if(path.includes('.scopeStatements[')&&source.polarity==='include-group'){
        recordFailures(entry.requirements,[{path:`${path}.selectedOptions`,observed:source.selectedOptions,expected:source.optionUniverse,
          compare:(actual,want)=>array(actual)&&array(want)&&want.length>0&&eq([...actual].sort(),[...want].sort()),reason:'a neutral include-group must select its complete independently observed option universe'}]);
      }
      unclaimed.push({id:source.id,text:source.text??source.label??source.value??source.id});
    }
  });
  const targetInventory=P?.address?.sameDocumentTargets,targetCandidates=[];
  if(targetInventory!==undefined&&!array(targetInventory))recordFailures([],rejectedEncoding('P.address.sameDocumentTargets',targetInventory,
    'same-document targets must be an observed target inventory, not an alternative includes-capable value'));
  if(array(targetInventory))for(const [i,observed] of targetInventory.entries()){
    const path=`P.address.sameDocumentTargets[${i}]`,reason='every supplied same-document target candidate must use the declared string encoding, including candidates after a matching target';
    if(typeof observed!=='string')recordFailures([],rejectedEncoding(path,observed,reason));
    else {
      recordFailures([],[{path,observed,expected:'observed same-document target string',compare:value=>typeof value==='string',reason}]);
      targetCandidates.push(observed);
    }
  }
  // Membership is existential, but its supplied inventory has a complete
  // element grammar. Validate every candidate before the parser's lookup so
  // source consumption and malformed-entry refusal cannot depend on order.
  // The string grammar does not impose uniqueness or nonempty candidates.
  const address=addressLeaves(P?.address?.href,{sameDocumentTargets:targetCandidates});
  if(address.fragment?.kind==='anchor'&&address.losses.includes('unresolved_fragment')){
    const target=address.fragment.target,reason='the complete same-document target inventory lacks the independently parsed fragment target; this candidate comparison failed';
    if(!array(targetInventory)||targetInventory.length===0)recordFailures([],[{
      path:'P.address.sameDocumentTargets',observed:targetInventory,expected:{includes:target},compare:()=>false,reason,
    }]);
    else for(const [i,observed] of targetInventory.entries())recordFailures([],[{
      path:`P.address.sameDocumentTargets[${i}]`,observed,expected:target,compare:value=>typeof value==='string'&&value===target,reason,
    }]);
  }
  if(!address.complete){complete=false;unknown.push(...address.losses.map(x=>`address: ${x}`));}
  const expected=obligations.flatMap(o=>o.addressLeaves??[]);
  for(const leaf of address.leaves){
    const claims=expected.filter(e=>eq(e.path,leaf.path));
    const requested=claims.length>0&&exactTypedAddress(address,claims);
    const explicitConflict=claims.length>0&&!requested;
    const submitted=!explicitConflict&&submission&&submission.documentId===P.documentId&&submission.inputGeneration===P.inputGeneration
      &&submission.frameId===P.frameId&&submission.transmissionMultiset?.some(s=>eq(s.path,leaf.path)&&String(s.value)===leaf.value
      &&s.occurrence===leaf.occurrence&&s.multiplicity===leaf.multiplicity);
    // CERT8 lane C (DR-122, C1): an address leaf whose name and value equal one of the submitting form's own leaves
    // is that form's own: claimed for CLOSED. A hidden input's leaf is neutral by construction; a select's, a
    // radio's or a checkbox's leaf is its control's load-state value, neutral only when the control's own facts say
    // it was not changed (its load state, or the load-time witness by C3's option-universe rule). A leaf matching no
    // form control stays what it is today (a paging/offset/cursor leaf refuses).
    const ownLeaf=formOwnLeaf(leaf,P,contract,loadMemo);
    const formOwn=ownLeaf!==null&&(ownLeaf.kind==='hidden'
      ||(()=>{const control=[...entries(P?.controls),...entries(P?.fields)].find(c=>c?.nodeId===ownLeaf.nodeId);
        return control!==undefined&&(loadStateNeutral(control,P,contract,observed,loadMemo)||optionUniverseNeutral(control,P,contract,observed,loadMemo));})());
    if(!requested&&!submitted&&!neutralLeaf(leaf,P,{...contract,obligations})&&!formOwn)unclaimed.push({id:`address:${canonical([leaf.path,leaf.occurrence])}`,text:`${leaf.path.join('.')}=${leaf.value}`});
  }
  const routeInventory=P?.address?.routeRoles;
  if(routeInventory!==undefined&&!array(routeInventory))recordFailures([],rejectedEncoding('P.address.routeRoles',routeInventory,
    'route-role witnesses must be an inventory of observed segment-role records'));
  const actualSegments=(address.pathSegments??[]).map(segment=>typeof segment==='string'?segment:segment.value);
  // CORE-4 (the director's ruling B, 11 Oct 2026): where the lists state rule R's facts, a path segment of the
  // document's address is the search's endpoint, not a restriction control: CLOSED does not count it. TYPE decides
  // where the page offers alternatives to that endpoint (its `links` choices in scope `endpoint`).
  const endpointOnly=factStatesKey(P,'lists','population');
  // CERT8 lane C (DR-122, C2): a path segment whole-equal (normalized) to the selected option's value or text of a
  // select, radio group or tablist of THIS search (the typeChoices facts, scope `search-form` with the form's text
  // value the query, or `main`) is that control's claimed restriction, not an unclaimed route segment. No other
  // segment rule changes. Read whenever stated, so the choices stay accounted for either way.
  const queryObligation=obligations.find(o=>kind(o)==='QUERY');
  const scopeClaimed=value=>{
    const wholeEqual=text=>typeof text==='string'&&typeof value==='string'&&normWhole(text)===normWhole(value);
    for(const choice of entries(P?.typeChoices)){
      if(!object(choice)||array(choice))continue;
      void choice.nodeId;
      const choiceKind=choice.kind,scope=choice.scope;
      // The values are the reader's statement for a select or radio choice (a tablist's or a link group's selection
      // is its texts): read the field only for the kinds that state it (an absent optional leaf is never consumed).
      const values=choiceKind==='select'||choiceKind==='radio'
        ?[...entries(choice.selected),...entries(choice.selectedValues)]:entries(choice.selected);
      // The form's text values are read whatever the kind: an empty inventory is a supplied channel too.
      const queryValues=entries(choice.formQueryValues);
      const ofThisSearch=(choiceKind==='tablist'&&scope==='main')
        ||(scope==='search-form'&&typeof queryObligation?.want==='string'&&queryValues.some(text=>typeof text==='string'&&normWhole(text)===normWhole(queryObligation.want)));
      if(ofThisSearch&&values.some(selected=>typeof selected==='string'&&normWhole(selected)===normWhole(value)))return true;
    }
    return false;
  };
  // A stated route-role inventory is then read as the observed inventory it is (it claims no restriction).
  if(endpointOnly)for(const source of entries(routeInventory))if(object(source)&&!array(source))for(const key of Object.keys(source))void source[key];
  if(!endpointOnly)for(const segment of address.pathSegments??[]){
    const value=typeof segment==='string'?segment:segment.value;
    const role=entries(routeInventory).filter(r=>object(r)&&!array(r)&&r.segment===value);
    const permitted=['search','results','s','find'].includes(normWhole(value))&&role?.length===1&&role[0].role==='search';
    const section=obligations.some(o=>kind(o)==='SECTION'&&sectionSegment(o,value));
    if(value&&!permitted&&!section&&!scopeClaimed(value)){
      unclaimed.push({id:`path:${value}`,text:value});
      // Preserve the failed actual route operands. Do not inspect arbitrary
      // projected parser-output aliases, or reject a valid sibling record
      // belonging to a different independently parsed path segment.
      if(!array(routeInventory)||routeInventory.length===0)recordFailures([],[{
        path:'P.address.routeRoles',observed:routeInventory,expected:{segment:value,role:'search'},compare:()=>false,
        reason:'the parsed path requires an independently supplied route-role witness',
      }]);
      for(const [i,source] of entries(routeInventory).entries()){
        const path=`P.address.routeRoles[${i}]`;
        if(!object(source)||array(source))recordFailures([],rejectedEncoding(path,source,'a route witness must have an observed segment and its reviewed role'));
        else if(!actualSegments.includes(source.segment))recordFailures([],[{
          path:`${path}.segment`,observed:source.segment,expected:actualSegments,compare:actual=>actualSegments.includes(actual),
          reason:'the supplied route segment must name an independently parsed current URL segment',
        }]);
        else if(source.segment===value&&['search','results','s','find'].includes(normWhole(value))&&source.role!=='search')recordFailures([],[{
          path:`${path}.role`,observed:source.role,expected:'search',reason:'the actual search-route witness must have its reviewed search role',
        }]);
      }
      if(role.length>1)recordFailures([],[{
        path:'P.address.routeRoles',observed:routeInventory,expected:{segment:value,matches:1},compare:()=>false,
        reason:'the independently parsed path segment requires one unambiguous route-role witness',
      }]);
    }
  }
  // Preserve the exact source leaves behind every failed closure condition.
  for(const name of unknown){
    if(name.startsWith('coverage.')){const key=name.slice(9);failures.push(proofFact(`P.coverage.${key}`,coverage?.[key],['capsHit','parserLosses','remainingOpaque'].includes(key)?[]:true));}
    // Root-presence failures retain their exact operands above.
    else if(name.startsWith('missing '))failures.push(proofFact(`P.${name.slice(8)}`,P?.[name.slice(8)],'complete array'));
    else if(name.startsWith('frame '))failures.push(...proofLeaves('P.frames',P?.frames));
    else if(name.startsWith('shadow '))failures.push(...proofLeaves('P.shadowHosts',P?.shadowHosts));
    else if(name.startsWith('address:'))failures.push(proofFact('P.address.href',P?.address?.href,'lossless address',name));
    // Other source failures were recorded at their exact collection path above.
  }
  for(const source of unclaimed){
    const entries=sourceEntries.filter(entry=>entry.source?.id===source.id);
    for(const entry of entries)failures.push(proofFact(entry.path,entry.source,'requested predicate or corroborated neutral state','unclaimed population restriction'));
    if(!entries.length)failures.push(proofFact('P.address.href',P?.address?.href,'requested or neutral full address',`unclaimed ${source.id}`));
  }
  const corroboration=corroborateProjection(P,sourceEntries.map(({path,source})=>({path,value:source,requireComplete:true})));
  failures.push(...corroboration.failures);
  return {complete:complete&&unknown.length===0&&corroboration.proven,unclaimed,unknown,failures};
}

export function rowBijection(rawAnswer,contract,P,requiredMembers) {
  P=factView(P);
  const memberFacts=()=>array(requiredMembers)?requiredMembers.flatMap((member,i)=>proofLeaves(factPath(member)??`requiredMembers[${i}]`,member)):proofLeaves('requiredMembers',requiredMembers);
  const fail=(why,failures=[...proofLeaves('runtime.finish.rawAnswer',rawAnswer),...proofLeaves('P.cells',P?.cells),...memberFacts(),...proofLeaves('contract.attributes',contract?.attributes),...proofLeaves('P.answerOccurrences',P?.answerOccurrences)])=>({complete:false,rows:[],unmatchedSlots:array(rawAnswer)?rawAnswer.map((_,i)=>i):[],unmatchedCells:[],why,failures});
  const attrs=(contract?.attributes??[]).map(a=>typeof a==='string'?a:a.role);
  if(!array(rawAnswer)||!array(P?.cells)||!array(requiredMembers)||!requiredMembers.length||requiredMembers.length>12
    ||!attrs.length||new Set(attrs).size!==attrs.length||attrs.length*requiredMembers.length>20
    ||rawAnswer.some(v=>typeof v!=='string'||!text(v)||text(v).length>200)||rawAnswer.length!==attrs.length*requiredMembers.length)return fail('slots or caps');
  if(requiredMembers.some(m=>!id(m))||new Set(requiredMembers.map(m=>canonical(id(m)))).size!==requiredMembers.length)return fail('member identity');
  const rows=[],requiredCells=[];
  const ownersFor=role=>(contract?.obligations??[]).flatMap((o,i)=>
    kind(o)==='ATTR'&&o.role===role||kind(o)==='PHONE'&&role==='phone'||kind(o)==='WINDOW'&&(o.role??o.dateRole)===role
      ?[o.id??`${kind(o)}:${i}`]:[]);
  const malformed=P.cells.flatMap((cell,index)=>!object(cell)||array(cell)?[{
    path:`P.cells[${index}]`,observed:cell,expected:'cell source object',compare:()=>false,
    reason:'answer cell matching requires every supplied inventory element to have its reviewed source shape',
  }]:[]);
  if(malformed.length){
    const checked=factScope(P,['guard:ROW','guard:CLOSED',...attrs.flatMap(ownersFor)],()=>corroborateProjection(P,[],malformed));
    return fail('cell inventory source shape',checked.failures);
  }
  for(const m of requiredMembers){
    const cells=[];
    for(const role of attrs){
      const matches=P.cells.filter(c=>c.role===role&&sameCellMember(c,m)&&c.ownedByMember===true&&c.complete===true
        &&c.ownerId===(m.rootNodeId??m.id??m.sectionId??m.key)&&typeof c.nodeId==='string'&&structuralRole(c,role,m,P));
      if(matches.length!==1)return fail('owned role ambiguity');
      cells.push(matches[0]);requiredCells.push(matches[0]);
    }
    rows.push({memberKey:m.key,memberIdentityTuple:id(m),cells,requirementIdsByRole:Object.fromEntries(attrs.map(role=>[role,ownersFor(role)]))});
  }
  // CORE-4 (the director's title-value ruling): a title cell may state a second candidate value, its node's one link's
  // whole text (`linkText`); the answer certifies by whole equality with either, never by a substring. Read only where
  // some cell states one (told from the snapshot's shape), so a projection without link texts reads nothing new.
  const linkTexts=factStatesKey(P,'cells','linkText'),values=[];
  for(let i=0;i<requiredCells.length;i++){
    const value=requiredCells[i].rawText;
    const folded=normWhole(value);
    const caseCollision=requiredCells.some(c=>normWhole(c.rawText)===folded&&text(c.rawText)!==text(value));
    const link=linkTexts&&requiredCells[i].role==='title'&&typeof requiredCells[i].linkText==='string'?requiredCells[i].linkText:null;
    const linkCollision=link!==null&&requiredCells.some(c=>typeof c.linkText==='string'&&normWhole(c.linkText)===normWhole(link)&&text(c.linkText)!==text(link));
    const byLink=link!==null&&(linkCollision?text(rawAnswer[i])===text(link):normWhole(rawAnswer[i])===normWhole(link));
    values.push(byLink&&!(caseCollision?text(rawAnswer[i])===text(value):normWhole(rawAnswer[i])===folded)?link:value);
    if(!byLink&&(caseCollision?text(rawAnswer[i])!==text(value):normWhole(rawAnswer[i])!==folded))return fail('whole cell equality',[proofFact(`runtime.finish.rawAnswer[${i}]`,rawAnswer[i],value),...proofLeaves(`P.cells[${P.cells.indexOf(requiredCells[i])}]`,requiredCells[i])]);
  }
  // Supplemental occurrence aliases refer to this independently resolved
  // answer cell. Enumerating an occurrence to copy its identity would approve
  // unrelated supplied owner/role claims without ever checking them.
  // Preserve normalized member equality. Only an already-failed tuple
  // comparison opens its semantic dimensions for exact operand diagnostics;
  // agreeing title case/spacing, canonical URLs and provenance stay untouched.
  const occurrenceTupleDifferences=(path,actual,want)=>{
    if(!object(actual)||array(actual)||!object(want)||array(want))return [];
    const normalizedWant=id({identityTuple:want,identityComplete:true,truncated:false});if(!normalizedWant)return [];
    const differences=[],add=(path,observed,expected,compare)=>{
      if(!compare(observed,expected))differences.push({path,observed,expected,compare,
        reason:'this answer-occurrence identity operand differs from its independently slot-bound source member'});
    };
    add(`${path}.kind`,actual.kind,want.kind,(a,b)=>a===b);
    add(`${path}.title`,actual.title,want.title,(a,b)=>!!normWhole(a)&&normWhole(a)===normWhole(b));
    if(normalizedWant.kind==='identifier')add(`${path}.identifier`,actual.identifier,want.identifier,
      (a,b)=>!!normWhole(a,{caseSensitive:true})&&normWhole(a,{caseSensitive:true})===normWhole(b,{caseSensitive:true}));
    else if(!array(actual.hrefs)||!array(want.hrefs))add(`${path}.hrefs`,actual.hrefs,want.hrefs,()=>false);
    else {
      const href=value=>id({identityTuple:{kind:'place',title:'identity',hrefs:[value]},identityComplete:true,truncated:false})?.hrefs[0];
      for(let index=0;index<Math.max(actual.hrefs.length,want.hrefs.length);index++)add(`${path}.hrefs[${index}]`,actual.hrefs[index],want.hrefs[index],
        (a,b)=>href(a)!==undefined&&href(a)===href(b));
    }
    return differences;
  };
  const occurrenceFailures=[];
  if(P.answerOccurrences!==undefined&&!array(P.answerOccurrences)){
    const checked=factScope(P,['guard:ROW','guard:CLOSED',...attrs.flatMap(ownersFor)],()=>corroborateProjection(P,[],[{
      path:'P.answerOccurrences',observed:P.answerOccurrences,expected:'complete answer occurrence array',compare:array,
      reason:'a supplied occurrence inventory must have the reviewed array encoding',
    }]));
    return fail('answer occurrence inventory encoding',checked.failures);
  }
  for(const [index,occurrence] of (P.answerOccurrences??[]).entries()){
    const path=`P.answerOccurrences[${index}]`,slot=occurrence?.slot;
    const nodeSlots=requiredCells.flatMap((cell,index)=>typeof occurrence?.nodeId==='string'&&cell.nodeId===occurrence.nodeId?[index]:[]);
    const expectedSlot=nodeSlots.length===1?nodeSlots[0]:null;
    const cell=expectedSlot!==null?requiredCells[expectedSlot]:Number.isSafeInteger(slot)&&slot>=0?requiredCells[slot]:null;
    const channels=[{path:`${path}.slot`,observed:slot,expected:{min:0,max:requiredCells.length-1},
      compare:value=>Number.isSafeInteger(value)&&value>=0&&value<requiredCells.length&&(expectedSlot===null||value===expectedSlot),reason:'answer occurrence must identify the actual answer slot of its independently observed source node'}];
    if(cell){
      const row=rows.find(row=>row.cells.includes(cell));
      for(const [key,expected] of Object.entries({nodeId:cell.nodeId,complete:true,memberIdentityTuple:cell.memberIdentityTuple}))channels.push({
        path:`${path}.${key}`,observed:occurrence?.[key],expected,
        ...(key==='memberIdentityTuple'?{compare:(actual,want)=>sameMember({identityTuple:actual,identityComplete:true,truncated:false},{identityTuple:want,identityComplete:true,truncated:false})}:{}),
        reason:'answer occurrence must corroborate its slot-bound complete source identity',
      });
      if(!sameMember({identityTuple:occurrence?.memberIdentityTuple,identityComplete:true,truncated:false},
        {identityTuple:cell.memberIdentityTuple,identityComplete:true,truncated:false}))
        channels.push(...occurrenceTupleDifferences(`${path}.memberIdentityTuple`,occurrence?.memberIdentityTuple,cell.memberIdentityTuple));
      for(const [key,expected] of Object.entries({role:cell.role,ownerId:cell.ownerId,memberKey:row.memberKey,rawText:cell.rawText,entitySectionId:cell.entitySectionId}))if(Object.hasOwn(occurrence,key))channels.push({
        path:`${path}.${key}`,observed:occurrence[key],expected,
        ...(key==='rawText'?{compare:(actual,want)=>typeof actual==='string'&&typeof want==='string'&&text(actual)===text(want)}:{}),
        reason:'every supplied answer-occurrence alias must corroborate its independently bound answer cell',
      });
    }
    const checked=factScope(P,['guard:ROW','guard:CLOSED',...(cell?ownersFor(cell.role):attrs.flatMap(ownersFor))],()=>corroborateProjection(P,[],channels));
    occurrenceFailures.push(...checked.failures);
  }
  if(occurrenceFailures.length)return fail('answer occurrence source disagreement',occurrenceFailures);
  const identityAttrs=attrs.filter(a=>['title','name'].includes(a));
  for(const role of identityAttrs){
    const identityCells=requiredCells.filter(c=>c.role===role);
    for(const c of identityCells){
      if(identityCells.filter(d=>normWhole(d.rawText)===normWhole(c.rawText)).length>1){
        const i=requiredCells.indexOf(c),occ=P.answerOccurrences?.filter(o=>o.slot===i&&o.nodeId===c.nodeId&&o.complete===true&&sameMember(identityOfCell(o),identityOfCell(c)));
        // Case distinguishes whole identity fields without a separate occurrence.
        if(identityCells.filter(d=>text(d.rawText)===text(c.rawText)).length>1&&occ?.length!==1){
          // Splice removal can move another occurrence into the old index.
          // The failed fact is membership in the actual supplied inventory,
          // never an invented absent historical index or its agreeing leaves.
          const checked=factScope(P,['guard:ROW','guard:CLOSED',...ownersFor(c.role)],()=>corroborateProjection(P,[],[{
            path:'P.answerOccurrences',observed:P.answerOccurrences,
            expected:{slot:i,nodeId:c.nodeId,complete:true,memberIdentityTuple:c.memberIdentityTuple,matchingOccurrences:1},
            compare:value=>array(value)&&value.filter(o=>o?.slot===i&&o?.nodeId===c.nodeId&&o?.complete===true&&sameMember(identityOfCell(o),identityOfCell(c))).length===1,
            reason:'each duplicated whole title requires exactly one independently owned occurrence in the actual answer inventory',
          }]));
          return fail('ambiguous title occurrence',checked.failures);
        }
      }
    }
  }
  // The certificate states the value each answer equalled (the whole node text, or the link's whole text).
  if(linkTexts){let at=0;for(const row of rows)row.values=row.cells.map(()=>values[at++]);}
  return {complete:true,rows,unmatchedSlots:[],unmatchedCells:[]};
}

export function finishFlags(receipt) {
  if(receipt?.schema!=='apc-proof-finish-receipt.v1'||receipt.complete!==true)return null;
  const out={};
  for(const k of ['parts','closest']){
    const v=receipt[k];if(v!==undefined&&(!v||typeof v!=='object'||array(v)))return null;
    out[`has${k[0].toUpperCase()+k.slice(1)}`]=v!==undefined&&Object.keys(v).length>0;
  }
  if(receipt.missing!==undefined&&!array(receipt.missing))return null;out.hasMissing=(receipt.missing??[]).length>0;
  for(const k of ['covered','unknown','changed','refLost']){
    if(receipt[k]!==undefined&&typeof receipt[k]!=='boolean')return null;
    out[`has${k[0].toUpperCase()+k.slice(1)}`]=receipt[k]===true;
  }
  return out;
}

// Compare the complete available constraint identity, including absence on either
// side. A node/value match cannot substitute for its semantic role or ownership.
const constraintIdentity=['role','ownerId','nodeId','memberIdentityTuple','entitySectionId','listId','frameId','documentId'];
const identityEqual=(a,b)=>constraintIdentity.every(k=>(a[k]===undefined&&b[k]===undefined)||eq(a[k],b[k]));
const recordMatches=(r,c)=>identityEqual(r,c)&&text(r.rawValue)===text(c.rawText)&&eq(r.recordPredicate,c.predicate);
export function historicalChainFacts(P,rows,mandatoryRecords,finishIds) {
  P=factView(P);
  finishIds??=[P?.presentation?.finishId];
  const presentation=P?.presentation,failures=[],closedFailures=[],requirementFailures=[];
  const fail=(path,observed,expected,reason)=>failures.push(proofFact(path,observed,expected,reason));
  if(presentation?.complete!==true)fail('P.presentation.complete',presentation?.complete,true);
  if(!array(presentation?.receipts))fail('P.presentation.receipts',presentation?.receipts,'complete receipt array');
  if(!array(rows))fail('rows',rows,'answer rows');
  if(!array(mandatoryRecords))fail('mandatoryRecords',mandatoryRecords,'constraint records');
  if(!array(finishIds)||!finishIds.length||finishIds.some(id=>typeof id!=='string'||!id))fail('runtime.finish.answerChain.finishIds',finishIds,'nonempty owner-issued finish ids');
  if(failures.length)return {proven:false,failures};
  // An already-failed compound equality has exact differing operands. Empty
  // containers are operands too; matching metadata is never reported as a
  // contradiction merely because another field in its parent differs.
  const differingOperands=(path,actual,want,reason)=>{
    const channels=[];
    const differs=(observed,expected)=>!(observed===undefined&&expected===undefined)&&!eq(observed,expected);
    const visit=(sourcePath,observed,expected)=>{
      if(!differs(observed,expected))return;
      const actualObject=object(observed),wantObject=object(expected);
      if(!actualObject||!wantObject||array(observed)!==array(expected))channels.push({path:sourcePath,observed,expected,compare:eq,reason});
      const keys=new Set([...actualObject?Object.keys(observed):[],...wantObject?Object.keys(expected):[]]);
      for(const key of keys){
        const suffix=(array(observed)||array(expected))&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
        visit(`${sourcePath}${suffix}`,actualObject?observed[key]:undefined,wantObject?expected[key]:undefined);
      }
    };
    visit(path,actual,want);return channels;
  };
  const visible=(r,i)=>{
    const before=failures.length,p=`P.presentation.receipts[${i}]`;
    for(const [k,v] of Object.entries({complete:true,truncated:false,capsHit:[],inView:true,hitTest:true,covered:false,inputGeneration:P.inputGeneration}))if(!eq(r?.[k],v))fail(`${p}.${k}`,r?.[k],v);
    if(!finishIds.includes(r?.finishId))fail(`${p}.finishId`,r?.finishId,finishIds);
    if(!strictRevision(r?.strictRevision,P.revisionAfter)){
      const path=`${p}.strictRevision`,observed=r?.strictRevision,expected=P.revisionAfter;
      const reason='historical revision must exactly equal the independently current proof revision, including every supplied operand';
      const requirements=nonempty(r?.nodeId)?[
        ...mandatoryRecords.filter(record=>record?.nodeId===r.nodeId&&record.role===r.role).flatMap(record=>record.requirementIds??[]),
        ...rows.flatMap(row=>row.cells.filter(cell=>cell.nodeId===r.nodeId&&cell.role===r.role).flatMap(cell=>row.requirementIdsByRole?.[cell.role]??[])),
      ]:[];
      const checked=factScope(P,['guard:PRESENTATION','guard:CLOSED',...requirements],()=>corroborateProjection(P,[],[
        {path,observed,expected,compare:()=>false,reason},...differingOperands(path,observed,expected,reason),
      ]));
      failures.push(...checked.failures);
    }
    return before===failures.length;
  };
  const receipts=presentation.receipts,valid=receipts.map(visible);
  const sourceValue=path=>{
    const parts=[],pattern=/\.([A-Za-z_$][\w$]*)|\[(\d+|"(?:[^"\\]|\\.)*")\]/gu;let end=1;
    for(const match of path.matchAll(pattern)){if(match.index!==end)return undefined;parts.push(match[1]??JSON.parse(match[2]));end=match.index+match[0].length;}
    if(path[0]!=='P'||end!==path.length)return undefined;
    return parts.reduce((source,key)=>source?.[key],P);
  };
  const closesConstraintSource=record=>['P.controls[','P.records['].some(root=>record?.sourcePath?.startsWith(root));
  const sourceMismatch=(record,dimension,expected,compare=eq,{includeAbsent=false,contextual=false,reason}={})=>{
    const paths=record.sourceFactPaths?.[dimension];if(!array(paths)||!paths.length)return;
    let observed=paths.map(path=>({path,observed:sourceValue(path)}));
    if(dimension==='rawText'){
      // rawText/text are simultaneous displayed aliases. label/value are only
      // fallback inputs: a normal descriptive label is not another raw value.
      const presentIndex=observed.findIndex(item=>item.observed!==undefined&&item.observed!==null);
      const first=presentIndex<0?observed.length-1:presentIndex;
      observed=observed.filter((item,index)=>index<=first||index<2&&item.observed!==undefined);
    }else if(!includeAbsent&&['nodeId','ownerId'].includes(dimension))observed=observed.filter(item=>item.observed!==undefined);
    let channels;
    if(dimension==='predicate'){
      channels=[];
      // deriveMandatoryRecords only attaches these paths for raw source
      // predicates; synthetic predicates must not claim a raw-source read.
      for(const item of observed)channels.push(...differingOperands(item.path,item.observed,expected,
        'observed source predicate operand must agree with its displayed mandatory constraint'));
    }else channels=observed.map(item=>({...item,expected,compare,reason:reason??`observed source ${dimension} must agree with its displayed mandatory constraint; absent fallback inputs remain explicit`}));
    if(!channels.length)return;
    if(contextual){
      // A missing display join is local to this mandatory role. The same
      // observed node may still have a valid receipt for another obligation.
      // Preserve its actual source operands without invalidating that shared
      // identity in the ledger for every consumer of the node.
      const checked=corroborateWitness({channels});
      failures.push(...checked.failures);closedFailures.push(...checked.failures);
      if(checked.failures.length)requirementFailures.push({requirementIds:record.requirementIds??[],failures:checked.failures});
      return;
    }
    const checked=factScope(P,['guard:PRESENTATION',...(dimension==='predicate'||closesConstraintSource(record)?['guard:CLOSED']:[]),...(record.requirementIds??[])],()=>corroborateProjection(P,[],channels));
    failures.push(...checked.failures);
  };
  const nonNodeRecordMatches=(receipt,record)=>constraintIdentity.filter(key=>key!=='nodeId').every(key=>
    receipt[key]===undefined&&record[key]===undefined||eq(receipt[key],record[key]))
    &&typeof receipt.rawValue==='string'&&typeof record.rawText==='string'&&text(receipt.rawValue)===text(record.rawText)
    &&eq(receipt.recordPredicate,record.predicate);
  for(const [i,receipt] of receipts.entries())if(typeof receipt.nodeId!=='string'||!receipt.nodeId){
    const candidates=mandatoryRecords.filter(record=>record&&nonNodeRecordMatches(receipt,record));
    const checked=factScope(P,['guard:PRESENTATION',...(candidates.some(closesConstraintSource)?['guard:CLOSED']:[]),...candidates.flatMap(record=>record.requirementIds??[])],()=>corroborateProjection(P,[],[{
      path:`P.presentation.receipts[${i}].nodeId`,observed:receipt.nodeId,
      expected:{nonempty:true,sourceNodeIds:candidates.map(record=>record.nodeId).filter(node=>typeof node==='string'&&node)},
      compare:value=>typeof value==='string'&&value.length>0,
      reason:'a displayed receipt must identify its source node; a source id fallback does not fill in a missing receipt node identity',
    }]));
    failures.push(...checked.failures);
  }
  const absentSectionSearchFailures=(receipt,{includeBoundary=false}={})=>{
    // SECTION sources can come from any of these observed inventories. Once
    // the complete historical join has failed, absence/emptiness is a failed
    // lookup operand, not evidence that this receipt originated in that route.
    // A removed array does not preserve a former index or source identity.
    // Only the compatible-peer recovery route requests the observed empty
    // boundary; an unmatched search keeps inventory-level facts exclusively.
    if(!['section','type-section'].includes(receipt.role))return [];
    const roots=[['P.currentNav',P.currentNav],
      P.heading==null?['P.heading',P.heading]:['P.heading.h1',P.heading.h1],
      P.title==null?['P.title',P.title]:['P.title.segments',P.title.segments]];
    return roots.filter(([,inventory])=>!array(inventory)||inventory.length===0).flatMap(([path,observed])=>[
      proofFact(path,observed,{sourceNodeId:receipt.nodeId,sourceRole:receipt.role,lookup:'an observed source in one eligible section inventory'},
        'the historical receipt has no matching current source; this eligible source-search inventory is absent or empty, without identifying its former origin or array position'),
      ...(includeBoundary&&array(observed)&&observed.length===0?[proofFact(`${path}[0]`,undefined,{sourceNodeId:receipt.nodeId,sourceRole:receipt.role,lookup:'first absent inventory boundary'},
        'the empty eligible source inventory has no observed element at its first absent boundary; this does not identify a deleted source or its former position')]:[]),
    ]);
  };
  // CORE-4 (title-value ruling): an answer cell's shown value is the value its answer equalled (row.values).
  const shownValue=(c,row)=>array(row?.values)?row.values[row.cells.indexOf(c)]:c.rawText;
  const cellMatches=(r,c,row)=>identityEqual(r,c)&&text(r.rawValue)===text(shownValue(c,row))&&sameMember(identityOfCell(r),{identityTuple:row.memberIdentityTuple,identityComplete:true,truncated:false})&&r.nodeId===c.nodeId;
  for(const row of rows)for(const c of row.cells)if(!receipts.some((r,i)=>valid[i]&&cellMatches(r,c,row))){
    fail('P.presentation.receipts',receipts,{nodeId:c.nodeId,role:c.role,rawValue:shownValue(c,row),ownerId:c.ownerId,memberIdentityTuple:row.memberIdentityTuple},'missing matching displayed answer cell');
    for(const [i,r] of receipts.entries()){
      // A real WINDOW/constraint receipt may share this cell and value. Its
      // predicate identifies a separate semantic relation, not a faulty ATTR
      // receipt. Diagnose a changed answer role only without that claim and
      // when all retained identity/value operands identify one answer role.
      if(Object.hasOwn(r,'recordPredicate')||!nonempty(r.nodeId)||r.role===c.role)continue;
      const answerPeers=rows.flatMap(peerRow=>peerRow.cells.filter(cell=>
        constraintIdentity.filter(key=>key!=='role').every(key=>
          r[key]===undefined&&cell[key]===undefined||eq(r[key],cell[key]))
        &&typeof r.rawValue==='string'&&typeof cell.rawText==='string'&&text(r.rawValue)===text(shownValue(cell,peerRow))
        &&sameMember(identityOfCell(r),{identityTuple:peerRow.memberIdentityTuple,identityComplete:true,truncated:false})));
      const roles=[...new Set(answerPeers.map(cell=>cell.role))];
      if(roles.length!==1||roles[0]!==c.role)continue;
      const checked=corroborateWitness({channels:[{path:`P.presentation.receipts[${i}].role`,observed:r.role,expected:c.role,compare:eq,
        reason:'the unmatched answer receipt role must equal the uniquely identified current answer-cell role; another constraint role cannot replace it'}]});
      failures.push(...checked.failures);
      if(checked.failures.length)requirementFailures.push({requirementIds:row.requirementIdsByRole?.[c.role]??[],failures:checked.failures});
    }
  }
  for(const [i,record] of mandatoryRecords.entries()){
    if(!record?.predicate||record.complete!==true||!record.role||!receipts.some((r,j)=>valid[j]&&recordMatches(r,record))){
      fail(`mandatoryRecords[${i}]`,record,'matching complete role, identity, value and predicate receipt','mandatory constraint not shown');
      // A receipt-side mismatch has a source-side input too. Retain that exact
      // observed/absent input in both presentation and its primary obligation.
      // Visibility-only failures never manufacture a source-value conflict.
      if(record&&!receipts.some(r=>recordMatches(r,record))){
        // A failed lookup has the currently observed array as an operand.
        // Splicing does not retain the removed receipt's former index, and
        // every surviving receipt may still agree with its own source.
        const expected={nodeId:record.nodeId,role:record.role,ownerId:record.ownerId,
          rawValue:record.rawText,recordPredicate:record.predicate};
        for(const key of constraintIdentity)if(record[key]!==undefined)expected[key]=record[key];
        const inventory=factScope(P,['guard:PRESENTATION','guard:CLOSED',...(record.requirementIds??[])],()=>corroborateProjection(P,[],[{
          path:'P.presentation.receipts',observed:receipts,expected,compare:()=>false,
          reason:'the observed receipt inventory has no complete identity, role, value and predicate join for this mandatory source; no former array position is inferred',
        }]));
        failures.push(...inventory.failures);
        const peers=receipts.filter(r=>r.nodeId===record.nodeId&&r.role===record.role);
        if(peers.length)for(const peer of peers){
          for(const key of constraintIdentity)if(key!=='role'&&!((peer[key]===undefined&&record[key]===undefined)||eq(peer[key],record[key])))sourceMismatch(record,key,peer[key]);
          if(text(peer.rawValue)!==text(record.rawText))sourceMismatch(record,'rawText',peer.rawValue,(actual,want)=>typeof actual==='string'&&text(actual)===text(want));
          if(!eq(peer.recordPredicate,record.predicate))sourceMismatch(record,'predicate',peer.recordPredicate);
        }else{
          const unidentified=receipts.filter(receipt=>(typeof receipt.nodeId!=='string'||!receipt.nodeId)&&nonNodeRecordMatches(receipt,record));
          if(unidentified.length)sourceMismatch(record,'nodeId',{sourceNodeId:record.nodeId,required:'a matching displayed receipt node identity'},()=>false,{
            includeAbsent:true,contextual:true,
            reason:'the source nodeId/id fallback inputs could not be linked to the compatible receipt with missing node identity; an absent source alias is diagnostic here, not independently mandatory',
          });
          else {
            const shown=receipts.filter(r=>r.role===record.role).map(r=>r.nodeId).filter(node=>typeof node==='string'&&node.length>0);
            sourceMismatch(record,'nodeId',shown.length?shown:'a displayed source node with the required semantic role',(actual,want)=>array(want)&&want.includes(actual),{contextual:true,includeAbsent:record.nodeId===undefined||record.nodeId===null});
          }
        }
      }
    }
  }
  for(const [i,r] of receipts.entries()){
    const cellMatch=rows.some(row=>row.cells.some(c=>cellMatches(r,c,row)));
    const recordMatch=mandatoryRecords.some(c=>recordMatches(r,c));
    if(cellMatch&&!recordMatch&&Object.hasOwn(r,'recordPredicate')){
      const matches=rows.flatMap(row=>row.cells.filter(cell=>cellMatches(r,cell,row)).map(cell=>({row,cell}))),channels=[];
      const reject=(path,value)=>{
        channels.push({path,observed:value,expected:'a separately owned mandatory-constraint predicate',compare:()=>false,
          reason:'a displayed answer cell has no reviewed consumer for a supplied constraint-predicate claim'});
        if(value&&typeof value==='object')for(const [key,child] of Object.entries(value)){
          const suffix=array(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
          reject(`${path}${suffix}`,child);
        }
      };
      reject(`P.presentation.receipts[${i}].recordPredicate`,r.recordPredicate);
      const checked=factScope(P,['guard:PRESENTATION','guard:CLOSED',...matches.flatMap(({row,cell})=>row.requirementIdsByRole?.[cell.role]??[])],()=>corroborateProjection(P,[],channels));
      failures.push(...checked.failures);
    }
    if(!cellMatch&&!recordMatch){
      const answerCandidate=rows.flatMap(row=>row.cells.map(cell=>({cell,requirementIds:row.requirementIdsByRole?.[cell.role]??[]}))).find(({cell})=>cell.nodeId===r.nodeId);
      const sameNode=mandatoryRecords.filter(c=>c.nodeId===r.nodeId),sameRole=sameNode.filter(c=>c.role===r.role);
      // One node may supply distinct QUERY and TYPE constraints. A vanished
      // TYPE source cannot turn its receipt into a contradiction of QUERY.
      // A wrong-role receipt has a diagnostic peer only when all remaining
      // identity, value and predicate operands independently identify one.
      const rolePeers=sameRole.length?[]:sameNode.filter(c=>constraintIdentity.filter(key=>key!=='role').every(key=>
        r[key]===undefined&&c[key]===undefined||eq(r[key],c[key]))
        &&typeof r.rawValue==='string'&&typeof c.rawText==='string'&&text(r.rawValue)===text(c.rawText)
        &&eq(r.recordPredicate,c.predicate));
      const candidate=(sameRole.length===1?sameRole[0]:!sameRole.length&&rolePeers.length===1?rolePeers[0]:null)||answerCandidate?.cell;
      if(candidate){
        const mismatchStart=failures.length;
        for(const k of constraintIdentity)if(!((r[k]===undefined&&candidate[k]===undefined)||eq(r[k],candidate[k]))){
          const path=`P.presentation.receipts[${i}].${k}`;
          fail(path,r[k],candidate[k]??'absent','historical identity or role differs');
          if(k==='memberIdentityTuple')for(const operand of differingOperands(path,r[k],candidate[k],
            'historical identity tuple operands must equal the independently observed source identity'))fail(operand.path,operand.observed,operand.expected,operand.reason);
        }
        if(text(r.rawValue)!==text(candidate.rawText))fail(`P.presentation.receipts[${i}].rawValue`,r.rawValue,candidate.rawText);
        if(candidate.predicate&&!eq(r.recordPredicate,candidate.predicate))fail(`P.presentation.receipts[${i}].recordPredicate`,r.recordPredicate,candidate.predicate);
        // A matching sibling cannot erase a contradictory supplied receipt.
        // Attribute each failed receipt conjunct to its owning requirement.
        const mismatchChannels=failures.slice(mismatchStart).map(fact=>({...fact,compare:()=>false}));
        factScope(P,['guard:PRESENTATION',...(closesConstraintSource(candidate)||answerCandidate?['guard:CLOSED']:[]),...(candidate.requirementIds??answerCandidate?.requirementIds??[])],()=>corroborateProjection(P,[],mismatchChannels));
        if(candidate.predicate&&!eq(r.recordPredicate,candidate.predicate))sourceMismatch({...candidate,
          sourceFactPaths:{predicate:[`P.presentation.receipts[${i}].recordPredicate`]}},'predicate',candidate.predicate);
      }else{
        // Relax node matching only to explain a refusal. These peers never
        // participate in recordMatches/cellMatches or produce a valid receipt.
        const recordPeers=mandatoryRecords.filter(record=>record&&nonNodeRecordMatches(r,record));
        const answerPeers=rows.flatMap(row=>row.cells.filter(cell=>!Object.hasOwn(r,'recordPredicate')
          &&constraintIdentity.filter(key=>key!=='nodeId').every(key=>r[key]===undefined&&cell[key]===undefined||eq(r[key],cell[key]))
          &&typeof r.rawValue==='string'&&text(r.rawValue)===text(shownValue(cell,row))
          &&sameMember(identityOfCell(r),{identityTuple:row.memberIdentityTuple,identityComplete:true,truncated:false}))
          .map(cell=>({cell,requirementIds:row.requirementIdsByRole?.[cell.role]??[]})));
        const peers=[...recordPeers,...answerPeers.map(({cell,requirementIds})=>({nodeId:cell.nodeId,requirementIds,sourceFactPaths:{nodeId:[`${factPath(cell)}.nodeId`]}}))];
        const nodeIds=[...new Set(peers.map(peer=>peer.nodeId).filter(nonempty))];
        if(nodeIds.length){
          const channels=[{path:`P.presentation.receipts[${i}].nodeId`,observed:r.nodeId,expected:nodeIds,compare:(actual,want)=>nonempty(actual)&&want.includes(actual),reason:'receipt node identity must belong to an independently compatible current source; semantic diagnostic pairing cannot establish source identity'}];
          // Multiple compatible headings/titles do not identify one faulty
          // source. Report source-side operands only for a unique node peer.
          // Only an absent SECTION search route can make another healthy
          // source an ambiguous historical peer. Other failed unique-node
          // relations retain both current-source and receipt operands.
          const searchFailures=absentSectionSearchFailures(r,{includeBoundary:true});
          const unsatisfiedPeers=searchFailures.length?peers.filter(peer=>!receipts.some(shown=>recordMatches(shown,peer))):peers;
          if(nodeIds.length===1)for(const path of new Set(unsatisfiedPeers.flatMap(peer=>peer.sourceFactPaths?.nodeId??[]))){
            const observed=sourceValue(path);if(observed!==undefined)channels.push({path,observed,expected:r.nodeId,compare:eq,reason:'this uniquely compatible source node differs from the displayed receipt node'});
          }
          const checked=factScope(P,['guard:PRESENTATION','guard:CLOSED',...peers.flatMap(peer=>peer.requirementIds??[])],()=>corroborateProjection(P,[],channels));
          failures.push(...checked.failures);
          // Semantic agreement with another node cannot hide the absent
          // inventory operands of this already-failed historical source join.
          failures.push(...searchFailures);closedFailures.push(...searchFailures);
        }else {
          fail(`P.presentation.receipts[${i}]`,r,'current owned cell or constraint','historical source absent');
          // A coordinated role/predicate change can remove every semantic
          // match while leaving one independently identified current source.
          // Explain only that failed relation; diagnostic peers never satisfy
          // recordMatches, establish receipt custody or corroborate the ledger.
          const diagnosticPeers=nonempty(r.nodeId)?sameNode.filter(record=>record.complete===true&&record.predicate&&nonempty(record.role)
            &&!receipts.some(shown=>recordMatches(shown,record))
            &&constraintIdentity.filter(key=>key!=='role').every(key=>
              r[key]===undefined&&record[key]===undefined||eq(r[key],record[key]))
            &&typeof r.rawValue==='string'&&typeof record.rawText==='string'&&text(r.rawValue)===text(record.rawText)):[];
          if(diagnosticPeers.length===1){
            const peer=diagnosticPeers[0],path=`P.presentation.receipts[${i}]`;
            const reason='the unmatched historical receipt role and predicate must agree with its uniquely identified current source';
            const checked=corroborateWitness({channels:[
              {path:`${path}.role`,observed:r.role,expected:peer.role,compare:eq,reason},
              {path:`${path}.recordPredicate`,observed:r.recordPredicate,expected:peer.predicate,compare:eq,reason},
              ...differingOperands(`${path}.recordPredicate`,r.recordPredicate,peer.predicate,reason),
            ]});
            failures.push(...checked.failures);
            if(closesConstraintSource(peer))closedFailures.push(...checked.failures);
            if(checked.failures.length)requirementFailures.push({requirementIds:peer.requirementIds??[],failures:checked.failures});
          }
          const searchFailures=absentSectionSearchFailures(r);
          // An absent optional inventory is a valid SECTION probe. Its failure
          // here is contextual to the unmatched historical receipt, so it must
          // not invalidate that shared ledger value for every prior consumer.
          // Keep the actual membrane reads above and return guard-owned facts.
          failures.push(...searchFailures);closedFailures.push(...searchFailures);
        }
      }
    }
  }
  return {proven:failures.length===0,failures,...(closedFailures.length?{closedFailures}:{}),...(requirementFailures.length?{requirementFailures}:{})};
}
export function historicalChain(P,rows,mandatoryRecords,finishIds) {
  P=factView(P);
  finishIds??=[P?.presentation?.finishId];
  return historicalChainFacts(P,rows,mandatoryRecords,finishIds).proven;
}
