// Host-only dialect adapter for the R3 source reader and the detached proof core.
// No page access and no contract-derived facts. Every raw source is retained in
// the private sidecar. Missing source evidence remains missing or unavailable.
import { isDeepStrictEqual as same } from 'node:util';
import { addressLeaves } from './task-proof-values.mjs';
import { deriveMandatoryRecords } from './task-proof-obligations.mjs';

const copy=value=>structuredClone(value);
const object=value=>value&&typeof value==='object'&&!Array.isArray(value);
const pick=(value,keys)=>Object.fromEntries(keys.filter(key=>Object.hasOwn(value??{},key)).map(key=>[key,copy(value[key])]));
const empty=value=>Array.isArray(value)&&value.length===0;
const present=value=>typeof value==='string'&&value.length>0;
const list=value=>Array.isArray(value)?value:[];
const revision=value=>pick(value,['url','documentGeneration','navigationEpoch']);
const known=value=>value!==undefined&&value!==null&&value!=='';
// An optional fact the reader could not observe is omitted, never supplied as
// null: to the proof core a null leaf is an explicitly unavailable value.
const compact=value=>Object.fromEntries(Object.entries(value).filter(([,item])=>item!==null&&item!==undefined));
/** CORE-3 (ruling DR-77): the tiers that can name a list member's title node, as the reader states them. */
export const TASK_PROOF_TITLE_TIERS=Object.freeze(['heading','itemprop','aria-heading','token']);

// All R3 key reads cover the full observed materialized collection. This is a
// read extent, never a claim that the collection is the complete task universe.
function readRecord(raw) {
  const out=pick(raw,['id','a','b','clock','pageId','documentGeneration','inputGeneration','listId','complete','sequence']);
  if(Number.isSafeInteger(raw?.extent))out.extent={kind:'whole',count:raw.extent};
  else if(object(raw?.extent))out.extent=pick(raw.extent,['kind','count']);
  out.sequence=list(raw?.sequence).map(member=>pick(member,['identityTuple','identityComplete','truncated']));
  return out;
}
function rawReadSame(a,b) {
  return ['a','b','clock','pageId','documentGeneration','inputGeneration','listId','extent','sequence']
    .every(key=>same(a?.[key],b?.[key]));
}

export function adaptTaskProofProducerFacts({projection:raw,readLedger,receipts,finishId,rootPresence,runtimeFacts,measurement,producerFreshness,contract,binding}={}) {
  const diagnostics=[];
  const source=copy({projection:raw??null,readLedger:readLedger??null,receipts:receipts??null,
    finishId:finishId??null,rootPresence:rootPresence??null,runtimeFacts:runtimeFacts??null,measurement:measurement??null,
    producerFreshness:producerFreshness??null});
  if(raw?.schema!=='apc-task-proof-projection.v1')return {projection:null,readLedger:copy(readLedger??null),source,diagnostics:['projection_schema_unavailable']};
  const P=pick(raw,['schema','pageId','documentId','inputGeneration','location']);
  for(const key of ['revisionBefore','revisionAfter','revisionAtProof'])P[key]=revision(raw[key]);
  const a=raw.availability??{},coverage=raw.coverage??{};
  const caps=[...new Set([...list(coverage.capsHit),...list(a.capsHit)])];
  const losses=[...new Set([...list(coverage.parserLosses),...list(a.parserLosses)])];
  const availabilityKeys=new Set(['available','complete','truncated','capped','capsHit','parserLosses','remainingOpaque',
    'rootPresence','address','lists','controls','cells','frames','position','budgetExceeded','discarded','reason',
    'unknown','sourceIncomplete','bindingChangedOrUnavailable','revisionChanged']);
  for(const key of Object.keys(a))if(!availabilityKeys.has(key))losses.push(`unknown_availability:${key}`);
  const coverageKeys=new Set(['documentComplete','allRegionsRead','addressComplete','queryOccurrencesComplete','hiddenControlsRead',
    'openShadowRootsRead','relevantFramesRead','relevantClosedRootsResolved','capsHit','parserLosses','remainingOpaque','closedRootPresence']);
  for(const key of Object.keys(coverage))if(!coverageKeys.has(key))losses.push(`unknown_coverage:${key}`);
  for(const key of ['revisionBefore','revisionAfter','revisionAtProof'])
    if(raw[key]?.navigationPending===true)losses.push(`pending_navigation:${key}`);
  const rejectMirror=reason=>{losses.push(reason);diagnostics.push(reason);};
  const addressRaw=raw.address;
  let sameDocumentTargets=[];
  if(addressRaw?.fragment?.sameDocumentTarget===true&&typeof addressRaw.fragment.raw==='string') {
    try {sameDocumentTargets=[decodeURIComponent(addressRaw.fragment.raw.slice(1))];}catch {diagnostics.push('fragment_target_decode');}
  }
  const address=addressLeaves(addressRaw?.href,{sameDocumentTargets});
  P.address={href:addressRaw?.href,complete:addressRaw?.rawComplete===true&&address.complete,
    sameDocumentTargets};
  if(addressRaw?.rawComplete!==true)diagnostics.push('raw_address_incomplete');
  if(!address.complete)diagnostics.push(...address.losses.map(value=>`address:${value}`));
  // Route roles must come from a producer witness, never from path vocabulary.
  if(Array.isArray(addressRaw?.routeRoles))P.address.routeRoles=copy(addressRaw.routeRoles);
  P.coverage=pick(coverage,['documentComplete','allRegionsRead','hiddenControlsRead','openShadowRootsRead',
    'relevantFramesRead','relevantClosedRootsResolved','capsHit','parserLosses','remainingOpaque']);
  P.coverage.capsHit=copy(caps);P.coverage.parserLosses=losses;
  if(list(a.remainingOpaque).some(opaque=>!list(coverage.remainingOpaque).some(item=>same(item,opaque))))
    P.coverage.remainingOpaque=[...list(P.coverage.remainingOpaque),...copy(a.remainingOpaque)];
  P.coverage.addressComplete=P.address.complete;
  P.coverage.queryOccurrencesComplete=P.address.complete;
  const rawReads=list(readLedger?.reads),reads=rawReads.map(readRecord);
  const matches=rawReads.map((r,i)=>({r,i})).filter(({r})=>rawReadSame(r,raw.read));
  if(matches.length!==1||!present(matches[0]?.r.id))diagnostics.push('final_read_ledger_join_unavailable');
  const finalIndex=matches.length===1?matches[0].i:-1;
  // CORE-4 (the director's FRESHNESS ruling, 11 Oct 2026). The read sequence exists to prove the ANSWER's rows were
  // read fresh. Where the task asks for the first N members (N at most 12) of a list that states rule R's facts as a
  // candidate population, and the whole materialized list (its count equal to the population's stated member count)
  // holds more identities than the core's sequence bound, each read of that list is stated as its requested prefix:
  // the first N identities, extent {kind: 'prefix', count: N}. Members beyond N are not required in the sequence; the
  // core still checks the prefix against the current materialized members and the population's count. N over 12
  // refuses as before; a list within the bound keeps its whole read.
  const firstN=contract?.selection?.kind==='FIRST'&&Number.isSafeInteger(contract.selection.N)&&contract.selection.N>0&&contract.selection.N<=12?contract.selection.N:null;
  const readList=list(raw.lists).find(rawList=>object(rawList)&&rawList.id===raw.read?.listId),stated=readList?.population;
  if(firstN&&object(stated)&&TASK_PROOF_TITLE_TIERS.includes(stated.titleTier)&&stated.main===true&&stated.chrome===false&&stated.nested===false
    &&Number.isSafeInteger(stated.members))for(const [index,read] of reads.entries()){
    if(read.listId!==raw.read.listId||read.extent?.kind!=='whole'||read.sequence.length<=12||read.extent.count!==read.sequence.length
      ||read.extent.count!==stated.members)continue;
    reads[index]={...read,extent:{kind:'prefix',count:firstN},sequence:read.sequence.slice(0,firstN)};
  }
  P.read=finalIndex>=0?copy(reads[finalIndex]):readRecord(raw.read);
  const budgetKnown=a.budgetExceeded===false&&a.discarded===false&&Array.isArray(a.capsHit)&&!a.capsHit.includes('budget');
  P.read.budgetOverrun=budgetKnown?false:true;
  const sameReadComplete=finalIndex>=0&&rawReads[finalIndex].complete===true&&raw.read?.complete===true
    &&readLedger?.complete===true&&rawReads[finalIndex].identityProven===true;
  P.read.coherentComplete=sameReadComplete;
  if(finalIndex>=0)reads[finalIndex]=copy(P.read);
  const ledger={...pick(readLedger,['clock','complete']),reads};
  const root=rootPresence??coverage.closedRootPresence;
  // The gated-finish producer binds its graph to the runtime's own
  // [documentId, revision] tuple, serialized; decode it rather than compare a
  // string to an object (which could never join).
  let rootRevision=null;
  try {const value=typeof root?.revision==='string'?JSON.parse(root.revision):null;
    if(Array.isArray(value)&&value.length===2&&value[0]===P.documentId&&object(value[1]))rootRevision=revision(value[1]);
  } catch {rootRevision=null;}
  const measurementBound=root&&measurement?.complete===true&&measurement.bindingStable===true&&measurement.revisionStable===true
    &&root.measurementSequence===measurement.measurementSequence&&root.pageId===P.pageId
    &&root.documentGeneration===P.revisionAfter.documentGeneration&&root.url===P.address.href
    &&!!rootRevision&&same(rootRevision,P.revisionAfter)&&root.certificationEligible===true;
  const rootTransactionComplete=root?.certificationEligible===true&&root.currentComplete===true&&root.complete===true;
  // An explicit read id must be a real one: undefined===undefined is no join.
  if(rootTransactionComplete&&(typeof root?.atRead==='string'&&present(P.read.id)&&root.atRead===P.read.id||measurementBound)) {
    P.coverage.closedRootPresence={...pick(root,['available','complete','scanFailure','capsHit','pageId','documentGeneration']),
      // The core reviews author roots only (none/open/closed). User-agent
      // roots stay in the private source; they are not author content.
      atRead:P.read.id,hosts:list(root.hosts).filter(host=>host?.rootType!=='user-agent').map(host=>({nodeId:String(host.nodeId),rootType:host.rootType,
        relevance:host.relevance??(typeof host.nearAnswer==='boolean'?(host.nearAnswer?'relevant':'unrelated'):null)}))};
  } else diagnostics.push('current_root_read_join_unavailable');
  P.current=runtimeFacts?{settled:runtimeFacts.navigationPending===false,busy:runtimeFacts.busy,
    wall:runtimeFacts.wall,blockingLayer:runtimeFacts.blocking}:pick(raw.current,['settled','busy','wall','blockingLayer']);
  const regions=list(raw.regions),inMain=id=>regions.some(region=>region.id===id
    &&(region.inMain===true||region.kind==='main'||region.role==='main'));
  const rawMembers=[...list(raw.lists).flatMap(l=>list(l.members)),...list(raw.entity?.sections)];
  // The core reads a cell's section alias through its entity rules only.
  const entityProjection=Boolean(contract?.entity)||contract?.selection?.kind==='ENTITY';
  const cellCache=new WeakMap();
  const cell=rawCell=>{
    if(!object(rawCell))return copy(rawCell);
    if(cellCache.has(rawCell))return cellCache.get(rawCell);
    const out=compact(pick(rawCell,['memberKey','role','rawText','linkText','typedValue','unit','currency','basis','nodeId','ownedByMember','ownerId',
      ...(entityProjection?['entitySectionId']:[]),'structuralSource','datetime','dateReadings','zone','complete']));
    if(empty(out.dateReadings))delete out.dateReadings;
    // CORE-4 (the director's role-name ruling, its class): in the population dialect a cell's machine date is stated
    // only for the roles whose rules read one (the core's dated roles); on any other role no rule reads it, so
    // stating it could only leave an unread leaf behind.
    if(rStated&&!['publication','event','modified','listing_added'].includes(out.role)){delete out.datetime;delete out.dateReadings;delete out.zone;}
    const owners=rawMembers.filter(member=>member.key===rawCell.memberKey&&member.rootNodeId===rawCell.ownerId
      &&list(member.cells).some(sourceCell=>sourceCell.nodeId===rawCell.nodeId&&same(sourceCell,rawCell)));
    if(owners.length===1)out.memberIdentityTuple=copy(owners[0].identityTuple);
    else if(rawCell.memberIdentityTuple)out.memberIdentityTuple=copy(rawCell.memberIdentityTuple);
    else diagnostics.push('cell_identity_owner_join_unavailable');
    out.truncated=rawCell.complete!==true;
    const evidence=list(rawCell.roleEvidence);
    if(object(rawCell.roleEvidence))out.roleEvidence=copy(rawCell.roleEvidence);
    else {
      out.roleEvidence={};
      const props=evidence.filter(e=>e.source==='itemprop'),labels=evidence.filter(e=>e.source==='label');
      // The evidence of the structural source the reader chose, and only that:
      // a labelled pair is witnessed by its label, semantic markup by its property.
      if(props.length===1&&out.structuralSource!=='labelled_pair')out.roleEvidence.itemprop=props[0].value;
      if(labels.length===1&&out.structuralSource!=='semantic_itemprop')out.roleEvidence.label=labels[0].value;
      if(evidence.some(e=>e.source==='conflicting_label')){out.complete=false;diagnostics.push('conflicting_cell_role');}
      if(out.role==='title'&&owners.length===1&&owners[0].titleNodeId===out.nodeId&&out.structuralSource==='literal_displayed')out.roleEvidence.kind='title_field';
    }
    // A requested exact label with a basis is rendered as "<label> (<basis>)".
    // The role and basis are assigned only on that exact rendered string.
    const renderedLabel=out.roleEvidence?.label;
    const exactAttributes=list(contract?.attributes).filter(attr=>typeof attr?.role==='string'
      &&(attr.role==='exact_label'||attr.role.startsWith('exact_label:'))
      &&present(attr.label)&&present(attr.basis)&&renderedLabel===`${attr.label} (${attr.basis})`);
    if(out.structuralSource==='labelled_pair'&&exactAttributes.length===1) {
      out.role=exactAttributes[0].role;out.basis=exactAttributes[0].basis;
      out.roleEvidence={label:exactAttributes[0].label};
    }
    // A locale descriptor marked unavailable cannot become occurrence evidence.
    if(rawCell.localeWitness?.available===true) {
      const witness=rawCell.localeWitness;
      out.localeWitness={nodeId:witness.nodeId,locale:witness.ownLocale,calendar:witness.calendar,
        numberingSystem:witness.numberingSystem,complete:witness.available===true};
    }
    cellCache.set(rawCell,out);return out;
  };
  const zeroTranslate=value=>value==='none'||typeof value==='string'&&/^(?:0(?:px|%)?)(?:\s+0(?:px|%)?){0,2}$/u.test(value);
  const zeroTransform=value=>value==='none'||typeof value==='string'&&/^matrix\(\s*1\s*,\s*0\s*,\s*0\s*,\s*1\s*,\s*0\s*,\s*0\s*\)$/u.test(value);
  // CORE-4: whether the reader states rule R's facts (the population dialect).
  const rStated=list(raw.lists).some(rawList=>object(rawList)&&Object.hasOwn(rawList,'population'));
  P.lists=list(raw.lists).map(rawList=>{
    const out=pick(rawList,['id','ownerId','regionId','candidateCountInRegion','summaryId','sectionId','total','readComplete',
      'prefixCompleteThrough','universeComplete','next','more','undrawn']);
    out.inMain=inMain(rawList.regionId);
    out.endMarker=Array.isArray(rawList.endMarker)?rawList.endMarker.length>0:rawList.endMarker;
    out.members=list(rawList.members).map(member=>({...compact(pick(member,['key','keyKind','identityTuple','identityComplete','truncated',
      'title','titleNodeId','rootNodeId','templateShape','box','ariaPosinset','ariaRowindex','ariaSetsize',
      'ariaRowcount','renderedIndex','materialised','skeleton','undrawn',
      // CORE-4 (the director's ruling on FIRST/ROW): in the population dialect a unique unclassified badge decides
      // nothing (the core reads the page's own marks), so its variance is not stated.
      ...(rStated?[]:['badgeVariance'])])),
      // The reader observes the member's own nearest region; the list's owner
      // is observed from the list. The core compares the two.
      ownerId:Object.hasOwn(member,'populationOwnerId')?member.populationOwnerId:member.ownerId,
      ownerPathLabels:list(member.ownerPathLabels).map(label=>typeof label==='string'?label:label.text),
      markers:list(member.markers).map(marker=>typeof marker==='string'?marker:marker.value),
      typeSources:list(member.typeSources).map(value=>({kind:value.source,value:value.value,nodeId:value.nodeId,
        // CERT8 lane C (DR-122, C5): the itemtype source's completeness and owner (the element that carries it).
        ...(value.complete===true?{complete:true}:{}),...(present(value.ownerId)?{ownerId:value.ownerId}:{})})),
      cells:list(member.cells).map(cell)}));
    // CORE-3 (DR-77). The reader states, per member, the tier that named its title node. Where a list states
    // tiers at all, EVERY member states the field, every member that has a title node states one of the four
    // tiers, and the whole list states ONE tier: a list that does not is not read whole, so no rule can consume
    // its extent (the rest of the page is untouched). The tier is a fact of this read boundary: it stays in the
    // private sidecar (source.projection) for the audit record, and the detached core's channels are unchanged.
    const stated=list(rawList.members).filter(member=>Object.hasOwn(member??{},'titleTier'));
    if(stated.length){
      const titled=list(rawList.members).filter(member=>known(member?.titleNodeId));
      if(stated.length!==list(rawList.members).length||titled.some(member=>!TASK_PROOF_TITLE_TIERS.includes(member.titleTier))
        ||new Set(titled.map(member=>member.titleTier)).size>1){out.readComplete=false;diagnostics.push('list_title_tier_incoherent');}
    }
    const v=rawList.virtualisation,first=rawList.members?.[0]?.position;
    const absentSpacers=empty(v?.spacers),offsetsKnown=zeroTranslate(first?.translate)&&zeroTransform(first?.transform)
      &&['auto','0px','0'].includes(first?.top);
    out.positionFacts={complete:v?.positionMetadataComplete===true};
    out.virtualisation={complete:v?.positionMetadataComplete===true,metadataUnknown:v?.positionMetadataComplete!==true,
      loadPrevious:v?.loadPreviousOrNewer,loadNewer:v?.loadPreviousOrNewer,
      ...(absentSpacers?{leadingSpacer:0,trailingSpacer:0}:{}),...(offsetsKnown?{translateX:0,translateY:0,top:0}:{})};
    // Missing address-position classification is not an empty paging inventory.
    if(Array.isArray(rawList.addressSlice))out.addressSlice=copy(rawList.addressSlice);
    else if(address.complete&&!address.leaves.some(leaf=>['page','offset','cursor'].includes(leaf.path?.[0])))out.addressSlice=[];
    else diagnostics.push('address_paging_classification_unavailable');
    out.pagers=list(rawList.pagers).map(pager=>{
      const p=pick(pager,['ownerId']);
      if(pager.binding==='aria-controls'&&pager.listId===out.id)p.ariaControls=[pager.listId];
      if(pager.binding==='single-list-region'&&pager.listId===out.id){p.regionId=pager.ownerId;p.interveningList=false;}
      if(pager.current?.length===1){p.currentPage=pager.current[0].number;
        if(pager.current[0].state==='page')p.ariaCurrent='page';
        if(pager.current[0].state==='true')p.ariaSelected=true;
        if(pager.current[0].state==='selected')p.nativeSelected=true;}
      return p;
    });
    // The reader lists only item-like blocks (a link and a heading) standing
    // before the list in its region. Their operands are stated, never elided.
    out.interveningBlocks=list(rawList.leadBlocks).map(block=>typeof block==='string'
      ?{nodeId:block,kind:'block',link:true,heading:true,memberCount:0}:copy(block));
    if(Array.isArray(rawList.scopeStatements))out.scopeStatements=copy(rawList.scopeStatements);
    // CORE-4: in the population dialect a total the reader did not observe (null) is not stated: no claim.
    if(rStated&&out.total===null)delete out.total;
    // Likewise a summary the reader did not bind to the list (null) is no claim.
    if(rStated&&out.summaryId===null)delete out.summaryId;
    // CORE-4 (DR-81): the facts rule R reads, as the reader states them; the core alone derives the population.
    if(Object.hasOwn(rawList,'population'))out.population=copy(rawList.population);
    // CERT8 (DR-131): whether any member is titled, as the reader states it; the core consumes a list rule R excludes
    // by this statement and its member count.
    if(Object.hasOwn(rawList,'membersTitled'))out.membersTitled=rawList.membersTitled;
    return out;
  });
  if(Object.hasOwn(raw,'populationRivals'))P.populationRivals=copy(raw.populationRivals);
  // CORE-4 (TYPE ruling): the page's type choices, as the reader states them.
  if(Object.hasOwn(raw,'typeChoices'))P.typeChoices=copy(raw.typeChoices);
  // CORE-4 (the director's ruling 2): the reader's facts of an unread credential form (its own endpoint or not,
  // whether a control holds an address value); the core decides whether CLOSED counts it.
  // A form that holds a credential field, submits elsewhere and holds no address value stays unread for every purpose:
  // none of its controls or fields is stated (the core holds the stated form to those facts and refuses otherwise).
  const unreadForms=[];
  if(rStated){const forms=list(raw.unread).filter(u=>object(u)&&u.kind==='form'&&u.reason==='sensitive_control'&&Object.hasOwn(u,'credential'));
    if(forms.length)P.credentialForms=forms.map(u=>pick(u,['nodeId','credential','here','holdsAddressValue']));
    for(const u of forms)if(u.credential===true&&u.here===false&&u.holdsAddressValue===false&&present(u.nodeId))unreadForms.push(u.nodeId);}
  const inUnreadForm=id=>typeof id==='string'&&unreadForms.some(form=>id===form||id.startsWith(`${form}/`));
  // CORE-4 (D-414 against QUERY's observed route): each text or search control in a form, with its value, its form's
  // method and whether the form submits to this document's own address (origin and path, no fragment).
  if(rStated){
    let current=null;try{current=new URL(raw.address?.href);}catch{current=null;}
    P.searchForms=list(raw.controls).filter(control=>object(control)&&!inUnreadForm(control.nodeId)&&['search','text'].includes(control.type)&&object(control.form)&&typeof control.native?.value==='string').map(control=>{
      let here=false,sameOrigin=false;try{const action=new URL(control.form.action);sameOrigin=!!current&&action.origin===current.origin;here=sameOrigin&&action.pathname===current.pathname&&!action.hash;}catch{here=false;sameOrigin=false;}
      // CERT9 lane e (CERT9-e-1, DR-155): whether the form's action is on this document's own origin, any path.
      // CERT9 lane e (CERT9-e-2, round-2 review fix): the control's own name, the parameter it submits its value under,
      // as the reader states it (stated only when the control has one; the core binds a control to a leaf by it).
      return {nodeId:String(control.nodeId),value:control.native.value,method:String(control.form.method??''),here,sameOrigin,form:String(control.form.nodeId??''),
        ...(typeof control.name==='string'&&control.name?{name:control.name}:{})};
    });
    // CERT8 lane C (DR-122, C1): the search form's own leaves, as the reader stated them per form that holds a text
    // or search input (one entry per leaf control, named by its form). Facts only; the core tells the submitting
    // form (the one whose text value is the query) and claims the leaves it matches.
    {const seenForms=new Set(),leaves=[];
      for(const control of list(raw.controls)){
        const form=control.form;
        if(!object(form)||!Array.isArray(form.formLeaves)||seenForms.has(form))continue;
        seenForms.add(form);
        if(!present(form.nodeId)||inUnreadForm(form.nodeId))continue;
        for(const leaf of form.formLeaves)if(object(leaf)&&present(leaf.name)&&typeof leaf.value==='string'
          &&['hidden','select','radio','checkbox'].includes(leaf.kind)&&present(leaf.nodeId))
          leaves.push({form:String(form.nodeId),name:String(leaf.name),value:leaf.value,kind:leaf.kind,nodeId:String(leaf.nodeId)});
      }
      if(leaves.length)P.formLeaves=leaves;}
    // CERT8 lane C (DR-122, C3): the host's record states the load-time witness held for this finish: every op
    // since the load is extent-only and at least one by the witness's own basis. Document-level facts only; the
    // core claims a select or radio of the search form by it (its comparison is the host's, clause by clause).
    {const marks=producerFreshness?.inputDispatches;
      if(marks?.completeForTask===true&&Array.isArray(marks.marks)&&marks.marks.length
        &&marks.marks.every(mark=>mark?.effect==='extent-only')&&marks.marks.some(mark=>mark?.basis==='load-witness'))
        P.loadWitnessHeld=true;}
    // DR-159 (the director's ruling, 17 Oct 2026): the host's statement, from the owner's own record since the task was
    // bound, that the agent issued no state-changing op before this document (nothing it chose could have been kept
    // by the site and restored at this load). Stated only where the host states none over a complete record; the core
    // applies load-state neutrality only by this fact.
    {const agent=producerFreshness?.agentState;
      if(agent?.source==='owner.ops'&&agent.completeForTask===true&&agent.none===true&&Array.isArray(agent.before)&&agent.before.length===0)
        P.agentStateUnchanged=true;}
  }
  P.cells=list(raw.cells).map(cell);
  const summaries=Array.isArray(raw.summaries)?raw.summaries:Array.isArray(raw.summary)?raw.summary:raw.summary?[raw.summary]:[];
  if(Array.isArray(raw.summaries)&&raw.summary!==null&&raw.summary!==undefined
    &&!same(raw.summary,raw.summaries.length===1?raw.summaries[0]:raw.summaries))rejectMirror('summary_alias_disagrees');
  P.summary=summaries.map(summary=>{
    // DR-164 (CERT9 final review): the start of a range of positions the summary states (rangeStart, stated by the
    // reader only where it reads a range); the core refuses FIRST and L2 where the bound summary's start is not 1.
    // DR-166 (item small 2): the number of results a single "Showing N of M" says the page shows (shownCount, stated
    // by the reader only where it reads one); the core refuses L5 where the bound summary, on screen, shows fewer
    // results than were answered.
    const out=compact(pick(summary,['id','nodeId','ownerId','text','count','noun','quotedQuery','complete','values','entitySectionId','rangeStart','shownCount']));
    out.rawText=summary.text;out.notices=copy(summary.fallbackSignals??summary.notices??[]);out.inMain=inMain(summary.ownerId);
    const owners=list(raw.lists).filter(l=>l.summaryId===summary.id&&l.ownerId===summary.ownerId);
    // CERT9 lane a (DR-146 read 1): in the population dialect the reader claims for a qualifying list the summaries of
    // the nearest enclosing region that states some (DR-141). The claim binds when it is corroborated: exactly one
    // list claims this summary and that list's owner lies inside the summary's owner region (document paths, so a
    // proper prefix). The core checks the binding again (ownership, populationChecks) and never takes such a summary's
    // count as the population's owner.
    const claims=list(raw.lists).filter(l=>object(l)&&l.summaryId===summary.id);
    const inside=rStated&&claims.length===1&&present(summary.ownerId)&&present(claims[0].ownerId)&&present(claims[0].id)
      &&claims[0].ownerId.startsWith(`${summary.ownerId}/`);
    if(owners.length===1)out.listId=owners[0].id;
    else if(inside)out.listId=claims[0].id;
    else if(summary.listId)out.listId=summary.listId;
    return out;
  });
  P.heading={h1:list(raw.heading).filter(h=>/(?:^|\/)(?:shadow:)?h1:\d+$/u.test(h.nodeId??'')).map(h=>
    ({...pick(h,['nodeId','ownerId','text','complete']),rawText:h.text}))};
  // CORE-4 (the director's ruling D): in the population dialect a first-level heading whose region holds the one list
  // that states rule R's facts as a candidate is that population's heading: its scope is stated (listId), as the
  // reader's region alone (an ancestor of the list) names no population. The core still requires the list it selects.
  if(rStated){
    const candidates=list(raw.lists).filter(rawList=>object(rawList?.population)&&TASK_PROOF_TITLE_TIERS.includes(rawList.population.titleTier)
      &&rawList.population.main===true&&rawList.population.chrome===false&&rawList.population.nested===false&&rawList.population.members>=3);
    const target=candidates.length===1&&present(candidates[0].id)?candidates[0].id:null;
    if(target)for(const heading of P.heading.h1)if(present(heading.ownerId)&&target.startsWith(`${heading.ownerId}/`))heading.listId=target;
  }
  P.title={segments:[]};
  if(typeof raw.title==='string'&&raw.title.length){
    // The document title is no displayed node. It is owned only when exactly one
    // displayed first-level heading repeats its whole text; that heading's node
    // and owner are then the segment's own (never a second independent witness).
    const ownership=raw.titleOwnership,owners=list(ownership?.owners).filter(owner=>owner?.kind==='h1'&&present(owner.nodeId)&&present(owner.ownerId));
    const headings=owners.length===1?P.heading.h1.filter(h=>h.nodeId===owners[0].nodeId&&h.ownerId===owners[0].ownerId
      &&h.complete===true&&h.text===ownership.text):[];
    if(object(ownership)&&ownership.complete===true&&present(ownership.text)&&headings.length===1)
      P.title.segments.push({nodeId:owners[0].nodeId,ownerId:owners[0].ownerId,text:ownership.text,rawText:ownership.text,complete:true});
    // CORE-4: where the lists state rule R's facts, a document title that no displayed heading owns is not stated at
    // all: it can witness nothing (it would be incomplete) and states no restriction; stating it only refused closure.
    else{if(!rStated)P.title.segments.push({text:raw.title,rawText:raw.title,complete:false});diagnostics.push('document_title_ownership_unavailable');}
  }
  // A current navigation item names this document when its target resolves to
  // the current address. Only then, and only with one list in the document,
  // does it address that list's population.
  const soleList=P.lists.length===1&&P.lists[0].inMain===true&&present(P.lists[0].id)?P.lists[0]:null;
  const sameDocument=target=>{try{const a=new URL(target),b=new URL(P.address.href);
    return a.origin===b.origin&&a.pathname===b.pathname&&a.search===b.search;}catch{return false;}};
  // A pager's own current page is its list's paging state (pagers[] carries
  // it to the logical-start rule); it is not a section of the site.
  P.currentNav=list(raw.currentNav).filter(nav=>nav?.inPager!==true).map(nav=>{
    const out=compact(pick(nav,['nodeId','ownerId','complete']));
    if(typeof nav.text==='string'){out.label=nav.text;out.rawText=nav.text;}
    if(nav.state!==undefined&&nav.state!==null)out.ariaCurrent=nav.state==='true'?true:nav.state==='false'?false:nav.state;
    if(soleList&&nav.visible===true&&['page','true'].includes(nav.state)&&present(nav.target)&&sameDocument(nav.target))out.listId=soleList.id;
    return out;
  });
  const load=producerFreshness?.documentLoad,marks=producerFreshness?.inputDispatches;
  const docCommitted=load?.currentDocumentBinding===true&&load.renderableMainDocumentResponse===true
    &&load.loadedAddress===P.address.href&&load.documentGeneration===P.revisionAfter.documentGeneration
    &&known(load.requestId)&&Number.isFinite(load.startedAtMs)&&marks?.completeForTask===true
    &&Array.isArray(marks.marks)&&!marks.marks.some(mark=>mark.otherScopeProven!==true&&mark.effect!=='extent-only'
      &&(!Number.isFinite(mark.dispatchedAtMs)||mark.dispatchedAtMs>=load.startedAtMs));
  const controlPath=control=>{
    if(!present(control?.name)||typeof control?.native?.value!=='string')return null;
    try {const u=new URL(P.address.href);u.search=`${encodeURIComponent(control.name)}=${encodeURIComponent(control.native.value)}`;u.hash='';
      const parsed=addressLeaves(u.href);return parsed.complete&&parsed.leaves.length===1?parsed.leaves[0].path:null;
    }catch{return null;}
  };
  const committedPath=control=>{
    const form=control.form,path=controlPath(control);
    if(!docCommitted||!P.address.complete||form?.complete!==true||form.method!=='get'||!path
      ||control.stateFrom!=='native'||control.complete!==true||control.disabled!==false||control.indeterminate!==false
      ||control.defaultValue!==control.native.value)return null;
    try {const action=new URL(form.action),loaded=new URL(load.loadedAddress);
      if(action.origin!==loaded.origin||action.pathname!==loaded.pathname||action.hash)return null;
    }catch{return null;}
    const matches=address.leaves.filter(leaf=>same(leaf.path,path)&&leaf.value===control.native.value);
    if(matches.length!==1||matches[0].multiplicity!==1)return null;
    // Default/current equality is required over the complete successful scalar
    // form inventory. Unsupported controls and duplicate paths stay unknown.
    if(!Array.isArray(form.controls)||!form.controls.length||!form.controls.every(field=>{
      if(field.disabled===true||!field.name)return true;
      if(!['search','text','date','hidden'].includes(field.type)||typeof field.value!=='string'||field.defaultValue!==field.value)return false;
      const p=controlPath({name:field.name,native:{value:field.value}});
      return p&&address.leaves.filter(leaf=>same(leaf.path,p)&&leaf.value===field.value&&leaf.multiplicity===1).length===1;
    }))return null;
    return path;
  };
  const roleLabel=value=>typeof value==='string'?value.toLowerCase().replace(/[-_]+/gu,' ').replace(/\s+/gu,' ').replace(/:$/u,'').trim():'';
  const sourceControl=new Map(),controls=list(raw.controls),fieldIds=new Set(list(raw.fields).map(field=>field.id));
  for(const field of list(raw.fields)) {
    const matching=controls.filter(control=>control.id===field.id);
    if(matching.length!==1||!same(pick(field,Object.keys(matching[0])),matching[0])
      ||!same(field.roleEvidence,matching[0].labels))rejectMirror('field_alias_disagrees');
  }
  P.controls=[];P.fields=[];
  let searchUnbound=false;
  // Reviewed state channels only. A control the core cannot account for still
  // refuses there, on its own state, not on an unreviewed reader field.
  const option=item=>compact(pick(item,['label','value','selected']));
  const stateRecord=(control,committed)=>{
    const out=compact(pick(control,['id','nodeId','ownerId','label','groupLabel','stateFrom','disabled','indeterminate','complete','staged','awaitingGo']));
    out.native=compact(pick(control.native,['value','checked','selected']));
    const aria=compact(pick(control.aria,['checked','selected','value','valueText']));
    if(Object.keys(aria).length)out.aria=aria;
    out.committed=committed;out.truncated=control.complete!==true;
    if(list(control.optionUniverse).length){
      out.selectedOptions=list(control.selectedOptions).map(option);out.optionUniverse=list(control.optionUniverse).map(option);
      out.optionUniverseComplete=control.optionUniverseComplete===true;
    }
    if(['include','exclude','only'].includes(control.polarity))out.polarity=control.polarity;
    // CORE-4 (ruling B): the control's document-load state as the reader read it from its own defaults, and (in the
    // population dialect) its native kind, which the load-state rule reads.
    if(['default','changed','unknown'].includes(control.loadState))out.loadState=control.loadState;
    if(rStated&&typeof control.type==='string')out.controlType=control.type;
    // CERT8 lane C (DR-122, C3): the choice controls' DOM-stated defaults, as the reader read them (a select's
    // default selection, a checkbox or radio's defaultChecked). Facts for CLOSED's option-universe rule.
    if(rStated&&typeof control.defaultSelected==='string')out.defaultSelected=control.defaultSelected;
    if(rStated&&typeof control.defaultChecked==='boolean')out.defaultChecked=control.defaultChecked;
    return out;
  };
  for(const control of controls) {
    // A form's own unnamed submit trigger is not population state. It stays in
    // the private source; it is neither claimed nor offered as a restriction.
    if(control.actionOnly===true)continue;
    if(inUnreadForm(control.nodeId??control.id))continue;
    const path=committedPath(control),value=control.native?.value;
    const out=pick(control,['id','nodeId','ownerId','entitySectionId','label','stateFrom','disabled','indeterminate','complete']);
    out.native={value};out.value=value;out.rawText=value;out.truncated=control.complete!==true;
    out.committed=!!path;out.staged=path?false:control.staged;out.awaitingGo=path?false:control.awaitingGo;
    out.documentId=P.documentId;
    const dateRole=['check_in','check_out'].find(role=>roleLabel(control.label)===role.replace('_',' '));
    if(control.type==='date'&&dateRole) {
      out.role=dateRole;out.predicate={kind:'DATEFIELD',role:dateRole,want:value};
      out.combobox=false;
      if(path)out.addressBinding={role:dateRole,path};
      P.fields.push(out);sourceControl.set(out,control);
      continue;
    }
    const summary=P.summary.filter(summary=>summary.ownerId===control.entitySectionId&&summary.quotedQuery===value);
    if(control.type==='search'&&path&&summary.length===1&&controls.filter(item=>item.type==='search').length===1) {
      // The dedicated QUERY schema consumes scalar state and its address
      // binding. Native disabled=false was required above; labels and the
      // source role remain in the exact source snapshot, not a second channel.
      // CERT r3: the search source is owned by the form that binds the query. The reader states that form as the
      // control's owner; the core admits a form owner only with an independent semantic scope, and that scope is
      // the list of the one results summary that quotes this query in the control's region. Stated so, the form
      // is an entity the QUERY obligation reads, and a frame element inside it is derived related by the core.
      // Without that summary's list the earlier statement stands (the control's region as owner).
      const formOwner=present(control.form?.nodeId)&&control.ownerId===control.form.nodeId&&present(summary[0].listId)
        ?{ownerId:control.ownerId,listId:summary[0].listId}:{ownerId:control.entitySectionId};
      P.search={...pick(out,['id','nodeId','stateFrom','indeterminate','complete','native','value','rawText','truncated',
        'committed','staged','awaitingGo']),...formOwner,addressBinding:{role:'query',path}};
      sourceControl.set(P.search,control);
      // A dedicated search source carries this control into QUERY and CLOSED.
      // It is not duplicated as a different unresolved generic restriction.
      continue;
    }
    if(control.type==='search')searchUnbound=true;
    const retained=stateRecord(control,out.committed);
    if(fieldIds.has(control.id))P.fields.push(retained);else P.controls.push(retained);
    sourceControl.set(retained,control);
  }
  P.records=[];
  // R3 records mirrors summary/chips; their canonical typed inventories below
  // retain the same actual sources rather than a second unclassified alias.
  for(const record of list(raw.records)) {
    const summary=summaries.find(summary=>record.id===summary.id),chip=list(raw.chips).find(chip=>record.id===chip.id);
    if(summary) {
      if(!same(record,{...summary,kind:'summary',predicate:null})){
        rejectMirror('summary_record_alias_disagrees');P.records.push(copy(record));
      }
    } else if(chip) {
      if(!same(record,chip)){rejectMirror('chip_record_alias_disagrees');P.records.push(copy(record));}
    } else P.records.push(copy(record));
  }
  for(const key of ['chips','scopes'])P[key]=copy(raw[key]??[]);
  // Native form owners remain structural identities when their control becomes
  // a dedicated search source or an action-only control is omitted from state.
  // State these from the observed controls, never from a frame's within claim.
  if(list(raw.frames).length){
    const formOwners=[...new Set(controls.map(control=>control.form?.nodeId).filter(present))];
    if(formOwners.length)P.formOwners=formOwners.map(nodeId=>({nodeId}));
  }
  // Frame elements as facts only: rendered or not (and why not), and the
  // projection entities that contain the element. The judge derives relevance.
  P.frames=list(raw.frames).map(frame=>({nodeId:frame.nodeId,rendered:frame.rendered!==false,
    ...pick(frame,['frameId','targetId']),
    ...(frame.rendered===false&&['no-box','hidden'].includes(frame.notRendered)?{notRendered:frame.notRendered}:{}),
    within:list(frame.within).filter(id=>typeof id==='string')}));
  P.shadowHosts=list(raw.shadowHosts).map(host=>({id:host.nodeId,readable:host.read===true,relevance:host.relevance??host.relevant}));
  const sections=list(raw.entity?.sections);
  if(raw.entity!==null&&raw.entity!==undefined)P.entity=sections.length===1?{...pick(sections[0],['key','keyKind','identityTuple','identityComplete','truncated','rootNodeId','sectionId','sectionKind','ownershipComplete']),
    identityNodes:list(sections[0].headings).map(h=>pick(h,['nodeId','text','rawText','ownerId','entitySectionId','kind','complete','identifying'])),
    addressPairs:[],cells:list(sections[0].cells).map(cell)}:copy(raw.entity);
  if(raw.entity&&!P.entity?.identityComplete)diagnostics.push('entity_identity_not_produced');
  if(P.fields.some(field=>field.committed!==true))diagnostics.push('field_commit_and_echo_not_produced');
  if(searchUnbound)diagnostics.push('search_commit_and_address_binding_not_produced');
  const inputReceipts=Array.isArray(receipts)?receipts:list(raw.presentation?.frameReceipts);
  const currentSources=new Map();
  const remember=(nodeId,source)=>{if(present(nodeId)){if(!currentSources.has(nodeId))currentSources.set(nodeId,[]);currentSources.get(nodeId).push(source);}};
  for(const summary of summaries)remember(summary.nodeId,summary.source);
  for(const heading of list(raw.heading))remember(heading.nodeId,heading.source);
  for(const section of sections)for(const heading of list(section.headings))remember(heading.nodeId,heading.source);
  for(const control of controls)remember(control.nodeId,control.source);
  for(const nav of list(raw.currentNav))remember(nav.nodeId,nav.source);
  // The members whose own cells the answer displays are the answered members
  // for the record inventory (a window date is mandatory for those members).
  const shownTuples=new Map();
  for(const receipt of inputReceipts)if(typeof receipt?.sourceKind!=='string'&&object(receipt.memberIdentityTuple)
    &&list(raw.cells).some(sourceCell=>sourceCell.nodeId===receipt.nodeId&&sourceCell.memberKey===receipt.memberKey))
    shownTuples.set(JSON.stringify(receipt.memberIdentityTuple),copy(receipt.memberIdentityTuple));
  const shownRows=[...shownTuples.values()].map(memberIdentityTuple=>({memberIdentityTuple}));
  let mandatory=[];
  // The core returns read-only views of its own snapshot; keep plain copies.
  try {mandatory=contract?JSON.parse(JSON.stringify(deriveMandatoryRecords(contract,P,{binding,rows:shownRows}))):[];}
  catch{mandatory=[];diagnostics.push('mandatory_source_inventory_unavailable');}
  const mandatoryNodes=new Set(mandatory.map(record=>record.nodeId).filter(present));
  const converted=inputReceipts.flatMap(receipt=>{
    const out=compact(pick(receipt,['finishId','rawValue','role','memberIdentityTuple','ownerId',...(entityProjection?['entitySectionId']:[]),'recordPredicate',
      'nodeId','inputGeneration','inView','hitTest','complete','truncated','capsHit','covered']));
    out.strictRevision=revision(receipt.strictRevision);
    if(typeof receipt.uncovered==='boolean')out.covered=out.covered===true||!receipt.uncovered;
    let receiptAdverse=receipt.truncated===true||list(receipt.capsHit).length>0||receipt.discarded===true
      ||receipt.budgetExceeded===true||receipt.available===false||receipt.bindingChangedOrUnavailable===true||receipt.revisionChanged===true
      ||!present(String(runtimeFacts?.generationAtProof??''))||receipt.bindingGeneration!==runtimeFacts.generationAtProof;
    if(receiptAdverse)out.complete=false;
    if(receipt.valueComplete===true&&receipt.complete===true){
      if(!Object.hasOwn(out,'truncated'))out.truncated=false;
      if(!Object.hasOwn(out,'capsHit'))out.capsHit=[];
    }
    const rawCells=list(raw.cells).filter(sourceCell=>sourceCell.nodeId===receipt.nodeId&&sourceCell.role===receipt.role
      &&sourceCell.ownerId===receipt.ownerId&&sourceCell.rawText===receipt.cellRawValue
      &&same(sourceCell.roleEvidence,receipt.roleEvidence));
    if(rawCells.length===1) {
      const target=cell(rawCells[0]);out.role=target.role;
      if(target.memberIdentityTuple&&!same(target.memberIdentityTuple,receipt.memberIdentityTuple)
        ||receipt.memberKey!=null&&receipt.memberKey!==rawCells[0].memberKey){out.complete=false;receiptAdverse=true;}
    } else if(receipt.memberKey!=null) {
      out.complete=false;receiptAdverse=true;
    }
    const rawSource=receipt.source;
    const sameSource=!receiptAdverse&&rawSource?.complete===true&&receipt.sourceComplete===true&&receipt.valueComplete===true
      &&(currentSources.get(receipt.nodeId)??[]).some(current=>same(current,rawSource));
    // A displayed cell is its own current source: the exact cell join above
    // (node, role, owner, whole text, role evidence, member identity) stands.
    const sameCell=!receiptAdverse&&rawCells.length===1&&receipt.valueComplete===true&&receipt.complete===true;
    // Derived constraint roles retain the exact captured node structure, value,
    // owner, native form state and label evidence. A same-node changed role or
    // changed field state cannot be decorated into a current receipt.
    const derived=sameSource||sameCell?mandatory.filter(record=>record.nodeId===receipt.nodeId&&record.rawText===receipt.rawValue
      // CERT r3: a source owned by its form (the search source) joins by the form its own captured source names.
      &&[receipt.ownerId,rawSource?.ownerId,...(present(rawSource?.form?.nodeId)?[rawSource.form.nodeId]:[])].includes(record.ownerId)).map(record=>({
        ...pick(out,['finishId','rawValue','nodeId','inputGeneration','inView','hitTest','covered','strictRevision']),
        ...pick(record,['role','ownerId','memberIdentityTuple','entitySectionId','listId','frameId','documentId']),
        recordPredicate:copy(record.predicate),complete:true,truncated:false,capsHit:[],
      })):[];
    // A constraint-source receipt is display evidence the engine offers, not a
    // value the agent claimed. It serves the mandatory record it exactly joins;
    // one that joins none is not presented, unless a mandatory record names its
    // node: then the stale or changed receipt stays and refuses.
    if(typeof receipt.sourceKind==='string')return derived.length?derived:mandatoryNodes.has(receipt.nodeId)?[out]:[];
    // Do not introduce an untyped second alias for a source represented solely
    // as a mandatory record. Actual cell receipts keep their own identity.
    return rawCells.length?[out,...derived]:derived.length?derived:[out];
  });
  P.presentation={finishId,complete:inputReceipts.some(receipt=>typeof receipt.sourceKind!=='string')&&converted.length>0
    &&converted.every(receipt=>receipt.complete===true),receipts:converted};
  // The reader's answerOccurrences are display matches, not an independently
  // typed cell inventory. Receipt matching above retains their source values.
  const receiptAliases=list(raw.presentation?.frameReceipts).map(receipt=>pick(receipt,['rawValue','nodeId','memberKey','role','ownerId','complete']));
  if(Array.isArray(raw.answerOccurrences)&&!same(raw.answerOccurrences,receiptAliases))rejectMirror('answer_occurrence_alias_disagrees');
  P.answerOccurrences=[];
  // CERT r3. Containment is DOM ancestry against every entity THIS projection states. The reader names the scopes,
  // lists, member roots, control forms and entity sections on a frame element's ancestor chain; the entities the
  // core can find read by an obligation are all the identities stated here (the list's owner and region, a summary,
  // the search source and its form, a section, a displayed source), under the same identity fields the core reads.
  // Node identities are document paths, so an entity contains the frame element exactly when its identity is a
  // proper prefix of the frame's. Each such entity is added: an omitted container would be an incomplete fact.
  const identityFields=new Set(['id','nodeId','rootNodeId','ownerId','regionId','listId','sectionId','entitySectionId','summaryId','populationScope']);
  const statedIdentities=new Set();
  const collectIdentities=(value,depth=0)=>{
    if(!value||typeof value!=='object'||depth>16)return;
    for(const [key,child] of Object.entries(value)){
      if(identityFields.has(key)&&present(child))statedIdentities.add(child);
      else if(child&&typeof child==='object')collectIdentities(child,depth+1);
    }
  };
  for(const [key,value] of Object.entries(P))if(key!=='frames'&&key!=='coverage')collectIdentities({[key]:value});
  P.frames=P.frames.map(frame=>!present(frame.nodeId)?frame:{...frame,within:[...new Set([...frame.within,
    ...[...statedIdentities].filter(identity=>frame.nodeId.startsWith(`${identity}/`)).sort((a,b)=>a.length-b.length||(a<b?-1:a>b?1:0))])]});
  // A frame element stated as a frame fact is judged by the core (frameAccount): it derives from the
  // obligations whether the frame is related, and requires this completeness to agree with that derivation.
  // The adapter cannot know which entities an obligation will read, so it states the completeness of
  // everything else: the frames flag and the opaque region of a stated frame element (the reviewed kinds,
  // one per frame fact) are left to the core. A related frame then refuses twice there, by its own unread
  // region and by this statement; any other opaque region, cap or loss is incomplete here as before.
  const frameFacts=new Set(P.frames.map(frame=>frame.nodeId).filter(present));
  const frameRegion=region=>object(region)&&['frame','frame-not-rendered'].includes(region.kind)&&frameFacts.has(region.nodeId);
  const opaqueBeyondFrames=list(P.coverage.remainingOpaque).filter(region=>!frameRegion(region));
  const coverageComplete=['documentComplete','allRegionsRead','hiddenControlsRead','openShadowRootsRead',
    'relevantFramesRead','relevantClosedRootsResolved','addressComplete','queryOccurrencesComplete']
    .every(key=>P.coverage[key]===true||key==='relevantFramesRead'&&frameFacts.size>0&&frameFacts.size===P.frames.length);
  const adverse=a.unknown===true||a.discarded===true||a.truncated===true||a.capped===true||a.budgetExceeded===true
    ||a.sourceIncomplete===true||a.bindingChangedOrUnavailable===true||a.revisionChanged===true;
  P.availability={available:a.available===true&&!adverse,complete:a.available===true&&!adverse&&coverageComplete
    &&empty(caps)&&empty(losses)&&empty(opaqueBeyondFrames),truncated:a.truncated===true,
    capsHit:copy(caps),parseLoss:losses.length>0||!address.complete};
  return {projection:P,readLedger:ledger,source,diagnostics:[...new Set(diagnostics)]};
}
