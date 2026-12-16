import { createHash, randomBytes } from 'node:crypto';

import { capturedAttemptJournalSourceActionMethods, isAttemptJournal } from './attempt-journal.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { bindColdFlowSourceActionContext } from './cold-flow.mjs';
import { compileStructuredSourceActionAdmission } from './structured-source-action-admission.mjs';
import { captureStructuredSourceActionOperation, snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';
import { executeStructuredClientFlowOperationPredicateRead } from './structured-source-fetch-read.mjs';
import { VerifiedReadEngine } from './verified-read-engine.mjs';
import { bindAuthenticatedMediatedSourceEffectSession } from './web-auth.mjs';
import { signCanonicalJsonDsse, verifyCanonicalJsonDsse } from './dsse-ed25519.mjs';
import { authenticatedDeploymentAccountBindingSha256, authenticatedDeploymentSessionBindingSha256,
  validateAuthenticatedDeploymentWitness } from './authenticated-deployment-witness.mjs';
import { AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES as TRANSPORT,
  AUTHENTICATED_SESSION_TRANSPORT_KINDS, requireAuthenticatedSessionTransport } from './authenticated-session-transport-capability.mjs';
import { MAX_VERIFIED_READ_RESPONSE_BYTES } from './read-policy.mjs';
import { requestSettlement } from './pure/request-contract.mjs';
import { pollRequestObservation } from './request-observation-poll.mjs';
import { requestApprovalDisplay } from './request-approval-display.mjs';
import { requestContractDigest } from './declared-read-predicate.mjs';
import { consumeRequestApprovalGrant } from './request-approval-gate.mjs';
import { requiresRequestHumanApproval } from './request-operation-scope.mjs';
import { publicSourceActionChild } from './request-public-view.mjs';

const SOURCE_KEYS = ['forgeInput','operationCatalog','writeOperationId','writeArguments',
  'readOperationId','readArguments','trustedKeyIds'];
const SESSION_SCOPE_KEYS=['flowId','operationId','sessionGeneration','ownerGeneration','inputSha256','sessionScopeId'];
const TERMINAL = new Set(['postcondition_observed','unknown_outcome','expired','reauth_required','failed','unsupported']);
const POST_INTENT = new Set(['dispatch_intent_durable','dispatching','verifying']);
// Only #resume can mint these execution-local capabilities. The transport
// consumes one by identity; there is no public callback/issuer registration.
const SOURCE_ACTION_DISPATCH_FENCES = new WeakMap();
const PAYLOAD_TYPE = 'application/vnd.apc.source-action-capability.v1+json';
const encode = value => canonicalJson(value, {maxDepth:256,maxNodes:2_000_000,maxBytes:128*1024*1024});
const clone = value => JSON.parse(encode(value));
const sha256 = value => createHash('sha256').update(value).digest('hex');
const digest = (domain,value) => sha256(`${domain}\0${encode(value)}`);
const same = (left,right) => encode(left)===encode(right);
function freeze(value) {
  if (value && typeof value==='object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze); Object.freeze(value);
  }
  return value;
}
export class SourceActionRuntimeError extends Error {
  constructor(code) { super('source action cannot continue under its current binding');
    this.name='SourceActionRuntimeError';this.code=code;this.automaticRedispatch=false; }
}
function fail(code) { throw new SourceActionRuntimeError(code); }
function statuses(value) {
  if (!Array.isArray(value) || value.length<1 || value.length>32
    || value.some((item,index)=>!Number.isInteger(item)||item<100||item>599||index>0&&value[index-1]>=item)) {
    fail('source_action_statuses_invalid');
  }
  return value;
}
function status(durable,phase,extra={}) {
  return freeze({schema:'apc-source-action-status.v1',kind:'source_action',jobId:durable.jobId,
    capabilityId:durable.capabilityId,status:phase,automaticRedispatch:false,...extra});
}

/** Internal transport bridge, loaded lazily by web-auth after module startup.
 * A forged token, copied request, or different session cannot supply a fence.
 * The returned synchronous assertion has no transport or mutation authority. */
export function consumeSourceActionDispatchFence(token, session, request) {
  const record=SOURCE_ACTION_DISPATCH_FENCES.get(token);
  if (!record || record.session!==session || record.request!==request) {
    fail('source_action_dispatch_fence_invalid');
  }
  SOURCE_ACTION_DISPATCH_FENCES.delete(token);
  record.assertCurrent();
  return record.assertCurrent;
}

/** Private implementation component of VerifiedActionEngine. It does not
 * accept caller request bytes, callbacks, clocks, response data or graphs. */
export class SourceActionRuntime {
  #journal; #database; #signer; #ownerGeneration; #lifetime; #sessions;
  #reads; #jobs=new Map(); #closed=false; #onSettled;
  constructor({journal,signer,ownerGeneration,approvalLifetimeMs,sessions,onRequestSettled=null}) {
    if (!isAttemptJournal(journal)) fail('source_action_journal_invalid');
    this.#database=journal.database;
    this.#journal=Object.freeze(Object.fromEntries(Object.entries(capturedAttemptJournalSourceActionMethods())
    .map(([name,method])=>{
      return [name,(...args)=>{
        if (journal.database!==this.#database) fail('source_action_journal_changed');
        return Reflect.apply(method,journal,args);
      }];
    })));
    this.#signer=signer;this.#ownerGeneration=ownerGeneration;this.#lifetime=approvalLifetimeMs;
    this.#sessions=sessions;this.#reads=new VerifiedReadEngine({signer,journal});
    this.#onSettled=typeof onRequestSettled==='function'?onRequestSettled:null;
  }
  owns(jobId) {
    this.#live();
    return this.#journal.readSourceActionJob(jobId)!==null
      || this.#journal.readJob(jobId)?.publicState?.kind==='source_action';
  }
  #live() { if (this.#closed) fail('source_action_runtime_closed'); }
  #sessionLink(jobId, context = null) {
    const link=this.#journal.readSourceSessionActionLinkForJob(jobId);
    if (!link) {
      if (context) fail('source_session_action_link_missing');
      return null;
    }
    if (!context) fail('source_session_action_owner_required');
    if (context.scope.sourceActionJobId!==jobId) fail('source_session_action_link_detached');
    for (const key of SESSION_SCOPE_KEYS) {
      if (link[key]!==context.scope[key]) fail('source_session_action_link_detached');
    }
    const durable=this.#journal.readJob(jobId),source=this.#journal.readSourceActionJob(jobId);
    if (durable?.capabilityId!==link.capabilityId || source?.capabilityId!==link.capabilityId
      || durable?.sessionScopeId!==link.sessionScopeId || durable.ownerGeneration!==link.ownerGeneration
      || durable.inputSha256!==link.admissionSha256 || source?.admissionSha256!==link.admissionSha256) {
      fail('source_session_action_link_detached');
    }
    return link;
  }
  /** A native ColdFlow owner supplies the private fence. A plain record,
   * caller callback, job ID or prototype lookalike cannot construct this port. */
  async bindSessionAction(manager, identity) {
    this.#live();
    const context=await bindColdFlowSourceActionContext(manager,identity);
    const job=()=>{
      const link=this.#journal.readSourceSessionActionLink(context.scope.flowId,context.scope.operationId);
      if (!link) fail('source_session_action_link_missing');
      this.#sessionLink(link.jobId,context);
      return link.jobId;
    };
    return Object.freeze({
      start:input=>this.#start(input,context),
      approve:input=>{
        const top=snapshotStructuredOperationOptions(input,['challenge','yes','humanGrant']);
        return this.#approveSession({jobId:job(),...top},context);
      },
      resume:()=>this.#resume(job(),context),
      status:()=>this.#statusSession(job(),context),
    });
  }
  #owner(session,source,expected=null) {
    const witness=validateAuthenticatedDeploymentWitness(source.forgeInput.body.provenance.witness,{
      trustedKeyIds:source.trustedKeyIds,nowMs:Date.now(),
    });
    const proof=witness.statement.predicate;
    const transport=requireAuthenticatedSessionTransport(session,{
      requiredCapabilities:[TRANSPORT.REQUEST_DISPATCH,TRANSPORT.AUTHORITY_ERASURE],
      ...(expected?{expectedCapabilityDigest:expected.transportCapabilityDigest}:{}),
    });
    const identity={sessionScopeId:session.sessionScopeId,origin:session.origin,entryUrl:session.entryUrl,
      accountBindingSha256:authenticatedDeploymentAccountBindingSha256(session.accountBinding),
      sessionBindingSha256:authenticatedDeploymentSessionBindingSha256(session.sessionScopeId),
      transportCapabilityDigest:transport.capabilityDigest};
    // A pair is compiled at a page of the origin; the source-declared route stays bound to the session's own entry.
    const entryBound=source.declaredPredicate?new URL(proof.authenticatedEntry.url).origin===identity.origin
      :identity.entryUrl===proof.authenticatedEntry.url;
    if (session.closed!==false || transport.transportKind!==AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE
      || identity.origin!==proof.applicationOrigin || !entryBound
      || identity.accountBindingSha256!==proof.accountBindingSha256
      || identity.sessionBindingSha256!==proof.sessionBindingSha256 || expected&&!same(identity,expected)) {
      fail('source_action_session_detached');
    }
    return freeze(identity);
  }
  #currentLocal(state) {
    state.sessionContext?.assertLocalCurrent({requireExclusive:true});
    if (state.jobId) this.#sessionLink(state.jobId,state.sessionContext);
    this.#live();state.port.assertLive();
    if (this.#sessions.get(state.owner.sessionScopeId)!==state.session) fail('source_action_session_replaced');
    this.#owner(state.session,state.source,state.owner);
    // A real application's source set costs seconds to re-admit and this runs at every fence. The contract route's source
    // is a frozen copy, so the admission is a pure function of it and the clock: its expiry is what can change.
    if (state.requestContract) {
      const {catalogExpiresAtMs,forgeExpiresAtMs}=state.admission.record.source;
      if (Date.now()>=Math.min(catalogExpiresAtMs,forgeExpiresAtMs)) fail('source_action_admission_changed');
      return state.admission;
    }
    const current=compileStructuredSourceActionAdmission({...state.source,nowMs:Date.now()});
    if (!same(current,state.admission)) fail('source_action_admission_changed');
    return current;
  }
  async #current(state) {
    await state.sessionContext?.assertCurrent({requireExclusive:true});
    // Admission only. The caller's continuation runs #currentLocal after this
    // promise settles, leaving no final await gap or duplicate compilation.
  }
  /**
   * Session-linked child mutations are admitted by ColdFlow, not by this
   * runtime.  The supplied callback remains synchronous so the outer owner
   * can perform its native before/after externalization checks around one
   * indivisible journal change.  Standalone jobs retain their synchronous
   * journal path.
   */
  async #warmMutate(state, mutation) {
    if (!state.sessionContext) return mutation();
    const result=await state.sessionContext.mutate(()=>{
      this.#currentLocal(state);
      return mutation();
    });
    // `mutate` can await authority externalization.  Do not continue to an
    // effect or public result from the continuation without a fresh native
    // warm/session/link fence.
    this.#currentLocal(state);
    return result;
  }
  async #read(state) {
    await this.#current(state);
    this.#currentLocal(state);
    const read=state.admission.read;
    const result=await executeStructuredClientFlowOperationPredicateRead({
      forgeInput:state.source.forgeInput,operationCatalog:state.source.operationCatalog,
      trustedKeyIds:state.source.trustedKeyIds,selection:read.selection,
      arguments:state.source.readArguments,requestProgram:read.requestProgram,
      predicateProgram:read.predicateProgram,acceptedStatuses:state.readStatuses,
      session:state.session,signer:this.#signer,readEngine:this.#reads,
      ...(state.source.declaredPredicate?{declaredPredicate:state.source.declaredPredicate,admissionMemo:state.readMemo}:{}),
    });
    await this.#current(state);
    this.#currentLocal(state);
    return result.receipt;
  }
  async start(input={}) {
    return publicSourceActionChild(await this.#start(input,null));
  }
  async #start(input={},sessionContext=null) {
    this.#live();
    const top=snapshotStructuredOperationOptions(input,[...SOURCE_KEYS,'sessionScopeId','acceptedReadStatuses','requestContract','requestFacts']);
    const data=freeze(clone(top));
    if (sessionContext) {
      await sessionContext.assertCurrent({requireExclusive:true});
      sessionContext.assertLocalCurrent({requireExclusive:true});
      const selection=captureStructuredSourceActionOperation(Object.fromEntries([
        'writeOperationId','writeArguments','readOperationId','readArguments','acceptedReadStatuses',
      ].map(key=>[key,data[key]])));
      const expected=sha256(canonicalJson({kind:'source_action',flowId:sessionContext.scope.flowId,
        structuredAction:selection.binding,
        ...(data.requestContract?{requestContractSha256:requestContractDigest(data.requestContract)}:{})}));
      if (expected!==sessionContext.scope.inputSha256 || data.sessionScopeId!==sessionContext.scope.sessionScopeId
        || sessionContext.scope.ownerGeneration!==this.#ownerGeneration) fail('source_session_action_input_detached');
      const existing=this.#journal.readSourceSessionActionLink(sessionContext.scope.flowId,sessionContext.scope.operationId);
      if (existing) return await this.#statusSession(existing.jobId,sessionContext);
    }
    const source=freeze({...Object.fromEntries(SOURCE_KEYS.map(key=>[key,data[key]])),
      ...(data.requestContract?{declaredPredicate:data.requestContract.clauses}:{})});
    const session=this.#sessions.get(data.sessionScopeId);
    if (!session) fail('source_action_session_missing');
    const admission=compileStructuredSourceActionAdmission({...source,nowMs:Date.now()});
    const dispatchRequest=freeze({...clone(admission.write.request),
      credentialsMode:admission.write.materialized.request.fetchContract.credentialsMode,
      maxResponseBytes:MAX_VERIFIED_READ_RESPONSE_BYTES});
    const portRequest=freeze(Object.fromEntries(['method','url','headers','body','bodySha256','bodyBytes',
      'credentialsMode','maxResponseBytes'].map(key=>[key,dispatchRequest[key]])));
    const port=bindAuthenticatedMediatedSourceEffectSession(session,portRequest);
    const state={source,session,sessionContext,jobId:null,admission,dispatchRequest,portRequest,port,owner:this.#owner(session,source),
      readStatuses:statuses(data.acceptedReadStatuses),requestContract:data.requestContract??null,requestFacts:data.requestFacts??null,readMemo:{value:null},
      permit:null,permitSha256:null,used:false,busy:false,beforeRead:null};
    await port.assertNoTransportAuthorityInPublicValue(encode(dispatchRequest));
    await this.#current(state);
    this.#currentLocal(state);
    state.beforeRead=await this.#read(state);
    const expiresMs=Math.min(Date.now()+this.#lifetime,admission.record.source.catalogExpiresAtMs,
      admission.record.source.forgeExpiresAtMs);
    if (!Number.isSafeInteger(expiresMs)||expiresMs<=Date.now()) fail('source_action_expired');
    const capabilityBody=freeze({schema:'apc-source-action-capability.v1',invocationId:randomBytes(16).toString('hex'),
      admissionSha256:admission.record.recordSha256,write:admission.record.write,read:admission.record.read,
      owner:state.owner,acceptedReadStatuses:state.readStatuses,
      beforeReadReceiptSha256:state.beforeRead.receiptDigest,expiresMs,automaticRedispatch:false});
    state.capabilityBody=capabilityBody;
    state.envelope=freeze(signCanonicalJsonDsse({payloadType:PAYLOAD_TYPE,value:capabilityBody,signer:this.#signer}));
    const capabilityId=`cap_sha256:${digest('APC-SOURCE-ACTION-CAPABILITY-V1',capabilityBody)}`;
    const sourceBinding={
      admissionSha256:admission.record.recordSha256,capabilityId,
      writeRequestSha256:admission.record.write.requestDigest,readRequestSha256:admission.record.read.requestDigest,
      predicateProgramSha256:admission.record.read.predicateProgramSha256,
      writeArgumentsSha256:admission.record.write.argumentsSha256,readArgumentsSha256:admission.record.read.argumentsSha256,
      acceptedReadStatusesSha256:sha256(canonicalJson(state.readStatuses)),
    };
    await this.#current(state);
    this.#currentLocal(state);
    state.challenge=digest('APC-SOURCE-ACTION-APPROVAL-V1',{capabilityId,...capabilityBody});
    state.expiresMs=expiresMs;
    state.humanBound=requiresRequestHumanApproval(state);
    if (state.humanBound) state.display=this.#requestDisplay(state,dispatchRequest,expiresMs);
    const approvalState=jobId=>status({jobId,capabilityId},'approval_required',{dispatched:false,
      admissionSha256:admission.record.recordSha256,
      approval:{...(state.humanBound?{humanBound:true,channel:'relay',displaySha256:state.display.displaySha256}:{}),
        challenge:state.challenge,expiresMs,writeMethod:dispatchRequest.method,origin:state.owner.origin,
        writeRequestSha256:dispatchRequest.requestDigest,readRequestSha256:admission.read.request.requestDigest,
        predicateProgramSha256:admission.record.read.predicateProgramSha256,
        beforeReadReceiptSha256:state.beforeRead.receiptDigest}});
    let jobId;
    let publicState;
    if (sessionContext) {
      jobId=sessionContext.scope.sourceActionJobId;
      publicState=approvalState(jobId);
      const prepared=await this.#warmMutate(state,()=>this.#journal.prepareSourceSessionActionApproval({
        ...Object.fromEntries(SESSION_SCOPE_KEYS.map(key=>[key,sessionContext.scope[key]])),capabilityId,sourceBinding,
        approvalState:publicState,
      }));
      if (prepared.link.jobId!==jobId) fail('source_session_action_link_detached');
      if (!prepared.created) return await this.#statusSession(jobId,sessionContext);
    } else {
      jobId=this.#journal.startJob({capabilityId,sessionScopeId:state.owner.sessionScopeId,
        inputSha256:admission.record.recordSha256,ownerGeneration:this.#ownerGeneration,
        publicState:{kind:'source_action',status:'compiling'}});
      this.#journal.bindSourceActionJob(jobId,sourceBinding);
      publicState=approvalState(jobId);
      this.#currentLocal(state);
      this.#journal.transitionJob(jobId,'approval_required',publicState);
    }
    state.jobId=jobId;
    this.#jobs.set(jobId,state);
    return publicState;
  }
  approve(input={}) {
    this.#live();
    const top=snapshotStructuredOperationOptions(input,['jobId','challenge','yes','humanGrant']);
    this.#sessionLink(top.jobId,null);
    const durable=this.#journal.readJob(top.jobId);
    if (!durable || !this.owns(top.jobId)) fail('source_action_job_missing');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    const state=this.#jobs.get(top.jobId);
    if (!state || durable.ownerGeneration!==this.#ownerGeneration) return this.#lost(durable);
    if (durable.phase!=='approval_required' || state.busy || state.used) fail('source_action_phase_invalid');
    if (state.humanBound) {
      if (!consumeRequestApprovalGrant(top.humanGrant,state.display.displaySha256)) fail('source_action_human_approval_required');
    } else if (top.yes!==true || top.challenge!==state.challenge) fail('source_action_approval_invalid');
    if (Date.now()>=state.expiresMs) return this.#expire(durable,state);
    this.#currentLocal(state);
    state.permit=randomBytes(32);state.permitSha256=sha256(state.permit);
    const result=status(durable,'approved',{approvalChallenge:state.challenge,dispatched:false});
    this.#journal.transitionJob(top.jobId,'approved',result);
    return result;
  }
  async #approveSession(input={},context) {
    this.#live();
    const top=snapshotStructuredOperationOptions(input,['jobId','challenge','yes','humanGrant']);
    this.#sessionLink(top.jobId,context);
    let durable=this.#journal.readJob(top.jobId);
    if (!durable || !this.owns(top.jobId)) fail('source_action_job_missing');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    await context.assertCurrent({requireExclusive:true});
    context.assertLocalCurrent({requireExclusive:true});
    this.#sessionLink(top.jobId,context);
    durable=this.#journal.readJob(top.jobId);
    if (!durable || !this.owns(top.jobId)) fail('source_action_job_missing');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    const state=this.#jobs.get(top.jobId);
    if (!state || durable.ownerGeneration!==this.#ownerGeneration) return await this.#lostSession(durable,context);
    if (durable.phase!=='approval_required' || state.busy || state.used) fail('source_action_phase_invalid');
    if (state.humanBound) {
      if (!consumeRequestApprovalGrant(top.humanGrant,state.display.displaySha256)) fail('source_action_human_approval_required');
    } else if (top.yes!==true || top.challenge!==state.challenge) fail('source_action_approval_invalid');
    if (Date.now()>=state.expiresMs) return await this.#expireSession(durable,state);
    await this.#current(state);
    this.#currentLocal(state);
    durable=this.#journal.readJob(top.jobId);
    if (!durable || durable.ownerGeneration!==this.#ownerGeneration
      || this.#jobs.get(top.jobId)!==state) fail('source_action_session_detached');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    if (durable.phase!=='approval_required' || state.busy || state.used) fail('source_action_phase_invalid');
    if (Date.now()>=state.expiresMs) return await this.#expireSession(durable,state);
    state.permit=randomBytes(32);state.permitSha256=sha256(state.permit);
    return await this.#warmMutate(state,()=>this.#journal.approveSourceSessionActionJob({
      jobId:top.jobId,expectedOwnerGeneration:this.#ownerGeneration,
      expectedApprovalChallengeSha256:state.challenge,
    }));
  }
  #expire(durable,state) {
    state.permit?.fill(0);state.permit=null;state.used=true;
    // Existing approved jobs can return to an approval boundary before expiry.
    if (durable.phase==='approved') this.#journal.transitionJob(durable.jobId,'approval_required',
      status(durable,'approval_required',{dispatched:false}));
    const result=status(durable,'expired',{dispatched:false});
    this.#journal.transitionJob(durable.jobId,'expired',result);
    this.#jobs.delete(durable.jobId);
    return result;
  }
  async #expireSession(durable,state) {
    state.permit?.fill(0);state.permit=null;state.used=true;
    const context=state.sessionContext;
    const result=await context.mutateControl(()=>{
      context.assertLocalControlCurrent();
      this.#sessionLink(durable.jobId,context);
      return this.#journal.expireSourceSessionActionJob({
        jobId:durable.jobId,expectedOwnerGeneration:this.#ownerGeneration,
        expectedExpiresMs:state.expiresMs,
      });
    });
    context.assertLocalControlCurrent();
    this.#jobs.delete(durable.jobId);
    return result;
  }
  #assertIntent(durable,state,attemptId) {
    const job=this.#journal.readJob(durable.jobId),attempt=this.#journal.read(attemptId);
    const binding=this.#journal.readSettlementBinding(attemptId),source=this.#journal.readSourceActionJob(durable.jobId);
    if (job?.phase!=='dispatching'||attempt?.phase!=='dispatching'||job.ownerGeneration!==this.#ownerGeneration
      || binding?.jobId!==durable.jobId||binding.capabilityId!==durable.capabilityId
      || binding.resolvedRequestSha256!==state.dispatchRequest.requestDigest
      || binding.approvalSha256!==state.permitSha256||binding.sessionScopeId!==state.owner.sessionScopeId
      || job.capabilityId!==durable.capabilityId || job.inputSha256!==state.admission.record.recordSha256
      || job.sessionScopeId!==state.owner.sessionScopeId
      || source?.admissionSha256!==state.admission.record.recordSha256
      || source.capabilityId!==durable.capabilityId
      || source.writeRequestSha256!==state.admission.record.write.requestDigest
      || source.readRequestSha256!==state.admission.record.read.requestDigest
      || source.predicateProgramSha256!==state.admission.record.read.predicateProgramSha256
      || source.writeArgumentsSha256!==state.admission.record.write.argumentsSha256
      || source.readArgumentsSha256!==state.admission.record.read.argumentsSha256
      || source.acceptedReadStatusesSha256!==sha256(canonicalJson(state.readStatuses))
      || !state.used || state.permit!==null) fail('source_action_intent_detached');
  }
  #dispatchFence(durable,state,attemptId) {
    const assertCurrent=()=>{
      if (this.#jobs.get(durable.jobId)!==state || !state.busy) {
        fail('source_action_dispatch_fence_stale');
      }
      this.#currentLocal(state);
      this.#assertIntent(durable,state,attemptId);
      if (Date.now()>=state.expiresMs) fail('source_action_expired');
    };
    assertCurrent();
    const token=Object.freeze({});
    SOURCE_ACTION_DISPATCH_FENCES.set(token,{
      session:state.session,request:state.portRequest,assertCurrent,
    });
    return token;
  }
  async resume(jobId) {
    return this.#resume(jobId,null);
  }
  async #resume(jobId,context=null) {
    this.#live();
    this.#sessionLink(jobId,context);
    let durable=this.#journal.readJob(jobId);
    if (!durable || !this.owns(jobId)) fail('source_action_job_missing');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    await context?.assertCurrent({requireExclusive:true});
    context?.assertLocalCurrent({requireExclusive:true});
    this.#sessionLink(jobId,context);
    durable=this.#journal.readJob(jobId);
    if (!durable || !this.owns(jobId)) fail('source_action_job_missing');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    let state=this.#jobs.get(jobId);
    if (!state||durable.ownerGeneration!==this.#ownerGeneration) {
      return context?await this.#lostSession(durable,context):this.#lost(durable);
    }
    if (state.busy||state.used||durable.phase!=='approved'||!state.permit
      || sha256(state.permit)!==state.permitSha256) fail('source_action_phase_invalid');
    if (Date.now()>=state.expiresMs) return context?await this.#expireSession(durable,state):this.#expire(durable,state);
    state.busy=true;
    let attemptId=null;
    try {
      await this.#current(state);
      this.#currentLocal(state);
      const checked=verifyCanonicalJsonDsse({envelope:state.envelope,payloadType:PAYLOAD_TYPE,
        trustedKeyIds:[this.#signer.keyId],maximumPayloadBytes:128*1024});
      if (!same(checked.value,state.capabilityBody)
        || durable.capabilityId!==`cap_sha256:${digest('APC-SOURCE-ACTION-CAPABILITY-V1',checked.value)}`) {
        fail('source_action_capability_detached');
      }
      await state.port.assertNoTransportAuthorityInPublicValue(encode(state.dispatchRequest));
      await this.#current(state);
      this.#currentLocal(state);
      if (Date.now()>=state.expiresMs) {
        return context?await this.#expireSession(durable,state):this.#expire(durable,state);
      }
      const effectKey=digest('APC-SOURCE-ACTION-EFFECT-V1',{capabilityId:durable.capabilityId,jobId,
        requestDigest:state.dispatchRequest.requestDigest});
      const reserve=()=>{
        const id=this.#journal.reserveSourceActionDispatch({jobId,expectedOwnerGeneration:this.#ownerGeneration,
          capabilityId:durable.capabilityId,admissionSha256:state.admission.record.recordSha256,
          requestSha256:state.dispatchRequest.requestDigest,approvalSha256:state.permitSha256,
          expectedApprovalChallengeSha256:state.challenge,sessionScopeId:state.owner.sessionScopeId,
          operationId:state.dispatchRequest.operationId,effectKey});
        state.used=true;state.permit.fill(0);state.permit=null;
        this.#journal.transition(id,'dispatching',{jobId});
        this.#journal.transitionJob(jobId,'dispatching',status(durable,'dispatching',{attemptId:id,dispatched:true}));
        return id;
      };
      if (context) {
        attemptId=await this.#warmMutate(state,()=>{
          const id=this.#journal.reserveSourceSessionActionDispatch({jobId,expectedOwnerGeneration:this.#ownerGeneration,
            capabilityId:durable.capabilityId,admissionSha256:state.admission.record.recordSha256,
            requestSha256:state.dispatchRequest.requestDigest,approvalSha256:state.permitSha256,
            expectedApprovalChallengeSha256:state.challenge,sessionScopeId:state.owner.sessionScopeId,
            operationId:state.dispatchRequest.operationId,effectKey});
          // This private permit must be consumed before ColdFlow can await
          // authority externalization after the native dispatch-intent cut.
          state.used=true;state.permit.fill(0);state.permit=null;
          return id;
        });
      } else attemptId=reserve();
      let mutation={transport:'unknown',status:null,responseSha256:null,responseBytes:null,redirected:null};
      let writeAccepted=false;
      try {
        await state.port.assertNoTransportAuthorityInPublicValue(encode(state.dispatchRequest));
        await this.#current(state);
        this.#currentLocal(state);
        this.#assertIntent(durable,state,attemptId);
        if (Date.now()>=state.expiresMs) fail('source_action_expired');
        const fence=this.#dispatchFence(durable,state,attemptId);
        let response;
        try { response=await state.port.dispatch(state.portRequest,fence); }
        finally { SOURCE_ACTION_DISPATCH_FENCES.delete(fence); }
        // Capture bounded acknowledgement metadata from the original transport
        // owner even if its outer lease changed during the write. This grants
        // no further I/O: #read rechecks the full ColdFlow/source fence before
        // acquisition, and a detached post-read remains unknown_outcome.
        this.#owner(state.session,state.source,state.owner);
        if (response?.url===state.dispatchRequest.url && Number.isInteger(response.status)
          && /^[a-f0-9]{64}$/u.test(response.bodySha256??'') && Number.isSafeInteger(response.decodedBytes)
          && response.decodedBytes>=0 && response.decodedBytes<=MAX_VERIFIED_READ_RESPONSE_BYTES) {
          mutation={transport:'response_received',status:response.status,
            responseSha256:response.bodySha256,responseBytes:response.decodedBytes,redirected:Boolean(response.redirect)};
          // This is HTTP acknowledgement evidence, never an effect assertion.
          // Caller-controlled status lists cannot promote a settlement outcome.
          writeAccepted=response.status>=200&&response.status<=299&&!response.redirect;
        }
      } catch (error) {
        if (context?.isAuthorityReconciliationError(error)) throw error;
        // A missing/ambiguous acknowledgement never permits a write retry.
      }
      const settledAfterDispatch=this.#journal.readJob(jobId);
      if (TERMINAL.has(settledAfterDispatch?.phase)) {
        this.#jobs.delete(jobId);return settledAfterDispatch.publicState;
      }
      const markVerifying=()=>{
        this.#journal.transition(attemptId,'verifying',{jobId,mutation});
        this.#journal.transitionJob(jobId,'verifying',status(durable,'verifying',{attemptId,dispatched:true,mutation}));
      };
      if (context) await this.#warmMutate(state,()=>this.#journal.beginSourceSessionActionVerification({
        jobId,attemptId,expectedOwnerGeneration:this.#ownerGeneration,mutation,
      })); else markVerifying();
      // [C005]: fresh reads inside the declared wait, one write already gone. Without a contract, the one read as ever.
      const {afterRead,reads,waitedMs}=await pollRequestObservation({waitMs:state.requestContract?.waitMs??null,
        writeAccepted,read:()=>this.#read(state),isFatal:error=>context?.isAuthorityReconciliationError(error)===true});
      const settledAfterRead=this.#journal.readJob(jobId);
      if (TERMINAL.has(settledAfterRead?.phase)) {
        this.#jobs.delete(jobId);return settledAfterRead.publicState;
      }
      const observed=writeAccepted&&afterRead?.predicateObservation?.sourceDeclaredPredicateSatisfied===true;
      const receipt=this.#receipt(durable,attemptId,{beforeRead:state.beforeRead,afterRead,mutation,
        observed,reasonCode:observed?null:writeAccepted?'source_postcondition_unproved':'write_response_unproved',
        request:state.requestContract?this.#requestOutcome(state,{writeAccepted,mutation,afterRead,waitedMs,reads}):null});
      const settle=()=>this.#journal.commitSourceActionSettlement({jobId,attemptId,receipt,postconditionObserved:observed});
      if (context) await this.#warmMutate(state,()=>this.#journal.commitSourceSessionActionSettlement({
        jobId,attemptId,receipt,postconditionObserved:observed,controlOwnerGeneration:this.#ownerGeneration,
      })); else settle();
      this.#jobs.delete(jobId);
      if (receipt.request && this.#onSettled) {
        const outcome=freeze({...receipt.request,facts:state.requestFacts});
        // A later event-loop turn: even mkdir and installation-key creation
        // belong after the receipt's promise has resolved to its caller.
        setImmediate(()=>{
          try {
            if (this.#onSettled(outcome)===false) console.warn('request_pairing_record_failed');
          } catch { console.warn('request_pairing_record_failed'); }
        });
      }
      return receipt;
    } catch (error) {
      // Control recovery also crosses the broker. The same failed continuation
      // cannot use it to retry an ambiguous authority operation inline.
      if (context?.isAuthorityReconciliationError(error)) {
        // The dispatch-intent cut consumed this private permit before the
        // post-mutation authority await.  It cannot survive a tagged owner
        // failure: a later explicit control recovery must inspect only the
        // durable child, never let this stale runtime block it or redispatch.
        if (state.used) {
          state.permit?.fill(0);
          state.permit=null;
          this.#jobs.delete(jobId);
        }
        throw error;
      }
      // If durable intent exists, recovery is terminal and never dispatches.
      const current=this.#journal.readJob(jobId);
      // A fresh runtime may have reconciled the same durable intent while an
      // old owner was awaiting custody/transport. Never reopen its terminal.
      if (TERMINAL.has(current?.phase)) {
        this.#jobs.delete(jobId);return current.publicState;
      }
      const binding=this.#journal.readSettlementBindingForJob(jobId);
      if (POST_INTENT.has(current?.phase)||POST_INTENT.has(binding&&this.#journal.read(binding.attemptId)?.phase)) {
        this.#jobs.delete(jobId);
        return context?await this.#lostSession(current,context):this.#lost(current);
      }
      throw error;
    } finally { state.busy=false; }
  }
  // What the person reads before approving: the bytes that will be sent. Bound by digest to the approval it answers.
  #requestDisplay(state,request,expiresMs) {
    return freeze(requestApprovalDisplay({ request, read: state.admission.read.request,
      accountBindingSha256: state.owner.accountBindingSha256,
      contractSha256: state.requestContract ? requestContractDigest(state.requestContract) : null,
      expect: state.requestContract?.clauses.map(clause => ({ path: clause.path.join('.'), equals: clause.equals })) ?? [],
      form: state.requestContract?.form ?? null, formDeclaredBy: state.requestContract?.formDeclaredBy ?? null,
      inference: state.requestFacts?.inferenceStatus ?? null, expiresMs,
      binding: { challenge: state.challenge, owner: state.owner } }));
  }
  /** Requests waiting on a person, for the relay. Reading this approves nothing. */
  pendingRequestApprovals() {
    this.#live();
    const rows=[];
    for (const [jobId,state] of this.#jobs) {
      if (!state.humanBound||state.used||state.permit||Date.now()>=state.expiresMs) continue;
      if (this.#journal.readJob(jobId)?.phase!=='approval_required') continue;
      rows.push(freeze({jobId,flowId:state.sessionContext?.scope.flowId??null,operationId:state.sessionContext?.scope.operationId??null,
        display:state.display}));
    }
    return freeze(rows);
  }
  #requestOutcome(state,{writeAccepted,mutation,afterRead,waitedMs,reads}) {
    const before=state.beforeRead?.predicateObservation?.sourceDeclaredPredicateSatisfied??null;
    const after=afterRead?.predicateObservation?.sourceDeclaredPredicateSatisfied??null;
    // A received client refusal is evidence of rejection. A timeout, redirect,
    // server error or missing acknowledgement does not exclude delivery.
    const writeRefused=mutation?.transport==='response_received' && mutation.redirected===false
      && Number.isInteger(mutation.status) && mutation.status>=400 && mutation.status<=499 && mutation.status!==408;
    return {form:state.requestContract.form,formDeclaredBy:state.requestContract.formDeclaredBy,
      ...requestSettlement({writeAccepted,after,before}),waitedMs,reads,writeRefused,
      relation:state.requestFacts?.relation??null,inferenceStatus:state.requestFacts?.inferenceStatus??null,source:state.requestFacts?.source??null};
  }
  #receipt(durable,attemptId,{beforeRead=null,afterRead=null,
    mutation={transport:'unknown',status:null,responseSha256:null,responseBytes:null,redirected:null},observed=false,reasonCode,request=null}) {
    const binding=this.#journal.readSourceActionJob(durable.jobId);
    // A dispatching event establishes possible dispatch, not bytes sent. An
    // interrupted owner cannot infer non-dispatch from a missing response.
    const dispatchEvidence=mutation.transport==='response_received'?'acknowledged'
      :this.#journal.read(attemptId).events.some(event=>event.phase==='dispatching')?'unacknowledged':'intent_only';
    const core={schema:'apc-source-action-receipt.v1',jobId:durable.jobId,capabilityId:durable.capabilityId,
      status:observed?'postcondition_observed':'unknown_outcome',attemptId,
      admissionSha256:binding.admissionSha256,writeRequestSha256:binding.writeRequestSha256,
      readRequestSha256:binding.readRequestSha256,predicateProgramSha256:binding.predicateProgramSha256,
      writeArgumentsSha256:binding.writeArgumentsSha256,readArgumentsSha256:binding.readArgumentsSha256,
      beforeRead,afterRead,mutation,reasonCode,dispatchEvidence,automaticRedispatch:false,
      predicateSatisfiedBeforeDispatch:beforeRead?.predicateObservation?.sourceDeclaredPredicateSatisfied??null,
      semanticOutcomeProved:false,effectCausalityProved:false,uniqueCreationProved:false,
      rawArgumentsIncluded:false,rawResponseBodyIncluded:false,...(request?{request}:{})};
    return freeze({...core,receiptSha256:digest('APC-SOURCE-ACTION-RECEIPT-V1',core)});
  }
  #lostMutation(durable) {
    // Recovery may follow a rejected asynchronous currentness check. Never
    // overwrite a successor's terminal using the caller's earlier phase.
    durable=this.#journal.readJob(durable.jobId);
    if (!durable) fail('source_action_job_missing');
    if (TERMINAL.has(durable.phase)) return durable.publicState;
    const bindings=this.#journal.readSettlementBindingsForJob(durable.jobId);
    if (bindings.length>1) fail('source_action_recovery_ambiguous');
    const binding=bindings[0];
    const attempt=binding?this.#journal.read(binding.attemptId):null;
    const possible=POST_INTENT.has(durable.phase)||POST_INTENT.has(attempt?.phase);
    if (!possible) {
      const result=status(durable,'reauth_required',{reasonCode:'source_owner_lost',dispatched:false});
      this.#journal.transitionJob(durable.jobId,'reauth_required',result);return result;
    }
    if (!attempt || !POST_INTENT.has(attempt.phase)) fail('source_action_recovery_detached');
    if (attempt.phase!=='verifying') this.#journal.transition(attempt.attemptId,'verifying',{
      jobId:durable.jobId,reasonCode:'source_owner_lost'});
    if (durable.phase==='approved') this.#journal.transitionJob(durable.jobId,'dispatch_intent_durable',
      status(durable,'dispatch_intent_durable',{dispatched:false,reasonCode:'durable_attempt_intent_found'}));
    if (durable.phase!=='verifying') this.#journal.transitionJob(durable.jobId,'verifying',
      status(durable,'verifying',{dispatched:true,reasonCode:'source_owner_lost'}));
    const receipt=this.#receipt(durable,attempt.attemptId,{reasonCode:'source_owner_lost'});
    this.#journal.commitSourceActionSettlement({jobId:durable.jobId,attemptId:attempt.attemptId,
      receipt,postconditionObserved:false});
    return receipt;
  }
  #lost(durable) { return this.#lostMutation(durable); }
  async #lostSession(durable,context) {
    // A rejected warm fence can no longer authorize transport or ordinary
    // warm mutation.  ColdFlow's separate control fence may settle only the
    // already-durable child/outer link; this path performs no I/O.
    await context.assertControlCurrent();
    context.assertLocalControlCurrent();
    this.#sessionLink(durable.jobId,context);
    const result=await context.mutateControl(()=>{
      context.assertLocalControlCurrent();
      this.#sessionLink(durable.jobId,context);
      const current=this.#journal.readJob(durable.jobId);
      if (!current) fail('source_action_job_missing');
      if (TERMINAL.has(current.phase)) return current.publicState;
      const bindings=this.#journal.readSettlementBindingsForJob(current.jobId);
      if (bindings.length>1) fail('source_action_recovery_ambiguous');
      const binding=bindings[0];
      const attempt=binding?this.#journal.read(binding.attemptId):null;
      const possible=POST_INTENT.has(current.phase)||POST_INTENT.has(attempt?.phase);
      if (possible&&(!attempt||!POST_INTENT.has(attempt.phase))) {
        fail('source_action_recovery_detached');
      }
      return this.#journal.recoverSourceSessionActionJob({
        jobId:current.jobId,controlOwnerGeneration:this.#ownerGeneration,
        receipt:possible?this.#receipt(current,attempt.attemptId,{reasonCode:'source_owner_lost'}):null,
      });
    });
    context.assertLocalControlCurrent();
    return result;
  }
  status(jobId) {
    return publicSourceActionChild(this.#status(jobId));
  }
  #status(jobId) {
    this.#live();
    this.#sessionLink(jobId,null);
    const durable=this.#journal.readJob(jobId);
    if (!durable||!this.owns(jobId)) fail('source_action_job_missing');
    const state=this.#jobs.get(jobId);
    // Status never consumes or settles state owned by a currently executing
    // resume. That owner checks expiry/custody after its awaits. A replacement
    // runtime has no such live state and may reconcile the durable job.
    if (state?.busy && durable.ownerGeneration===this.#ownerGeneration) return durable.publicState;
    if (state && !state.busy && durable.ownerGeneration===this.#ownerGeneration
      && ['approval_required','approved'].includes(durable.phase) && Date.now()>=state.expiresMs) {
      return this.#expire(durable,state);
    }
    return TERMINAL.has(durable.phase)||this.#jobs.has(jobId)&&durable.ownerGeneration===this.#ownerGeneration
      ? durable.publicState:this.#lost(durable);
  }
  async #statusSession(jobId,context) {
    this.#live();
    this.#sessionLink(jobId,context);
    let durable=this.#journal.readJob(jobId);
    if (!durable||!this.owns(jobId)) fail('source_action_job_missing');
    let state=this.#jobs.get(jobId);
    if (state?.busy && durable.ownerGeneration===this.#ownerGeneration) return durable.publicState;
    if (!TERMINAL.has(durable.phase)) {
      try {
        await context.assertCurrent({requireExclusive:false});
        context.assertLocalCurrent({requireExclusive:false});
        this.#sessionLink(jobId,context);
        durable=this.#journal.readJob(jobId);
        if (!durable||!this.owns(jobId)) fail('source_action_job_missing');
        if (TERMINAL.has(durable.phase)) return durable.publicState;
        state=this.#jobs.get(jobId);
      }
      catch (error) {
        if (context.isAuthorityReconciliationError(error)) {
          const current=this.#jobs.get(jobId);
          if (current?.used) {
            current.permit?.fill(0);
            current.permit=null;
            this.#jobs.delete(jobId);
          }
          throw error;
        }
        const current=this.#jobs.get(jobId);
        current?.permit?.fill(0);
        if (current) {current.permit=null;current.used=true;}
        this.#jobs.delete(jobId);
        const latest=this.#journal.readJob(jobId);
        if (!latest) fail('source_action_job_missing');
        return await this.#lostSession(latest,context);
      }
    }
    if (state && !state.busy && durable.ownerGeneration===this.#ownerGeneration
      && ['approval_required','approved'].includes(durable.phase) && Date.now()>=state.expiresMs) {
      return await this.#expireSession(durable,state);
    }
    return TERMINAL.has(durable.phase)||this.#jobs.has(jobId)&&durable.ownerGeneration===this.#ownerGeneration
      ? durable.publicState:await this.#lostSession(durable,context);
  }
  close() {
    this.#closed=true;
    for (const state of this.#jobs.values()) {state.permit?.fill(0);state.permit=null;state.used=true;}
    this.#jobs.clear();this.#reads.close();
  }
}
