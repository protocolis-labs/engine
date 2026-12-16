import { createHash, randomBytes } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';
import {
  validateStructuredClientFlowRequestPrograms,
  validateStructuredClientFlowOperationRequestProgram,
} from './structured-client-flow-request-programs.mjs';
import { materializeSourceFetchRequestProgram } from './source-fetch-request-program.mjs';
import { validateAuthenticatedClientFlowOperationCatalog } from './client-flow-operation-catalog.mjs';
import {
  authenticatedDeploymentAccountBindingSha256,
  authenticatedDeploymentSessionBindingSha256,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES as TRANSPORT,
  AUTHENTICATED_SESSION_TRANSPORT_KINDS,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import { publicRequestHeadersAreAuthorityFree } from './public-request-authority.mjs';
import { validateDestinationProof } from './destination-proof.mjs';
import { compileExactReadCapability } from './exact-read-capability.mjs';
import { createVerifiedReadExecutionPort } from './verified-read-engine.mjs';
import { bindAuthenticatedMediatedSourceReadSession } from './web-auth.mjs';
import { MAX_VERIFIED_READ_RESPONSE_BYTES } from './read-policy.mjs';
import { validateStructuredClientFlowOperationPredicateProgram } from './structured-client-flow-predicate-program.mjs';
import { evaluateSourceReadPredicateProgram, SourceReadPredicateProgramError } from './source-read-predicate-program.mjs';
import { evaluateDeclaredReadPredicate, validateDeclaredReadPredicate } from './declared-read-predicate.mjs';

const SOURCE_KEYS = ['selection', 'forgeInput', 'operationCatalog', 'arguments', 'trustedKeyIds'];
const RUNTIME_OPTIONS = ['acceptedStatuses', 'session', 'signer', 'readEngine'];
const FAILURE_CAUSES = new WeakMap();

export function structuredSourceFetchReadFailureCause(error) {
  return FAILURE_CAUSES.get(error) ?? null;
}
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, {maxDepth:256,maxNodes:2_000_000,maxBytes:128*1024*1024});
const clone = value => JSON.parse(encode(value));
const same = (left,right) => encode(left) === encode(right);
const digest = (domain,value) => sha256(`${domain}\0${encode(value)}`);

export class StructuredSourceFetchReadError extends Error {
  constructor(code,message,attemptId=null) {
    super(message);
    this.name = 'StructuredSourceFetchReadError';
    this.code = code;
    if (attemptId !== null) this.attemptId = attemptId;
    this.automaticRedispatch = false;
  }
}
function fail(code,message) { throw new StructuredSourceFetchReadError(code,message); }
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

function checkedStatuses(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 32
    || value.some(status=>!Number.isInteger(status) || status<100 || status>599)
    || !same(value,[...new Set(value)].sort((a,b)=>a-b))) {
    fail('structured_source_read_statuses_invalid','an explicit canonical response-status set is required');
  }
  return value;
}

function admitSource(data, selectionKind) {
  // Execution never accepts a caller-frozen clock. This admission is repeated
  // after asynchronous custody checks and immediately before dispatch.
  const options = {...data.source,nowMs:Date.now()};
  const single = selectionKind === 'operation';
  const bundle = single
    ? validateStructuredClientFlowOperationRequestProgram(data.requestPrograms,options)
    : validateStructuredClientFlowRequestPrograms(data.requestPrograms,options);
  const checked = validateAuthenticatedClientFlowOperationCatalog(options.operationCatalog,{
    forgeInput:options.forgeInput,trustedKeyIds:options.trustedKeyIds,nowMs:options.nowMs,
  });
  const witness = validateAuthenticatedDeploymentWitness(checked.forgeInput.body.provenance.witness,{
    trustedKeyIds:options.trustedKeyIds,nowMs:options.nowMs,
  });
  const role = single ? bundle.record.operation : bundle.record.roles.readback;
  const predicate = data.predicateProgram === undefined ? null
    : data.declaredPredicate ? validateDeclaredReadPredicate(data.predicateProgram, data.declaredPredicate)
    : validateStructuredClientFlowOperationPredicateProgram(data.predicateProgram, options);
  const operation = checked.forgeInput.body.payload.result.operations.find(item=>item.id===role.rawOperationId);
  validateDestinationProof(operation);
  const materialized = materializeSourceFetchRequestProgram(single ? bundle.program : bundle.programs.readback,{
    arguments:Object.fromEntries((single ? bundle.program : bundle.programs.readback)
      .argumentNames.map(name=>[name,options.arguments[name]])),
  });
  if (role.effectClass !== 'read' || operation.effectClass !== 'read' || operation.method !== 'GET'
    || materialized.method !== 'GET' || materialized.body !== null || materialized.bodyBytes !== 0
    || materialized.bodySha256 !== sha256(Buffer.alloc(0))
    || !publicRequestHeadersAreAuthorityFree(materialized.headers)
    || !['same-origin','include'].includes(materialized.fetchContract.credentialsMode)
    || role.requestSha256 !== digest('APC-STRUCTURED-SOURCE-REQUEST-V1',materialized)) {
    fail('structured_source_read_request_invalid','selected source must prove one bodyless ambient-authenticated GET');
  }
  // The wrapper freshly checked exact-one ambient intent, source/transport and
  // header-security hashes. No legacy graph projection certifies these bytes.
  const fact = {nodeId:operation.id,method:materialized.method,url:materialized.url,
    headers:materialized.headers,bodySha256:materialized.bodySha256,bodyBytes:0};
  const request = freeze({operationId:operation.id,method:fact.method,url:fact.url,headers:fact.headers,
    body:null,bodySha256:fact.bodySha256,bodyBytes:0,requestDigest:sha256(canonicalJson(fact))});
  return {record:bundle.record,binding:role,operation,witness,request,materialized,
    predicate,forgeInput:checked.forgeInput};
}

// REQUEST33: a pair is compiled at a page of the session's origin, not only at the page the login landed on.
function checkOwner(session,admission,expected=null,anyEntryOfOrigin=false) {
  const transport = requireAuthenticatedSessionTransport(session,{
    requiredCapabilities:[TRANSPORT.REQUEST_DISPATCH,TRANSPORT.AUTHORITY_ERASURE],
    ...(expected ? {expectedCapabilityDigest:expected.transportCapabilityDigest} : {}),
  });
  const predicate = admission.witness.statement.predicate;
  const source = admission.record.source;
  const accountBindingSha256 = authenticatedDeploymentAccountBindingSha256(session.accountBinding);
  const sessionBindingSha256 = authenticatedDeploymentSessionBindingSha256(session.sessionScopeId);
  if (session.closed !== false || session.origin !== predicate.applicationOrigin
    || session.origin !== source.applicationOrigin
    || !(anyEntryOfOrigin ? new URL(predicate.authenticatedEntry.url).origin === session.origin : session.entryUrl === predicate.authenticatedEntry.url)
    || transport.transportKind !== AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE
    || accountBindingSha256 !== predicate.accountBindingSha256
    || accountBindingSha256 !== source.accountBindingSha256
    || sessionBindingSha256 !== predicate.sessionBindingSha256
    || sessionBindingSha256 !== source.sessionBindingSha256) {
    fail('structured_source_read_session_detached','live session differs from the exact authenticated source witness');
  }
  const identity = {sessionScopeId:session.sessionScopeId,origin:session.origin,entryUrl:session.entryUrl,
    accountBindingSha256,sessionBindingSha256,transportCapabilityDigest:transport.capabilityDigest};
  if (expected && !same(identity,expected)) {
    fail('structured_source_read_session_changed','live session changed during request admission');
  }
  return freeze(identity);
}

function assertDurablePermit(engine,capabilityId,request,owner,authorization) {
  const reservation = engine.journal.readOneShotReadAuthorization(capabilityId);
  const binding = reservation && engine.journal.readReadBinding(reservation.attemptId);
  const attempt = reservation && engine.journal.read(reservation.attemptId);
  if (!reservation || !binding || attempt?.phase !== 'dispatching'
    || authorization?.capabilityId !== capabilityId || binding.capabilityId !== capabilityId
    || authorization.operationId !== request.operationId || binding.operationId !== request.operationId
    || reservation.operationId !== request.operationId
    || authorization.requestDigest !== request.requestDigest
    || binding.resolvedRequestSha256 !== request.requestDigest
    || reservation.resolvedRequestSha256 !== request.requestDigest
    || binding.sessionScopeId !== owner.sessionScopeId || reservation.sessionScopeId !== owner.sessionScopeId
    || authorization.effectKey !== binding.effectKey
    || !Buffer.isBuffer(authorization.permit) || authorization.permit.length !== 32
    || sha256(authorization.permit) !== binding.permitSha256
    || authorization.permitSha256 !== binding.permitSha256) {
    fail('structured_source_read_permit_invalid','source request lacks its exact durable one-shot read permit');
  }
  return reservation.attemptId;
}

/** Execute one explicitly selected readback source program under its current
 * opaque session. Response statuses are caller policy, not source-derived
 * semantic success. Private response bytes must remain execution-local. */
export async function executeStructuredClientFlowSourceRead(input = {}) {
  return executeSourceRead(input,'lifecycle');
}

/** One selected operation, not an implicit lifecycle. Uses the same exact
 * private source/custody/journal dispatcher as the lifecycle readback API. */
export async function executeStructuredClientFlowOperationSourceRead(input = {}) {
  return executeSourceRead(input,'operation');
}

/** Evaluate the application's declared Boolean return on precisely one owned,
 * journaled read. No raw-response argument or caller predicate is accepted. A
 * false/unevaluable return says nothing about whether a prior write occurred. */
export async function executeStructuredClientFlowOperationPredicateRead(input = {}) {
  return executeSourceRead(input,'operation',true);
}

async function executeSourceRead(input,selectionKind,withPredicate=false) {
  let attemptId = null;
  let stage = 'input';
  try {
    const programKey = selectionKind === 'operation' ? 'requestProgram' : 'requestPrograms';
    const top = snapshotStructuredOperationOptions(input,[...SOURCE_KEYS,programKey,...RUNTIME_OPTIONS,
      ...(withPredicate ? ['predicateProgram','declaredPredicate','admissionMemo'] : [])]);
    if (withPredicate && top.predicateProgram === undefined) {
      fail('structured_source_predicate_required','a current selected source predicate program is required');
    }
    const data = freeze(clone({
      source:Object.fromEntries(SOURCE_KEYS.map(key=>[key,key==='arguments' ? top[key]??{} : top[key]])),
      requestPrograms:top[programKey],
      acceptedStatuses:top.acceptedStatuses??null,
      ...(withPredicate ? {predicateProgram:top.predicateProgram} : {}),
      ...(top.declaredPredicate ? {declaredPredicate:top.declaredPredicate} : {}),
    }));
    const acceptedStatuses = checkedStatuses(data.acceptedStatuses);
    const {session,signer} = top;
    const readEngine = createVerifiedReadExecutionPort(top.readEngine);
    if (!signer || readEngine.signerKeyId !== signer.keyId) {
      fail('structured_source_read_runtime_invalid','a matching APC signer and verified-read engine are required');
    }
    stage = 'source_admission';
    // The runner's memo: its input is one frozen source, so only the clock can change the answer.
    const memo = data.declaredPredicate ? top.admissionMemo ?? null : null;
    const admitOnce = () => {
      if (!memo?.value) { const value = admitSource(data,selectionKind); if (memo) memo.value = value; return value; }
      const {catalogExpiresAtMs,forgeExpiresAtMs} = memo.value.record.source;
      if (Date.now() >= Math.min(catalogExpiresAtMs,forgeExpiresAtMs)) fail('structured_source_read_runtime_changed','source admission expired');
      return memo.value;
    };
    const admitted = admitOnce();
    const port = bindAuthenticatedMediatedSourceReadSession(session);
    if (!Number.isInteger(MAX_VERIFIED_READ_RESPONSE_BYTES) || MAX_VERIFIED_READ_RESPONSE_BYTES <= 0
      || MAX_VERIFIED_READ_RESPONSE_BYTES > port.maximumResponseBytes) {
      fail('structured_source_read_response_budget_invalid','read verifier budget exceeds the mediated transport ceiling');
    }
    const anyEntry = Boolean(data.declaredPredicate);
    const owner = checkOwner(session,admitted,null,anyEntry);
    const assertCurrent = () => {
      port.assertLive();
      const current = memo ? admitOnce() : admitSource(data,selectionKind);
      checkOwner(session,current,owner,anyEntry);
      if (!same(current.request,admitted.request) || !same(current.predicate,admitted.predicate)) {
        fail('structured_source_read_runtime_changed','source request or mediated runtime changed after admission');
      }
      return current;
    };
    stage = 'custody_check';
    await port.assertNoTransportAuthorityInPublicValue(encode(admitted.request));
    assertCurrent();
    // A fresh invocation identity creates a new one-shot capability. It never
    // re-arms a consumed capability or automatically retries an uncertain call.
    const bindingCore = {
      schema:'apc-structured-source-fetch-read-binding.v1',invocationId:randomBytes(16).toString('hex'),
      source:admitted.record.source,selectionKind,
      role:selectionKind==='lifecycle'?'readback':null,
      selectedOperationBindingSha256:sha256(encode(admitted.binding)),
      requestProgramRecordSha256:admitted.record.recordSha256,
      selectionSha256:admitted.record.selectionSha256,
      argumentsSha256:admitted.record.argumentsSha256,
      ...(admitted.predicate ? {
        predicateProgramSha256:admitted.predicate.program.programSha256,
        predicateProgramRecordSha256:admitted.predicate.record.recordSha256,
      } : {}),
      requestDigest:admitted.request.requestDigest,
      targetUrlSha256:sha256(admitted.request.url),publicHeadersSha256:sha256(canonicalJson(admitted.request.headers)),
      fetchContractSha256:sha256(canonicalJson(admitted.materialized.fetchContract)),
      ...owner,acceptedStatuses,legacyGraphProjectionCompared:false,semanticOutcomeProved:false,
      mutationAuthority:false,lifecycleAuthority:false,warmInstallationAuthority:false,automaticRedispatch:false,
      sourceRefetchedDuringExecution:false,
    };
    const binding = freeze({...bindingCore,bindingDigest:digest('APC-STRUCTURED-SOURCE-FETCH-READ-BINDING-V1',bindingCore)});
    const capability = compileExactReadCapability({
      sourceOperation:admitted.operation,request:admitted.request,acceptedStatuses,
      origin:owner.origin,sessionScopeId:owner.sessionScopeId,
      artifactDigest:admitted.forgeInput.body.artifactSetSha256,proposalDigest:binding.bindingDigest,
      proofStateSchema:'apc-structured-source-fetch-read-proof.v1',proofBinding:binding,
      bindingField:'sourceFetchBinding',signer,
    });
    let consumed = false;
    const client = {
      async executeRead(request,authorization) {
        if (consumed) fail('structured_source_read_permit_reused','source read client is one-shot');
        consumed = true;
        attemptId = assertDurablePermit(readEngine,capability.capabilityId,admitted.request,owner,authorization);
        if (!same(request,admitted.request)) fail('structured_source_read_request_detached','journal request differs from source construction');
        await port.assertNoTransportAuthorityInPublicValue(encode(admitted.request));
        assertCurrent();
        assertDurablePermit(readEngine,capability.capabilityId,admitted.request,owner,authorization);
        const response = await port.dispatch({
          ...admitted.request,maxResponseBytes:MAX_VERIFIED_READ_RESPONSE_BYTES,
          credentialsMode:admitted.materialized.fetchContract.credentialsMode,
        });
        checkOwner(session,admitted,owner,anyEntry);
        // A predicate receipt requires a still-current source declaration,
        // including when the catalog/witness expires during the network await.
        if (withPredicate) assertCurrent();
        if (response?.url !== admitted.request.url) {
          fail('structured_source_read_response_detached','mediated response differs from the exact source request URL');
        }
        return response;
      },
    };
    stage = 'journaled_read';
    const execution = await readEngine.executeExactRead({
      capability,origin:owner.origin,sessionScopeId:owner.sessionScopeId,
      artifactDigest:admitted.forgeInput.body.artifactSetSha256,request:admitted.request,client,
    });
    let predicateObservation = null;
    if (admitted.predicate) {
      stage = 'source_predicate_evaluation';
      try {
        const evaluated = data.declaredPredicate ? evaluateDeclaredReadPredicate(admitted.predicate.program, {
          clauses:data.declaredPredicate,status:execution.responseStatus,body:execution.responseBody,
        }) : evaluateSourceReadPredicateProgram(admitted.predicate.program, {
          status:execution.responseStatus,body:execution.responseBody,
          arguments:Object.fromEntries(admitted.predicate.program.argumentNames
            .map(name=>[name,data.source.arguments[name]])),
        });
        if (evaluated.responseBodySha256 !== execution.responseSha256
          || evaluated.responseBytes !== execution.responseBytes) {
          fail('structured_source_predicate_response_detached','predicate bytes differ from the owned read receipt');
        }
        predicateObservation = {
          status:'interpreted_predicate',sourceDeclaredPredicateSatisfied:evaluated.sourceDeclaredPredicateSatisfied,
          programSha256:evaluated.programSha256,
        };
      } catch (error) {
        if (!(error instanceof SourceReadPredicateProgramError)) throw error;
        predicateObservation = {status:'predicate_unevaluable',sourceDeclaredPredicateSatisfied:null,
          programSha256:admitted.predicate.program.programSha256};
      }
      predicateObservation = freeze({...predicateObservation,
        predicateProgramRecordSha256:admitted.predicate.record.recordSha256,
        responseBodySha256:execution.responseSha256,responseBytes:execution.responseBytes,
        independentAcquisitionProved:true,capturedSourceRevalidated:true,
        sourceRefetchedDuringExecution:false,semanticOutcomeProved:false,effectCausalityProved:false,
        uniqueCreationProved:false,mutationAuthority:false,verificationAuthority:false,
      });
    }
    const core = {
      schema:'apc-structured-source-fetch-read-receipt.v1',
      status:withPredicate?'observed_source_predicate':'observed_response',
      operationId:admitted.binding.operationId,sourceOperationId:admitted.operation.id,
      selectionKind,role:selectionKind==='lifecycle'?'readback':null,
      sourceBindingDigest:binding.bindingDigest,requestProgramRecordSha256:admitted.record.recordSha256,
      requestDigest:execution.requestDigest,capabilityId:execution.capabilityId,journalAttemptId:execution.attemptId,
      acceptedStatuses,targetUrlSha256:binding.targetUrlSha256,origin:owner.origin,
      sessionBindingSha256:owner.sessionBindingSha256,
      responseStatus:execution.responseStatus,responseSha256:execution.responseSha256,responseBytes:execution.responseBytes,
      dispatchCount:execution.dispatchCount,automaticRedispatch:false,semanticOutcomeProved:false,
      mutationAuthority:false,lifecycleAuthority:false,warmInstallationAuthority:false,
      rawResponseBodyIncluded:false,rawArgumentValuesIncluded:false,
      sourceRefetchedDuringExecution:false,
      ...(predicateObservation ? {predicateObservation} : {}),
    };
    return Object.freeze({
      schema:'apc-structured-source-fetch-read-result.v1',status:core.status,
      receipt:freeze({...core,receiptDigest:digest('APC-STRUCTURED-SOURCE-FETCH-READ-RECEIPT-V1',core)}),
      // The predicate API exposes only its Boolean/digest receipt; source-read
      // callers retain the existing execution-local raw response API.
      ...(withPredicate ? {} : {
      response:Object.freeze({status:execution.responseStatus,headers:freeze(clone(execution.responseHeaders)),
        headersAreComplete:false,
        body:Buffer.from(execution.responseBody),bodySha256:execution.responseSha256,decodedBytes:execution.responseBytes}),
      }),
    });
  } catch (error) {
    // Provider/argument values and native exception text never enter the public
    // error. The journal retains the exact phase; uncertain reads are not retried.
    const code = typeof error?.code === 'string' && /^[a-z0-9_]{1,128}$/u.test(error.code)
      ? error.code : 'structured_source_read_failed';
    const failure = new StructuredSourceFetchReadError(code,`structured source read failed during ${stage}`,attemptId);
    FAILURE_CAUSES.set(failure,error);
    throw failure;
  }
}
