import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import {
  authenticatedDeploymentAccountBindingSha256,
  authenticatedDeploymentSessionBindingSha256,
  validateAuthenticatedDeploymentRevalidationReceipt,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  deriveClientFlowLifecycleOperationBindings,
} from './client-flow-lifecycle-evidence-bridge.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PRE_PAYLOAD_TYPE = 'application/vnd.apc.authenticated-source-sandwich-pre.v1+json';
const PRE_PREDICATE_TYPE = 'https://apc.local/attestation/authenticated-source-sandwich-pre/v1';
const CLOSURE_PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-source-sandwich-closure.v1+json';
const CLOSURE_PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-source-sandwich-closure/v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedSourceSandwichError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSourceSandwichError';
    this.code = code;
  }
}

function clone(value, field) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 1_000_000,
      maxBytes: 32 * 1024 * 1024,
    }));
  } catch (error) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort())
      !== canonicalJson([...expected].sort())) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function d3aBoundary() {
  return {
    sourceProtocolSandwichComplete: true,
    securityProjectionSandwichComplete: false,
    valueFlowProjectionSandwichComplete: false,
    installedFreshCaptureComplete: false,
    completeD3: false,
    realOriginQualified: false,
  };
}

function checkedRun(run) {
  const value = clone(run, 'lifecycle run');
  if (!UUID.test(value?.runId ?? '') || !SHA256_HEX.test(value?.graphDigest ?? '')
    || !SHA256_HEX.test(value?.lifecycleDigest ?? '')
    || !SHA256_HEX.test(value?.inputSha256 ?? '')
    || !SHA256_HEX.test(value?.accountBindingSha256 ?? '')
    || typeof value?.sessionScopeId !== 'string' || value.sessionScopeId.length < 16
    || value.payload?.graph?.graphDigest !== value.graphDigest
    || value.payload?.lifecycle?.lifecycleDigest !== value.lifecycleDigest
    || value.payload?.sessionScopeId !== value.sessionScopeId
    || sha256(canonicalJson(value.payload?.graph?.accountBinding))
      !== value.accountBindingSha256) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_run_invalid',
      'authenticated source sandwich lifecycle identity is invalid or stale',
    );
  }
  let origin;
  try {
    origin = new URL(value.payload.graph.origin);
  } catch {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_run_invalid',
      'authenticated source sandwich lifecycle origin is invalid',
    );
  }
  if (origin.origin !== value.payload.graph.origin) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_run_invalid',
      'authenticated source sandwich lifecycle origin is not canonical',
    );
  }
  return value;
}

function verifiedPair({
  witness,
  revalidationReceipt,
  trustedKeyIds,
  nowMs,
  allowExpired = false,
}) {
  let source;
  let revalidation;
  try {
    source = validateAuthenticatedDeploymentWitness(witness, {
      trustedKeyIds,
      nowMs,
      allowExpired,
    });
    revalidation = validateAuthenticatedDeploymentRevalidationReceipt(
      revalidationReceipt,
      {
        witness,
        trustedKeyIds,
        nowMs,
        allowExpired,
      },
    );
  } catch (error) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_source_invalid',
      `authenticated source evidence is invalid: ${error.message}`,
    );
  }
  return { source, revalidation };
}

function sourceProjection(pair) {
  const predicate = pair.source.statement.predicate;
  return {
    applicationOrigin: predicate.applicationOrigin,
    authenticatedEntry: clone(predicate.authenticatedEntry, 'authenticated entry'),
    accountBindingSha256: predicate.accountBindingSha256,
    subjects: clone(pair.source.statement.subject, 'authenticated source subjects'),
    artifactSetSha256: predicate.artifactSetSha256,
    causalClosureSha256: predicate.causalClosureSha256,
    candidateSha256: predicate.candidateSha256,
    candidateSourceSha256: predicate.candidateSourceSha256,
    protocolProjectionSha256: predicate.protocolProjectionSha256,
    protocolPrograms: clone(predicate.protocolPrograms, 'authenticated protocol programs'),
  };
}

function bindPairToRun(pair, run) {
  const predicate = pair.source.statement.predicate;
  if (predicate.applicationOrigin !== run.payload.graph.origin
    || predicate.accountBindingSha256
      !== authenticatedDeploymentAccountBindingSha256(run.payload.graph.accountBinding)
    || predicate.sessionBindingSha256
      !== authenticatedDeploymentSessionBindingSha256(run.sessionScopeId)) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_run_mismatch',
      'authenticated source evidence differs from the lifecycle origin, account, or session',
    );
  }
}

function pairSubjects(witnessSha256, revalidationReceiptSha256, phase) {
  return [{
    name: `apc:authenticated-source/${phase}/witness`,
    digest: { sha256: witnessSha256 },
  }, {
    name: `apc:authenticated-source/${phase}/revalidation`,
    digest: { sha256: revalidationReceiptSha256 },
  }];
}

function protocolLifecycleProjection(pair, run) {
  let operationBindings;
  try {
    operationBindings = deriveClientFlowLifecycleOperationBindings({
      coldCandidate: pair.source.candidate,
      graph: run.payload.graph,
      lifecycle: run.payload.lifecycle,
    });
  } catch (error) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_protocol_join_invalid',
      `authenticated source protocol does not exactly map to the lifecycle: ${error.message}`,
    );
  }
  const projection = {
    schema: 'apc-authenticated-source-lifecycle-protocol-projection.v1',
    bindingScope: 'http_protocol_operation_shape_only_graph_owns_value_flow',
    graphDigest: run.graphDigest,
    lifecycleDigest: run.lifecycleDigest,
    candidateSha256: pair.source.candidate.candidateSha256,
    operationBindings,
    valueFlowCompared: false,
    securityMaterializationCompared: false,
  };
  return {
    projection,
    projectionSha256: sha256(canonicalJson(projection)),
  };
}

function preStatement({ run, pair, acceptedAtMs }) {
  const projection = sourceProjection(pair);
  const protocolLifecycle = protocolLifecycleProjection(pair, run);
  return {
    _type: STATEMENT_TYPE,
    subject: pairSubjects(
      pair.source.witnessSha256,
      pair.revalidation.receiptSha256,
      'pre',
    ),
    predicateType: PRE_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-source-sandwich-pre-predicate.v1',
      status: 'pre_source_registered',
      runId: run.runId,
      graphDigest: run.graphDigest,
      lifecycleDigest: run.lifecycleDigest,
      inputSha256: run.inputSha256,
      sessionScopeBindingSha256:
        authenticatedDeploymentSessionBindingSha256(run.sessionScopeId),
      accountBindingSha256:
        authenticatedDeploymentAccountBindingSha256(run.payload.graph.accountBinding),
      sourceProjection: projection,
      sourceProjectionSha256: sha256(canonicalJson(projection)),
      protocolLifecycleProjection: protocolLifecycle.projection,
      protocolLifecycleProjectionSha256: protocolLifecycle.projectionSha256,
      acceptedAtMs,
      authority: authorityBoundary(),
    },
  };
}

function verifiedStatement(envelope, payloadType, predicateType, trustedKeyIds, field) {
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope,
      payloadType,
      trustedKeyIds,
      maximumPayloadBytes: 32 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_signature_invalid',
      `${field} signature is invalid: ${error.message}`,
    );
  }
  exactKeys(verified.value, ['_type', 'predicate', 'predicateType', 'subject'], field);
  if (verified.value._type !== STATEMENT_TYPE
    || verified.value.predicateType !== predicateType) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_statement_invalid',
      `${field} is not the expected in-toto statement`,
    );
  }
  return verified;
}

export function compileAuthenticatedSourceSandwichPreEvidence({
  lifecycleRun,
  witness,
  revalidationReceipt,
  trustedKeyIds,
  signer,
  acceptedAtMs = Date.now(),
} = {}) {
  const run = checkedRun(lifecycleRun);
  if (run.phase !== 'ready' || run.payload.nextPhaseIndex !== 0
    || run.payload.activeChild !== null || run.payload.settledEdges?.length !== 0
    || !Number.isSafeInteger(acceptedAtMs) || acceptedAtMs < 0) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_pre_too_late',
      'source pre-evidence requires the untouched lifecycle boundary',
    );
  }
  const pair = verifiedPair({
    witness,
    revalidationReceipt,
    trustedKeyIds,
    nowMs: acceptedAtMs,
  });
  bindPairToRun(pair, run);
  const statement = preStatement({ run, pair, acceptedAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PRE_PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const preEvidenceSha256 = sha256(Buffer.from(envelope.payload, 'base64'));
  return {
    schema: 'apc-authenticated-source-sandwich-pre.v1',
    status: 'pre_source_registered',
    runId: run.runId,
    witnessSha256: pair.source.witnessSha256,
    revalidationReceiptSha256: pair.revalidation.receiptSha256,
    sourceProjectionSha256: statement.predicate.sourceProjectionSha256,
    protocolLifecycleProjectionSha256:
      statement.predicate.protocolLifecycleProjectionSha256,
    acceptedAtMs,
    envelope,
    preEvidenceSha256,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function validateAuthenticatedSourceSandwichPreEvidence(input, {
  lifecycleRun,
  witness,
  revalidationReceipt,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'authenticated source pre-evidence');
  exactKeys(value, [
    'acceptedAtMs', 'authority', 'envelope', 'preEvidenceSha256',
    'protocolLifecycleProjectionSha256', 'revalidationReceiptSha256', 'runId',
    'schema', 'sourceProjectionSha256', 'status', 'targetRequests', 'witnessSha256',
  ], 'authenticated source pre-evidence');
  if (value.schema !== 'apc-authenticated-source-sandwich-pre.v1'
    || value.status !== 'pre_source_registered' || value.targetRequests !== 0
    || !Number.isSafeInteger(value.acceptedAtMs) || value.acceptedAtMs < 0
    || canonicalJson(value.authority) !== canonicalJson(authorityBoundary())) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_pre_invalid',
      'authenticated source pre-evidence header is invalid',
    );
  }
  const run = checkedRun(lifecycleRun);
  const pair = verifiedPair({
    witness,
    revalidationReceipt,
    trustedKeyIds,
    nowMs: value.acceptedAtMs,
  });
  bindPairToRun(pair, run);
  const verified = verifiedStatement(
    value.envelope,
    PRE_PAYLOAD_TYPE,
    PRE_PREDICATE_TYPE,
    trustedKeyIds,
    'authenticated source pre-evidence',
  );
  const expected = preStatement({ run, pair, acceptedAtMs: value.acceptedAtMs });
  if (value.runId !== run.runId
    || value.witnessSha256 !== pair.source.witnessSha256
    || value.revalidationReceiptSha256 !== pair.revalidation.receiptSha256
    || value.sourceProjectionSha256 !== expected.predicate.sourceProjectionSha256
    || value.protocolLifecycleProjectionSha256
      !== expected.predicate.protocolLifecycleProjectionSha256
    || value.preEvidenceSha256 !== verified.payloadSha256
    || canonicalJson(verified.value) !== canonicalJson(expected)) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_pre_binding_invalid',
      'authenticated source pre-evidence is stale or detached',
    );
  }
  return {
    preEvidence: value,
    statement: verified.value,
    run,
    pair,
    sourceProjection: expected.predicate.sourceProjection,
    keyId: verified.keyId,
  };
}

function checkedChronology(input, run) {
  const value = clone(input, 'source sandwich chronology');
  if (value?.schema !== 'apc-authenticated-source-sandwich-chronology.v1'
    || value.runId !== run.runId || !SHA256_HEX.test(value.chronologyContextSha256 ?? '')
    || !Array.isArray(value.mutationEvents) || value.mutationEvents.length < 1
    || !Array.isArray(value.childAttempts) || value.childAttempts.length < 1
    || canonicalJson(value.settledEdges) !== canonicalJson(run.payload.settledEdges)) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_chronology_invalid',
      'source sandwich chronology is incomplete or detached',
    );
  }
  const { chronologyContextSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== chronologyContextSha256
    || value.preEvent?.eventKind !== 'authenticated_source_pre_registered'
    || value.completionEvent?.eventKind !== 'lifecycle_cleanup_absence_durable'
    || value.completionEvent.referenceId !== run.runId
    || value.mutationEvents.some(event => (
      event.eventKind !== 'mutation_intent_durable'
      || event.ordinal <= value.preEvent.ordinal
      || event.ordinal >= value.completionEvent.ordinal
    ))) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_chronology_invalid',
      'source sandwich chronology failed its order or digest check',
    );
  }
  return value;
}

function closureStatement({
  run,
  sandwichId,
  pre,
  postPair,
  chronology,
  closedAtMs,
}) {
  const postProjection = sourceProjection(postPair);
  const postProtocolLifecycle = protocolLifecycleProjection(postPair, run);
  const evidenceSubjects = run.payload.settledEdges.map(edge => ({
    name: `apc:lifecycle-evidence-loop/${edge.childJobId}`,
    digest: { sha256: edge.evidenceLoopRootDigest },
  }));
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:authenticated-source/pre-evidence',
      digest: { sha256: pre.preEvidence.preEvidenceSha256 },
    }, ...pairSubjects(
      postPair.source.witnessSha256,
      postPair.revalidation.receiptSha256,
      'post',
    ), ...evidenceSubjects],
    predicateType: CLOSURE_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-source-sandwich-closure-predicate.v1',
      status: 'source_protocol_sandwich_closed',
      sandwichId,
      runId: run.runId,
      graphDigest: run.graphDigest,
      lifecycleDigest: run.lifecycleDigest,
      inputSha256: run.inputSha256,
      accountBindingSha256: pre.sourceProjection.accountBindingSha256,
      preEvidenceSha256: pre.preEvidence.preEvidenceSha256,
      preSourceProjectionSha256: pre.preEvidence.sourceProjectionSha256,
      postSourceProjectionSha256: sha256(canonicalJson(postProjection)),
      protocolLifecycleProjectionSha256: postProtocolLifecycle.projectionSha256,
      chronology,
      chronologyContextSha256: chronology.chronologyContextSha256,
      closedAtMs,
      boundary: d3aBoundary(),
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedSourceSandwichClosure({
  sandwichId,
  lifecycleRun,
  preEvidence,
  preWitness,
  preRevalidationReceipt,
  postWitness,
  postRevalidationReceipt,
  chronology: inputChronology,
  trustedKeyIds,
  signer,
  closedAtMs = Date.now(),
} = {}) {
  if (!UUID.test(sandwichId ?? '') || !Number.isSafeInteger(closedAtMs)
    || closedAtMs < 0) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_closure_invalid',
      'authenticated source sandwich closure identity is invalid',
    );
  }
  const run = checkedRun(lifecycleRun);
  if (run.phase !== 'complete' || run.publicState.lifecycleComplete !== true
    || run.publicState.cleanupAbsenceProved !== true
    || run.payload.settledEdges?.at(-1)?.effectRole !== 'cleanup') {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_cleanup_incomplete',
      'authenticated source closure requires independently proved cleanup absence',
    );
  }
  const pre = validateAuthenticatedSourceSandwichPreEvidence(preEvidence, {
    lifecycleRun: run,
    witness: preWitness,
    revalidationReceipt: preRevalidationReceipt,
    trustedKeyIds,
  });
  const chronology = checkedChronology(inputChronology, run);
  const postPair = verifiedPair({
    witness: postWitness,
    revalidationReceipt: postRevalidationReceipt,
    trustedKeyIds,
    nowMs: closedAtMs,
  });
  bindPairToRun(postPair, run);
  const postPredicate = postPair.source.statement.predicate;
  const postRevalidationPredicate = postPair.revalidation.statement.predicate;
  if (postPredicate.createdAtMs < chronology.completionEvent.createdMs
    || postRevalidationPredicate.revalidatedAtMs < chronology.completionEvent.createdMs
    || postRevalidationPredicate.revalidatedAtMs > closedAtMs
    || canonicalJson(sourceProjection(postPair)) !== canonicalJson(pre.sourceProjection)) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_source_drift',
      'post source is early or differs from the pre source/protocol projection',
    );
  }
  const statement = closureStatement({
    run,
    sandwichId,
    pre,
    postPair,
    chronology,
    closedAtMs,
  });
  const envelope = signCanonicalJsonDsse({
    payloadType: CLOSURE_PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  return {
    schema: 'apc-authenticated-source-sandwich-closure.v1',
    status: 'source_protocol_sandwich_closed',
    sandwichId,
    runId: run.runId,
    preEvidenceSha256: pre.preEvidence.preEvidenceSha256,
    postWitnessSha256: postPair.source.witnessSha256,
    postRevalidationReceiptSha256: postPair.revalidation.receiptSha256,
    chronologyContextSha256: chronology.chronologyContextSha256,
    protocolLifecycleProjectionSha256:
      statement.predicate.protocolLifecycleProjectionSha256,
    envelope,
    closureSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    boundary: d3aBoundary(),
    authority: authorityBoundary(),
  };
}

export function validateAuthenticatedSourceSandwichClosure(input, {
  lifecycleRun,
  preEvidence,
  preWitness,
  preRevalidationReceipt,
  postWitness,
  postRevalidationReceipt,
  chronology: inputChronology,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'authenticated source sandwich closure');
  exactKeys(value, [
    'authority', 'boundary', 'chronologyContextSha256', 'closureSha256',
    'envelope', 'postRevalidationReceiptSha256', 'postWitnessSha256',
    'preEvidenceSha256', 'protocolLifecycleProjectionSha256', 'runId',
    'sandwichId', 'schema', 'status', 'targetRequests',
  ], 'authenticated source sandwich closure');
  if (value.schema !== 'apc-authenticated-source-sandwich-closure.v1'
    || value.status !== 'source_protocol_sandwich_closed' || value.targetRequests !== 0
    || !UUID.test(value.sandwichId ?? '')
    || canonicalJson(value.boundary) !== canonicalJson(d3aBoundary())
    || canonicalJson(value.authority) !== canonicalJson(authorityBoundary())) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_closure_invalid',
      'authenticated source sandwich closure header is invalid',
    );
  }
  const verified = verifiedStatement(
    value.envelope,
    CLOSURE_PAYLOAD_TYPE,
    CLOSURE_PREDICATE_TYPE,
    trustedKeyIds,
    'authenticated source sandwich closure',
  );
  const closedAtMs = verified.value?.predicate?.closedAtMs;
  const run = checkedRun(lifecycleRun);
  const pre = validateAuthenticatedSourceSandwichPreEvidence(preEvidence, {
    lifecycleRun: run,
    witness: preWitness,
    revalidationReceipt: preRevalidationReceipt,
    trustedKeyIds,
  });
  const chronology = checkedChronology(inputChronology, run);
  const postPair = verifiedPair({
    witness: postWitness,
    revalidationReceipt: postRevalidationReceipt,
    trustedKeyIds,
    nowMs: closedAtMs,
  });
  bindPairToRun(postPair, run);
  if (postPair.source.statement.predicate.createdAtMs
      < chronology.completionEvent.createdMs
    || postPair.revalidation.statement.predicate.revalidatedAtMs
      < chronology.completionEvent.createdMs
    || canonicalJson(sourceProjection(postPair)) !== canonicalJson(pre.sourceProjection)) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_source_drift',
      'post source is early or differs from the pre source/protocol projection',
    );
  }
  const expected = closureStatement({
    run,
    sandwichId: value.sandwichId,
    pre,
    postPair,
    chronology,
    closedAtMs,
  });
  if (value.runId !== run.runId
    || value.preEvidenceSha256 !== pre.preEvidence.preEvidenceSha256
    || value.postWitnessSha256 !== postPair.source.witnessSha256
    || value.postRevalidationReceiptSha256 !== postPair.revalidation.receiptSha256
    || value.chronologyContextSha256 !== chronology.chronologyContextSha256
    || value.protocolLifecycleProjectionSha256
      !== expected.predicate.protocolLifecycleProjectionSha256
    || value.closureSha256 !== verified.payloadSha256
    || canonicalJson(verified.value) !== canonicalJson(expected)) {
    throw new AuthenticatedSourceSandwichError(
      'authenticated_source_sandwich_closure_binding_invalid',
      'authenticated source sandwich closure is stale or detached',
    );
  }
  return {
    closure: value,
    statement: verified.value,
    run,
    pre,
    postPair,
    chronology,
    keyId: verified.keyId,
  };
}

export class AuthenticatedSourceSandwichCoordinator {
  constructor({ journal, signer, trustedKeyIds = [signer?.keyId] } = {}) {
    if (!journal || !signer || !Array.isArray(trustedKeyIds)
      || trustedKeyIds.length < 1) {
      throw new AuthenticatedSourceSandwichError(
        'authenticated_source_sandwich_coordinator_invalid',
        'authenticated source sandwich coordinator dependencies are incomplete',
      );
    }
    this.journal = journal;
    this.signer = signer;
    this.trustedKeyIds = [...trustedKeyIds];
  }

  begin({ runId, witness, revalidationReceipt, nowMs = Date.now() } = {}) {
    const lifecycleRun = this.journal.readLifecycleRun(runId);
    const preEvidence = compileAuthenticatedSourceSandwichPreEvidence({
      lifecycleRun,
      witness,
      revalidationReceipt,
      trustedKeyIds: this.trustedKeyIds,
      signer: this.signer,
      acceptedAtMs: nowMs,
    });
    const durable = this.journal.beginAuthenticatedSourceSandwich({
      runId,
      preEvidence,
      witness,
      revalidationReceipt,
    });
    return { ...durable, preEvidence };
  }

  close({ runId, witness, revalidationReceipt, nowMs = Date.now() } = {}) {
    const source = this.journal.readAuthenticatedSourceSandwich(runId);
    if (!source) {
      throw new AuthenticatedSourceSandwichError(
        'authenticated_source_sandwich_pre_missing',
        'authenticated source sandwich has no durable pre-evidence',
      );
    }
    if (source.phase !== 'pre_registered') {
      throw new AuthenticatedSourceSandwichError(
        'authenticated_source_sandwich_cleanup_incomplete',
        'authenticated source sandwich is already closed or no longer at its close boundary',
      );
    }
    const lifecycleRun = this.journal.readLifecycleRun(runId);
    const chronology = this.journal.authenticatedSourceSandwichClosureContext(runId);
    const closure = compileAuthenticatedSourceSandwichClosure({
      sandwichId: source.sandwichId,
      lifecycleRun,
      preEvidence: source.preEvidence,
      preWitness: source.preWitness,
      preRevalidationReceipt: source.preRevalidationReceipt,
      postWitness: witness,
      postRevalidationReceipt: revalidationReceipt,
      chronology,
      trustedKeyIds: this.trustedKeyIds,
      signer: this.signer,
      closedAtMs: nowMs,
    });
    const durable = this.journal.closeAuthenticatedSourceSandwich({
      runId,
      postWitness: witness,
      postRevalidationReceipt: revalidationReceipt,
      closure,
    });
    validateAuthenticatedSourceSandwichClosure(closure, {
      lifecycleRun,
      preEvidence: source.preEvidence,
      preWitness: source.preWitness,
      preRevalidationReceipt: source.preRevalidationReceipt,
      postWitness: witness,
      postRevalidationReceipt: revalidationReceipt,
      chronology,
      trustedKeyIds: this.trustedKeyIds,
    });
    return durable;
  }
}

export const authenticatedSourceSandwichConstants = Object.freeze({
  statementType: STATEMENT_TYPE,
  prePayloadType: PRE_PAYLOAD_TYPE,
  prePredicateType: PRE_PREDICATE_TYPE,
  closurePayloadType: CLOSURE_PAYLOAD_TYPE,
  closurePredicateType: CLOSURE_PREDICATE_TYPE,
});

// Additive source-sandwich families reuse these validators so the legacy v1
// artifact remains byte-stable while each new protocol proof keeps a distinct
// signed schema and payload type.
export {
  bindPairToRun as bindAuthenticatedSourcePairToRun,
  checkedChronology as validateAuthenticatedSourceSandwichChronology,
  checkedRun as validateAuthenticatedSourceSandwichRun,
  sourceProjection as authenticatedSourceProjection,
  verifiedPair as validateAuthenticatedSourcePair,
};
