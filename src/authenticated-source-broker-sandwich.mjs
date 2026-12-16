import { createHash } from 'node:crypto';

import {
  validateApplicationBrokerLifecycleValueFlowAttestation,
} from './application-broker-lifecycle-value-flow-attestation.mjs';
import {
  authenticatedDeploymentAccountBindingSha256,
  authenticatedDeploymentSessionBindingSha256,
} from './authenticated-deployment-witness.mjs';
import {
  authenticatedSourceProjection,
  bindAuthenticatedSourcePairToRun,
  validateAuthenticatedSourcePair,
  validateAuthenticatedSourceSandwichChronology,
  validateAuthenticatedSourceSandwichRun,
} from './authenticated-source-sandwich.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PRE_PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-source-sandwich-pre.v2+json';
const PRE_PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-source-sandwich-pre/v2';
const CLOSURE_PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-source-sandwich-closure.v2+json';
const CLOSURE_PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-source-sandwich-closure/v2';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedSourceBrokerSandwichError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSourceBrokerSandwichError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 4_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value, field) {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_shape_invalid',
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
    brokerErasureProjectionComplete: true,
    installedFreshCaptureComplete: false,
    completeD3: false,
    realOriginQualified: false,
  };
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

function checkedValueFlow(input, {
  run,
  pair,
  trustedKeyIds,
  nowMs,
  allowExpired = false,
} = {}) {
  let checked;
  try {
    checked = validateApplicationBrokerLifecycleValueFlowAttestation(input, {
      trustedKeyIds,
      nowMs,
      allowExpired,
      candidateSha256: pair.source.candidate.candidateSha256,
      graphDigest: run.graphDigest,
      lifecycleDigest: run.lifecycleDigest,
    });
  } catch (error) {
    throw new AuthenticatedSourceBrokerSandwichError(
      error.code ?? 'authenticated_source_broker_sandwich_value_flow_invalid',
      `broker source protocol proof is invalid: ${error.message}`,
    );
  }
  if (checked.proof.scope.mappingAuthorityScope
      !== 'typed_lifecycle_value_flow_after_d1_authority_erasure'
    || checked.proof.scope.securityErasureCompared !== true
    || checked.proof.scope.securityMaterializationCompared !== false
    || checked.proof.scope.brokerMaterializationValuesCompared !== false
    || checked.proof.brokerOperationEvidence.length
      !== run.payload.lifecycle.phases.length
    || checked.proof.targetRequests !== 0
    || checked.proof.authority.dispatchAuthority !== false) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_value_flow_detached',
      'broker source protocol proof has the wrong coverage or authority boundary',
    );
  }
  return checked;
}

function brokerProtocolProjection(valueFlow, run) {
  const projection = {
    schema: 'apc-authenticated-source-lifecycle-protocol-projection.v2',
    bindingScope: 'typed_lifecycle_value_flow_after_d1_authority_erasure',
    graphDigest: run.graphDigest,
    lifecycleDigest: run.lifecycleDigest,
    candidateSha256: valueFlow.artifact.candidateSha256,
    lifecycleValueFlowAttestationSha256:
      valueFlow.artifact.attestationSha256,
    lifecycleValueFlowProofSha256: valueFlow.proof.proofSha256,
    valueFlowSemanticsSha256: valueFlow.proof.valueFlowSemanticsSha256,
    operationBindings: valueFlow.proof.comparisons.map(item => ({
      phaseIndex: item.phaseIndex,
      phaseRole: item.phaseRole,
      mappingKind: item.mappingKind,
      graphNodeId: item.graphNodeId,
      operationId: item.operationId,
      operationProjectionSha256: item.operationProjectionSha256,
    })),
    brokerOperationAttestationSha256s: valueFlow.proof.brokerOperationEvidence
      .map(item => item.attestationSha256),
    valueFlowCompared: true,
    securityErasureCompared: true,
    securityMaterializationCompared: false,
  };
  return {
    projection,
    projectionSha256: sha256(productJson(projection)),
  };
}

function preStatement({ run, pair, valueFlow, acceptedAtMs }) {
  const source = authenticatedSourceProjection(pair);
  const protocol = brokerProtocolProjection(valueFlow, run);
  return {
    _type: STATEMENT_TYPE,
    subject: [
      ...pairSubjects(
        pair.source.witnessSha256,
        pair.revalidation.receiptSha256,
        'pre',
      ),
      {
        name: 'apc:broker-lifecycle-value-flow',
        digest: { sha256: valueFlow.artifact.attestationSha256 },
      },
    ],
    predicateType: PRE_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-source-sandwich-pre-predicate.v2',
      status: 'broker_pre_source_registered',
      runId: run.runId,
      graphDigest: run.graphDigest,
      lifecycleDigest: run.lifecycleDigest,
      inputSha256: run.inputSha256,
      sessionScopeBindingSha256:
        authenticatedDeploymentSessionBindingSha256(run.sessionScopeId),
      accountBindingSha256:
        authenticatedDeploymentAccountBindingSha256(run.payload.graph.accountBinding),
      sourceProjection: source,
      sourceProjectionSha256: sha256(productJson(source)),
      protocolLifecycleProjection: protocol.projection,
      protocolLifecycleProjectionSha256: protocol.projectionSha256,
      lifecycleValueFlowAttestationSha256:
        valueFlow.artifact.attestationSha256,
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
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedSourceBrokerSandwichError(
      error.code ?? 'authenticated_source_broker_sandwich_signature_invalid',
      `${field} signature is invalid: ${error.message}`,
    );
  }
  exactKeys(verified.value, ['_type', 'predicate', 'predicateType', 'subject'], field);
  if (verified.value._type !== STATEMENT_TYPE
    || verified.value.predicateType !== predicateType) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_statement_invalid',
      `${field} is not the expected in-toto statement`,
    );
  }
  return verified;
}

export function compileAuthenticatedSourceBrokerSandwichPreEvidence({
  lifecycleRun,
  witness,
  revalidationReceipt,
  lifecycleValueFlowAttestation,
  trustedKeyIds,
  signer,
  acceptedAtMs = Date.now(),
} = {}) {
  const run = validateAuthenticatedSourceSandwichRun(lifecycleRun);
  if (run.phase !== 'ready' || run.payload.nextPhaseIndex !== 0
    || run.payload.activeChild !== null || run.payload.settledEdges?.length !== 0
    || !Number.isSafeInteger(acceptedAtMs) || acceptedAtMs < 0) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_pre_too_late',
      'broker source pre-evidence requires the untouched lifecycle boundary',
    );
  }
  const pair = validateAuthenticatedSourcePair({
    witness,
    revalidationReceipt,
    trustedKeyIds,
    nowMs: acceptedAtMs,
  });
  bindAuthenticatedSourcePairToRun(pair, run);
  const valueFlow = checkedValueFlow(lifecycleValueFlowAttestation, {
    run,
    pair,
    trustedKeyIds,
    nowMs: acceptedAtMs,
  });
  if (new Set([
    pair.source.keyId,
    pair.revalidation.keyId,
    valueFlow.signerKeyId,
    signer?.keyId,
  ]).size !== 1) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_signer_invalid',
      'broker source pre-evidence requires one source, value-flow, and outer signer',
    );
  }
  const statement = preStatement({ run, pair, valueFlow, acceptedAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PRE_PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  return {
    schema: 'apc-authenticated-source-sandwich-pre.v2',
    status: 'broker_pre_source_registered',
    runId: run.runId,
    witnessSha256: pair.source.witnessSha256,
    revalidationReceiptSha256: pair.revalidation.receiptSha256,
    sourceProjectionSha256: statement.predicate.sourceProjectionSha256,
    protocolLifecycleProjectionSha256:
      statement.predicate.protocolLifecycleProjectionSha256,
    valueFlowAttestationSha256: valueFlow.artifact.attestationSha256,
    acceptedAtMs,
    envelope,
    preEvidenceSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function validateAuthenticatedSourceBrokerSandwichPreEvidence(input, {
  lifecycleRun,
  witness,
  revalidationReceipt,
  lifecycleValueFlowAttestation,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'authenticated broker source pre-evidence');
  exactKeys(value, [
    'acceptedAtMs', 'authority', 'envelope', 'preEvidenceSha256',
    'protocolLifecycleProjectionSha256', 'revalidationReceiptSha256', 'runId',
    'schema', 'sourceProjectionSha256', 'status', 'targetRequests',
    'valueFlowAttestationSha256', 'witnessSha256',
  ], 'authenticated broker source pre-evidence');
  if (value.schema !== 'apc-authenticated-source-sandwich-pre.v2'
    || value.status !== 'broker_pre_source_registered'
    || value.targetRequests !== 0
    || !Number.isSafeInteger(value.acceptedAtMs) || value.acceptedAtMs < 0
    || !sameJson(value.authority, authorityBoundary())) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_pre_invalid',
      'authenticated broker source pre-evidence header is invalid',
    );
  }
  const run = validateAuthenticatedSourceSandwichRun(lifecycleRun);
  const pair = validateAuthenticatedSourcePair({
    witness,
    revalidationReceipt,
    trustedKeyIds,
    nowMs: value.acceptedAtMs,
  });
  bindAuthenticatedSourcePairToRun(pair, run);
  const valueFlow = checkedValueFlow(lifecycleValueFlowAttestation, {
    run,
    pair,
    trustedKeyIds,
    nowMs: value.acceptedAtMs,
  });
  const verified = verifiedStatement(
    value.envelope,
    PRE_PAYLOAD_TYPE,
    PRE_PREDICATE_TYPE,
    trustedKeyIds,
    'authenticated broker source pre-evidence',
  );
  const expected = preStatement({
    run, pair, valueFlow, acceptedAtMs: value.acceptedAtMs,
  });
  if (value.runId !== run.runId
    || value.witnessSha256 !== pair.source.witnessSha256
    || value.revalidationReceiptSha256 !== pair.revalidation.receiptSha256
    || value.sourceProjectionSha256 !== expected.predicate.sourceProjectionSha256
    || value.protocolLifecycleProjectionSha256
      !== expected.predicate.protocolLifecycleProjectionSha256
    || value.valueFlowAttestationSha256 !== valueFlow.artifact.attestationSha256
    || value.preEvidenceSha256 !== verified.payloadSha256
    || verified.keyId !== pair.source.keyId
    || verified.keyId !== pair.revalidation.keyId
    || verified.keyId !== valueFlow.signerKeyId
    || !sameJson(verified.value, expected)) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_pre_binding_invalid',
      'authenticated broker source pre-evidence is stale or detached',
    );
  }
  return {
    preEvidence: value,
    statement: verified.value,
    run,
    pair,
    sourceProjection: expected.predicate.sourceProjection,
    valueFlow,
    keyId: verified.keyId,
  };
}

function closureStatement({
  run,
  sandwichId,
  pre,
  postPair,
  chronology,
  closedAtMs,
}) {
  const postProjection = authenticatedSourceProjection(postPair);
  const evidenceSubjects = run.payload.settledEdges.map(edge => ({
    name: `apc:lifecycle-evidence-loop/${edge.childJobId}`,
    digest: { sha256: edge.evidenceLoopRootDigest },
  }));
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:authenticated-source/pre-evidence',
      digest: { sha256: pre.preEvidence.preEvidenceSha256 },
    }, {
      name: 'apc:broker-lifecycle-value-flow',
      digest: { sha256: pre.valueFlow.artifact.attestationSha256 },
    }, ...pairSubjects(
      postPair.source.witnessSha256,
      postPair.revalidation.receiptSha256,
      'post',
    ), ...evidenceSubjects],
    predicateType: CLOSURE_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-source-sandwich-closure-predicate.v2',
      status: 'broker_source_protocol_sandwich_closed',
      sandwichId,
      runId: run.runId,
      graphDigest: run.graphDigest,
      lifecycleDigest: run.lifecycleDigest,
      inputSha256: run.inputSha256,
      accountBindingSha256: pre.sourceProjection.accountBindingSha256,
      preEvidenceSha256: pre.preEvidence.preEvidenceSha256,
      preSourceProjectionSha256: pre.preEvidence.sourceProjectionSha256,
      postSourceProjectionSha256: sha256(productJson(postProjection)),
      protocolLifecycleProjectionSha256:
        pre.preEvidence.protocolLifecycleProjectionSha256,
      lifecycleValueFlowAttestationSha256:
        pre.valueFlow.artifact.attestationSha256,
      sourceCaptureAgreementCount: 2,
      chronology,
      chronologyContextSha256: chronology.chronologyContextSha256,
      closedAtMs,
      boundary: d3aBoundary(),
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedSourceBrokerSandwichClosure({
  sandwichId,
  lifecycleRun,
  preEvidence,
  preWitness,
  preRevalidationReceipt,
  postWitness,
  postRevalidationReceipt,
  lifecycleValueFlowAttestation,
  chronology: inputChronology,
  trustedKeyIds,
  signer,
  closedAtMs = Date.now(),
} = {}) {
  if (!UUID.test(sandwichId ?? '') || !Number.isSafeInteger(closedAtMs)
    || closedAtMs < 0) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_closure_invalid',
      'authenticated broker source sandwich identity is invalid',
    );
  }
  const run = validateAuthenticatedSourceSandwichRun(lifecycleRun);
  if (run.phase !== 'complete' || run.publicState.lifecycleComplete !== true
    || run.publicState.cleanupAbsenceProved !== true
    || run.payload.settledEdges?.at(-1)?.effectRole !== 'cleanup') {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_cleanup_incomplete',
      'broker source closure requires independently proved cleanup absence',
    );
  }
  const pre = validateAuthenticatedSourceBrokerSandwichPreEvidence(preEvidence, {
    lifecycleRun: run,
    witness: preWitness,
    revalidationReceipt: preRevalidationReceipt,
    lifecycleValueFlowAttestation,
    trustedKeyIds,
  });
  const chronology = validateAuthenticatedSourceSandwichChronology(
    inputChronology,
    run,
  );
  const postPair = validateAuthenticatedSourcePair({
    witness: postWitness,
    revalidationReceipt: postRevalidationReceipt,
    trustedKeyIds,
    nowMs: closedAtMs,
  });
  bindAuthenticatedSourcePairToRun(postPair, run);
  if (postPair.source.statement.predicate.createdAtMs
      < chronology.completionEvent.createdMs
    || postPair.revalidation.statement.predicate.revalidatedAtMs
      < chronology.completionEvent.createdMs
    || postPair.revalidation.statement.predicate.revalidatedAtMs > closedAtMs
    || !sameJson(authenticatedSourceProjection(postPair), pre.sourceProjection)
    || new Set([
      pre.keyId,
      postPair.source.keyId,
      postPair.revalidation.keyId,
      signer?.keyId,
    ]).size !== 1) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_source_drift',
      'broker post source is early, signer-detached, or differs from pre source',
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
    schema: 'apc-authenticated-source-sandwich-closure.v2',
    status: 'broker_source_protocol_sandwich_closed',
    sandwichId,
    runId: run.runId,
    preEvidenceSha256: pre.preEvidence.preEvidenceSha256,
    postWitnessSha256: postPair.source.witnessSha256,
    postRevalidationReceiptSha256: postPair.revalidation.receiptSha256,
    chronologyContextSha256: chronology.chronologyContextSha256,
    protocolLifecycleProjectionSha256:
      pre.preEvidence.protocolLifecycleProjectionSha256,
    valueFlowAttestationSha256: pre.valueFlow.artifact.attestationSha256,
    envelope,
    closureSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    boundary: d3aBoundary(),
    authority: authorityBoundary(),
  };
}

export function validateAuthenticatedSourceBrokerSandwichClosure(input, {
  lifecycleRun,
  preEvidence,
  preWitness,
  preRevalidationReceipt,
  postWitness,
  postRevalidationReceipt,
  lifecycleValueFlowAttestation,
  chronology: inputChronology,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'authenticated broker source sandwich closure');
  exactKeys(value, [
    'authority', 'boundary', 'chronologyContextSha256', 'closureSha256',
    'envelope', 'postRevalidationReceiptSha256', 'postWitnessSha256',
    'preEvidenceSha256', 'protocolLifecycleProjectionSha256', 'runId',
    'sandwichId', 'schema', 'status', 'targetRequests',
    'valueFlowAttestationSha256',
  ], 'authenticated broker source sandwich closure');
  if (value.schema !== 'apc-authenticated-source-sandwich-closure.v2'
    || value.status !== 'broker_source_protocol_sandwich_closed'
    || value.targetRequests !== 0 || !UUID.test(value.sandwichId ?? '')
    || !sameJson(value.boundary, d3aBoundary())
    || !sameJson(value.authority, authorityBoundary())) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_closure_invalid',
      'authenticated broker source sandwich closure header is invalid',
    );
  }
  const verified = verifiedStatement(
    value.envelope,
    CLOSURE_PAYLOAD_TYPE,
    CLOSURE_PREDICATE_TYPE,
    trustedKeyIds,
    'authenticated broker source sandwich closure',
  );
  const closedAtMs = verified.value?.predicate?.closedAtMs;
  const run = validateAuthenticatedSourceSandwichRun(lifecycleRun);
  const pre = validateAuthenticatedSourceBrokerSandwichPreEvidence(preEvidence, {
    lifecycleRun: run,
    witness: preWitness,
    revalidationReceipt: preRevalidationReceipt,
    lifecycleValueFlowAttestation,
    trustedKeyIds,
  });
  const chronology = validateAuthenticatedSourceSandwichChronology(
    inputChronology,
    run,
  );
  const postPair = validateAuthenticatedSourcePair({
    witness: postWitness,
    revalidationReceipt: postRevalidationReceipt,
    trustedKeyIds,
    nowMs: closedAtMs,
  });
  bindAuthenticatedSourcePairToRun(postPair, run);
  if (postPair.source.statement.predicate.createdAtMs
      < chronology.completionEvent.createdMs
    || postPair.revalidation.statement.predicate.revalidatedAtMs
      < chronology.completionEvent.createdMs
    || !sameJson(authenticatedSourceProjection(postPair), pre.sourceProjection)) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_source_drift',
      'broker post source is early or differs from the pre source projection',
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
      !== pre.preEvidence.protocolLifecycleProjectionSha256
    || value.valueFlowAttestationSha256 !== pre.valueFlow.artifact.attestationSha256
    || value.closureSha256 !== verified.payloadSha256
    || verified.keyId !== pre.keyId
    || verified.keyId !== postPair.source.keyId
    || verified.keyId !== postPair.revalidation.keyId
    || !sameJson(verified.value, expected)) {
    throw new AuthenticatedSourceBrokerSandwichError(
      'authenticated_source_broker_sandwich_closure_binding_invalid',
      'authenticated broker source sandwich closure is stale or detached',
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

export class AuthenticatedSourceBrokerSandwichCoordinator {
  constructor({ journal, signer, trustedKeyIds = [signer?.keyId] } = {}) {
    if (!journal || !signer || !Array.isArray(trustedKeyIds)
      || trustedKeyIds.length < 1) {
      throw new AuthenticatedSourceBrokerSandwichError(
        'authenticated_source_broker_sandwich_coordinator_invalid',
        'authenticated broker source coordinator dependencies are incomplete',
      );
    }
    this.journal = journal;
    this.signer = signer;
    this.trustedKeyIds = [...trustedKeyIds];
  }

  begin({
    runId,
    witness,
    revalidationReceipt,
    lifecycleValueFlowAttestation,
    nowMs = Date.now(),
  } = {}) {
    const lifecycleRun = this.journal.readLifecycleRun(runId);
    const preEvidence = compileAuthenticatedSourceBrokerSandwichPreEvidence({
      lifecycleRun,
      witness,
      revalidationReceipt,
      lifecycleValueFlowAttestation,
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

  close({
    runId,
    witness,
    revalidationReceipt,
    lifecycleValueFlowAttestation,
    nowMs = Date.now(),
  } = {}) {
    const source = this.journal.readAuthenticatedSourceSandwich(runId);
    if (!source || source.phase !== 'pre_registered') {
      throw new AuthenticatedSourceBrokerSandwichError(
        'authenticated_source_broker_sandwich_pre_missing',
        'authenticated broker source sandwich is absent or already closed',
      );
    }
    const lifecycleRun = this.journal.readLifecycleRun(runId);
    const chronology = this.journal.authenticatedSourceSandwichClosureContext(runId);
    const closure = compileAuthenticatedSourceBrokerSandwichClosure({
      sandwichId: source.sandwichId,
      lifecycleRun,
      preEvidence: source.preEvidence,
      preWitness: source.preWitness,
      preRevalidationReceipt: source.preRevalidationReceipt,
      postWitness: witness,
      postRevalidationReceipt: revalidationReceipt,
      lifecycleValueFlowAttestation,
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
    validateAuthenticatedSourceBrokerSandwichClosure(closure, {
      lifecycleRun,
      preEvidence: source.preEvidence,
      preWitness: source.preWitness,
      preRevalidationReceipt: source.preRevalidationReceipt,
      postWitness: witness,
      postRevalidationReceipt: revalidationReceipt,
      lifecycleValueFlowAttestation,
      chronology,
      trustedKeyIds: this.trustedKeyIds,
    });
    return durable;
  }
}

export const authenticatedSourceBrokerSandwichConstants = Object.freeze({
  statementType: STATEMENT_TYPE,
  prePayloadType: PRE_PAYLOAD_TYPE,
  prePredicateType: PRE_PREDICATE_TYPE,
  closurePayloadType: CLOSURE_PAYLOAD_TYPE,
  closurePredicateType: CLOSURE_PREDICATE_TYPE,
});
