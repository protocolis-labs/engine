import { createHash } from 'node:crypto';

import {
  validateApplicationBrokerLifecycleValueFlowAttestation,
} from './application-broker-lifecycle-value-flow-attestation.mjs';
import {
  validateApplicationSecurityPhaseIntent,
  validateApplicationSecurityPhaseSettlement,
} from './application-security-phase-evidence.mjs';
import {
  validateAuthenticatedSourceSandwichClosure,
} from './authenticated-source-sandwich.mjs';
import {
  validateAuthenticatedSourceBrokerSandwichClosure,
} from './authenticated-source-broker-sandwich.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-source-security-closure.v2+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-source-security-closure/v2';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedSourceBrokerSecurityClosureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSourceBrokerSecurityClosureError';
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
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_closure_invalid',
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
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_closure_shape_invalid',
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

function d3b2Boundary() {
  return {
    sourceProtocolSandwichComplete: true,
    securityProjectionSandwichComplete: true,
    valueFlowProjectionSandwichComplete: true,
    brokerMaterializedLifecycleComplete: true,
    installedFreshCaptureComplete: false,
    completeD3: false,
    realOriginQualified: false,
  };
}

function checkedSource({
  lifecycleRun,
  sourceSandwich,
  chronology,
  brokerLifecycleEvidence,
  trustedKeyIds,
}) {
  if (sourceSandwich?.phase !== 'closed' || !sourceSandwich.closure) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_source_open',
      'broker D3b requires one already-closed D3a authenticated source sandwich',
    );
  }
  let d3a;
  try {
    const options = {
      lifecycleRun,
      preEvidence: sourceSandwich.preEvidence,
      preWitness: sourceSandwich.preWitness,
      preRevalidationReceipt: sourceSandwich.preRevalidationReceipt,
      postWitness: sourceSandwich.postWitness,
      postRevalidationReceipt: sourceSandwich.postRevalidationReceipt,
      chronology,
      trustedKeyIds,
    };
    d3a = sourceSandwich.closure.schema
      === 'apc-authenticated-source-sandwich-closure.v2'
      ? validateAuthenticatedSourceBrokerSandwichClosure(
          sourceSandwich.closure,
          {
            ...options,
            lifecycleValueFlowAttestation: brokerLifecycleEvidence?.attestation,
          },
        )
      : validateAuthenticatedSourceSandwichClosure(
          sourceSandwich.closure,
          options,
        );
  } catch (error) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      error.code ?? 'authenticated_source_broker_security_source_invalid',
      `D3a source sandwich is invalid: ${error.message}`,
    );
  }
  if (d3a.run.runId !== sourceSandwich.runId
    || d3a.closure.closureSha256 !== sourceSandwich.closure.closureSha256
    || new Set([
      d3a.keyId,
      d3a.pre.keyId,
      d3a.pre.pair.source.keyId,
      d3a.pre.pair.revalidation.keyId,
      d3a.postPair.source.keyId,
      d3a.postPair.revalidation.keyId,
    ]).size !== 1
    || !sameJson(d3a.closure.boundary, {
      sourceProtocolSandwichComplete: true,
      securityProjectionSandwichComplete: false,
      valueFlowProjectionSandwichComplete: false,
      ...(sourceSandwich.closure.schema
        === 'apc-authenticated-source-sandwich-closure.v2'
        ? { brokerErasureProjectionComplete: true } : {}),
      installedFreshCaptureComplete: false,
      completeD3: false,
      realOriginQualified: false,
    })) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_source_invalid',
      'D3a source sandwich has an incompatible boundary, signer, or run identity',
    );
  }
  return { ...d3a, sourceSandwich };
}

function checkedLifecycleValueFlow({
  lifecycleRun,
  d3a,
  brokerLifecycleEvidence,
  trustedKeyIds,
}) {
  if (!brokerLifecycleEvidence
    || brokerLifecycleEvidence.runId !== lifecycleRun.runId
    || brokerLifecycleEvidence.attestationSha256
      !== brokerLifecycleEvidence.attestation?.attestationSha256
    || brokerLifecycleEvidence.proofSha256
      !== brokerLifecycleEvidence.attestation?.proofSha256) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_value_flow_missing',
      'broker D3b requires one durable lifecycle value-flow attestation',
    );
  }
  let checked;
  try {
    checked = validateApplicationBrokerLifecycleValueFlowAttestation(
      brokerLifecycleEvidence.attestation,
      {
        trustedKeyIds,
        nowMs: Number.MAX_SAFE_INTEGER,
        allowExpired: true,
        candidateSha256: d3a.pre.sourceProjection.candidateSha256,
        graphDigest: lifecycleRun.graphDigest,
        lifecycleDigest: lifecycleRun.lifecycleDigest,
      },
    );
  } catch (error) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      error.code ?? 'authenticated_source_broker_security_value_flow_invalid',
      `broker lifecycle value-flow attestation is invalid: ${error.message}`,
    );
  }
  if (checked.signerKeyId !== d3a.keyId
    || checked.proof.scope.mappingAuthorityScope
      !== 'typed_lifecycle_value_flow_after_d1_authority_erasure'
    || checked.proof.scope.securityErasureCompared !== true
    || checked.proof.scope.securityMaterializationCompared !== false
    || checked.proof.scope.brokerMaterializationValuesCompared !== false
    || checked.proof.brokerOperationEvidence.length
      !== lifecycleRun.payload.lifecycle.phases.length
    || checked.proof.targetRequests !== 0
    || checked.proof.authority.dispatchAuthority !== false) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_value_flow_detached',
      'broker lifecycle value flow differs from the source, phases, signer, or authority boundary',
    );
  }
  return checked;
}

function phaseSummary({
  edge,
  phase,
  record,
  operationRecord,
  lifecycleValueFlow,
  trustedKeyIds,
  d3a,
}) {
  if (!record || record.jobId !== edge.childJobId
    || !operationRecord || operationRecord.jobId !== edge.childJobId
    || record.phaseSettlement === null
    || record.phaseIntent?.schema !== 'apc-application-security-phase-intent.v1'
    || record.phaseSettlement?.schema
      !== 'apc-application-security-phase-settlement.v1') {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_phase_missing',
      'broker D3b requires one complete D2-v1 and operation record per child',
    );
  }
  let intent;
  let settlement;
  try {
    intent = validateApplicationSecurityPhaseIntent(record.phaseIntent, {
      trustedKeyIds,
      nowMs: Number.MAX_SAFE_INTEGER,
      allowExpired: true,
    });
    settlement = validateApplicationSecurityPhaseSettlement(
      record.phaseSettlement,
      { phaseIntent: record.phaseIntent, trustedKeyIds },
    );
  } catch (error) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      error.code ?? 'authenticated_source_broker_security_phase_invalid',
      `broker D3b phase evidence is invalid: ${error.message}`,
    );
  }
  const aggregateEvidence = lifecycleValueFlow.proof.brokerOperationEvidence
    .find(item => item.phaseIndex === phase.index);
  const identity = intent.identity;
  const job = intent.job;
  const operation = job.operation;
  const run = d3a.run;
  if (!aggregateEvidence
    || identity.jobId !== edge.childJobId
    || identity.attemptId !== record.attemptId
    || identity.sessionScopeId !== run.sessionScopeId
    || identity.accountBindingSha256 !== run.accountBindingSha256
    || identity.graphDigest !== run.graphDigest
    || identity.lifecycleDigest !== run.lifecycleDigest
    || identity.lifecyclePhaseIndex !== phase.index
    || identity.effectRole !== phase.role
    || identity.effectNodeId !== phase.effectNodeId
    || identity.settlementDigest !== edge.settlementDigest
    || identity.requestDigest !== record.requestSha256
    || settlement.predicate.terminalStatus !== 'verified'
    || settlement.predicate.evidenceLoopRootDigest !== edge.evidenceLoopRootDigest
    || settlement.predicate.mutationDispatches !== 1
    || settlement.predicate.automaticRedispatch !== false
    || intent.predicate.security.family !== 'd1b_ambient_cookie'
    || intent.predicate.security.applicationSecurityJoinSha256
      !== aggregateEvidence.attestationSha256
    || job.artifact.schema
      !== 'apc-application-security-lifecycle-job-attestation-envelope.v1'
    || job.attestation.graphDigest !== run.graphDigest
    || job.attestation.lifecycleDigest !== run.lifecycleDigest
    || job.attestation.phaseIndex !== phase.index
    || job.attestation.phaseRole !== phase.role
    || job.attestation.graphNodeId !== phase.effectNodeId
    || job.attestation.operationValueFlowAttestationSha256
      !== aggregateEvidence.attestationSha256
    || job.receipt.sessionScopeId !== run.sessionScopeId
    || job.receipt.accountBindingSha256 !== run.accountBindingSha256
    || job.security.operationValueFlowAttestationSha256
      !== aggregateEvidence.attestationSha256
    || operation.artifact.attestationSha256 !== aggregateEvidence.attestationSha256
    || operationRecord.attemptId !== record.attemptId
    || operationRecord.phaseIntentSha256 !== record.phaseIntentSha256
    || operationRecord.attestationSha256 !== aggregateEvidence.attestationSha256
    || !sameJson(operationRecord.attestation, operation.artifact)
    || !sameJson(job.attestation.operationValueFlowAttestation, operation.artifact)
    || intent.signerKeyId !== d3a.keyId
    || settlement.signerKeyId !== d3a.keyId
    || job.signerKeyId !== d3a.keyId
    || operation.signerKeyId !== d3a.keyId) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_phase_detached',
      'broker D3b phase request, materialization, operation, settlement, or signer is detached',
    );
  }
  return {
    schema: 'apc-authenticated-source-broker-security-phase-summary.v1',
    family: 'd1b_ambient_cookie',
    phaseIndex: phase.index,
    phaseRole: phase.role,
    guardNodeId: phase.guard.nodeId,
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    childJobId: edge.childJobId,
    attemptId: record.attemptId,
    requestDigest: identity.requestDigest,
    evidenceLoopRootDigest: edge.evidenceLoopRootDigest,
    lifecycleValueFlowAttestationSha256:
      lifecycleValueFlow.artifact.attestationSha256,
    operationValueFlowAttestationSha256: operation.artifact.attestationSha256,
    operationProjectionSha256: operation.proof.operationProjectionSha256,
    compilerLineageSha256: operation.proof.compilerLineageSha256,
    erasureProofSha256: operation.proof.erasureProofSha256,
    phaseJobAttestationSha256: job.artifact.jobAttestationSha256,
    phaseIntentSha256: intent.artifact.phaseIntentSha256,
    phaseSettlementSha256: settlement.artifact.phaseSettlementSha256,
    signerKeyId: intent.signerKeyId,
    securityMaterializationCompared: true,
    authorityValuesPresent: false,
    terminalStatus: settlement.predicate.terminalStatus,
    mutationDispatches: settlement.predicate.mutationDispatches,
    automaticRedispatch: settlement.predicate.automaticRedispatch,
  };
}

function checkedPhases({
  d3a,
  phaseEvidenceRecords,
  operationEvidenceRecords,
  lifecycleValueFlow,
  trustedKeyIds,
}) {
  const phases = d3a.run.payload.lifecycle.phases;
  const edges = d3a.run.payload.settledEdges;
  if (!Array.isArray(phaseEvidenceRecords)
    || !Array.isArray(operationEvidenceRecords)
    || phaseEvidenceRecords.length !== phases.length
    || operationEvidenceRecords.length !== phases.length
    || edges.length !== phases.length) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_phase_cardinality',
      'broker D3b requires exactly one D2 and operation record per settled edge',
    );
  }
  const phaseRecords = new Map(phaseEvidenceRecords
    .map(record => [record?.jobId, record]));
  const operationRecords = new Map(operationEvidenceRecords
    .map(record => [record?.jobId, record]));
  if (phaseRecords.size !== phases.length || operationRecords.size !== phases.length) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_phase_duplicate',
      'broker D3b child evidence must have distinct exact job identities',
    );
  }
  const summaries = phases.map((phase, index) => phaseSummary({
    edge: edges[index],
    phase,
    record: phaseRecords.get(edges[index].childJobId),
    operationRecord: operationRecords.get(edges[index].childJobId),
    lifecycleValueFlow,
    trustedKeyIds,
    d3a,
  }));
  if (new Set(summaries.map(item => item.signerKeyId)).size !== 1
    || new Set(summaries.map(item => item.operationValueFlowAttestationSha256)).size
      !== phases.length) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_phase_lineage_mismatch',
      'broker D3b phases do not have one signer and one distinct operation proof per phase',
    );
  }
  return summaries;
}

function closureStatement({ d3a, lifecycleValueFlow, phases, createdAtMs }) {
  const subjects = [{
    name: 'apc:authenticated-source-sandwich/d3a',
    digest: { sha256: d3a.closure.closureSha256 },
  }, {
    name: 'apc:broker-lifecycle-value-flow',
    digest: { sha256: lifecycleValueFlow.artifact.attestationSha256 },
  }];
  for (const phase of phases) {
    subjects.push({
      name: `apc:broker-operation-value-flow/${phase.phaseIndex}`,
      digest: { sha256: phase.operationValueFlowAttestationSha256 },
    }, {
      name: `apc:phase-security-intent/${phase.phaseIndex}`,
      digest: { sha256: phase.phaseIntentSha256 },
    }, {
      name: `apc:phase-security-settlement/${phase.phaseIndex}`,
      digest: { sha256: phase.phaseSettlementSha256 },
    }, {
      name: `apc:lifecycle-evidence-loop/${phase.childJobId}`,
      digest: { sha256: phase.evidenceLoopRootDigest },
    });
  }
  return {
    _type: STATEMENT_TYPE,
    subject: subjects,
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-source-security-closure-predicate.v2',
      status: 'broker_source_security_value_flow_sandwich_closed',
      runId: d3a.run.runId,
      graphDigest: d3a.run.graphDigest,
      lifecycleDigest: d3a.run.lifecycleDigest,
      sessionScopeId: d3a.run.sessionScopeId,
      accountBindingSha256: d3a.run.accountBindingSha256,
      d3aClosureSha256: d3a.closure.closureSha256,
      d3aChronologyContextSha256: d3a.chronology.chronologyContextSha256,
      d3aPostOrderId: d3a.sourceSandwich.postOrderId,
      sourceCandidateSha256: d3a.pre.sourceProjection.candidateSha256,
      lifecycleValueFlowAttestationSha256:
        lifecycleValueFlow.artifact.attestationSha256,
      valueFlowSemanticsSha256: lifecycleValueFlow.proof.valueFlowSemanticsSha256,
      sourceCaptureAgreementCount: 2,
      phases,
      createdAtMs,
      targetRequests: 0,
      boundary: d3b2Boundary(),
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedSourceBrokerSecurityClosure({
  lifecycleRun,
  sourceSandwich,
  chronology,
  brokerLifecycleEvidence,
  phaseEvidenceRecords,
  operationEvidenceRecords,
  trustedKeyIds,
  signer,
  createdAtMs = Date.now(),
} = {}) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_closure_time_invalid',
      'broker D3b closure time is invalid',
    );
  }
  const d3a = checkedSource({
    lifecycleRun,
    sourceSandwich,
    chronology,
    brokerLifecycleEvidence,
    trustedKeyIds,
  });
  const lifecycleValueFlow = checkedLifecycleValueFlow({
    lifecycleRun,
    d3a,
    brokerLifecycleEvidence,
    trustedKeyIds,
  });
  const phases = checkedPhases({
    d3a,
    phaseEvidenceRecords,
    operationEvidenceRecords,
    lifecycleValueFlow,
    trustedKeyIds,
  });
  if (d3a.keyId !== signer?.keyId
    || lifecycleValueFlow.signerKeyId !== signer?.keyId
    || phases.some(phase => phase.signerKeyId !== signer.keyId)
    || createdAtMs < sourceSandwich.closedMs
    || createdAtMs < brokerLifecycleEvidence.createdMs) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_signer_invalid',
      'broker D3b closure requires one signer and follows its durable source and value-flow evidence',
    );
  }
  const statement = closureStatement({
    d3a, lifecycleValueFlow, phases, createdAtMs,
  });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const artifact = {
    schema: 'apc-authenticated-source-security-closure.v2',
    status: 'broker_source_security_value_flow_sandwich_closed',
    runId: d3a.run.runId,
    d3aClosureSha256: d3a.closure.closureSha256,
    valueFlowAttestationSha256:
      lifecycleValueFlow.artifact.attestationSha256,
    phaseCount: phases.length,
    envelope,
    closureSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    boundary: d3b2Boundary(),
    authority: authorityBoundary(),
  };
  validateAuthenticatedSourceBrokerSecurityClosure(artifact, {
    lifecycleRun,
    sourceSandwich,
    chronology,
    brokerLifecycleEvidence,
    phaseEvidenceRecords,
    operationEvidenceRecords,
    trustedKeyIds,
  });
  return artifact;
}

export function validateAuthenticatedSourceBrokerSecurityClosure(input, {
  lifecycleRun,
  sourceSandwich,
  chronology,
  brokerLifecycleEvidence,
  phaseEvidenceRecords,
  operationEvidenceRecords,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'authenticated source broker security closure');
  exactKeys(value, [
    'authority', 'boundary', 'closureSha256', 'd3aClosureSha256', 'envelope',
    'phaseCount', 'runId', 'schema', 'status', 'targetRequests',
    'valueFlowAttestationSha256',
  ], 'authenticated source broker security closure');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      error.code ?? 'authenticated_source_broker_security_signature_invalid',
      `broker D3b closure signature is invalid: ${error.message}`,
    );
  }
  const d3a = checkedSource({
    lifecycleRun,
    sourceSandwich,
    chronology,
    brokerLifecycleEvidence,
    trustedKeyIds,
  });
  const lifecycleValueFlow = checkedLifecycleValueFlow({
    lifecycleRun,
    d3a,
    brokerLifecycleEvidence,
    trustedKeyIds,
  });
  const phases = checkedPhases({
    d3a,
    phaseEvidenceRecords,
    operationEvidenceRecords,
    lifecycleValueFlow,
    trustedKeyIds,
  });
  const createdAtMs = verified.value?.predicate?.createdAtMs;
  const expected = closureStatement({
    d3a, lifecycleValueFlow, phases, createdAtMs,
  });
  if (value.schema !== 'apc-authenticated-source-security-closure.v2'
    || value.status !== 'broker_source_security_value_flow_sandwich_closed'
    || value.runId !== d3a.run.runId
    || value.d3aClosureSha256 !== d3a.closure.closureSha256
    || value.valueFlowAttestationSha256
      !== lifecycleValueFlow.artifact.attestationSha256
    || value.phaseCount !== phases.length || value.targetRequests !== 0
    || !sameJson(value.boundary, d3b2Boundary())
    || !sameJson(value.authority, authorityBoundary())
    || !Number.isSafeInteger(createdAtMs) || createdAtMs < sourceSandwich.closedMs
    || createdAtMs < brokerLifecycleEvidence.createdMs
    || verified.keyId !== d3a.keyId
    || verified.keyId !== lifecycleValueFlow.signerKeyId
    || value.closureSha256 !== verified.payloadSha256
    || !sameJson(verified.value, expected)) {
    throw new AuthenticatedSourceBrokerSecurityClosureError(
      'authenticated_source_broker_security_closure_detached',
      'broker D3b closure is stale, incomplete, contradictory, or signer-detached',
    );
  }
  return {
    closure: value,
    statement: verified.value,
    d3a,
    lifecycleValueFlow,
    phases,
    keyId: verified.keyId,
  };
}

export class AuthenticatedSourceBrokerSecurityClosureCoordinator {
  constructor({ journal, signer, trustedKeyIds = [signer?.keyId] } = {}) {
    if (!journal || !signer || !Array.isArray(trustedKeyIds)
      || trustedKeyIds.length < 1) {
      throw new AuthenticatedSourceBrokerSecurityClosureError(
        'authenticated_source_broker_security_coordinator_invalid',
        'broker D3b coordinator dependencies are incomplete',
      );
    }
    this.journal = journal;
    this.signer = signer;
    this.trustedKeyIds = [...trustedKeyIds];
  }

  close({ runId, nowMs = Date.now() } = {}) {
    const lifecycleRun = this.journal.readLifecycleRun(runId);
    const sourceSandwich = this.journal.readAuthenticatedSourceSandwich(runId);
    const chronology = this.journal.authenticatedSourceSandwichClosureContext(runId);
    const brokerLifecycleEvidence = this.journal
      .readApplicationBrokerLifecycleValueFlowEvidence(runId);
    const edges = lifecycleRun?.payload?.settledEdges ?? [];
    const phaseEvidenceRecords = edges.map(edge => (
      this.journal.readApplicationSecurityPhaseEvidence(edge.childJobId)
    ));
    const operationEvidenceRecords = edges.map(edge => (
      this.journal.readApplicationBrokerOperationValueFlowEvidence(edge.childJobId)
    ));
    const closure = compileAuthenticatedSourceBrokerSecurityClosure({
      lifecycleRun,
      sourceSandwich,
      chronology,
      brokerLifecycleEvidence,
      phaseEvidenceRecords,
      operationEvidenceRecords,
      trustedKeyIds: this.trustedKeyIds,
      signer: this.signer,
      createdAtMs: nowMs,
    });
    const durable = this.journal.closeAuthenticatedSourceSecurityClosure({
      runId,
      closure,
    });
    validateAuthenticatedSourceBrokerSecurityClosure(closure, {
      lifecycleRun,
      sourceSandwich,
      chronology,
      brokerLifecycleEvidence,
      phaseEvidenceRecords,
      operationEvidenceRecords,
      trustedKeyIds: this.trustedKeyIds,
    });
    return durable;
  }
}

export const authenticatedSourceBrokerSecurityClosureConstants = Object.freeze({
  statementType: STATEMENT_TYPE,
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
});
