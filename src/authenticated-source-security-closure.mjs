import { createHash } from 'node:crypto';

import {
  validateApplicationSecurityPhaseIntent,
  validateApplicationSecurityPhaseSettlement,
} from './application-security-phase-evidence.mjs';
import {
  validateAuthenticatedSourceSandwichClosure,
} from './authenticated-source-sandwich.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.authenticated-source-security-closure.v1+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-source-security-closure/v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedSourceSecurityClosureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSourceSecurityClosureError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value, field) {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_closure_invalid',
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
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_closure_shape_invalid',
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

function d3bBoundary() {
  return {
    sourceProtocolSandwichComplete: true,
    securityProjectionSandwichComplete: true,
    valueFlowProjectionSandwichComplete: true,
    installedFreshCaptureComplete: false,
    completeD3: false,
    realOriginQualified: false,
  };
}

function checkedSource({ lifecycleRun, sourceSandwich, chronology, trustedKeyIds }) {
  if (sourceSandwich?.phase !== 'closed' || !sourceSandwich.closure) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_source_open',
      'D3b requires one already-closed D3a authenticated source sandwich',
    );
  }
  let d3a;
  try {
    d3a = validateAuthenticatedSourceSandwichClosure(sourceSandwich.closure, {
      lifecycleRun,
      preEvidence: sourceSandwich.preEvidence,
      preWitness: sourceSandwich.preWitness,
      preRevalidationReceipt: sourceSandwich.preRevalidationReceipt,
      postWitness: sourceSandwich.postWitness,
      postRevalidationReceipt: sourceSandwich.postRevalidationReceipt,
      chronology,
      trustedKeyIds,
    });
  } catch (error) {
    throw new AuthenticatedSourceSecurityClosureError(
      error.code ?? 'authenticated_source_security_source_invalid',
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
      installedFreshCaptureComplete: false,
      completeD3: false,
      realOriginQualified: false,
    })) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_source_invalid',
      'D3a source sandwich has an incompatible boundary or run identity',
    );
  }
  return { ...d3a, sourceSandwich };
}

function phaseSummary({ edge, phase, record, trustedKeyIds, d3a }) {
  if (!record || record.jobId !== edge.childJobId
    || record.phaseSettlement === null
    || record.phaseIntent?.schema !== 'apc-application-security-phase-intent.v2'
    || record.phaseSettlement?.schema
      !== 'apc-application-security-phase-settlement.v2') {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_phase_missing',
      'D3b public qualification requires one complete D2-v2 pair per child',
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
    throw new AuthenticatedSourceSecurityClosureError(
      error.code ?? 'authenticated_source_security_phase_invalid',
      `D3b phase evidence is invalid: ${error.message}`,
    );
  }
  const identity = intent.identity;
  const lineage = intent.publicLineage;
  const sourceCandidateSha256 = d3a.pre.sourceProjection.candidateSha256;
  const lineageCandidates = lineage.core.valueFlowEntry.entry.sourceProofs
    .map(item => item.candidateSha256);
  const run = d3a.run;
  if (identity.jobId !== edge.childJobId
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
    || settlement.predicate.evidenceLoopRootDigest
      !== edge.evidenceLoopRootDigest
    || settlement.predicate.mutationDispatches !== 1
    || settlement.predicate.automaticRedispatch !== false
    || lineage.core.phaseIndex !== phase.index
    || lineage.core.phaseRole !== phase.role
    || lineage.core.phaseProjection.guardNodeId !== phase.guard.nodeId
    || lineage.core.phaseProjection.effectNodeId !== phase.effectNodeId
    || lineage.core.phaseProjection.readbackNodeId !== phase.readbackNodeId
    || lineage.core.graphDigest !== run.graphDigest
    || lineage.core.lifecycleDigest !== run.lifecycleDigest
    || lineageCandidates.length < 2
    || lineageCandidates.some(candidate => candidate !== sourceCandidateSha256)
    || intent.predicate.security.family !== 'public_authority_absent'
    || intent.predicate.security.explicitAuthorityFieldsComparedAbsent !== true
    || intent.predicate.security.implicitTransportAuthorityComparedAbsent !== true
    || intent.freshness.targetRequests !== 0
    || intent.freshness.implicitCookieAuthority !== false
    || intent.freshness.implicitCredentialAuthority !== false
    || intent.freshness.credentialAccess !== false
    || intent.signerKeyId !== d3a.keyId
    || settlement.signerKeyId !== d3a.keyId
    || lineage.envelope.signatures?.[0]?.keyid !== d3a.keyId) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_phase_detached',
      'D3b phase lineage, request, settlement, source, or signer is detached',
    );
  }
  return {
    schema: 'apc-authenticated-source-security-phase-summary.v1',
    family: 'public_authority_absent',
    phaseIndex: phase.index,
    phaseRole: phase.role,
    guardNodeId: phase.guard.nodeId,
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    childJobId: edge.childJobId,
    attemptId: record.attemptId,
    requestDigest: identity.requestDigest,
    evidenceLoopRootDigest: edge.evidenceLoopRootDigest,
    phaseLineageSha256: lineage.lineageSha256,
    phaseProjectionSha256: lineage.core.phaseProjectionSha256,
    valueFlowAttestationSha256: lineage.core.valueFlowAttestationSha256,
    valueFlowSemanticsSha256:
      lineage.core.phaseProjection.valueFlowSemanticsSha256,
    phaseIntentSha256: intent.artifact.phaseIntentSha256,
    phaseSettlementSha256: settlement.artifact.phaseSettlementSha256,
    signerKeyId: intent.signerKeyId,
    explicitAuthorityFieldsComparedAbsent: true,
    implicitTransportAuthorityComparedAbsent: true,
    terminalStatus: settlement.predicate.terminalStatus,
    mutationDispatches: settlement.predicate.mutationDispatches,
    automaticRedispatch: settlement.predicate.automaticRedispatch,
  };
}

function checkedPhases({ d3a, phaseEvidenceRecords, trustedKeyIds }) {
  const phases = d3a.run.payload.lifecycle.phases;
  const edges = d3a.run.payload.settledEdges;
  if (!Array.isArray(phaseEvidenceRecords)
    || phaseEvidenceRecords.length !== phases.length
    || edges.length !== phases.length) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_phase_cardinality',
      'D3b requires exactly one phase-evidence record for every settled edge',
    );
  }
  const records = new Map(phaseEvidenceRecords.map(record => [record?.jobId, record]));
  if (records.size !== phaseEvidenceRecords.length) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_phase_duplicate',
      'D3b phase-evidence records must have distinct child jobs',
    );
  }
  const summaries = phases.map((phase, index) => phaseSummary({
    edge: edges[index],
    phase,
    record: records.get(edges[index].childJobId),
    trustedKeyIds,
    d3a,
  }));
  if (new Set(summaries.map(item => item.valueFlowAttestationSha256)).size !== 1
    || new Set(summaries.map(item => item.valueFlowSemanticsSha256)).size !== 1
    || new Set(summaries.map(item => item.signerKeyId)).size !== 1) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_phase_lineage_mismatch',
      'D3b phases do not share one exact C3 value-flow and signer lineage',
    );
  }
  return summaries;
}

function closureStatement({ d3a, phases, createdAtMs }) {
  const subjects = [{
    name: 'apc:authenticated-source-sandwich/d3a',
    digest: { sha256: d3a.closure.closureSha256 },
  }];
  for (const phase of phases) {
    subjects.push({
      name: `apc:public-phase-lineage/${phase.phaseIndex}`,
      digest: { sha256: phase.phaseLineageSha256 },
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
      schema: 'apc-authenticated-source-security-closure-predicate.v1',
      status: 'source_security_value_flow_sandwich_closed',
      runId: d3a.run.runId,
      graphDigest: d3a.run.graphDigest,
      lifecycleDigest: d3a.run.lifecycleDigest,
      sessionScopeId: d3a.run.sessionScopeId,
      accountBindingSha256: d3a.run.accountBindingSha256,
      d3aClosureSha256: d3a.closure.closureSha256,
      d3aChronologyContextSha256: d3a.chronology.chronologyContextSha256,
      d3aPostOrderId: d3a.sourceSandwich.postOrderId,
      sourceCandidateSha256: d3a.pre.sourceProjection.candidateSha256,
      valueFlowAttestationSha256: phases[0].valueFlowAttestationSha256,
      valueFlowSemanticsSha256: phases[0].valueFlowSemanticsSha256,
      phases,
      createdAtMs,
      targetRequests: 0,
      boundary: d3bBoundary(),
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedSourceSecurityClosure({
  lifecycleRun,
  sourceSandwich,
  chronology,
  phaseEvidenceRecords,
  trustedKeyIds,
  signer,
  createdAtMs = Date.now(),
} = {}) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_closure_time_invalid',
      'D3b closure time is invalid',
    );
  }
  const d3a = checkedSource({
    lifecycleRun, sourceSandwich, chronology, trustedKeyIds,
  });
  const phases = checkedPhases({ d3a, phaseEvidenceRecords, trustedKeyIds });
  if (d3a.keyId !== signer?.keyId || phases[0].signerKeyId !== signer?.keyId
    || createdAtMs < sourceSandwich.closedMs) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_signer_invalid',
      'D3b closure requires the source/phase signer and follows durable D3a close',
    );
  }
  const statement = closureStatement({ d3a, phases, createdAtMs });
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const artifact = {
    schema: 'apc-authenticated-source-security-closure.v1',
    status: 'source_security_value_flow_sandwich_closed',
    runId: d3a.run.runId,
    d3aClosureSha256: d3a.closure.closureSha256,
    valueFlowAttestationSha256: phases[0].valueFlowAttestationSha256,
    phaseCount: phases.length,
    envelope,
    closureSha256: sha256(Buffer.from(envelope.payload, 'base64')),
    targetRequests: 0,
    boundary: d3bBoundary(),
    authority: authorityBoundary(),
  };
  validateAuthenticatedSourceSecurityClosure(artifact, {
    lifecycleRun,
    sourceSandwich,
    chronology,
    phaseEvidenceRecords,
    trustedKeyIds,
  });
  return artifact;
}

export function validateAuthenticatedSourceSecurityClosure(input, {
  lifecycleRun,
  sourceSandwich,
  chronology,
  phaseEvidenceRecords,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'authenticated source security closure');
  exactKeys(value, [
    'authority', 'boundary', 'closureSha256', 'd3aClosureSha256', 'envelope',
    'phaseCount', 'runId', 'schema', 'status', 'targetRequests',
    'valueFlowAttestationSha256',
  ], 'authenticated source security closure');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new AuthenticatedSourceSecurityClosureError(
      error.code ?? 'authenticated_source_security_signature_invalid',
      `D3b closure signature is invalid: ${error.message}`,
    );
  }
  const d3a = checkedSource({
    lifecycleRun, sourceSandwich, chronology, trustedKeyIds,
  });
  const phases = checkedPhases({ d3a, phaseEvidenceRecords, trustedKeyIds });
  const createdAtMs = verified.value?.predicate?.createdAtMs;
  const expected = closureStatement({ d3a, phases, createdAtMs });
  if (value.schema !== 'apc-authenticated-source-security-closure.v1'
    || value.status !== 'source_security_value_flow_sandwich_closed'
    || value.runId !== d3a.run.runId
    || value.d3aClosureSha256 !== d3a.closure.closureSha256
    || value.valueFlowAttestationSha256 !== phases[0].valueFlowAttestationSha256
    || value.phaseCount !== phases.length || value.targetRequests !== 0
    || !sameJson(value.boundary, d3bBoundary())
    || !sameJson(value.authority, authorityBoundary())
    || !Number.isSafeInteger(createdAtMs) || createdAtMs < sourceSandwich.closedMs
    || verified.keyId !== d3a.keyId
    || value.closureSha256 !== verified.payloadSha256
    || !sameJson(verified.value, expected)) {
    throw new AuthenticatedSourceSecurityClosureError(
      'authenticated_source_security_closure_detached',
      'D3b closure is stale, incomplete, contradictory, or signer-detached',
    );
  }
  return {
    closure: value,
    statement: verified.value,
    d3a,
    phases,
    keyId: verified.keyId,
  };
}

export class AuthenticatedSourceSecurityClosureCoordinator {
  constructor({ journal, signer, trustedKeyIds = [signer?.keyId] } = {}) {
    if (!journal || !signer || !Array.isArray(trustedKeyIds)
      || trustedKeyIds.length < 1) {
      throw new AuthenticatedSourceSecurityClosureError(
        'authenticated_source_security_coordinator_invalid',
        'D3b coordinator dependencies are incomplete',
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
    const phaseEvidenceRecords = lifecycleRun?.payload?.settledEdges?.map(edge => (
      this.journal.readApplicationSecurityPhaseEvidence(edge.childJobId)
    ));
    const closure = compileAuthenticatedSourceSecurityClosure({
      lifecycleRun,
      sourceSandwich,
      chronology,
      phaseEvidenceRecords,
      trustedKeyIds: this.trustedKeyIds,
      signer: this.signer,
      createdAtMs: nowMs,
    });
    const durable = this.journal.closeAuthenticatedSourceSecurityClosure({
      runId,
      closure,
    });
    validateAuthenticatedSourceSecurityClosure(closure, {
      lifecycleRun,
      sourceSandwich,
      chronology,
      phaseEvidenceRecords,
      trustedKeyIds: this.trustedKeyIds,
    });
    return durable;
  }
}

export const authenticatedSourceSecurityClosureConstants = Object.freeze({
  statementType: STATEMENT_TYPE,
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
});
