import { createHash } from 'node:crypto';

import {
  validateAuthenticatedDeploymentLifecycleValueFlowEntry,
} from './authenticated-deployment-lifecycle-value-flow-entry.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
export {
  publicRequestHeadersAreAuthorityFree,
} from './public-request-authority.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const SESSION_SCOPE_ID = /^[a-f0-9]{24}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.application-public-phase-security-lineage.v1+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/application-public-phase-security-lineage/v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

export class ApplicationPublicPhaseSecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationPublicPhaseSecurityError';
    this.code = code;
  }
}

function clone(value, field = 'public phase security evidence') {
  try {
    return JSON.parse(productJson(value));
  } catch (error) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_invalid',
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
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    authorityValuesPresent: false,
    materializationAuthority: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function phaseProjection(valueFlowEntry, phase) {
  const sourceProofs = valueFlowEntry.entry.sourceProofs.map((source) => {
    const comparisons = source.proof.comparisons.filter(item => (
      item.phaseIndex === phase.index
    ));
    const expectedKinds = ['effect', 'guard', 'readback'];
    if (comparisons.length !== expectedKinds.length
      || !sameJson(comparisons.map(item => item.mappingKind).sort(), expectedKinds)
      || comparisons.some(item => item.phaseRole !== phase.role
        || item.securityMaterializationCompared !== false
        || item.requestBodyBytesCompared !== false
        || item.implicitTransportHeadersCompared !== false)) {
      throw new ApplicationPublicPhaseSecurityError(
        'application_public_phase_security_value_flow_incomplete',
        'C3 does not carry one complete non-authoritative request comparison set for the phase',
      );
    }
    const byKind = new Map(comparisons.map(item => [item.mappingKind, item]));
    if (byKind.get('guard')?.graphNodeId !== phase.guard.nodeId
      || byKind.get('effect')?.graphNodeId !== phase.effectNodeId
      || byKind.get('readback')?.graphNodeId !== phase.readbackNodeId) {
      throw new ApplicationPublicPhaseSecurityError(
        'application_public_phase_security_value_flow_detached',
        'C3 phase comparisons are detached from the lifecycle nodes',
      );
    }
    return {
      runId: source.runId,
      candidateSha256: source.candidateSha256,
      adapterSha256: source.adapterSha256,
      proofSha256: source.proofSha256,
      valueFlowSemanticsSha256: source.valueFlowSemanticsSha256,
      comparisons: comparisons.map(item => ({
        mappingKind: item.mappingKind,
        graphNodeId: item.graphNodeId,
        comparisonSha256: item.comparisonSha256,
        normalizedRequestSha256: item.normalizedRequestSha256,
      })).sort((left, right) => left.mappingKind.localeCompare(right.mappingKind)),
    };
  });
  if (sourceProofs.length < 2
    || new Set(sourceProofs.map(item => item.runId)).size !== sourceProofs.length
    || new Set(sourceProofs.map(item => item.valueFlowSemanticsSha256)).size !== 1) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_independence_invalid',
      'public phase lineage requires two independent C3 sources with one value-flow semantics',
    );
  }
  const core = {
    schema: 'apc-application-public-phase-value-flow-projection.v1',
    phaseIndex: phase.index,
    phaseRole: phase.role,
    guardNodeId: phase.guard.nodeId,
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    sourceProofs,
    valueFlowSemanticsSha256: sourceProofs[0].valueFlowSemanticsSha256,
    explicitAuthorityFieldsComparedAbsent: true,
    implicitTransportAuthorityCompared: false,
  };
  return {
    ...core,
    projectionSha256: sha256(
      `APC-APPLICATION-PUBLIC-PHASE-VALUE-FLOW-PROJECTION-V1\0${productJson(core)}`,
    ),
  };
}

function checkedInputs({
  valueFlowEntry: inputValueFlowEntry,
  graph: inputGraph,
  lifecycle: inputLifecycle,
  phaseIndex,
  trustedKeyIds,
  nowMs,
  allowExpired = false,
}) {
  let graph;
  let lifecycle;
  let valueFlowEntry;
  try {
    graph = validateOperationGraph(inputGraph);
    lifecycle = validateDeclaredPhaseLifecycle(graph, inputLifecycle);
    valueFlowEntry = validateAuthenticatedDeploymentLifecycleValueFlowEntry(
      inputValueFlowEntry,
      { graph, lifecycle, trustedKeyIds, nowMs, allowExpired },
    );
  } catch (error) {
    if (error instanceof ApplicationPublicPhaseSecurityError) throw error;
    throw new ApplicationPublicPhaseSecurityError(
      error.code ?? 'application_public_phase_security_input_invalid',
      `public phase security input is invalid: ${error.message}`,
    );
  }
  if (valueFlowEntry.schema
      !== 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v1') {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_c3_version_unsupported',
      'the first public phase lineage slice requires same-account C3-v1 evidence',
    );
  }
  const phase = lifecycle.phases[phaseIndex];
  if (!Number.isSafeInteger(phaseIndex) || phaseIndex < 0 || !phase
    || valueFlowEntry.entry.admission.graphDigest !== graph.graphDigest
    || valueFlowEntry.entry.admission.lifecycleDigest !== lifecycle.lifecycleDigest
    || valueFlowEntry.entry.admission.mappingAuthority !== true
    || valueFlowEntry.entry.admission.mappingAuthorityScope
      !== 'typed_request_value_flow_only'
    || valueFlowEntry.entry.admission.securityMaterializationCompared !== false) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_phase_invalid',
      'public phase lineage is detached from C3 or its lifecycle phase',
    );
  }
  const c3KeyId = valueFlowEntry.envelope?.signatures?.[0]?.keyid;
  if (typeof c3KeyId !== 'string' || !trustedKeyIds?.includes(c3KeyId)) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_signer_invalid',
      'public phase lineage and C3 do not share a trusted signer lineage',
    );
  }
  return { graph, lifecycle, valueFlowEntry, phase, c3KeyId };
}

function lineageCore(checked, createdAtMs) {
  const projection = phaseProjection(checked.valueFlowEntry, checked.phase);
  return {
    schema: 'apc-application-public-phase-security-lineage-core.v1',
    status: 'c3_public_request_authority_absence_compiled',
    graph: checked.graph,
    lifecycle: checked.lifecycle,
    valueFlowEntry: checked.valueFlowEntry,
    valueFlowAttestationSha256: checked.valueFlowEntry.attestationSha256,
    valueFlowEntrySha256: checked.valueFlowEntry.entry.entrySha256,
    graphDigest: checked.graph.graphDigest,
    lifecycleDigest: checked.lifecycle.lifecycleDigest,
    phaseIndex: checked.phase.index,
    phaseRole: checked.phase.role,
    phaseProjection: projection,
    phaseProjectionSha256: projection.projectionSha256,
    createdAtMs,
    expiresAtMs: checked.valueFlowEntry.entry.expiresAtMs,
    publicTransportAttestationRequired: true,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

function lineageStatement(core, lineageSha256) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc:c3-value-flow-entry',
      digest: { sha256: core.valueFlowAttestationSha256 },
    }, {
      name: `apc:public-phase/${core.phaseIndex}`,
      digest: { sha256: core.phaseProjectionSha256 },
    }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-public-phase-security-lineage-predicate.v1',
      status: core.status,
      lineageSha256,
      graphDigest: core.graphDigest,
      lifecycleDigest: core.lifecycleDigest,
      phaseIndex: core.phaseIndex,
      phaseRole: core.phaseRole,
      phaseProjectionSha256: core.phaseProjectionSha256,
      valueFlowAttestationSha256: core.valueFlowAttestationSha256,
      createdAtMs: core.createdAtMs,
      expiresAtMs: core.expiresAtMs,
      targetRequests: 0,
      authority: authorityBoundary(),
    },
  };
}

export function compileApplicationPublicPhaseSecurityLineage({
  valueFlowEntry,
  graph,
  lifecycle,
  phaseIndex,
  signer,
  nowMs = Date.now(),
} = {}) {
  const checked = checkedInputs({
    valueFlowEntry,
    graph,
    lifecycle,
    phaseIndex,
    trustedKeyIds: [signer?.keyId],
    nowMs,
  });
  if (checked.c3KeyId !== signer?.keyId || !Number.isSafeInteger(nowMs)
    || nowMs < 0 || nowMs > checked.valueFlowEntry.entry.expiresAtMs) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_compile_invalid',
      'public phase lineage requires the live C3 signer and validity window',
    );
  }
  const core = lineageCore(checked, nowMs);
  const lineageSha256 = sha256(
    `APC-APPLICATION-PUBLIC-PHASE-SECURITY-LINEAGE-V1\0${productJson(core)}`,
  );
  const statement = lineageStatement(core, lineageSha256);
  const artifact = {
    schema: 'apc-application-public-phase-security-lineage.v1',
    status: core.status,
    core,
    envelope: signCanonicalJsonDsse({
      payloadType: PAYLOAD_TYPE,
      value: statement,
      signer,
    }),
    lineageSha256,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  return validateApplicationPublicPhaseSecurityLineage(artifact, {
    trustedKeyIds: [signer.keyId],
    nowMs,
  });
}

export function validateApplicationPublicPhaseSecurityLineage(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input, 'public phase security lineage');
  exactKeys(value, [
    'authority', 'core', 'envelope', 'lineageSha256', 'schema', 'status',
    'targetRequests',
  ], 'public phase security lineage');
  const core = value.core;
  exactKeys(core, [
    'authority', 'createdAtMs', 'expiresAtMs', 'graph', 'graphDigest',
    'lifecycle', 'lifecycleDigest', 'phaseIndex', 'phaseProjection',
    'phaseProjectionSha256', 'phaseRole', 'publicTransportAttestationRequired',
    'schema', 'status', 'targetRequests', 'valueFlowAttestationSha256',
    'valueFlowEntry', 'valueFlowEntrySha256',
  ], 'public phase security lineage core');
  const checked = checkedInputs({
    valueFlowEntry: core.valueFlowEntry,
    graph: core.graph,
    lifecycle: core.lifecycle,
    phaseIndex: core.phaseIndex,
    trustedKeyIds,
    nowMs,
    allowExpired,
  });
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationPublicPhaseSecurityError(
      error.code ?? 'application_public_phase_security_signature_invalid',
      `public phase lineage signature is invalid: ${error.message}`,
    );
  }
  const expectedCore = lineageCore(checked, core.createdAtMs);
  const expectedLineageSha256 = sha256(
    `APC-APPLICATION-PUBLIC-PHASE-SECURITY-LINEAGE-V1\0${productJson(expectedCore)}`,
  );
  const expectedStatement = lineageStatement(expectedCore, expectedLineageSha256);
  if (value.schema !== 'apc-application-public-phase-security-lineage.v1'
    || value.status !== 'c3_public_request_authority_absence_compiled'
    || value.targetRequests !== 0 || !sameJson(value.authority, authorityBoundary())
    || core.schema !== 'apc-application-public-phase-security-lineage-core.v1'
    || core.status !== value.status || core.targetRequests !== 0
    || core.publicTransportAttestationRequired !== true
    || !sameJson(core.authority, authorityBoundary())
    || !Number.isSafeInteger(core.createdAtMs) || core.createdAtMs < 0
    || !Number.isSafeInteger(core.expiresAtMs) || core.expiresAtMs <= core.createdAtMs
    || (!allowExpired && (nowMs < core.createdAtMs || nowMs > core.expiresAtMs))
    || core.valueFlowEntrySha256 !== checked.valueFlowEntry.entry.entrySha256
    || core.valueFlowAttestationSha256 !== checked.valueFlowEntry.attestationSha256
    || core.graphDigest !== checked.graph.graphDigest
    || core.lifecycleDigest !== checked.lifecycle.lifecycleDigest
    || core.phaseRole !== checked.phase.role
    || core.phaseProjectionSha256 !== core.phaseProjection.projectionSha256
    || !sameJson(core, expectedCore)
    || value.lineageSha256 !== expectedLineageSha256
    || verified.keyId !== checked.c3KeyId
    || verified.payloadSha256 !== sha256(productJson(expectedStatement))
    || !sameJson(verified.value, expectedStatement)) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_phase_security_lineage_invalid',
      'public phase security lineage is stale, detached, or authoritative',
    );
  }
  return value;
}

export function validateApplicationPublicTransportFreshness(input, {
  lineage,
  identity,
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input, 'public transport freshness receipt');
  exactKeys(value, [
    'accountBindingSha256', 'authorityValuesPresent', 'bodyBytes', 'bodySha256',
    'credentialAccess', 'dispatchAuthority', 'fresh', 'implicitCookieAuthority',
    'implicitCredentialAuthority', 'lineageSha256', 'method', 'providerName',
    'publicHeadersSha256', 'requestDigest', 'schema', 'sessionScopeId',
    'targetRequests', 'targetUrlSha256', 'transportClass',
  ], 'public transport freshness receipt');
  const checkedLineage = validateApplicationPublicPhaseSecurityLineage(lineage, {
    trustedKeyIds,
    nowMs,
    allowExpired,
  });
  const exactCredentialFreeTransport = (
    value.transportClass === 'explicit_no_cookie_no_credential_loopback_conformance'
      && value.providerName === 'uwc_loopback_mediated_session'
  ) || (
    value.transportClass === 'explicit_no_cookie_no_credential_pinned_https'
      && value.providerName === 'apc_pinned_public_omit_mediated_session'
  );
  if (value.schema !== 'apc-application-public-transport-freshness.v1'
    || !exactCredentialFreeTransport
    || value.lineageSha256 !== checkedLineage.lineageSha256
    || value.sessionScopeId !== identity?.sessionScopeId
    || value.accountBindingSha256 !== identity?.accountBindingSha256
    || value.requestDigest !== identity?.requestDigest
    || !/^[A-Z]+$/u.test(value.method ?? '')
    || !SESSION_SCOPE_ID.test(value.sessionScopeId ?? '')
    || [
      value.accountBindingSha256, value.bodySha256, value.publicHeadersSha256,
      value.requestDigest, value.targetUrlSha256,
    ].some(item => !SHA256_HEX.test(item ?? ''))
    || !Number.isSafeInteger(value.bodyBytes) || value.bodyBytes < 0
    || value.implicitCookieAuthority !== false
    || value.implicitCredentialAuthority !== false
    || value.credentialAccess !== false || value.fresh !== true
    || value.authorityValuesPresent !== false || value.targetRequests !== 0
    || value.dispatchAuthority !== false) {
    throw new ApplicationPublicPhaseSecurityError(
      'application_public_transport_freshness_invalid',
      'public transport freshness is incomplete, detached, or authoritative',
    );
  }
  return value;
}

export const applicationPublicPhaseSecurityConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
});
