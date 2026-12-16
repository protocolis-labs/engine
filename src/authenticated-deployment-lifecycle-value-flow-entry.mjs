import { createHash } from 'node:crypto';

import {
  compileAuthenticatedDeploymentLifecycleSpineEntry,
  validateAuthenticatedDeploymentLifecycleSpineEntry,
} from './authenticated-deployment-lifecycle-spine-entry.mjs';
import {
  validateAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileClientFlowLifecycleValueFlowProof,
  validateClientFlowLifecycleValueFlowProof,
} from './client-flow-lifecycle-value-flow.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraph } from './operation-graph.mjs';

const ENTRY_VERSION = 'r44g-e-b5i1b1-c3-authenticated-value-flow-entry-v1';
const ENTRY_VERSION_V2 =
  'r44g-e-b5i1b1-c3-authenticated-value-flow-entry-v2';
const OUTER_STATUS = 'authenticated_typed_request_value_flow_admitted_non_executable';
const PAYLOAD_TYPE = 'application/vnd.apc.authenticated-lifecycle-value-flow-attestation.v1+json';
const PAYLOAD_TYPE_V2 =
  'application/vnd.apc.authenticated-lifecycle-value-flow-attestation.v2+json';
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-lifecycle-value-flow-entry/v1';
const PREDICATE_TYPE_V2 =
  'https://apc.local/attestation/authenticated-lifecycle-value-flow-entry/v2';
const SHA256_RE = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    liveShadowAuthority: false,
    realOriginQualificationAuthority: false,
  };
}

function historicalBridgeByRun(c2) {
  return new Map(c2.body.spineEntry.admittedBridges.map(bridge => [
    bridge.body.subject.mature.runId,
    bridge,
  ]));
}

function proofRecord({ source, bridge, coldCandidate, graph, lifecycle, trustedKeyIds }) {
  const proof = compileClientFlowLifecycleValueFlowProof({
    coldCandidate,
    bridge,
    graph,
    lifecycle,
    trustedKeyIds,
  });
  return {
    schema: 'apc-authenticated-lifecycle-value-flow-source-proof.v1',
    runId: source.runId,
    forgeInputId: source.forgeInputId,
    candidateSha256: source.candidateSha256,
    adapterSha256: source.coldAdapterSha256,
    bridgeStatementSha256: source.bridgeStatementSha256,
    valueFlowSemanticsSha256: proof.valueFlowSemanticsSha256,
    proofSha256: proof.proofSha256,
    proof,
  };
}

function attestationStatement(entry) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc-authenticated-lifecycle-value-flow-entry',
      digest: { sha256: entry.entrySha256 },
    }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-lifecycle-value-flow-attestation-predicate.v1',
      status: entry.status,
      entrySha256: entry.entrySha256,
      authenticatedSpineEntrySha256:
        entry.authenticatedSpineEntry.body.entrySha256,
      graphDigest: entry.admission.graphDigest,
      lifecycleDigest: entry.admission.lifecycleDigest,
      valueFlowSemanticsSha256: entry.admission.valueFlowSemanticsSha256,
      mappingAuthorityScope: entry.admission.mappingAuthorityScope,
      createdAtMs: entry.createdAtMs,
      expiresAtMs: entry.expiresAtMs,
      targetRequests: 0,
      authority: authorityBoundary(),
    },
  };
}

function attestationStatementV2(entry) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'apc-authenticated-lifecycle-value-flow-entry-v2',
      digest: { sha256: entry.entrySha256 },
    }],
    predicateType: PREDICATE_TYPE_V2,
    predicate: {
      schema: 'apc-authenticated-lifecycle-value-flow-attestation-predicate.v2',
      status: entry.status,
      entrySha256: entry.entrySha256,
      authenticatedSpineEntrySha256:
        entry.authenticatedSpineEntry.body.entrySha256,
      graphDigest: entry.admission.graphDigest,
      lifecycleDigest: entry.admission.lifecycleDigest,
      valueFlowSemanticsSha256: entry.admission.valueFlowSemanticsSha256,
      accountJoinKind: entry.admission.accountJoinKind,
      accountEquivalenceAttestationSha256s:
        entry.admission.accountEquivalenceAttestationSha256s,
      mappingAuthorityScope: entry.admission.mappingAuthorityScope,
      createdAtMs: entry.createdAtMs,
      expiresAtMs: entry.expiresAtMs,
      targetRequests: 0,
      authority: authorityBoundary(),
    },
  };
}

function validateSourceProofRecord(record, {
  source,
  bridge,
  graph,
  lifecycle,
  trustedKeyIds,
}) {
  exactKeys(record, [
    'adapterSha256', 'bridgeStatementSha256', 'candidateSha256', 'forgeInputId',
    'proof', 'proofSha256', 'runId', 'schema', 'valueFlowSemanticsSha256',
  ], 'authenticated value-flow source proof');
  const proof = validateClientFlowLifecycleValueFlowProof(record.proof, {
    bridge,
    graph,
    lifecycle,
    trustedKeyIds,
    candidateSha256: source.candidateSha256,
    adapterSha256: source.coldAdapterSha256,
  });
  if (record.schema !== 'apc-authenticated-lifecycle-value-flow-source-proof.v1'
    || record.runId !== source.runId || record.forgeInputId !== source.forgeInputId
    || record.candidateSha256 !== source.candidateSha256
    || record.adapterSha256 !== source.coldAdapterSha256
    || record.bridgeStatementSha256 !== source.bridgeStatementSha256
    || record.valueFlowSemanticsSha256 !== proof.valueFlowSemanticsSha256
    || record.proofSha256 !== proof.proofSha256) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_source_detached',
      'authenticated value-flow proof is detached from its C2 source admission',
    );
  }
  return record;
}

export class AuthenticatedDeploymentLifecycleValueFlowEntryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedDeploymentLifecycleValueFlowEntryError';
    this.code = code;
  }
}

function compileAuthenticatedDeploymentLifecycleValueFlowEntryV1({
  forgeInputs,
  runIds,
  graph,
  lifecycle,
  journal,
  currentGraph,
  currentLifecycle,
  signer,
  nowMs = Date.now(),
} = {}) {
  const c2 = compileAuthenticatedDeploymentLifecycleSpineEntry({
    forgeInputs,
    runIds,
    graph,
    lifecycle,
    journal,
    currentGraph,
    currentLifecycle,
    signer,
    nowMs,
  });
  const trustedKeyIds = [signer.keyId];
  const checkedInputs = forgeInputs.map(input => validateAuthenticatedDeploymentForgeInput(
    input,
    { trustedKeyIds, nowMs },
  ));
  const inputsById = new Map(checkedInputs.map(input => [input.body.inputId, input]));
  if (inputsById.size !== checkedInputs.length) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_source_duplicate',
      'authenticated value-flow entry requires distinct forge inputs',
    );
  }
  const bridges = historicalBridgeByRun(c2);
  const sourceProofs = c2.body.sourceAdmissions.map(source => {
    const input = inputsById.get(source.forgeInputId);
    const bridge = bridges.get(source.runId);
    if (!input || !bridge) {
      throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
        'authenticated_deployment_lifecycle_value_flow_source_missing',
        'C2 source admission has no exact forge input or bridge',
      );
    }
    return proofRecord({
      source,
      bridge,
      coldCandidate: input.body.payload.candidate,
      graph,
      lifecycle,
      trustedKeyIds,
    });
  });
  const semantics = new Set(sourceProofs.map(item => item.valueFlowSemanticsSha256));
  if (semantics.size !== 1) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_semantics_mismatch',
      'independent authenticated sources do not prove one exact request value-flow semantics',
    );
  }
  const comparisonCount = sourceProofs[0].proof.comparisons.length;
  if (sourceProofs.some(item => item.proof.comparisons.length !== comparisonCount)) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_mapping_mismatch',
      'independent authenticated sources do not cover one exact mapping set',
    );
  }
  const responseAdaptationCount = sourceProofs[0].proof.comparisons
    .flatMap(item => item.responseAdaptations).length;
  const admission = {
    schema: 'apc-authenticated-lifecycle-value-flow-admission.v1',
    status: 'independent_authenticated_value_flow_sources_admitted',
    applicationOrigin: c2.body.admission.applicationOrigin,
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    authenticatedSpineEntrySha256: c2.body.entrySha256,
    sourceCount: sourceProofs.length,
    runIds: sourceProofs.map(item => item.runId),
    forgeInputIds: sourceProofs.map(item => item.forgeInputId),
    candidateSha256s: sourceProofs.map(item => item.candidateSha256),
    proofSha256s: sourceProofs.map(item => item.proofSha256),
    valueFlowSemanticsSha256: sourceProofs[0].valueFlowSemanticsSha256,
    comparisonCount,
    responseAdaptationCount,
    mappingAuthority: true,
    mappingAuthorityScope: 'typed_request_value_flow_only',
    topologyBindingScope:
      'http_protocol_operation_shape_plus_typed_request_value_flow',
    coldRequestInterfaceCompared: true,
    graphRuntimeValueFlowCompared: true,
    lifecycleEnforcedEqualityAdaptation: true,
    uriComponentCodecSemantics: 'ecmascript_encodeURIComponent',
    requestBodyBytesCompared: false,
    implicitTransportHeadersCompared: false,
    responseSourceCausalityCompared: false,
    securityMaterializationCompared: false,
    privateInputValuesIncluded: false,
    privateAccountBindingIncluded: false,
    innerC2ImplementationUnchanged: true,
    sourceRunSessionCausalityClaimed: false,
  };
  const ready = c2.body.decision.innerSpineMayProceedToLiveShadow === true
    && c2.body.decision.currentEvidenceMatched === true;
  const decision = {
    schema: 'apc-authenticated-lifecycle-value-flow-decision.v1',
    status: OUTER_STATUS,
    c2Status: c2.body.status,
    innerSpineStatus: c2.body.decision.innerSpineStatus,
    innerSpineMayProceedToLiveShadow:
      c2.body.decision.innerSpineMayProceedToLiveShadow,
    currentEvidenceMatched: c2.body.decision.currentEvidenceMatched,
    typedRequestValueFlowReconciled: true,
    liveShadowPreconditionsSatisfiedAtCompilation: ready,
    requiresFreshLiveShadowAdmission: true,
    liveShadowAuthorityGranted: false,
    realOriginQualified: false,
    mayIssueCapability: false,
    mayInstallWarmAdapter: false,
    mayPromote: false,
    mayDispatch: false,
  };
  const core = {
    schema: 'apc-authenticated-deployment-lifecycle-value-flow-entry.v1',
    status: OUTER_STATUS,
    entryVersion: ENTRY_VERSION,
    createdAtMs: nowMs,
    expiresAtMs: c2.body.expiresAtMs,
    admission,
    sourceProofs,
    authenticatedSpineEntry: c2,
    decision,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const entry = {
    ...core,
    entrySha256: digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-VALUE-FLOW-ENTRY-V1',
      core,
    ),
  };
  const statement = attestationStatement(entry);
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE,
    value: statement,
    signer,
  });
  const artifact = {
    schema: 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v1',
    status: OUTER_STATUS,
    entry,
    envelope,
    attestationSha256: sha256(Buffer.from(productJson(statement), 'utf8')),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  return validateAuthenticatedDeploymentLifecycleValueFlowEntryV1(artifact, {
    graph,
    lifecycle,
    trustedKeyIds,
    nowMs,
  });
}

function validateAuthenticatedDeploymentLifecycleValueFlowEntryV1(input, {
  graph,
  lifecycle,
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'attestationSha256', 'authority', 'entry', 'envelope', 'schema', 'status',
    'targetRequests',
  ], 'authenticated lifecycle value-flow attestation');
  const verified = verifyCanonicalJsonDsse({
    envelope: value.envelope,
    payloadType: PAYLOAD_TYPE,
    trustedKeyIds,
  });
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'], 'in-toto statement');
  exactKeys(statement.predicate, [
    'authenticatedSpineEntrySha256', 'authority', 'createdAtMs', 'entrySha256',
    'expiresAtMs', 'graphDigest', 'lifecycleDigest', 'mappingAuthorityScope',
    'schema', 'status', 'targetRequests', 'valueFlowSemanticsSha256',
  ], 'authenticated lifecycle value-flow predicate');
  if (!Array.isArray(statement.subject) || statement.subject.length !== 1) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_attestation_invalid',
      'value-flow attestation has an invalid subject set',
    );
  }
  exactKeys(statement.subject[0], ['digest', 'name'], 'value-flow attestation subject');
  exactKeys(statement.subject[0].digest, ['sha256'], 'value-flow attestation subject digest');
  const entry = value.entry;
  exactKeys(entry, [
    'admission', 'authenticatedSpineEntry', 'authority', 'createdAtMs', 'decision',
    'entrySha256', 'entryVersion', 'expiresAtMs', 'schema', 'sourceProofs', 'status',
    'targetRequests',
  ], 'authenticated lifecycle value-flow entry');
  exactKeys(entry.admission, [
    'applicationOrigin', 'authenticatedSpineEntrySha256', 'candidateSha256s',
    'coldRequestInterfaceCompared', 'comparisonCount', 'forgeInputIds', 'graphDigest',
    'graphRuntimeValueFlowCompared', 'implicitTransportHeadersCompared',
    'innerC2ImplementationUnchanged', 'lifecycleDigest',
    'lifecycleEnforcedEqualityAdaptation', 'mappingAuthority', 'mappingAuthorityScope',
    'privateAccountBindingIncluded', 'privateInputValuesIncluded', 'proofSha256s',
    'requestBodyBytesCompared', 'responseAdaptationCount',
    'responseSourceCausalityCompared', 'runIds', 'schema',
    'securityMaterializationCompared', 'sourceCount', 'sourceRunSessionCausalityClaimed',
    'status', 'topologyBindingScope', 'uriComponentCodecSemantics',
    'valueFlowSemanticsSha256',
  ], 'authenticated lifecycle value-flow admission');
  exactKeys(entry.decision, [
    'c2Status', 'currentEvidenceMatched', 'innerSpineMayProceedToLiveShadow',
    'innerSpineStatus', 'liveShadowAuthorityGranted',
    'liveShadowPreconditionsSatisfiedAtCompilation', 'mayDispatch',
    'mayInstallWarmAdapter', 'mayIssueCapability', 'mayPromote',
    'realOriginQualified', 'requiresFreshLiveShadowAdmission', 'schema', 'status',
    'typedRequestValueFlowReconciled',
  ], 'authenticated lifecycle value-flow decision');
  const checkedGraph = validateOperationGraph(graph);
  const checkedLifecycle = validateDeclaredPhaseLifecycle(checkedGraph, lifecycle);
  const c2 = validateAuthenticatedDeploymentLifecycleSpineEntry(
    entry.authenticatedSpineEntry,
    { trustedKeyIds, nowMs, allowExpired },
  );
  if (verified.keyId !== c2.signature.keyId) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_signer_lineage_invalid',
      'C3 and its complete C2 source spine do not share one signer lineage',
    );
  }
  const bridges = historicalBridgeByRun(c2);
  const sources = c2.body.sourceAdmissions;
  if (!Array.isArray(entry.sourceProofs) || entry.sourceProofs.length !== sources.length) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_proof_count_invalid',
      'C3 requires exactly one proof per C2 source',
    );
  }
  const sourceProofs = entry.sourceProofs.map((record, index) => {
    const source = sources[index];
    const bridge = bridges.get(source.runId);
    if (!bridge) {
      throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
        'authenticated_deployment_lifecycle_value_flow_bridge_missing',
        'C3 source has no admitted C2 bridge',
      );
    }
    return validateSourceProofRecord(record, {
      source,
      bridge,
      graph: checkedGraph,
      lifecycle: checkedLifecycle,
      trustedKeyIds,
    });
  });
  const semantics = new Set(sourceProofs.map(item => item.valueFlowSemanticsSha256));
  const comparisonCount = sourceProofs[0]?.proof.comparisons.length;
  const responseAdaptationCount = sourceProofs[0]?.proof.comparisons
    .flatMap(item => item.responseAdaptations).length;
  const admission = entry.admission;
  const decision = entry.decision;
  const ready = c2.body.decision.innerSpineMayProceedToLiveShadow === true
    && c2.body.decision.currentEvidenceMatched === true;
  const core = clone(entry);
  delete core.entrySha256;
  if (value.schema !== 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v1'
    || value.status !== OUTER_STATUS || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || value.attestationSha256 !== verified.payloadSha256
    || entry.schema !== 'apc-authenticated-deployment-lifecycle-value-flow-entry.v1'
    || entry.status !== OUTER_STATUS || entry.entryVersion !== ENTRY_VERSION
    || entry.targetRequests !== 0 || !sameJson(entry.authority, authorityBoundary())
    || !Number.isSafeInteger(entry.createdAtMs) || entry.createdAtMs < 0
    || entry.createdAtMs !== c2.body.createdAtMs
    || entry.expiresAtMs !== c2.body.expiresAtMs
    || (!allowExpired && nowMs > entry.expiresAtMs)
    || entry.entrySha256 !== digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-VALUE-FLOW-ENTRY-V1',
      core,
    )
    || admission.schema !== 'apc-authenticated-lifecycle-value-flow-admission.v1'
    || admission.status !== 'independent_authenticated_value_flow_sources_admitted'
    || admission.applicationOrigin !== c2.body.admission.applicationOrigin
    || admission.graphDigest !== checkedGraph.graphDigest
    || admission.lifecycleDigest !== checkedLifecycle.lifecycleDigest
    || admission.authenticatedSpineEntrySha256 !== c2.body.entrySha256
    || admission.sourceCount !== sources.length || semantics.size !== 1
    || !sameJson(admission.runIds, sourceProofs.map(item => item.runId))
    || !sameJson(admission.forgeInputIds, sourceProofs.map(item => item.forgeInputId))
    || !sameJson(admission.candidateSha256s,
      sourceProofs.map(item => item.candidateSha256))
    || !sameJson(admission.proofSha256s, sourceProofs.map(item => item.proofSha256))
    || admission.valueFlowSemanticsSha256 !== sourceProofs[0]?.valueFlowSemanticsSha256
    || admission.comparisonCount !== comparisonCount
    || sourceProofs.some(item => item.proof.comparisons.length !== comparisonCount)
    || admission.responseAdaptationCount !== responseAdaptationCount
    || sourceProofs.some(item => item.proof.comparisons
      .flatMap(comparison => comparison.responseAdaptations).length
        !== responseAdaptationCount)
    || admission.mappingAuthority !== true
    || admission.mappingAuthorityScope !== 'typed_request_value_flow_only'
    || admission.topologyBindingScope
      !== 'http_protocol_operation_shape_plus_typed_request_value_flow'
    || admission.coldRequestInterfaceCompared !== true
    || admission.graphRuntimeValueFlowCompared !== true
    || admission.lifecycleEnforcedEqualityAdaptation !== true
    || admission.uriComponentCodecSemantics !== 'ecmascript_encodeURIComponent'
    || admission.requestBodyBytesCompared !== false
    || admission.implicitTransportHeadersCompared !== false
    || admission.responseSourceCausalityCompared !== false
    || admission.securityMaterializationCompared !== false
    || admission.privateInputValuesIncluded !== false
    || admission.privateAccountBindingIncluded !== false
    || admission.innerC2ImplementationUnchanged !== true
    || admission.sourceRunSessionCausalityClaimed !== false
    || decision.schema !== 'apc-authenticated-lifecycle-value-flow-decision.v1'
    || decision.status !== OUTER_STATUS || decision.c2Status !== c2.body.status
    || decision.innerSpineStatus !== c2.body.decision.innerSpineStatus
    || decision.innerSpineMayProceedToLiveShadow
      !== c2.body.decision.innerSpineMayProceedToLiveShadow
    || decision.currentEvidenceMatched !== c2.body.decision.currentEvidenceMatched
    || decision.typedRequestValueFlowReconciled !== true
    || decision.liveShadowPreconditionsSatisfiedAtCompilation !== ready
    || decision.requiresFreshLiveShadowAdmission !== true
    || decision.liveShadowAuthorityGranted !== false
    || decision.realOriginQualified !== false
    || decision.mayIssueCapability !== false
    || decision.mayInstallWarmAdapter !== false
    || decision.mayPromote !== false || decision.mayDispatch !== false
    || statement._type !== STATEMENT_TYPE || statement.predicateType !== PREDICATE_TYPE
    || statement.subject[0].name !== 'apc-authenticated-lifecycle-value-flow-entry'
    || statement.subject[0].digest.sha256 !== entry.entrySha256
    || statement.predicate.schema
      !== 'apc-authenticated-lifecycle-value-flow-attestation-predicate.v1'
    || statement.predicate.status !== entry.status
    || statement.predicate.entrySha256 !== entry.entrySha256
    || statement.predicate.authenticatedSpineEntrySha256 !== c2.body.entrySha256
    || statement.predicate.graphDigest !== admission.graphDigest
    || statement.predicate.lifecycleDigest !== admission.lifecycleDigest
    || statement.predicate.valueFlowSemanticsSha256
      !== admission.valueFlowSemanticsSha256
    || statement.predicate.mappingAuthorityScope !== admission.mappingAuthorityScope
    || statement.predicate.createdAtMs !== entry.createdAtMs
    || statement.predicate.expiresAtMs !== entry.expiresAtMs
    || statement.predicate.targetRequests !== 0
    || !sameJson(statement.predicate.authority, authorityBoundary())
    || ![value.attestationSha256, entry.entrySha256,
      admission.valueFlowSemanticsSha256].every(item => SHA256_RE.test(item ?? ''))) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_entry_invalid',
      'authenticated lifecycle value-flow entry is invalid, stale, or authoritative',
    );
  }
  return value;
}

function compileAuthenticatedDeploymentLifecycleValueFlowEntryV2({
  forgeInputs,
  runIds,
  accountEquivalenceAttestations,
  graph,
  lifecycle,
  journal,
  currentGraph,
  currentLifecycle,
  signer,
  trustedBrokerKeyIds,
  nowMs = Date.now(),
} = {}) {
  const c2 = compileAuthenticatedDeploymentLifecycleSpineEntry({
    forgeInputs,
    runIds,
    accountEquivalenceAttestations,
    graph,
    lifecycle,
    journal,
    currentGraph,
    currentLifecycle,
    signer,
    trustedBrokerKeyIds,
    nowMs,
  });
  if (c2.schema !== 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v2') {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_c2_version_invalid',
      'broker-equivalent value-flow admission requires C2-v2',
    );
  }
  const trustedKeyIds = [signer.keyId];
  const checkedInputs = forgeInputs.map(input => validateAuthenticatedDeploymentForgeInput(
    input,
    { trustedKeyIds, nowMs },
  ));
  const inputsById = new Map(checkedInputs.map(input => [input.body.inputId, input]));
  if (inputsById.size !== checkedInputs.length) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_source_duplicate',
      'authenticated value-flow entry requires distinct forge inputs',
    );
  }
  const bridges = historicalBridgeByRun(c2);
  const sourceProofs = c2.body.sourceAdmissions.map(source => {
    const input = inputsById.get(source.forgeInputId);
    const bridge = bridges.get(source.runId);
    if (!input || !bridge) {
      throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
        'authenticated_deployment_lifecycle_value_flow_source_missing',
        'C2-v2 source admission has no exact forge input or bridge',
      );
    }
    return proofRecord({
      source,
      bridge,
      coldCandidate: input.body.payload.candidate,
      graph,
      lifecycle,
      trustedKeyIds,
    });
  });
  const semantics = new Set(sourceProofs.map(item => item.valueFlowSemanticsSha256));
  if (semantics.size !== 1) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_semantics_mismatch',
      'independent broker-equivalent sources do not prove one request value-flow semantics',
    );
  }
  const comparisonCount = sourceProofs[0].proof.comparisons.length;
  if (sourceProofs.some(item => item.proof.comparisons.length !== comparisonCount)) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_mapping_mismatch',
      'broker-equivalent sources do not cover one exact mapping set',
    );
  }
  const responseAdaptationCount = sourceProofs[0].proof.comparisons
    .flatMap(item => item.responseAdaptations).length;
  const admission = {
    schema: 'apc-authenticated-lifecycle-value-flow-admission.v2',
    status: 'independent_broker_equivalent_authenticated_value_flow_sources_admitted',
    applicationOrigin: c2.body.admission.applicationOrigin,
    lifecycleOrigin: c2.body.admission.lifecycleOrigin,
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    authenticatedSpineEntrySha256: c2.body.entrySha256,
    accountJoinKind: c2.body.admission.accountJoinKind,
    accountEquivalenceAttestationSha256s:
      c2.body.admission.accountEquivalenceAttestationSha256s,
    brokerAccountEquivalenceVerified: true,
    sourceCount: sourceProofs.length,
    runIds: sourceProofs.map(item => item.runId),
    forgeInputIds: sourceProofs.map(item => item.forgeInputId),
    candidateSha256s: sourceProofs.map(item => item.candidateSha256),
    proofSha256s: sourceProofs.map(item => item.proofSha256),
    valueFlowSemanticsSha256: sourceProofs[0].valueFlowSemanticsSha256,
    comparisonCount,
    responseAdaptationCount,
    mappingAuthority: true,
    mappingAuthorityScope: 'typed_request_value_flow_only',
    topologyBindingScope:
      'http_protocol_operation_shape_plus_typed_request_value_flow',
    coldRequestInterfaceCompared: true,
    graphRuntimeValueFlowCompared: true,
    lifecycleEnforcedEqualityAdaptation: true,
    uriComponentCodecSemantics: 'ecmascript_encodeURIComponent',
    requestBodyBytesCompared: false,
    implicitTransportHeadersCompared: false,
    responseSourceCausalityCompared: false,
    securityMaterializationCompared: false,
    privateInputValuesIncluded: false,
    privateAccountBindingIncluded: false,
    innerC2ProtocolSpineImplementationUnchanged: true,
    sourceRunSessionCausalityClaimed: false,
  };
  const ready = c2.body.decision.innerSpineMayProceedToLiveShadow === true
    && c2.body.decision.currentEvidenceMatched === true;
  const decision = {
    schema: 'apc-authenticated-lifecycle-value-flow-decision.v2',
    status: OUTER_STATUS,
    c2Status: c2.body.status,
    brokerAccountEquivalenceVerified: true,
    innerSpineStatus: c2.body.decision.innerSpineStatus,
    innerSpineMayProceedToLiveShadow:
      c2.body.decision.innerSpineMayProceedToLiveShadow,
    currentEvidenceMatched: c2.body.decision.currentEvidenceMatched,
    typedRequestValueFlowReconciled: true,
    liveShadowPreconditionsSatisfiedAtCompilation: ready,
    requiresFreshLiveShadowAdmission: true,
    liveShadowAuthorityGranted: false,
    realOriginQualified: false,
    mayIssueCapability: false,
    mayInstallWarmAdapter: false,
    mayPromote: false,
    mayDispatch: false,
  };
  const core = {
    schema: 'apc-authenticated-deployment-lifecycle-value-flow-entry.v2',
    status: OUTER_STATUS,
    entryVersion: ENTRY_VERSION_V2,
    createdAtMs: nowMs,
    expiresAtMs: c2.body.expiresAtMs,
    admission,
    sourceProofs,
    authenticatedSpineEntry: c2,
    decision,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const entry = {
    ...core,
    entrySha256: digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-VALUE-FLOW-ENTRY-V2',
      core,
    ),
  };
  const statement = attestationStatementV2(entry);
  const envelope = signCanonicalJsonDsse({
    payloadType: PAYLOAD_TYPE_V2,
    value: statement,
    signer,
  });
  const artifact = {
    schema: 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v2',
    status: OUTER_STATUS,
    entry,
    envelope,
    attestationSha256: sha256(Buffer.from(productJson(statement), 'utf8')),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  return validateAuthenticatedDeploymentLifecycleValueFlowEntryV2(artifact, {
    graph,
    lifecycle,
    trustedKeyIds,
    trustedBrokerKeyIds,
    nowMs,
  });
}

function validateAuthenticatedDeploymentLifecycleValueFlowEntryV2(input, {
  graph,
  lifecycle,
  trustedKeyIds,
  trustedBrokerKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'attestationSha256', 'authority', 'entry', 'envelope', 'schema', 'status',
    'targetRequests',
  ], 'authenticated lifecycle value-flow attestation');
  const verified = verifyCanonicalJsonDsse({
    envelope: value.envelope,
    payloadType: PAYLOAD_TYPE_V2,
    trustedKeyIds,
  });
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'],
    'in-toto statement');
  exactKeys(statement.predicate, [
    'accountEquivalenceAttestationSha256s', 'accountJoinKind',
    'authenticatedSpineEntrySha256', 'authority', 'createdAtMs', 'entrySha256',
    'expiresAtMs', 'graphDigest', 'lifecycleDigest', 'mappingAuthorityScope',
    'schema', 'status', 'targetRequests', 'valueFlowSemanticsSha256',
  ], 'broker-equivalent lifecycle value-flow predicate');
  if (!Array.isArray(statement.subject) || statement.subject.length !== 1) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_attestation_invalid',
      'value-flow v2 attestation has an invalid subject set',
    );
  }
  exactKeys(statement.subject[0], ['digest', 'name'], 'value-flow attestation subject');
  exactKeys(statement.subject[0].digest, ['sha256'], 'value-flow attestation subject digest');
  const entry = value.entry;
  exactKeys(entry, [
    'admission', 'authenticatedSpineEntry', 'authority', 'createdAtMs', 'decision',
    'entrySha256', 'entryVersion', 'expiresAtMs', 'schema', 'sourceProofs', 'status',
    'targetRequests',
  ], 'authenticated lifecycle value-flow entry');
  exactKeys(entry.admission, [
    'accountEquivalenceAttestationSha256s', 'accountJoinKind', 'applicationOrigin',
    'authenticatedSpineEntrySha256', 'brokerAccountEquivalenceVerified',
    'candidateSha256s', 'coldRequestInterfaceCompared', 'comparisonCount',
    'forgeInputIds', 'graphDigest', 'graphRuntimeValueFlowCompared',
    'implicitTransportHeadersCompared', 'innerC2ProtocolSpineImplementationUnchanged',
    'lifecycleDigest', 'lifecycleEnforcedEqualityAdaptation', 'lifecycleOrigin',
    'mappingAuthority', 'mappingAuthorityScope', 'privateAccountBindingIncluded',
    'privateInputValuesIncluded', 'proofSha256s', 'requestBodyBytesCompared',
    'responseAdaptationCount', 'responseSourceCausalityCompared', 'runIds', 'schema',
    'securityMaterializationCompared', 'sourceCount', 'sourceRunSessionCausalityClaimed',
    'status', 'topologyBindingScope', 'uriComponentCodecSemantics',
    'valueFlowSemanticsSha256',
  ], 'broker-equivalent lifecycle value-flow admission');
  exactKeys(entry.decision, [
    'brokerAccountEquivalenceVerified', 'c2Status', 'currentEvidenceMatched',
    'innerSpineMayProceedToLiveShadow', 'innerSpineStatus',
    'liveShadowAuthorityGranted', 'liveShadowPreconditionsSatisfiedAtCompilation',
    'mayDispatch', 'mayInstallWarmAdapter', 'mayIssueCapability', 'mayPromote',
    'realOriginQualified', 'requiresFreshLiveShadowAdmission', 'schema', 'status',
    'typedRequestValueFlowReconciled',
  ], 'broker-equivalent lifecycle value-flow decision');
  const checkedGraph = validateOperationGraph(graph);
  const checkedLifecycle = validateDeclaredPhaseLifecycle(checkedGraph, lifecycle);
  const c2 = validateAuthenticatedDeploymentLifecycleSpineEntry(
    entry.authenticatedSpineEntry,
    { trustedKeyIds, trustedBrokerKeyIds, nowMs, allowExpired },
  );
  if (c2.schema !== 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v2'
    || verified.keyId !== c2.signature.keyId) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_signer_lineage_invalid',
      'C3-v2 and its C2-v2 source spine do not share one APC signer lineage',
    );
  }
  const bridges = historicalBridgeByRun(c2);
  const sources = c2.body.sourceAdmissions;
  if (!Array.isArray(entry.sourceProofs) || entry.sourceProofs.length !== sources.length) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_proof_count_invalid',
      'C3-v2 requires exactly one proof per C2-v2 source',
    );
  }
  const sourceProofs = entry.sourceProofs.map((record, index) => {
    const source = sources[index];
    const bridge = bridges.get(source.runId);
    if (!bridge) {
      throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
        'authenticated_deployment_lifecycle_value_flow_bridge_missing',
        'C3-v2 source has no admitted C2-v2 bridge',
      );
    }
    return validateSourceProofRecord(record, {
      source,
      bridge,
      graph: checkedGraph,
      lifecycle: checkedLifecycle,
      trustedKeyIds,
    });
  });
  const semantics = new Set(sourceProofs.map(item => item.valueFlowSemanticsSha256));
  const comparisonCount = sourceProofs[0]?.proof.comparisons.length;
  const responseAdaptationCount = sourceProofs[0]?.proof.comparisons
    .flatMap(item => item.responseAdaptations).length;
  const admission = entry.admission;
  const decision = entry.decision;
  const ready = c2.body.decision.innerSpineMayProceedToLiveShadow === true
    && c2.body.decision.currentEvidenceMatched === true;
  const core = clone(entry);
  delete core.entrySha256;
  if (value.schema
      !== 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v2'
    || value.status !== OUTER_STATUS || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || value.attestationSha256 !== verified.payloadSha256
    || entry.schema !== 'apc-authenticated-deployment-lifecycle-value-flow-entry.v2'
    || entry.status !== OUTER_STATUS || entry.entryVersion !== ENTRY_VERSION_V2
    || entry.targetRequests !== 0 || !sameJson(entry.authority, authorityBoundary())
    || !Number.isSafeInteger(entry.createdAtMs) || entry.createdAtMs < 0
    || entry.createdAtMs !== c2.body.createdAtMs
    || entry.expiresAtMs !== c2.body.expiresAtMs
    || (!allowExpired && nowMs > entry.expiresAtMs)
    || entry.entrySha256 !== digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-VALUE-FLOW-ENTRY-V2',
      core,
    )
    || admission.schema !== 'apc-authenticated-lifecycle-value-flow-admission.v2'
    || admission.status
      !== 'independent_broker_equivalent_authenticated_value_flow_sources_admitted'
    || admission.applicationOrigin !== c2.body.admission.applicationOrigin
    || admission.lifecycleOrigin !== c2.body.admission.lifecycleOrigin
    || admission.graphDigest !== checkedGraph.graphDigest
    || admission.lifecycleDigest !== checkedLifecycle.lifecycleDigest
    || admission.authenticatedSpineEntrySha256 !== c2.body.entrySha256
    || admission.accountJoinKind !== c2.body.admission.accountJoinKind
    || !sameJson(admission.accountEquivalenceAttestationSha256s,
      c2.body.admission.accountEquivalenceAttestationSha256s)
    || admission.brokerAccountEquivalenceVerified !== true
    || admission.sourceCount !== sources.length || semantics.size !== 1
    || !sameJson(admission.runIds, sourceProofs.map(item => item.runId))
    || !sameJson(admission.forgeInputIds, sourceProofs.map(item => item.forgeInputId))
    || !sameJson(admission.candidateSha256s,
      sourceProofs.map(item => item.candidateSha256))
    || !sameJson(admission.proofSha256s, sourceProofs.map(item => item.proofSha256))
    || admission.valueFlowSemanticsSha256 !== sourceProofs[0]?.valueFlowSemanticsSha256
    || admission.comparisonCount !== comparisonCount
    || sourceProofs.some(item => item.proof.comparisons.length !== comparisonCount)
    || admission.responseAdaptationCount !== responseAdaptationCount
    || sourceProofs.some(item => item.proof.comparisons
      .flatMap(comparison => comparison.responseAdaptations).length
        !== responseAdaptationCount)
    || admission.mappingAuthority !== true
    || admission.mappingAuthorityScope !== 'typed_request_value_flow_only'
    || admission.topologyBindingScope
      !== 'http_protocol_operation_shape_plus_typed_request_value_flow'
    || admission.coldRequestInterfaceCompared !== true
    || admission.graphRuntimeValueFlowCompared !== true
    || admission.lifecycleEnforcedEqualityAdaptation !== true
    || admission.uriComponentCodecSemantics !== 'ecmascript_encodeURIComponent'
    || admission.requestBodyBytesCompared !== false
    || admission.implicitTransportHeadersCompared !== false
    || admission.responseSourceCausalityCompared !== false
    || admission.securityMaterializationCompared !== false
    || admission.privateInputValuesIncluded !== false
    || admission.privateAccountBindingIncluded !== false
    || admission.innerC2ProtocolSpineImplementationUnchanged !== true
    || admission.sourceRunSessionCausalityClaimed !== false
    || decision.schema !== 'apc-authenticated-lifecycle-value-flow-decision.v2'
    || decision.status !== OUTER_STATUS || decision.c2Status !== c2.body.status
    || decision.brokerAccountEquivalenceVerified !== true
    || decision.innerSpineStatus !== c2.body.decision.innerSpineStatus
    || decision.innerSpineMayProceedToLiveShadow
      !== c2.body.decision.innerSpineMayProceedToLiveShadow
    || decision.currentEvidenceMatched !== c2.body.decision.currentEvidenceMatched
    || decision.typedRequestValueFlowReconciled !== true
    || decision.liveShadowPreconditionsSatisfiedAtCompilation !== ready
    || decision.requiresFreshLiveShadowAdmission !== true
    || decision.liveShadowAuthorityGranted !== false
    || decision.realOriginQualified !== false
    || decision.mayIssueCapability !== false
    || decision.mayInstallWarmAdapter !== false
    || decision.mayPromote !== false || decision.mayDispatch !== false
    || statement._type !== STATEMENT_TYPE || statement.predicateType !== PREDICATE_TYPE_V2
    || statement.subject[0].name
      !== 'apc-authenticated-lifecycle-value-flow-entry-v2'
    || statement.subject[0].digest.sha256 !== entry.entrySha256
    || statement.predicate.schema
      !== 'apc-authenticated-lifecycle-value-flow-attestation-predicate.v2'
    || statement.predicate.status !== entry.status
    || statement.predicate.entrySha256 !== entry.entrySha256
    || statement.predicate.authenticatedSpineEntrySha256 !== c2.body.entrySha256
    || statement.predicate.graphDigest !== admission.graphDigest
    || statement.predicate.lifecycleDigest !== admission.lifecycleDigest
    || statement.predicate.valueFlowSemanticsSha256
      !== admission.valueFlowSemanticsSha256
    || statement.predicate.accountJoinKind !== admission.accountJoinKind
    || !sameJson(statement.predicate.accountEquivalenceAttestationSha256s,
      admission.accountEquivalenceAttestationSha256s)
    || statement.predicate.mappingAuthorityScope !== admission.mappingAuthorityScope
    || statement.predicate.createdAtMs !== entry.createdAtMs
    || statement.predicate.expiresAtMs !== entry.expiresAtMs
    || statement.predicate.targetRequests !== 0
    || !sameJson(statement.predicate.authority, authorityBoundary())
    || ![value.attestationSha256, entry.entrySha256,
      admission.valueFlowSemanticsSha256].every(item => SHA256_RE.test(item ?? ''))
    || admission.accountEquivalenceAttestationSha256s.some(item =>
      !SHA256_RE.test(item ?? ''))) {
    throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
      'authenticated_deployment_lifecycle_value_flow_entry_invalid',
      'broker-equivalent lifecycle value-flow entry is invalid, stale, or authoritative',
    );
  }
  return value;
}

export function compileAuthenticatedDeploymentLifecycleValueFlowEntry(options = {}) {
  if (options.accountEquivalenceAttestations === undefined
    || options.accountEquivalenceAttestations === null) {
    return compileAuthenticatedDeploymentLifecycleValueFlowEntryV1(options);
  }
  return compileAuthenticatedDeploymentLifecycleValueFlowEntryV2(options);
}

export function validateAuthenticatedDeploymentLifecycleValueFlowEntry(input, options = {}) {
  if (input?.schema
      === 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v1') {
    return validateAuthenticatedDeploymentLifecycleValueFlowEntryV1(input, options);
  }
  if (input?.schema
      === 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v2') {
    return validateAuthenticatedDeploymentLifecycleValueFlowEntryV2(input, options);
  }
  throw new AuthenticatedDeploymentLifecycleValueFlowEntryError(
    'authenticated_deployment_lifecycle_value_flow_version_unsupported',
    'authenticated lifecycle value-flow entry version is unsupported',
  );
}

export const authenticatedDeploymentLifecycleValueFlowEntryVersion = () => ENTRY_VERSION_V2;
export const authenticatedDeploymentLifecycleValueFlowEntrySupportedVersions = () => [
  ENTRY_VERSION,
  ENTRY_VERSION_V2,
];
