import { createHash } from 'node:crypto';

import {
  validateApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  validateApplicationSecurityBindingReceipt,
} from './application-security-materialization.mjs';
import {
  validateApplicationSecurityMaterialSetAttestation,
} from './application-security-lease.mjs';
import {
  compileApplicationSecurityErasedRequestProfile,
} from './application-security-request-profile.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  destinationTransportWitnessSha256,
  validateDestinationTransportWitness,
} from './destination-fault-adapter.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CANDIDATE_ID = /^application-protocol-[a-f0-9]{16}$/u;
const JOB_PAYLOAD_TYPE =
  'application/vnd.apc.application-broker-lifecycle-job-attestation.v1+json';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationBrokerLifecycleSecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationBrokerLifecycleSecurityError';
    this.code = code;
  }
}

function clone(value, field = 'lifecycle broker security evidence') {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 2_000_000,
      maxBytes: 128 * 1024 * 1024,
    }));
  } catch (error) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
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

export function lifecycleBrokerCandidateId(reconciliation) {
  if (!SHA256_HEX.test(reconciliation?.operationProjectionSha256 ?? '')) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_binding_invalid',
      'lifecycle broker operation projection digest is invalid',
    );
  }
  return `application-protocol-${reconciliation.operationProjectionSha256.slice(0, 16)}`;
}

function checkedOperation(input, {
  trustedKeyIds,
  nowMs,
  graphDigest,
  graphNodeId,
  allowExpired = false,
} = {}) {
  let checked;
  try {
    checked = validateApplicationBrokerOperationValueFlowAttestation(input, {
      trustedKeyIds,
      nowMs,
      allowExpired,
      graphDigest,
      graphNodeId,
    });
  } catch (error) {
    throw new ApplicationBrokerLifecycleSecurityError(
      error.code ?? 'application_broker_lifecycle_security_operation_invalid',
      `lifecycle broker operation attestation is invalid: ${error.message}`,
    );
  }
  if (checked.proof.reconciliation?.schema
      !== 'apc-application-broker-operation-erasure-reconciliation.v2') {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_family_invalid',
      'lifecycle broker materialization requires direct signed phase lineage',
    );
  }
  return checked;
}

function preflightCore({ operation, receipt }) {
  const reconciliation = operation.proof.reconciliation;
  return {
    schema: 'apc-application-broker-lifecycle-security-preflight.v1',
    status: 'lifecycle_phase_live_security_bound',
    candidateId: lifecycleBrokerCandidateId(reconciliation),
    hypothesisSha256: reconciliation.programSha256,
    operationValueFlowAttestationSha256: operation.artifact.attestationSha256,
    compilerLineageSha256: reconciliation.compilerLineageSha256,
    erasureProofSha256: reconciliation.erasureProofSha256,
    graphDigest: reconciliation.graphDigest,
    lifecycleDigest: reconciliation.lifecycleDigest,
    phaseIndex: reconciliation.phaseIndex,
    phaseRole: reconciliation.phaseRole,
    graphNodeId: reconciliation.graphNodeId,
    operationId: reconciliation.operationId,
    securityIntentSha256: reconciliation.securityIntentSha256,
    ambientTransportProofSha256: reconciliation.ambientTransportProofSha256,
    bindingReceiptSha256: receipt.bindingReceiptSha256,
    recipeSetSha256: sha256(canonicalJson(receipt.recipes)),
    preflightNetworkRequests: receipt.preflightNetworkRequests,
    authority: authorityBoundary(),
  };
}

export function compileApplicationBrokerLifecycleSecurityPreflight({
  operationValueFlowAttestation,
  bindingReceipt,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  const operation = checkedOperation(operationValueFlowAttestation, {
    trustedKeyIds,
    nowMs,
  });
  let receipt;
  try {
    receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
  } catch (error) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_receipt_invalid',
      `lifecycle broker receipt is invalid: ${error.message}`,
    );
  }
  const reconciliation = operation.proof.reconciliation;
  const erasure = reconciliation.erasureProof;
  const candidateId = lifecycleBrokerCandidateId(reconciliation);
  if (receipt.schema !== 'apc-application-security-binding-receipt.v2'
    || receipt.candidateId !== candidateId
    || receipt.hypothesisSha256 !== reconciliation.programSha256
    || receipt.intentSha256 !== reconciliation.securityIntentSha256
    || receipt.method !== reconciliation.method
    || receipt.targetOrigin !== erasure.targetOrigin
    || receipt.targetUrlSha256 !== erasure.targetUrlSha256
    || receipt.securityTransportMode !== 'ambient_cookie'
    || receipt.ambientTransportProofSha256
      !== reconciliation.ambientTransportProofSha256
    || canonicalJson(receipt.recipes.map(recipe => ({
      headerName: recipe.headerName,
      recipeSha256: sha256(canonicalJson(recipe)),
    }))) !== canonicalJson(erasure.authoritySlots)) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_binding_invalid',
      'live broker receipt differs from the signed lifecycle erasure lineage',
    );
  }
  const core = preflightCore({ operation, receipt });
  return validateApplicationBrokerLifecycleSecurityPreflight({
    ...core,
    preflightSha256: sha256(canonicalJson(core)),
  }, {
    operationValueFlowAttestation,
    bindingReceipt: receipt,
    trustedKeyIds,
    nowMs,
  });
}

export function validateApplicationBrokerLifecycleSecurityPreflight(input, {
  operationValueFlowAttestation,
  bindingReceipt,
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpiredOperation = false,
} = {}) {
  const value = clone(input, 'lifecycle broker security preflight');
  exactKeys(value, [
    'ambientTransportProofSha256', 'authority', 'bindingReceiptSha256',
    'candidateId', 'compilerLineageSha256', 'erasureProofSha256',
    'graphDigest', 'graphNodeId', 'hypothesisSha256', 'lifecycleDigest',
    'operationId', 'operationValueFlowAttestationSha256', 'phaseIndex',
    'phaseRole', 'preflightNetworkRequests', 'preflightSha256',
    'recipeSetSha256', 'schema', 'securityIntentSha256', 'status',
  ], 'lifecycle broker security preflight');
  const operation = checkedOperation(operationValueFlowAttestation, {
    trustedKeyIds,
    nowMs,
    graphDigest: value.graphDigest,
    graphNodeId: value.graphNodeId,
    allowExpired: allowExpiredOperation,
  });
  let receipt;
  try {
    receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
  } catch (error) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_receipt_invalid',
      `lifecycle broker receipt is invalid: ${error.message}`,
    );
  }
  const expected = preflightCore({ operation, receipt });
  const { preflightSha256, ...core } = value;
  if (value.schema !== 'apc-application-broker-lifecycle-security-preflight.v1'
    || value.status !== 'lifecycle_phase_live_security_bound'
    || !CANDIDATE_ID.test(value.candidateId ?? '')
    || !SHA256_HEX.test(value.preflightSha256 ?? '')
    || canonicalJson(value.authority) !== canonicalJson(authorityBoundary())
    || canonicalJson(expected) !== canonicalJson(core)
    || value.preflightSha256 !== sha256(canonicalJson(expected))) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_security_preflight_invalid',
      'lifecycle broker security preflight is stale, detached, or authoritative',
    );
  }
  return value;
}

function checkedBrokerEvidence(input, {
  operation,
  trustedKeyIds,
  nowMs,
  allowExpiredOperation = false,
} = {}) {
  const value = clone(input, 'lifecycle broker materialization evidence');
  exactKeys(value, [
    'authorityValuesPresent', 'bindingReceipt', 'candidateId',
    'destinationTransportWitness', 'dispatchAuthority', 'lifecycleDigest',
    'materializationAttestation', 'mutationDispatches', 'nodeId',
    'operationValueFlowAttestationSha256', 'phaseIndex', 'phaseRole', 'schema',
    'securityPreflight', 'targetRequests',
  ], 'lifecycle broker materialization evidence');
  let receipt;
  let security;
  let material;
  let witness;
  try {
    receipt = validateApplicationSecurityBindingReceipt(value.bindingReceipt);
    security = validateApplicationBrokerLifecycleSecurityPreflight(
      value.securityPreflight,
      {
        operationValueFlowAttestation: operation.artifact,
        bindingReceipt: receipt,
        trustedKeyIds,
        nowMs,
        allowExpiredOperation,
      },
    );
    material = validateApplicationSecurityMaterialSetAttestation(
      value.materializationAttestation,
    );
    witness = validateDestinationTransportWitness(value.destinationTransportWitness);
  } catch (error) {
    if (error instanceof ApplicationBrokerLifecycleSecurityError) throw error;
    throw new ApplicationBrokerLifecycleSecurityError(
      error.code ?? 'application_broker_lifecycle_materialization_invalid',
      `lifecycle broker materialization evidence is invalid: ${error.message}`,
    );
  }
  const reconciliation = operation.proof.reconciliation;
  if (value.schema
      !== 'apc-application-security-lifecycle-bound-materialization-evidence.v1'
    || value.candidateId !== lifecycleBrokerCandidateId(reconciliation)
    || value.nodeId !== reconciliation.graphNodeId
    || value.lifecycleDigest !== reconciliation.lifecycleDigest
    || value.phaseIndex !== reconciliation.phaseIndex
    || value.phaseRole !== reconciliation.phaseRole
    || value.operationValueFlowAttestationSha256
      !== operation.artifact.attestationSha256
    || receipt.bindingReceiptSha256 !== security.bindingReceiptSha256
    || material.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || material.candidateId !== receipt.candidateId
    || material.hypothesisSha256 !== receipt.hypothesisSha256
    || material.intentSha256 !== receipt.intentSha256
    || material.destinationTransportWitnessSha256
      !== destinationTransportWitnessSha256(witness)
    || value.targetRequests !== 0 || value.mutationDispatches !== 0
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_materialization_invalid',
      'lifecycle broker materialization evidence is detached or authoritative',
    );
  }
  return { value, receipt, security, material, witness };
}

function lifecycleJobCore({
  jobId,
  sessionScopeId,
  accountBindingSha256,
  operation,
  evidence,
  request,
  requestProfile,
}) {
  const reconciliation = operation.proof.reconciliation;
  const target = new URL(request.url);
  return {
    schema: 'apc-application-security-lifecycle-job-attestation.v1',
    status: 'approval_waiting_lifecycle_security_attested',
    jobId,
    sessionScopeId,
    accountBindingSha256,
    graphDigest: reconciliation.graphDigest,
    lifecycleDigest: reconciliation.lifecycleDigest,
    phaseIndex: reconciliation.phaseIndex,
    phaseRole: reconciliation.phaseRole,
    graphNodeId: reconciliation.graphNodeId,
    operationId: reconciliation.operationId,
    operationValueFlowAttestation: operation.artifact,
    operationValueFlowAttestationSha256: operation.artifact.attestationSha256,
    compilerLineageSha256: reconciliation.compilerLineageSha256,
    erasureProofSha256: reconciliation.erasureProofSha256,
    request: {
      method: request.method,
      targetOrigin: target.origin,
      targetPath: target.pathname,
      queryPresent: target.search !== '',
      targetUrlSha256: requestProfile.targetUrlSha256,
      publicHeadersSha256: requestProfile.publicHeadersSha256,
      bodySha256: request.bodySha256,
      bodyBytes: request.bodyBytes,
      requestDigest: request.requestDigest,
      erasedRequestSha256: requestProfile.erasedRequestSha256,
    },
    bindingReceipt: evidence.receipt,
    securityPreflight: evidence.security,
    materializationAttestation: evidence.material,
    destinationTransportWitness: evidence.witness,
    brokerAttestationObtainedDirectly: true,
    securityMaterializationCompared: true,
    targetRequests: 0,
    mutationDispatches: 0,
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
}

export function compileApplicationBrokerLifecycleJobAttestation({
  jobId,
  sessionScopeId,
  accountBinding,
  operationValueFlowAttestation,
  brokerEvidence,
  request,
  signer,
  nowMs = Date.now(),
} = {}) {
  const operation = checkedOperation(operationValueFlowAttestation, {
    trustedKeyIds: [signer?.keyId],
    nowMs,
  });
  const evidence = checkedBrokerEvidence(brokerEvidence, {
    operation,
    trustedKeyIds: [signer?.keyId],
    nowMs,
  });
  const erasure = operation.proof.reconciliation.erasureProof;
  let requestProfile;
  try {
    requestProfile = compileApplicationSecurityErasedRequestProfile({
      method: request?.method,
      url: request?.url,
      headers: request?.headers,
      bodySha256: request?.bodySha256,
      bodyBytes: request?.bodyBytes,
      authoritySlots: erasure.authoritySlots,
      publicHeaderProofs: [],
      mode: 'public',
    });
  } catch (error) {
    throw new ApplicationBrokerLifecycleSecurityError(
      error.code ?? 'application_broker_lifecycle_request_invalid',
      `lifecycle broker effect request is invalid: ${error.message}`,
    );
  }
  if (typeof jobId !== 'string' || jobId.length < 1
    || typeof sessionScopeId !== 'string' || sessionScopeId.length < 1
    || !accountBinding || request?.operationId !== erasure.graphNodeId
    || request.method !== erasure.method
    || requestProfile.targetUrlSha256 !== erasure.targetUrlSha256
    || requestProfile.publicHeadersSha256 !== erasure.publicHeadersSha256
    || request.bodySha256 !== erasure.bodySha256
    || request.bodyBytes !== erasure.bodyBytes
    || request.requestDigest !== erasure.requestDigest
    || requestProfile.erasedRequestSha256 !== erasure.erasedRequestSha256
    || evidence.receipt.sessionScopeId !== sessionScopeId
    || evidence.receipt.accountBindingSha256
      !== sha256(canonicalJson(accountBinding))) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_job_binding_invalid',
      'lifecycle broker job differs from its phase, request, session, or account',
    );
  }
  const core = lifecycleJobCore({
    jobId,
    sessionScopeId,
    accountBindingSha256: sha256(canonicalJson(accountBinding)),
    operation,
    evidence,
    request,
    requestProfile,
  });
  const artifact = {
    schema: 'apc-application-security-lifecycle-job-attestation-envelope.v1',
    status: core.status,
    envelope: signCanonicalJsonDsse({
      payloadType: JOB_PAYLOAD_TYPE,
      value: core,
      signer,
    }),
    jobAttestationSha256: sha256(canonicalJson(core)),
    targetRequests: 0,
    mutationDispatches: 0,
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  return validateApplicationBrokerLifecycleJobAttestation(artifact, {
    trustedKeyIds: [signer.keyId],
    nowMs,
  }).artifact;
}

export function validateApplicationBrokerLifecycleJobAttestation(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpiredOperation = false,
} = {}) {
  const artifact = clone(input, 'lifecycle broker job attestation');
  exactKeys(artifact, [
    'authorityValuesPresent', 'dispatchAuthority', 'envelope',
    'jobAttestationSha256', 'mutationDispatches', 'schema', 'status',
    'targetRequests',
  ], 'lifecycle broker job attestation envelope');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: artifact.envelope,
      payloadType: JOB_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationBrokerLifecycleSecurityError(
      error.code ?? 'application_broker_lifecycle_job_signature_invalid',
      `lifecycle broker job signature is invalid: ${error.message}`,
    );
  }
  const core = verified.value;
  exactKeys(core, [
    'accountBindingSha256', 'authorityValuesPresent',
    'bindingReceipt', 'brokerAttestationObtainedDirectly',
    'compilerLineageSha256', 'destinationTransportWitness', 'dispatchAuthority',
    'erasureProofSha256', 'graphDigest', 'graphNodeId', 'jobId',
    'lifecycleDigest', 'materializationAttestation', 'mutationDispatches',
    'operationId', 'operationValueFlowAttestation',
    'operationValueFlowAttestationSha256', 'phaseIndex', 'phaseRole', 'request',
    'schema', 'securityMaterializationCompared', 'securityPreflight', 'sessionScopeId',
    'status', 'targetRequests',
  ], 'lifecycle broker job attestation');
  exactKeys(core.request, [
    'bodyBytes', 'bodySha256', 'erasedRequestSha256', 'method',
    'publicHeadersSha256', 'queryPresent', 'requestDigest', 'targetOrigin',
    'targetPath', 'targetUrlSha256',
  ], 'lifecycle broker job request');
  const operation = checkedOperation(core.operationValueFlowAttestation, {
    trustedKeyIds,
    nowMs,
    graphDigest: core.graphDigest,
    graphNodeId: core.graphNodeId,
    allowExpired: allowExpiredOperation,
  });
  const brokerEvidence = {
    schema: 'apc-application-security-lifecycle-bound-materialization-evidence.v1',
    candidateId: core.bindingReceipt?.candidateId,
    nodeId: core.graphNodeId,
    lifecycleDigest: core.lifecycleDigest,
    phaseIndex: core.phaseIndex,
    phaseRole: core.phaseRole,
    operationValueFlowAttestationSha256:
      core.operationValueFlowAttestationSha256,
    bindingReceipt: core.bindingReceipt,
    securityPreflight: core.securityPreflight,
    materializationAttestation: core.materializationAttestation,
    destinationTransportWitness: core.destinationTransportWitness,
    targetRequests: 0,
    mutationDispatches: 0,
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  const evidence = checkedBrokerEvidence(brokerEvidence, {
    operation,
    trustedKeyIds,
    nowMs,
    allowExpiredOperation,
  });
  const erasure = operation.proof.reconciliation.erasureProof;
  if (artifact.schema
      !== 'apc-application-security-lifecycle-job-attestation-envelope.v1'
    || artifact.status !== 'approval_waiting_lifecycle_security_attested'
    || core.schema !== 'apc-application-security-lifecycle-job-attestation.v1'
    || core.status !== artifact.status
    || !SHA256_HEX.test(core.accountBindingSha256 ?? '')
    || core.operationValueFlowAttestationSha256
      !== operation.artifact.attestationSha256
    || core.compilerLineageSha256
      !== operation.proof.reconciliation.compilerLineageSha256
    || core.erasureProofSha256 !== erasure.erasureProofSha256
    || core.lifecycleDigest !== erasure.lifecycleDigest
    || core.phaseIndex !== erasure.phaseIndex || core.phaseRole !== erasure.phaseRole
    || core.operationId !== erasure.operationId
    || core.request.method !== erasure.method
    || core.request.targetOrigin !== erasure.targetOrigin
    || core.request.targetPath !== erasure.targetPath
    || core.request.queryPresent !== erasure.queryPresent
    || core.request.targetUrlSha256 !== erasure.targetUrlSha256
    || core.request.publicHeadersSha256 !== erasure.publicHeadersSha256
    || core.request.bodySha256 !== erasure.bodySha256
    || core.request.bodyBytes !== erasure.bodyBytes
    || core.request.requestDigest !== erasure.requestDigest
    || core.request.erasedRequestSha256 !== erasure.erasedRequestSha256
    || evidence.material.method !== core.request.method
    || evidence.material.targetOrigin !== core.request.targetOrigin
    || evidence.material.targetUrlSha256 !== core.request.targetUrlSha256
    || evidence.material.publicHeadersSha256 !== core.request.publicHeadersSha256
    || evidence.material.bodySha256 !== core.request.bodySha256
    || evidence.material.bodyBytes !== core.request.bodyBytes
    || evidence.material.requestDigest !== core.request.requestDigest
    || evidence.material.erasedRequestSha256 !== core.request.erasedRequestSha256
    || canonicalJson(evidence.material.publicHeaderProofs) !== canonicalJson([])
    || core.brokerAttestationObtainedDirectly !== true
    || core.securityMaterializationCompared !== true
    || core.targetRequests !== 0 || core.mutationDispatches !== 0
    || core.authorityValuesPresent !== false || core.dispatchAuthority !== false
    || artifact.jobAttestationSha256 !== verified.payloadSha256
    || artifact.targetRequests !== 0 || artifact.mutationDispatches !== 0
    || artifact.authorityValuesPresent !== false || artifact.dispatchAuthority !== false) {
    throw new ApplicationBrokerLifecycleSecurityError(
      'application_broker_lifecycle_job_attestation_invalid',
      'lifecycle broker job attestation is stale, detached, or authoritative',
    );
  }
  return {
    artifact,
    attestation: core,
    operation,
    receipt: evidence.receipt,
    security: evidence.security,
    material: evidence.material,
    witness: evidence.witness,
    signerKeyId: verified.keyId,
  };
}

export const applicationBrokerLifecycleSecurityConstants = Object.freeze({
  jobPayloadType: JOB_PAYLOAD_TYPE,
});
