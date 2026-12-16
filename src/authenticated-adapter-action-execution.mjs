import { createHash } from 'node:crypto';

import { validateAdapterCandidate } from './adapter-candidate.mjs';
import { validateAuthenticatedAdapterCapabilityAdmission } from './authenticated-adapter-capability-admission.mjs';
import { canonicalJson } from './canonical-json.mjs';

const SCHEMA = 'apc-authenticated-action-adapter-execution.v1';
const VERIFIER_VERSION = 'r43f34-action-one-shot-execution-settlement-v1';
const RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ACTION-ADAPTER-EXECUTION-V1\0',
  'utf8',
);
const ADMISSION_SCHEMA = 'apc-authenticated-action-adapter-capability-admission.v1';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const DECISION_ID = /^decision_sha256:[a-f0-9]{64}$/u;
const VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const IDEMPOTENCY_PROOF_ID = /^idem_sha256:[a-f0-9]{64}$/u;
const IDEMPOTENCY_IDENTITY_ID = /^idem_identity_sha256:[a-f0-9]{64}$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class AuthenticatedAdapterActionExecutionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedAdapterActionExecutionError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function receiptDigest(body) {
  return sha256(Buffer.concat([
    RECEIPT_DOMAIN,
    Buffer.from(canonicalJson(body), 'utf8'),
  ]));
}

export function validateAuthenticatedAdapterActionExecution(receipt) {
  exactKeys(receipt, [
    'authority', 'binding', 'byproduct', 'effect', 'evidence', 'executionPermit',
    'receiptDigest', 'schema', 'settlement', 'status', 'verifierVersion',
  ], 'authenticated action adapter execution');
  if (receipt.schema !== SCHEMA || receipt.verifierVersion !== VERIFIER_VERSION
    || receipt.status !== 'action_settled' || !SHA256_HEX.test(receipt.receiptDigest ?? '')) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_invalid',
      'authenticated action execution header is invalid',
    );
  }
  exactKeys(receipt.binding, [
    'actionAdmissionReceiptDigest', 'actionTopologyDigest', 'admissionId',
    'authFlowId', 'boundGraphDigest', 'boundManifestDigest', 'capabilityId',
    'completeEffectRequestDigest', 'idempotencyIdentityId', 'idempotencyKeyDigest',
    'idempotencyRequestFingerprint', 'jobId', 'policyDecisionId',
    'promotionId', 'providerContractDigest', 'providerProofId', 'validationId',
  ], 'action execution.binding');
  if (!UUID.test(receipt.binding.admissionId ?? '')
    || !UUID.test(receipt.binding.authFlowId ?? '')
    || !UUID.test(receipt.binding.jobId ?? '')
    || !VALIDATION_ID.test(receipt.binding.validationId ?? '')
    || !PROMOTION_ID.test(receipt.binding.promotionId ?? '')
    || !CAPABILITY_ID.test(receipt.binding.capabilityId ?? '')
    || !DECISION_ID.test(receipt.binding.policyDecisionId ?? '')
    || !IDEMPOTENCY_PROOF_ID.test(receipt.binding.providerProofId ?? '')
    || !IDEMPOTENCY_IDENTITY_ID.test(receipt.binding.idempotencyIdentityId ?? '')
    || [
      receipt.binding.actionAdmissionReceiptDigest,
      receipt.binding.actionTopologyDigest,
      receipt.binding.boundGraphDigest,
      receipt.binding.boundManifestDigest,
      receipt.binding.completeEffectRequestDigest,
      receipt.binding.idempotencyKeyDigest,
      receipt.binding.idempotencyRequestFingerprint,
      receipt.binding.providerContractDigest,
    ].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_binding_invalid',
      'authenticated action execution binding is invalid',
    );
  }
  exactKeys(receipt.executionPermit, [
    'approvalChallenge', 'approvalExpiresMs', 'executionId', 'permitConsumed',
  ], 'action execution.executionPermit');
  if (!UUID.test(receipt.executionPermit.executionId ?? '')
    || !SHA256_HEX.test(receipt.executionPermit.approvalChallenge ?? '')
    || !Number.isSafeInteger(receipt.executionPermit.approvalExpiresMs)
    || receipt.executionPermit.permitConsumed !== true) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_authorization_invalid',
      'authenticated action execution authorization is invalid',
    );
  }
  exactKeys(receipt.effect, [
    'attemptId', 'dispatchCount', 'effectKey', 'requestDigest', 'responseBytes',
    'responseSha256', 'responseStatus', 'transport',
  ], 'action execution.effect');
  if (!UUID.test(receipt.effect.attemptId ?? '') || receipt.effect.dispatchCount !== 1
    || !SHA256_HEX.test(receipt.effect.effectKey ?? '')
    || receipt.effect.requestDigest !== receipt.binding.completeEffectRequestDigest
    || !new Set(['response_received', 'unknown_after_restart', 'ambiguous_error'])
      .has(receipt.effect.transport)
    || (receipt.effect.transport === 'response_received'
      ? (!SHA256_HEX.test(receipt.effect.responseSha256 ?? '')
        || !Number.isSafeInteger(receipt.effect.responseStatus)
        || !Number.isSafeInteger(receipt.effect.responseBytes)
        || receipt.effect.responseBytes < 0)
      : !(receipt.effect.responseSha256 === null
        && receipt.effect.responseStatus === null
        && receipt.effect.responseBytes === null))) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_effect_invalid',
      'authenticated action effect evidence is invalid',
    );
  }
  exactKeys(receipt.settlement, [
    'evaluationDigest', 'evidenceLoopRootDigest', 'identityComplete', 'outcome',
    'readbackOperationId', 'readbackRequestDigest', 'readbackResponseSha256',
    'readbackStatus', 'stateClassification', 'stateSatisfied', 'verified',
  ], 'action execution.settlement');
  if (receipt.settlement.verified !== true || receipt.settlement.outcome !== 'effect'
    || receipt.settlement.identityComplete !== true
    || receipt.settlement.stateSatisfied !== true
    || receipt.settlement.stateClassification !== 'expected'
    || typeof receipt.settlement.readbackOperationId !== 'string'
    || !Number.isSafeInteger(receipt.settlement.readbackStatus)
    || [
      receipt.settlement.evaluationDigest,
      receipt.settlement.evidenceLoopRootDigest,
      receipt.settlement.readbackRequestDigest,
      receipt.settlement.readbackResponseSha256,
    ].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_settlement_invalid',
      'authenticated action effect is not independently settled',
    );
  }
  exactKeys(receipt.byproduct, [
    'adapterDigest', 'candidateDigest', 'dispatchAuthority', 'forgeVersion',
    'promotionAuthority', 'targetRequests',
  ], 'action execution.byproduct');
  if (!SHA256_HEX.test(receipt.byproduct.adapterDigest ?? '')
    || !SHA256_HEX.test(receipt.byproduct.candidateDigest ?? '')
    || receipt.byproduct.forgeVersion !== 'r43f24-action-evidence-forge-v1'
    || receipt.byproduct.targetRequests !== 0
    || receipt.byproduct.dispatchAuthority !== false
    || receipt.byproduct.promotionAuthority !== false) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_byproduct_invalid',
      'authenticated action adapter byproduct is invalid',
    );
  }
  exactKeys(receipt.evidence, [
    'authenticationMaterialIncluded', 'automaticRedispatch', 'idempotencyKeyIncluded',
    'mutationRequests', 'postMutationReadbacks', 'preconditionTargetRequests',
    'providerProofIncluded', 'responseBodiesIncluded', 'rawTypedValuesIncluded',
    'sessionReferencesIncluded',
  ], 'action execution.evidence');
  if (canonicalJson(receipt.evidence) !== canonicalJson({
    preconditionTargetRequests: 1,
    mutationRequests: 1,
    postMutationReadbacks: 1,
    automaticRedispatch: false,
    providerProofIncluded: false,
    idempotencyKeyIncluded: false,
    rawTypedValuesIncluded: false,
    responseBodiesIncluded: false,
    sessionReferencesIncluded: false,
    authenticationMaterialIncluded: false,
  })) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_evidence_invalid',
      'authenticated action execution evidence exceeds its fixed boundary',
    );
  }
  exactKeys(receipt.authority, [
    'candidatePromotionAuthority', 'mayRedispatch', 'mayReuseCapability',
    'productionAuthority', 'warmReuseAuthority',
  ], 'action execution.authority');
  if (canonicalJson(receipt.authority) !== canonicalJson({
    mayReuseCapability: false,
    mayRedispatch: false,
    candidatePromotionAuthority: false,
    warmReuseAuthority: false,
    productionAuthority: false,
  })) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_authority_invalid',
      'authenticated action execution exceeds its one-shot authority',
    );
  }
  const body = clone(receipt);
  delete body.receiptDigest;
  if (receipt.receiptDigest !== receiptDigest(body)) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_digest_invalid',
      'authenticated action execution receipt digest is stale',
    );
  }
  canonicalJson(receipt, { maxBytes: 128 * 1024 });
  return receipt;
}

export function buildAuthenticatedAdapterActionExecution({
  executionId,
  admission,
  job,
  candidate,
} = {}) {
  validateAuthenticatedAdapterCapabilityAdmission(admission);
  validateAdapterCandidate(candidate);
  if (admission.schema !== ADMISSION_SCHEMA) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_admission_invalid',
      'action execution requires the exact R43F-33 admission receipt',
    );
  }
  const state = job?.publicState;
  if (!UUID.test(executionId ?? '') || !job || job.phase !== 'verified'
    || state?.status !== 'verified' || state.verified !== true
    || state.dispatched !== true || state.dispatchCount !== 1
    || state.mutationDispatchCount !== 1 || state.automaticRedispatch !== false
    || job.jobId !== admission.jobId
    || job.capabilityId !== admission.capability.capabilityId
    || state.capabilityId !== admission.capability.capabilityId
    || state.requestDigest !== admission.binding.completeEffectRequestDigest
    || state.dev?.decisionId !== admission.policy.decisionId
    || state.dev?.manifestDigest !== admission.binding.boundManifestDigest
    || state.dev?.idempotency?.identityId !== admission.binding.idempotencyIdentityId
    || state.dev.idempotency.keyDigest !== admission.binding.idempotencyKeyDigest
    || state.dev.idempotency.requestFingerprint
      !== admission.binding.idempotencyRequestFingerprint
    || state.beforeReadback?.requestDigest !== admission.binding.firstGuardRequestDigest
    || state.beforeReadback?.responseSha256 !== admission.binding.precondition.responseSha256
    || state.readback?.outcome !== 'effect'
    || state.readback?.identityComplete !== true
    || state.readback?.stateSatisfied !== true
    || state.stateChange?.classification !== 'expected'
    || !state.evidenceLoop?.rootDigest
    || candidate.source?.runKind !== 'action_job'
    || candidate.source.runId !== job.jobId
    || candidate.source.evidence?.length !== 1
    || candidate.source.evidence[0].evidenceLoopRootDigest !== state.evidenceLoop.rootDigest
    || candidate.dispatchAuthority !== false) {
    throw new AuthenticatedAdapterActionExecutionError(
      'authenticated_action_execution_durable_link_invalid',
      'authenticated action execution is detached from admission, settlement, or byproduct evidence',
    );
  }
  const mutation = state.mutation;
  const core = {
    schema: SCHEMA,
    verifierVersion: VERIFIER_VERSION,
    status: 'action_settled',
    binding: {
      admissionId: admission.binding.admissionId,
      validationId: admission.binding.validationId,
      promotionId: admission.binding.promotionId,
      authFlowId: admission.binding.authFlowId,
      jobId: job.jobId,
      capabilityId: admission.capability.capabilityId,
      policyDecisionId: admission.policy.decisionId,
      boundGraphDigest: admission.binding.boundGraphDigest,
      boundManifestDigest: admission.binding.boundManifestDigest,
      actionTopologyDigest: admission.binding.actionTopologyDigest,
      providerProofId: admission.binding.providerProofId,
      providerContractDigest: admission.binding.providerContractDigest,
      idempotencyIdentityId: admission.binding.idempotencyIdentityId,
      idempotencyKeyDigest: admission.binding.idempotencyKeyDigest,
      idempotencyRequestFingerprint: admission.binding.idempotencyRequestFingerprint,
      completeEffectRequestDigest: admission.binding.completeEffectRequestDigest,
      actionAdmissionReceiptDigest: admission.receiptDigest,
    },
    executionPermit: {
      executionId,
      approvalChallenge: admission.approval.challenge,
      approvalExpiresMs: admission.approval.expiresMs,
      permitConsumed: true,
    },
    effect: {
      attemptId: state.attemptId,
      effectKey: state.effectKey,
      requestDigest: state.requestDigest,
      dispatchCount: state.dispatchCount,
      transport: mutation.transport,
      responseStatus: mutation.status ?? null,
      responseSha256: mutation.responseSha256 ?? null,
      responseBytes: mutation.responseBytes ?? null,
    },
    settlement: {
      verified: true,
      outcome: state.readback.outcome,
      identityComplete: state.readback.identityComplete,
      stateSatisfied: state.readback.stateSatisfied,
      evaluationDigest: state.readback.evaluationDigest,
      readbackOperationId: state.readback.operationId,
      readbackRequestDigest: state.readback.requestDigest,
      readbackStatus: state.readback.status,
      readbackResponseSha256: state.readback.responseSha256,
      stateClassification: state.stateChange.classification,
      evidenceLoopRootDigest: state.evidenceLoop.rootDigest,
    },
    byproduct: {
      candidateDigest: candidate.candidateDigest,
      adapterDigest: candidate.adapterDigest,
      forgeVersion: candidate.forgeVersion,
      targetRequests: 0,
      dispatchAuthority: false,
      promotionAuthority: false,
    },
    evidence: {
      preconditionTargetRequests: 1,
      mutationRequests: 1,
      postMutationReadbacks: 1,
      automaticRedispatch: false,
      providerProofIncluded: false,
      idempotencyKeyIncluded: false,
      rawTypedValuesIncluded: false,
      responseBodiesIncluded: false,
      sessionReferencesIncluded: false,
      authenticationMaterialIncluded: false,
    },
    authority: {
      mayReuseCapability: false,
      mayRedispatch: false,
      candidatePromotionAuthority: false,
      warmReuseAuthority: false,
      productionAuthority: false,
    },
  };
  return validateAuthenticatedAdapterActionExecution({
    ...core,
    receiptDigest: receiptDigest(core),
  });
}

export const authenticatedAdapterActionExecutionVersion = () => VERIFIER_VERSION;
