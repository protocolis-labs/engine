import { createHash } from 'node:crypto';

import { validateAuthenticatedAdapterCapabilityAdmission } from './authenticated-adapter-capability-admission.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { operationGraphLifecycleTopologyDigest } from './operation-graph-lifecycle-recompile.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const DECISION_ID = /^decision_sha256:[a-f0-9]{64}$/u;
const VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const DECLARED_ADMISSION_SCHEMA = 'apc-authenticated-declared-adapter-capability-admission.v1';
const LEGACY_EXECUTION_SCHEMA = 'apc-authenticated-adapter-first-edge-execution.v1';
const DECLARED_EXECUTION_SCHEMA = 'apc-authenticated-declared-adapter-first-edge-execution.v1';
const DECLARED_VERIFIER_VERSION = 'r43f9-declared-first-effect-execution-v1';
const LEGACY_RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ADAPTER-FIRST-EDGE-EXECUTION-V1\0',
  'utf8',
);
const DECLARED_RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DECLARED-ADAPTER-FIRST-EDGE-EXECUTION-V1\0',
  'utf8',
);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class AuthenticatedAdapterFirstEdgeExecutionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedAdapterFirstEdgeExecutionError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function digestBody(body, declared = false) {
  return sha256(Buffer.concat([
    declared ? DECLARED_RECEIPT_DOMAIN : LEGACY_RECEIPT_DOMAIN,
    Buffer.from(canonicalJson(body), 'utf8'),
  ]));
}

export function validateAuthenticatedAdapterFirstEdgeExecution(receipt) {
  const declared = receipt?.schema === DECLARED_EXECUTION_SCHEMA;
  exactKeys(receipt, [
    'authority', 'binding', 'continuation', 'effect', 'evidence', 'executionPermit',
    'receiptDigest', 'schema', 'settlement', 'status',
    ...(declared ? ['verifierVersion'] : []),
  ], 'authenticated adapter first-edge execution');
  if (![LEGACY_EXECUTION_SCHEMA, DECLARED_EXECUTION_SCHEMA].includes(receipt.schema)
    || (declared && receipt.verifierVersion !== DECLARED_VERIFIER_VERSION)
    || receipt.status !== 'first_edge_settled'
    || !SHA256_HEX.test(receipt.receiptDigest ?? '')) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_invalid',
      'authenticated adapter first-edge execution header is invalid',
    );
  }
  exactKeys(receipt.binding, [
    'admissionId', 'authFlowId', 'boundGraphDigest', 'boundLifecycleDigest',
    'boundManifestDigest', 'capabilityId', 'childJobId', 'lifecycleRunId',
    'policyDecisionId', 'promotionId', 'validationId',
    ...(declared ? [
      'admissionVerifierVersion', 'firstEffectRequestDigest',
      'invocationContractDigest', 'lifecycleShadowVerifierVersion',
      'lifecycleTopologyDigest', 'promotionVerifierVersion',
      'validationVerifierVersion',
    ] : []),
  ], 'execution.binding');
  if (![receipt.binding.admissionId, receipt.binding.authFlowId,
    receipt.binding.childJobId, receipt.binding.lifecycleRunId].every(value => UUID.test(value ?? ''))
    || !CAPABILITY_ID.test(receipt.binding.capabilityId ?? '')
    || !DECISION_ID.test(receipt.binding.policyDecisionId ?? '')
    || !VALIDATION_ID.test(receipt.binding.validationId ?? '')
    || !PROMOTION_ID.test(receipt.binding.promotionId ?? '')
    || [receipt.binding.boundGraphDigest, receipt.binding.boundLifecycleDigest,
      receipt.binding.boundManifestDigest].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_binding_invalid',
      'authenticated adapter first-edge execution binding is invalid',
    );
  }
  if (declared && (
    receipt.binding.admissionVerifierVersion
      !== 'r43f8-declared-first-guard-capability-admission-v1'
    || receipt.binding.validationVerifierVersion
      !== 'r43f7-declared-authenticated-adapter-continuation-v1'
    || receipt.binding.promotionVerifierVersion !== 'r43f6-declared-cartesian-promotion-v1'
    || receipt.binding.lifecycleShadowVerifierVersion
      !== 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
    || [
      receipt.binding.firstEffectRequestDigest,
      receipt.binding.invocationContractDigest,
      receipt.binding.lifecycleTopologyDigest,
    ].some(value => !SHA256_HEX.test(value ?? ''))
  )) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_binding_invalid',
      'declared adapter execution proof binding is invalid',
    );
  }
  exactKeys(receipt.executionPermit, [
    'approvalChallenge', 'approvalExpiresMs', 'executionId', 'substitutionConsumed',
  ], 'execution.executionPermit');
  if (!UUID.test(receipt.executionPermit.executionId ?? '')
    || !SHA256_HEX.test(receipt.executionPermit.approvalChallenge ?? '')
    || !Number.isSafeInteger(receipt.executionPermit.approvalExpiresMs)
    || receipt.executionPermit.substitutionConsumed !== true) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_authorization_invalid',
      'authenticated adapter execution authorization is invalid',
    );
  }
  exactKeys(receipt.effect, [
    'attemptId', 'dispatchCount', 'effectKey', 'requestDigest', 'responseBytes',
    'responseSha256', 'responseStatus', 'transport',
  ], 'execution.effect');
  if (!UUID.test(receipt.effect.attemptId ?? '') || receipt.effect.dispatchCount !== 1
    || !SHA256_HEX.test(receipt.effect.effectKey ?? '')
    || !SHA256_HEX.test(receipt.effect.requestDigest ?? '')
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
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_effect_invalid',
      'authenticated adapter execution effect evidence is invalid',
    );
  }
  if (declared && receipt.effect.requestDigest !== receipt.binding.firstEffectRequestDigest) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_effect_invalid',
      'declared adapter execution request is detached from its signed first-effect frontier',
    );
  }
  exactKeys(receipt.settlement, [
    'evaluationDigest', 'evidenceLoopRootDigest', 'identityComplete', 'outcome',
    'readbackOperationId', 'readbackRequestDigest', 'readbackResponseSha256',
    'readbackStatus', 'stateClassification', 'stateSatisfied', 'verified',
  ], 'execution.settlement');
  if (receipt.settlement.verified !== true || receipt.settlement.outcome !== 'effect'
    || receipt.settlement.identityComplete !== true || receipt.settlement.stateSatisfied !== true
    || receipt.settlement.stateClassification !== 'expected'
    || typeof receipt.settlement.readbackOperationId !== 'string'
    || !Number.isSafeInteger(receipt.settlement.readbackStatus)
    || [receipt.settlement.evaluationDigest, receipt.settlement.evidenceLoopRootDigest,
      receipt.settlement.readbackRequestDigest, receipt.settlement.readbackResponseSha256]
      .some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_settlement_invalid',
      'authenticated adapter first-edge settlement is not independently verified',
    );
  }
  exactKeys(receipt.continuation, [
    'automaticAdvance', 'automaticRedispatch', 'lifecycleComplete', 'nextEffectNodeId',
    'nextEffectRole', 'nextPhaseIndex', 'phaseTwoPrepared', 'settledEdges',
    ...(declared ? [
      'lifecycleModel', 'naturalPhaseCount', 'nextGuardKind', 'nextGuardNodeId',
    ] : []),
  ], 'execution.continuation');
  if (receipt.continuation.nextPhaseIndex !== 1 || receipt.continuation.settledEdges !== 1
    || receipt.continuation.lifecycleComplete !== false
    || receipt.continuation.phaseTwoPrepared !== false
    || receipt.continuation.automaticAdvance !== false
    || receipt.continuation.automaticRedispatch !== false
    || typeof receipt.continuation.nextEffectNodeId !== 'string'
    || receipt.continuation.nextEffectRole !== (declared ? 'cleanup' : 'mutate')
    || (declared && (
      receipt.continuation.lifecycleModel !== 'declared_phase'
      || !Number.isInteger(receipt.continuation.naturalPhaseCount)
      || receipt.continuation.naturalPhaseCount < 2
      || receipt.continuation.naturalPhaseCount > 6
      || receipt.continuation.nextGuardKind !== 'owned_fresh_state_assertion'
      || typeof receipt.continuation.nextGuardNodeId !== 'string'
    ))) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_cursor_invalid',
      'authenticated adapter execution did not stop at the phase-two boundary',
    );
  }
  exactKeys(receipt.evidence, [
    'authenticationMaterialIncluded', 'mutationRequests', 'postMutationReadbacks',
    'preconditionTargetRequests', 'rawTypedValuesIncluded', 'sessionReferencesIncluded',
  ], 'execution.evidence');
  if (canonicalJson(receipt.evidence) !== canonicalJson({
    preconditionTargetRequests: 1,
    mutationRequests: 1,
    postMutationReadbacks: 1,
    rawTypedValuesIncluded: false,
    sessionReferencesIncluded: false,
    authenticationMaterialIncluded: false,
  })) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_evidence_invalid',
      'authenticated adapter execution evidence exceeds its fixed boundary',
    );
  }
  exactKeys(receipt.authority, [
    'mayPrepareNextEdge', 'productionAuthority', 'warmReuseAuthority',
  ], 'execution.authority');
  if (canonicalJson(receipt.authority) !== canonicalJson({
    mayPrepareNextEdge: false,
    warmReuseAuthority: false,
    productionAuthority: false,
  })) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_authority_invalid',
      'authenticated adapter execution exceeds its R42 authority',
    );
  }
  const body = clone(receipt);
  delete body.receiptDigest;
  if (receipt.receiptDigest !== digestBody(body, declared)) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_digest_invalid',
      'authenticated adapter execution receipt digest is stale',
    );
  }
  canonicalJson(receipt, { maxBytes: 128 * 1024 });
  return receipt;
}

export function buildAuthenticatedAdapterFirstEdgeExecution({
  executionId,
  admission,
  lifecycleRun,
  childJob,
} = {}) {
  validateAuthenticatedAdapterCapabilityAdmission(admission);
  if (admission.schema === 'apc-authenticated-action-adapter-capability-admission.v1') {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_action_execution_not_enabled',
      'R43F-33 action admission grants no first-effect execution authority',
    );
  }
  const declared = admission.schema === DECLARED_ADMISSION_SCHEMA;
  const child = childJob?.publicState;
  if (!UUID.test(executionId ?? '') || lifecycleRun?.phase !== 'ready'
    || lifecycleRun.publicState?.status !== 'awaiting_edge_approval'
    || lifecycleRun.payload?.nextPhaseIndex !== 1
    || lifecycleRun.payload?.settledEdges?.length !== 1
    || lifecycleRun.payload?.activeChild !== null
    || childJob?.phase !== 'verified' || child?.status !== 'verified'
    || child?.dispatchCount !== 1 || child?.dispatched !== true
    || child?.verified !== true
    || !new Set(['response_received', 'unknown_after_restart', 'ambiguous_error'])
      .has(child?.mutation?.transport)
    || child?.readback?.outcome !== 'effect'
    || child?.stateChange?.classification !== 'expected'
    || child?.evidenceLoop?.rootDigest !== lifecycleRun.publicState.evidenceLoopRootDigest) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_durable_link_invalid',
      'authenticated adapter execution is not one verified first lifecycle edge',
    );
  }
  const settled = lifecycleRun.payload.settledEdges[0];
  if (settled.childJobId !== childJob.jobId
    || settled.capabilityId !== admission.capability.capabilityId
    || settled.effectRole !== 'provision'
    || settled.evidenceLoopRootDigest !== child.evidenceLoop.rootDigest
    || child.capabilityId !== admission.capability.capabilityId
    || child.dev?.decisionId !== admission.policy.decisionId
    || child.dev?.manifestDigest !== admission.binding.boundManifestDigest
    || child.graph?.graphDigest !== admission.binding.boundGraphDigest
    || child.dev?.lifecycleDigest !== admission.binding.boundLifecycleDigest) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_durable_link_invalid',
      'authenticated adapter execution is detached from its R41 admission',
    );
  }
  const lifecycle = lifecycleRun.payload.lifecycle;
  const nextPhase = declared ? lifecycle?.phases?.[1] : null;
  if (declared && (
    admission.verifierVersion !== 'r43f8-declared-first-guard-capability-admission-v1'
    || lifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
    || lifecycle.phases?.length < 2 || lifecycle.phases.length > 6
    || lifecycle.phases[0]?.effectNodeId !== settled.effectNodeId
    || lifecycle.phases[0]?.role !== 'provision'
    || nextPhase?.effectNodeId !== lifecycleRun.publicState.nextEffectNodeId
    || nextPhase?.role !== 'cleanup'
    || nextPhase?.guard?.kind !== 'owned_fresh_state_assertion'
    || operationGraphLifecycleTopologyDigest(lifecycle)
      !== admission.binding.lifecycleTopologyDigest
    || lifecycle.invocationContract?.contractDigest
      !== admission.binding.invocationContractDigest
    || child.requestDigest !== admission.binding.firstEffectRequestDigest
  )) {
    throw new AuthenticatedAdapterFirstEdgeExecutionError(
      'authenticated_adapter_execution_durable_link_invalid',
      'declared adapter execution is detached from its promoted lifecycle frontier',
    );
  }
  const core = {
    schema: declared ? DECLARED_EXECUTION_SCHEMA : LEGACY_EXECUTION_SCHEMA,
    ...(declared ? { verifierVersion: DECLARED_VERIFIER_VERSION } : {}),
    status: 'first_edge_settled',
    binding: {
      admissionId: admission.binding.admissionId,
      validationId: admission.binding.validationId,
      promotionId: admission.binding.promotionId,
      authFlowId: admission.binding.authFlowId,
      lifecycleRunId: admission.lifecycleRunId,
      childJobId: childJob.jobId,
      capabilityId: admission.capability.capabilityId,
      policyDecisionId: admission.policy.decisionId,
      boundGraphDigest: admission.binding.boundGraphDigest,
      boundLifecycleDigest: admission.binding.boundLifecycleDigest,
      boundManifestDigest: admission.binding.boundManifestDigest,
      ...(declared ? {
        admissionVerifierVersion: admission.verifierVersion,
        validationVerifierVersion: admission.binding.validationVerifierVersion,
        promotionVerifierVersion: admission.binding.promotionVerifierVersion,
        lifecycleShadowVerifierVersion: admission.binding.lifecycleShadowVerifierVersion,
        lifecycleTopologyDigest: admission.binding.lifecycleTopologyDigest,
        invocationContractDigest: admission.binding.invocationContractDigest,
        firstEffectRequestDigest: admission.binding.firstEffectRequestDigest,
      } : {}),
    },
    executionPermit: {
      executionId,
      approvalChallenge: admission.approval.challenge,
      approvalExpiresMs: admission.approval.expiresMs,
      substitutionConsumed: true,
    },
    effect: {
      attemptId: child.attemptId,
      effectKey: child.effectKey,
      requestDigest: child.requestDigest,
      dispatchCount: child.dispatchCount,
      transport: child.mutation.transport,
      responseStatus: child.mutation.status ?? null,
      responseSha256: child.mutation.responseSha256 ?? null,
      responseBytes: child.mutation.responseBytes ?? null,
    },
    settlement: {
      verified: true,
      outcome: child.readback.outcome,
      identityComplete: child.readback.identityComplete,
      stateSatisfied: child.readback.stateSatisfied,
      evaluationDigest: child.readback.evaluationDigest,
      readbackOperationId: child.readback.operationId,
      readbackRequestDigest: child.readback.requestDigest,
      readbackStatus: child.readback.status,
      readbackResponseSha256: child.readback.responseSha256,
      stateClassification: child.stateChange.classification,
      evidenceLoopRootDigest: child.evidenceLoop.rootDigest,
    },
    continuation: {
      nextPhaseIndex: lifecycleRun.payload.nextPhaseIndex,
      nextEffectNodeId: lifecycleRun.publicState.nextEffectNodeId,
      nextEffectRole: lifecycleRun.publicState.nextEffectRole,
      settledEdges: lifecycleRun.publicState.settledEdges,
      lifecycleComplete: lifecycleRun.publicState.lifecycleComplete,
      phaseTwoPrepared: false,
      automaticAdvance: false,
      automaticRedispatch: false,
      ...(declared ? {
        lifecycleModel: 'declared_phase',
        naturalPhaseCount: lifecycle.phases.length,
        nextGuardKind: nextPhase.guard.kind,
        nextGuardNodeId: nextPhase.guard.nodeId,
      } : {}),
    },
    evidence: {
      preconditionTargetRequests: 1,
      mutationRequests: 1,
      postMutationReadbacks: 1,
      rawTypedValuesIncluded: false,
      sessionReferencesIncluded: false,
      authenticationMaterialIncluded: false,
    },
    authority: {
      mayPrepareNextEdge: false,
      warmReuseAuthority: false,
      productionAuthority: false,
    },
  };
  const receipt = { ...core, receiptDigest: digestBody(core, declared) };
  return validateAuthenticatedAdapterFirstEdgeExecution(receipt);
}

export const declaredAuthenticatedAdapterFirstEdgeExecutionVersion = () => (
  DECLARED_VERIFIER_VERSION
);
