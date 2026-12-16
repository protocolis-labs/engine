import { createHash } from 'node:crypto';

import { signCapability, verifyCapability } from './capability-artifact.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { applicationActionProgramTopologyDigest } from './application-action-live-shadow-evidence.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { materializeOperationGraphNode, validateOperationGraph } from './operation-graph.mjs';
import {
  inspectOperationGraphActionShape,
  validateOperationGraphActionProgram,
} from './operation-graph-action-program.mjs';
import { validateOperationGraphLifecycle } from './operation-graph-lifecycle.mjs';
import { validateOperationGraphCorrelationSettlement } from './operation-graph-correlation-settlement.mjs';
import { validateOperationGraphSettlement } from './operation-graph-settlement.mjs';
import { validateOperationGraphStatusSettlement } from './operation-graph-status-settlement.mjs';
import { operationGraphLifecycleTopologyDigest } from './operation-graph-lifecycle-recompile.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const CAPABILITY_ACCOUNT = /^apc-account-sha256:([a-f0-9]{64})$/u;
const CAPABILITY_SESSION_SCOPE = /^apc-session-sha256:([a-f0-9]{64})$/u;
const LEGACY_ADMISSION_CLAIM = 'apc-authenticated-adapter-admission-claim.v1';
const DECLARED_ADMISSION_CLAIM = 'apc-authenticated-declared-adapter-admission-claim.v1';
const ACTION_ADMISSION_CLAIM = 'apc-authenticated-action-adapter-admission-claim.v1';
const LEGACY_CAPABILITY_BINDING = 'apc-authenticated-adapter-capability-binding.v1';
const DECLARED_CAPABILITY_BINDING = 'apc-authenticated-declared-adapter-capability-binding.v1';
const ACTION_CAPABILITY_BINDING = 'apc-authenticated-action-adapter-capability-binding.v1';
const DECLARED_CONTINUATION_CLAIM = 'apc-authenticated-declared-adapter-continuation-claim.v1';
const DECLARED_CONTINUATION_BINDING = 'apc-authenticated-declared-adapter-continuation-binding.v1';
const IDEMPOTENCY_PROOF_ID = /^idem_sha256:[a-f0-9]{64}$/u;
const IDEMPOTENCY_IDENTITY_ID = /^idem_identity_sha256:[a-f0-9]{64}$/u;

const ACTION_CLAIM_FIELDS = [
  'accountBindingDigest', 'actionManifestTemplateDigest', 'actionShadowVerifierVersion',
  'actionTopologyDigest', 'admissionId', 'argumentDigest', 'authFlowId',
  'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
  'currentGraphDigest', 'currentLifecycleDigest', 'firstEffectBaseRequestDigest',
  'firstEffectMethod', 'firstEffectNodeId', 'firstGuardExpectedStatus',
  'firstGuardNodeId', 'firstGuardRequestDigest', 'intentDigest', 'ownerGenerationDigest',
  'promotionId', 'promotionVerifierVersion', 'providerContractDigest',
  'providerObligationBindingDigest', 'providerProofExpiresMs', 'providerProofId',
  'providerProofSha256', 'providerProofSignerKeyId', 'resourceClass', 'schema',
  'sessionScopeDigest', 'validationId', 'validationVerifierVersion',
];

const CONTINUATION_CLAIM_FIELDS = [
  'accountBindingDigest', 'admissionId', 'admissionVerifierVersion', 'argumentDigest',
  'authFlowId', 'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
  'effectNodeId', 'effectRole', 'firstExecutionId', 'firstExecutionReceiptDigest',
  'firstExecutionVerifierVersion', 'guardKind', 'guardNodeId', 'invocationContractDigest',
  'lifecycleRunId', 'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest',
  'continuationId', 'ownerGenerationDigest', 'phaseIndex', 'priorEvidenceLoopRootDigest',
  'projectionReferenceDigest', 'promotionId', 'promotionVerifierVersion', 'readbackNodeId',
  'schema', 'sessionScopeDigest', 'settlementDigest', 'validationId',
  'validationVerifierVersion',
];

export class OperationGraphActionLoweringError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphActionLoweringError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_capability_binding_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

export function validateAuthenticatedAdapterAdmissionClaim(claim, {
  graph,
  lifecycle,
  sessionScopeId,
  accountBinding,
  argumentDigest,
  boundManifestDigest,
} = {}) {
  const action = claim?.schema === ACTION_ADMISSION_CLAIM;
  if (action) {
    exactKeys(claim, ACTION_CLAIM_FIELDS, 'authenticated action adapter admission claim');
    if (!UUID.test(claim.admissionId ?? '') || !UUID.test(claim.authFlowId ?? '')
      || !VALIDATION_ID.test(claim.validationId ?? '')
      || !PROMOTION_ID.test(claim.promotionId ?? '')
      || !IDEMPOTENCY_PROOF_ID.test(claim.providerProofId ?? '')
      || claim.validationVerifierVersion
        !== 'r43f32-action-authenticated-adapter-continuation-v1'
      || claim.promotionVerifierVersion !== 'r43f31-action-cartesian-promotion-v1'
      || claim.actionShadowVerifierVersion !== 'r43f30-action-shadow-trial-v1'
      || claim.firstEffectMethod !== 'POST'
      || typeof claim.firstEffectNodeId !== 'string'
      || typeof claim.firstGuardNodeId !== 'string'
      || ![404, 410].includes(claim.firstGuardExpectedStatus)
      || typeof claim.resourceClass !== 'string' || claim.resourceClass.length === 0
      || typeof claim.providerProofSignerKeyId !== 'string'
      || !Number.isSafeInteger(claim.providerProofExpiresMs)
      || [
        claim.accountBindingDigest, claim.actionManifestTemplateDigest,
        claim.actionTopologyDigest, claim.argumentDigest, claim.boundGraphDigest,
        claim.boundLifecycleDigest, claim.boundManifestDigest, claim.currentGraphDigest,
        claim.currentLifecycleDigest, claim.firstEffectBaseRequestDigest,
        claim.firstGuardRequestDigest, claim.intentDigest, claim.ownerGenerationDigest,
        claim.providerContractDigest, claim.providerObligationBindingDigest,
        claim.providerProofSha256, claim.sessionScopeDigest,
      ].some(value => !SHA256_HEX.test(value ?? ''))) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_capability_binding_invalid',
        'authenticated action adapter admission claim is invalid',
      );
    }
    if (graph) {
      validateOperationGraphActionProgram(graph, lifecycle);
      const phase = lifecycle.phases[0];
      const capabilityAccountDigest = accountBinding?.opaqueId?.match(CAPABILITY_ACCOUNT)?.[1];
      const capabilitySessionScopeDigest = sessionScopeId
        ?.match(CAPABILITY_SESSION_SCOPE)?.[1] ?? sha256(sessionScopeId);
      if (claim.boundGraphDigest !== graph.graphDigest
        || claim.boundLifecycleDigest !== lifecycle.lifecycleDigest
        || claim.actionTopologyDigest !== applicationActionProgramTopologyDigest(lifecycle)
        || claim.sessionScopeDigest !== capabilitySessionScopeDigest
        || claim.accountBindingDigest !== capabilityAccountDigest
        || claim.argumentDigest !== argumentDigest
        || claim.boundManifestDigest !== boundManifestDigest
        || phase.role !== 'provision'
        || phase.effectNodeId !== claim.firstEffectNodeId
        || graph.nodes.find(node => node.id === phase.effectNodeId)?.method
          !== claim.firstEffectMethod
        || phase.guard.kind !== 'fresh_absence_readback_status'
        || phase.guard.nodeId !== claim.firstGuardNodeId
        || phase.guard.expectedStatus !== claim.firstGuardExpectedStatus
        || lifecycle.resourceClass !== claim.resourceClass) {
        throw new OperationGraphActionLoweringError(
          'authenticated_adapter_capability_binding_stale',
          'authenticated action adapter admission claim is stale for this invocation',
        );
      }
    }
    return JSON.parse(canonicalJson(claim));
  }
  const declared = claim?.schema === DECLARED_ADMISSION_CLAIM;
  exactKeys(claim, [
    'accountBindingDigest', 'admissionId', 'argumentDigest', 'authFlowId',
    'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
    'currentGraphDigest', 'currentLifecycleDigest',
    'ownerGenerationDigest', 'promotionId', 'schema', 'sessionScopeDigest', 'validationId',
    ...(declared ? [
      'firstEffectRequestDigest', 'firstGuardExpectedStatus', 'firstGuardNodeId',
      'firstGuardRequestDigest', 'invocationContractDigest',
      'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest',
      'promotionVerifierVersion', 'validationVerifierVersion',
    ] : []),
  ], 'authenticated adapter admission claim');
  if (![LEGACY_ADMISSION_CLAIM, DECLARED_ADMISSION_CLAIM].includes(claim.schema)
    || !UUID.test(claim.admissionId ?? '') || !UUID.test(claim.authFlowId ?? '')
    || !VALIDATION_ID.test(claim.validationId ?? '') || !PROMOTION_ID.test(claim.promotionId ?? '')
    || [
      claim.accountBindingDigest, claim.argumentDigest, claim.boundGraphDigest,
      claim.boundLifecycleDigest, claim.boundManifestDigest,
      claim.currentGraphDigest, claim.currentLifecycleDigest, claim.ownerGenerationDigest,
      claim.sessionScopeDigest,
      ...(declared ? [
        claim.firstEffectRequestDigest,
        claim.firstGuardRequestDigest,
        claim.invocationContractDigest,
        claim.lifecycleTopologyDigest,
      ] : []),
    ].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_capability_binding_invalid',
      'authenticated adapter admission claim is invalid',
    );
  }
  if (declared && (
    claim.validationVerifierVersion !== 'r43f7-declared-authenticated-adapter-continuation-v1'
    || claim.promotionVerifierVersion !== 'r43f6-declared-cartesian-promotion-v1'
    || claim.lifecycleShadowVerifierVersion
      !== 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
    || typeof claim.firstGuardNodeId !== 'string'
    || ![404, 410].includes(claim.firstGuardExpectedStatus)
  )) {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_capability_binding_invalid',
      'declared authenticated adapter admission proof is invalid',
    );
  }
  const capabilityAccountDigest = accountBinding?.opaqueId?.match(CAPABILITY_ACCOUNT)?.[1];
  if (graph && (claim.boundGraphDigest !== graph.graphDigest
    || claim.boundLifecycleDigest !== lifecycle?.lifecycleDigest
    || claim.sessionScopeDigest !== sha256(sessionScopeId)
    || claim.accountBindingDigest !== capabilityAccountDigest
    || claim.argumentDigest !== argumentDigest
    || claim.boundManifestDigest !== boundManifestDigest)) {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_capability_binding_stale',
      'authenticated adapter admission claim is stale for this invocation',
    );
  }
  if (graph && declared) {
    const phase = lifecycle?.phases?.[0];
    if (lifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
      || claim.lifecycleTopologyDigest !== operationGraphLifecycleTopologyDigest(lifecycle)
      || claim.invocationContractDigest !== lifecycle.invocationContract?.contractDigest
      || claim.firstGuardNodeId !== phase?.guard?.nodeId
      || claim.firstGuardExpectedStatus !== phase?.guard?.expectedStatus
      || phase?.guard?.kind !== 'precondition_status'
      || phase?.effectNodeId !== graph.nodes.find(node => node.id === phase?.effectNodeId)?.id) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_capability_binding_stale',
        'declared authenticated adapter admission proof is stale for this lifecycle',
      );
    }
  }
  return JSON.parse(canonicalJson(claim));
}

export function validateAuthenticatedAdapterContinuationClaim(claim, {
  graph,
  lifecycle,
  sessionScopeId,
  accountBinding,
  argumentDigest,
  boundManifestDigest,
  phaseIndex,
  projectionReferenceDigest,
} = {}) {
  exactKeys(claim, CONTINUATION_CLAIM_FIELDS, 'authenticated adapter continuation claim');
  if (claim.schema !== DECLARED_CONTINUATION_CLAIM
    || ![
      claim.continuationId,
      claim.firstExecutionId,
      claim.admissionId,
      claim.authFlowId,
      claim.lifecycleRunId,
    ].every(value => UUID.test(value ?? ''))
    || !VALIDATION_ID.test(claim.validationId ?? '')
    || !PROMOTION_ID.test(claim.promotionId ?? '')
    || !Number.isInteger(claim.phaseIndex) || claim.phaseIndex < 1 || claim.phaseIndex > 5
    || claim.effectRole !== 'cleanup'
    || claim.guardKind !== 'owned_fresh_state_assertion'
    || typeof claim.effectNodeId !== 'string' || typeof claim.guardNodeId !== 'string'
    || typeof claim.readbackNodeId !== 'string'
    || [
      claim.accountBindingDigest,
      claim.argumentDigest,
      claim.boundGraphDigest,
      claim.boundLifecycleDigest,
      claim.boundManifestDigest,
      claim.firstExecutionReceiptDigest,
      claim.invocationContractDigest,
      claim.lifecycleTopologyDigest,
      claim.ownerGenerationDigest,
      claim.priorEvidenceLoopRootDigest,
      claim.projectionReferenceDigest,
      claim.sessionScopeDigest,
      claim.settlementDigest,
    ].some(value => !SHA256_HEX.test(value ?? ''))
    || claim.firstExecutionVerifierVersion !== 'r43f9-declared-first-effect-execution-v1'
    || claim.admissionVerifierVersion !== 'r43f8-declared-first-guard-capability-admission-v1'
    || claim.validationVerifierVersion
      !== 'r43f7-declared-authenticated-adapter-continuation-v1'
    || claim.promotionVerifierVersion !== 'r43f6-declared-cartesian-promotion-v1'
    || claim.lifecycleShadowVerifierVersion
      !== 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1') {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_continuation_claim_invalid',
      'authenticated adapter continuation claim is invalid',
    );
  }
  if (graph) {
    const phase = lifecycle?.phases?.[claim.phaseIndex];
    const capabilityAccountDigest = accountBinding?.opaqueId?.match(CAPABILITY_ACCOUNT)?.[1];
    if (lifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
      || claim.boundGraphDigest !== graph.graphDigest
      || claim.boundLifecycleDigest !== lifecycle.lifecycleDigest
      || claim.lifecycleTopologyDigest !== operationGraphLifecycleTopologyDigest(lifecycle)
      || claim.invocationContractDigest !== lifecycle.invocationContract?.contractDigest
      || claim.sessionScopeDigest !== sha256(sessionScopeId)
      || claim.accountBindingDigest !== capabilityAccountDigest
      || claim.argumentDigest !== argumentDigest
      || claim.boundManifestDigest !== boundManifestDigest
      || claim.phaseIndex !== phaseIndex
      || claim.projectionReferenceDigest !== projectionReferenceDigest
      || phase?.index !== claim.phaseIndex
      || phase?.role !== claim.effectRole
      || phase?.effectNodeId !== claim.effectNodeId
      || phase?.readbackNodeId !== claim.readbackNodeId
      || phase?.settlementDigest !== claim.settlementDigest
      || phase?.guard?.kind !== claim.guardKind
      || phase?.guard?.nodeId !== claim.guardNodeId) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_continuation_claim_stale',
        'authenticated adapter continuation claim is stale for this lifecycle phase',
      );
    }
  }
  return JSON.parse(canonicalJson(claim));
}

export function validateAuthenticatedAdapterPhaseClaim(claim, options = {}) {
  return claim?.schema === DECLARED_CONTINUATION_CLAIM
    ? validateAuthenticatedAdapterContinuationClaim(claim, options)
    : validateAuthenticatedAdapterAdmissionClaim(claim, options);
}

export function validateAuthenticatedAdapterCapabilityBinding(binding, {
  graph,
  lifecycle,
  effectNodeId,
  sessionScopeId,
  accountBinding,
} = {}) {
  if (binding?.schema === ACTION_CAPABILITY_BINDING) {
    exactKeys(binding, [
      ...ACTION_CLAIM_FIELDS.filter(field => field !== 'schema'),
      'completeEffectRequestDigest', 'firstReadbackNodeId', 'idempotencyIdentityId',
      'idempotencyKeyDigest', 'idempotencyRequestFingerprint', 'precondition',
      'proofRequalifiedAtMs', 'schema',
    ], 'authenticated action adapter capability binding');
    const claim = validateAuthenticatedAdapterAdmissionClaim({
      ...Object.fromEntries(ACTION_CLAIM_FIELDS
        .filter(field => field !== 'schema').map(field => [field, binding[field]])),
      schema: ACTION_ADMISSION_CLAIM,
    });
    exactKeys(binding.precondition, [
      'absenceProved', 'evaluationDigest', 'expectedStatus', 'operationId',
      'requestDigest', 'responseSha256', 'status',
    ], 'authenticated action adapter capability precondition');
    if (!IDEMPOTENCY_IDENTITY_ID.test(binding.idempotencyIdentityId ?? '')
      || !SHA256_HEX.test(binding.idempotencyKeyDigest ?? '')
      || !SHA256_HEX.test(binding.idempotencyRequestFingerprint ?? '')
      || !SHA256_HEX.test(binding.completeEffectRequestDigest ?? '')
      || binding.completeEffectRequestDigest === binding.firstEffectBaseRequestDigest
      || !Number.isSafeInteger(binding.proofRequalifiedAtMs)
      || binding.proofRequalifiedAtMs >= binding.providerProofExpiresMs
      || typeof binding.firstReadbackNodeId !== 'string'
      || binding.precondition.operationId !== binding.firstGuardNodeId
      || binding.precondition.expectedStatus !== binding.firstGuardExpectedStatus
      || binding.precondition.status !== binding.firstGuardExpectedStatus
      || binding.precondition.requestDigest !== binding.firstGuardRequestDigest
      || binding.precondition.absenceProved !== true
      || !SHA256_HEX.test(binding.precondition.responseSha256 ?? '')
      || !SHA256_HEX.test(binding.precondition.evaluationDigest ?? '')) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_capability_binding_invalid',
        'authenticated action adapter capability lacks its exact provider identity and absence guard',
      );
    }
    if (graph) {
      validateAuthenticatedAdapterAdmissionClaim(claim, {
        graph,
        lifecycle,
        sessionScopeId,
        accountBinding,
        argumentDigest: claim.argumentDigest,
        boundManifestDigest: claim.boundManifestDigest,
      });
      const phase = lifecycle.phases[0];
      if (phase.effectNodeId !== effectNodeId
        || phase.readbackNodeId !== binding.firstReadbackNodeId) {
        throw new OperationGraphActionLoweringError(
          'authenticated_adapter_capability_binding_stale',
          'authenticated action adapter capability is bound to another action',
        );
      }
    }
    return JSON.parse(canonicalJson(binding));
  }
  if (binding?.schema === DECLARED_CONTINUATION_BINDING) {
    exactKeys(binding, [
      ...CONTINUATION_CLAIM_FIELDS.filter(field => field !== 'schema'),
      'effectRequestDigest', 'precondition', 'schema',
    ], 'authenticated adapter continuation capability binding');
    const claim = validateAuthenticatedAdapterContinuationClaim({
      ...Object.fromEntries(CONTINUATION_CLAIM_FIELDS
        .filter(field => field !== 'schema').map(field => [field, binding[field]])),
      schema: DECLARED_CONTINUATION_CLAIM,
    });
    exactKeys(binding.precondition, [
      'evaluationDigest', 'identityComplete', 'operationId', 'outcome', 'requestDigest',
      'responseSha256', 'stateSatisfied', 'status',
    ], 'authenticated adapter continuation precondition');
    if (!SHA256_HEX.test(binding.effectRequestDigest ?? '')
      || binding.precondition.operationId !== binding.guardNodeId
      || !Number.isSafeInteger(binding.precondition.status)
      || binding.precondition.status < 200 || binding.precondition.status >= 300
      || !SHA256_HEX.test(binding.precondition.requestDigest ?? '')
      || !SHA256_HEX.test(binding.precondition.responseSha256 ?? '')
      || !SHA256_HEX.test(binding.precondition.evaluationDigest ?? '')
      || binding.precondition.outcome !== 'satisfied'
      || binding.precondition.identityComplete !== true
      || binding.precondition.stateSatisfied !== true) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_continuation_binding_invalid',
        'authenticated adapter continuation lacks its exact fresh owned-state guard',
      );
    }
    if (graph) {
      validateAuthenticatedAdapterContinuationClaim(claim, {
        graph,
        lifecycle,
        sessionScopeId,
        accountBinding,
        argumentDigest: claim.argumentDigest,
        boundManifestDigest: claim.boundManifestDigest,
        phaseIndex: claim.phaseIndex,
        projectionReferenceDigest: claim.projectionReferenceDigest,
      });
      if (claim.effectNodeId !== effectNodeId) {
        throw new OperationGraphActionLoweringError(
          'authenticated_adapter_continuation_binding_stale',
          'authenticated adapter continuation is bound to another effect',
        );
      }
    }
    return JSON.parse(canonicalJson(binding));
  }
  const declared = binding?.schema === DECLARED_CAPABILITY_BINDING;
  exactKeys(binding, [
    'accountBindingDigest', 'admissionId', 'argumentDigest', 'authFlowId',
    'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
    'currentGraphDigest', 'currentLifecycleDigest',
    'firstEffectNodeId', 'firstReadbackNodeId', 'ownerGenerationDigest', 'precondition',
    'promotionId', 'schema', 'sessionScopeDigest', 'validationId',
    ...(declared ? [
      'firstEffectRequestDigest', 'firstGuardExpectedStatus', 'firstGuardNodeId',
      'firstGuardRequestDigest', 'invocationContractDigest',
      'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest',
      'promotionVerifierVersion', 'validationVerifierVersion',
    ] : []),
  ], 'authenticated adapter capability binding');
  const claim = validateAuthenticatedAdapterAdmissionClaim({
    schema: declared ? DECLARED_ADMISSION_CLAIM : LEGACY_ADMISSION_CLAIM,
    admissionId: binding.admissionId,
    validationId: binding.validationId,
    promotionId: binding.promotionId,
    authFlowId: binding.authFlowId,
    ownerGenerationDigest: binding.ownerGenerationDigest,
    sessionScopeDigest: binding.sessionScopeDigest,
    accountBindingDigest: binding.accountBindingDigest,
    argumentDigest: binding.argumentDigest,
    boundGraphDigest: binding.boundGraphDigest,
    boundLifecycleDigest: binding.boundLifecycleDigest,
    boundManifestDigest: binding.boundManifestDigest,
    currentGraphDigest: binding.currentGraphDigest,
    currentLifecycleDigest: binding.currentLifecycleDigest,
    ...(declared ? {
      validationVerifierVersion: binding.validationVerifierVersion,
      promotionVerifierVersion: binding.promotionVerifierVersion,
      lifecycleShadowVerifierVersion: binding.lifecycleShadowVerifierVersion,
      lifecycleTopologyDigest: binding.lifecycleTopologyDigest,
      invocationContractDigest: binding.invocationContractDigest,
      firstGuardNodeId: binding.firstGuardNodeId,
      firstGuardExpectedStatus: binding.firstGuardExpectedStatus,
      firstGuardRequestDigest: binding.firstGuardRequestDigest,
      firstEffectRequestDigest: binding.firstEffectRequestDigest,
    } : {}),
  });
  exactKeys(binding.precondition, [
    'absenceProved', 'operationId', 'requestDigest', 'responseSha256', 'status',
    ...(declared ? ['expectedStatus'] : []),
  ], 'authenticated adapter capability precondition');
  if (binding.schema !== (declared ? DECLARED_CAPABILITY_BINDING : LEGACY_CAPABILITY_BINDING)
    || binding.firstEffectNodeId !== effectNodeId
    || typeof binding.firstReadbackNodeId !== 'string' || binding.firstReadbackNodeId.length === 0
    || binding.precondition.operationId !== (declared
      ? binding.firstGuardNodeId : binding.firstReadbackNodeId)
    || binding.precondition.status !== (declared
      ? binding.firstGuardExpectedStatus : 404)
    || (declared && (
      binding.precondition.expectedStatus !== binding.firstGuardExpectedStatus
      || binding.precondition.requestDigest !== binding.firstGuardRequestDigest
    ))
    || binding.precondition.absenceProved !== true
    || !SHA256_HEX.test(binding.precondition.requestDigest ?? '')
    || !SHA256_HEX.test(binding.precondition.responseSha256 ?? '')) {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_capability_binding_invalid',
      'authenticated adapter capability lacks its exact absence precondition',
    );
  }
  if (graph) {
    const phase = (declared ? lifecycle?.phases : lifecycle?.phaseContracts)
      ?.find(item => item.effectNodeId === effectNodeId);
    validateAuthenticatedAdapterAdmissionClaim(claim, {
      graph,
      lifecycle,
      sessionScopeId,
      accountBinding,
      argumentDigest: claim.argumentDigest,
      boundManifestDigest: claim.boundManifestDigest,
    });
    if (!phase || phase.index !== 0 || phase.role !== 'provision'
      || phase.readbackNodeId !== binding.firstReadbackNodeId
      || (declared && phase.guard?.nodeId !== binding.firstGuardNodeId)) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_capability_binding_stale',
        'authenticated adapter capability is not bound to the first lifecycle phase',
      );
    }
  }
  return JSON.parse(canonicalJson(binding));
}

export function completeAuthenticatedAdapterCapabilityBinding({
  claim,
  graph,
  lifecycle,
  effectNodeId,
  sessionScopeId,
  accountBinding,
  argumentDigest,
  boundManifestDigest,
  beforeReadback,
  effectRequestDigest = null,
  idempotencyIdentity = null,
  proofRequalifiedAtMs = null,
  phaseIndex = null,
  projectionReferenceDigest = null,
} = {}) {
  if (claim?.schema === ACTION_ADMISSION_CLAIM) {
    const checked = validateAuthenticatedAdapterAdmissionClaim(claim, {
      graph,
      lifecycle,
      sessionScopeId,
      accountBinding,
      argumentDigest,
      boundManifestDigest,
    });
    const phase = lifecycle?.phases?.[0];
    if (!phase || phase.effectNodeId !== effectNodeId || phase.role !== 'provision'
      || phase.guard.kind !== 'fresh_absence_readback_status'
      || beforeReadback?.operationId !== phase.guard.nodeId
      || beforeReadback.status !== phase.guard.expectedStatus
      || beforeReadback.expectedStatus !== phase.guard.expectedStatus
      || beforeReadback.absenceProved !== true
      || beforeReadback.requestDigest !== checked.firstGuardRequestDigest
      || !SHA256_HEX.test(beforeReadback.responseSha256 ?? '')
      || !SHA256_HEX.test(beforeReadback.evaluationDigest ?? '')
      || !SHA256_HEX.test(effectRequestDigest ?? '')
      || effectRequestDigest === checked.firstEffectBaseRequestDigest
      || idempotencyIdentity?.proofId !== checked.providerProofId
      || idempotencyIdentity?.contractDigest !== checked.providerContractDigest
      || !IDEMPOTENCY_IDENTITY_ID.test(idempotencyIdentity?.identityId ?? '')
      || !SHA256_HEX.test(idempotencyIdentity?.keyDigest ?? '')
      || !SHA256_HEX.test(idempotencyIdentity?.requestFingerprint ?? '')
      || idempotencyIdentity?.proofExpiresMs !== checked.providerProofExpiresMs
      || idempotencyIdentity?.automaticRedispatch !== false
      || !Number.isSafeInteger(proofRequalifiedAtMs)
      || proofRequalifiedAtMs >= checked.providerProofExpiresMs) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_capability_precondition_invalid',
        'authenticated action admission requires its exact current proof, complete request, and fresh absence guard',
      );
    }
    return validateAuthenticatedAdapterCapabilityBinding({
      ...checked,
      schema: ACTION_CAPABILITY_BINDING,
      firstReadbackNodeId: phase.readbackNodeId,
      completeEffectRequestDigest: effectRequestDigest,
      idempotencyIdentityId: idempotencyIdentity.identityId,
      idempotencyKeyDigest: idempotencyIdentity.keyDigest,
      idempotencyRequestFingerprint: idempotencyIdentity.requestFingerprint,
      proofRequalifiedAtMs,
      precondition: {
        operationId: beforeReadback.operationId,
        requestDigest: beforeReadback.requestDigest,
        expectedStatus: phase.guard.expectedStatus,
        status: beforeReadback.status,
        responseSha256: beforeReadback.responseSha256,
        evaluationDigest: beforeReadback.evaluationDigest,
        absenceProved: true,
      },
    }, { graph, lifecycle, effectNodeId, sessionScopeId, accountBinding });
  }
  if (claim?.schema === DECLARED_CONTINUATION_CLAIM) {
    const checked = validateAuthenticatedAdapterContinuationClaim(claim, {
      graph,
      lifecycle,
      sessionScopeId,
      accountBinding,
      argumentDigest,
      boundManifestDigest,
      phaseIndex,
      projectionReferenceDigest,
    });
    const phase = lifecycle?.phases?.[checked.phaseIndex];
    if (!phase || phase.effectNodeId !== effectNodeId
      || beforeReadback?.operationId !== phase.guard.nodeId
      || !Number.isSafeInteger(beforeReadback.status)
      || beforeReadback.status < 200 || beforeReadback.status >= 300
      || beforeReadback.outcome !== 'satisfied'
      || beforeReadback.identityComplete !== true
      || beforeReadback.stateSatisfied !== true
      || !SHA256_HEX.test(beforeReadback.requestDigest ?? '')
      || !SHA256_HEX.test(beforeReadback.responseSha256 ?? '')
      || !SHA256_HEX.test(beforeReadback.evaluationDigest ?? '')
      || !SHA256_HEX.test(effectRequestDigest ?? '')) {
      throw new OperationGraphActionLoweringError(
        'authenticated_adapter_continuation_precondition_invalid',
        'authenticated adapter continuation requires its exact fresh owned-state guard and effect',
      );
    }
    return validateAuthenticatedAdapterCapabilityBinding({
      ...checked,
      schema: DECLARED_CONTINUATION_BINDING,
      effectRequestDigest,
      precondition: {
        operationId: beforeReadback.operationId,
        requestDigest: beforeReadback.requestDigest,
        status: beforeReadback.status,
        responseSha256: beforeReadback.responseSha256,
        evaluationDigest: beforeReadback.evaluationDigest,
        outcome: beforeReadback.outcome,
        identityComplete: beforeReadback.identityComplete,
        stateSatisfied: beforeReadback.stateSatisfied,
      },
    }, { graph, lifecycle, effectNodeId, sessionScopeId, accountBinding });
  }
  const declared = claim?.schema === DECLARED_ADMISSION_CLAIM;
  const checked = validateAuthenticatedAdapterAdmissionClaim(claim, {
    graph,
    lifecycle,
    sessionScopeId,
    accountBinding,
    argumentDigest,
    boundManifestDigest,
  });
  const phase = (declared ? lifecycle?.phases : lifecycle?.phaseContracts)
    ?.find(item => item.effectNodeId === effectNodeId);
  const preconditionNodeId = declared ? phase?.guard?.nodeId : phase?.readbackNodeId;
  const expectedStatus = declared ? phase?.guard?.expectedStatus : 404;
  if (!phase || phase.index !== 0 || phase.role !== 'provision'
    || (declared && phase.guard?.kind !== 'precondition_status')
    || beforeReadback?.operationId !== preconditionNodeId
    || beforeReadback.status !== expectedStatus || beforeReadback.absenceProved !== true
    || (declared && beforeReadback.requestDigest !== checked.firstGuardRequestDigest)
    || !SHA256_HEX.test(beforeReadback.requestDigest ?? '')
    || !SHA256_HEX.test(beforeReadback.responseSha256 ?? '')) {
    throw new OperationGraphActionLoweringError(
      'authenticated_adapter_capability_precondition_invalid',
      'authenticated adapter admission requires the first provision absence precondition',
    );
  }
  return validateAuthenticatedAdapterCapabilityBinding({
    ...checked,
    schema: declared ? DECLARED_CAPABILITY_BINDING : LEGACY_CAPABILITY_BINDING,
    firstEffectNodeId: phase.effectNodeId,
    firstReadbackNodeId: phase.readbackNodeId,
    precondition: {
      operationId: beforeReadback.operationId,
      requestDigest: beforeReadback.requestDigest,
      status: beforeReadback.status,
      responseSha256: beforeReadback.responseSha256,
      absenceProved: true,
      ...(declared ? { expectedStatus } : {}),
    },
  }, { graph, lifecycle, effectNodeId, sessionScopeId, accountBinding });
}

function validateExecutableSubset(graph, settlement) {
  validateOperationGraph(graph);
  validateOperationGraphSettlement(graph, settlement);
  let shape;
  try {
    shape = inspectOperationGraphActionShape(graph, settlement, { allowDirectLegacy: true });
  } catch (error) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_action_subset_unsupported',
      `action lowering requires a proved client-identified or correlated server-identity program: ${error.message}`,
    );
  }
  const { effect, readback } = shape;
  if (readback.bindings.some(binding => binding.value.input?.kind === 'response')) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_action_subset_unsupported',
      'action settlement may not depend on the mutation response',
    );
  }
  return { effect, readback };
}

function expectedBody({ graph, settlement, sessionScopeId, signer }) {
  const { effect, readback } = validateExecutableSubset(graph, settlement);
  if (typeof sessionScopeId !== 'string' || sessionScopeId.length === 0
    || Buffer.byteLength(sessionScopeId, 'utf8') > 256) {
    throw new OperationGraphActionLoweringError('operation_graph_action_session_invalid', 'session scope is invalid');
  }
  const candidateDigest = sha256(canonicalJson({
    schema: 'apc-operation-graph-action-candidate.v1',
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    sessionScopeId,
  }));
  return {
    schema: 'uwc-capability-body.v1',
    capabilityClass: 'effect_graph',
    compilerVersion: '0.8.0',
    securityPolicyVersion: 'verified-action-v1',
    origin: graph.origin,
    sessionScopeId,
    artifactDigest: graph.artifactDigest,
    candidateDigest,
    issuedAtGeneration: signer.generation,
    argumentContract: {
      schema: 'apc-named-arguments.v1',
      names: [...graph.inputContract.names],
      valueType: 'string',
      maximumUtf8BytesEach: graph.inputContract.maximumUtf8BytesEach,
    },
    operationGraph: JSON.parse(canonicalJson(graph)),
    settlementPlan: JSON.parse(canonicalJson(settlement)),
    effectModel: {
      classification: 'candidate_mutation',
      graphEffectClass: effect.effect.class,
      resourceClass: settlement.resourceClass,
      maximumEffects: 1,
      automaticRedispatch: false,
    },
    verifierPlan: {
      status: 'compiled_graph_settlement',
      independentOfMutationResponse: true,
      effectNodeId: effect.id,
      readbackNodeId: readback.id,
      settlementDigest: settlement.settlementDigest,
    },
    provenance: {
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
      evidenceDigest: settlement.evidenceDigest,
    },
    invalidationKeys: {
      artifactDigest: graph.artifactDigest,
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
      origin: graph.origin,
      sessionScopeId,
      securityPolicyVersion: 'verified-action-v1',
    },
  };
}

function validateSessionScope(sessionScopeId) {
  if (typeof sessionScopeId !== 'string' || sessionScopeId.length === 0
    || Buffer.byteLength(sessionScopeId, 'utf8') > 256) {
    throw new OperationGraphActionLoweringError('operation_graph_action_session_invalid', 'session scope is invalid');
  }
}

function lifecyclePhase(graph, lifecycle, effectNodeId) {
  validateOperationGraphLifecycle(graph, lifecycle);
  const phase = lifecycle.phaseContracts.find(item => item.effectNodeId === effectNodeId);
  const settlement = lifecycle.settlements.find(item => item.effectNodeId === effectNodeId);
  const effect = graph.nodes.find(node => node.id === effectNodeId);
  const readback = graph.nodes.find(node => node.id === phase?.readbackNodeId);
  const admittedClass = new Map([
    ['provision', 'idempotent_write'],
    ['mutate', 'reversible_write'],
    ['compensate', 'idempotent_write'],
    ['cleanup', 'idempotent_write'],
  ]);
  if (!phase || !settlement || !effect || !readback
    || admittedClass.get(effect.role) !== effect.effect.class || phase.role !== effect.role
    || readback.role !== 'readback' || readback.method !== 'GET') {
    throw new OperationGraphActionLoweringError(
      'operation_graph_lifecycle_action_subset_unsupported',
      'lifecycle effect is outside the exact provision/mutate/compensate/cleanup contract',
    );
  }
  return { phase, settlement, effect, readback };
}

function expectedLifecycleBody({ graph, lifecycle, effectNodeId, sessionScopeId, signer, adapterAdmission = null }) {
  const { phase, settlement, effect, readback } = lifecyclePhase(graph, lifecycle, effectNodeId);
  validateSessionScope(sessionScopeId);
  const authenticatedAdmission = adapterAdmission === null ? null
    : validateAuthenticatedAdapterCapabilityBinding(adapterAdmission, {
      graph,
      lifecycle,
      effectNodeId,
      sessionScopeId,
      accountBinding: graph.accountBinding,
    });
  const adapterAdmissionDigest = authenticatedAdmission
    ? sha256(canonicalJson(authenticatedAdmission)) : null;
  const candidateDigest = sha256(canonicalJson({
    schema: 'apc-operation-graph-lifecycle-action-candidate.v1',
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    settlementDigest: settlement.settlementDigest,
    effectNodeId,
    sessionScopeId,
    ...(authenticatedAdmission ? { adapterAdmissionDigest } : {}),
  }));
  return {
    schema: 'uwc-capability-body.v1',
    capabilityClass: 'effect_graph',
    compilerVersion: '0.8.0',
    securityPolicyVersion: authenticatedAdmission
      ? 'verified-action-lifecycle-authenticated-adapter-v1'
      : 'verified-action-lifecycle-v1',
    origin: graph.origin,
    sessionScopeId,
    artifactDigest: graph.artifactDigest,
    candidateDigest,
    issuedAtGeneration: signer.generation,
    argumentContract: {
      schema: 'apc-named-arguments.v1',
      names: [...graph.inputContract.names],
      valueType: 'string',
      maximumUtf8BytesEach: graph.inputContract.maximumUtf8BytesEach,
    },
    operationGraph: JSON.parse(canonicalJson(graph)),
    settlementPlan: JSON.parse(canonicalJson(settlement)),
    lifecyclePlan: JSON.parse(canonicalJson(lifecycle)),
    lifecyclePhase: JSON.parse(canonicalJson(phase)),
    effectModel: {
      classification: 'candidate_mutation',
      graphEffectClass: effect.effect.class,
      lifecycleEffectRole: effect.role,
      resourceClass: settlement.resourceClass,
      riskTier: 'D3',
      maximumEffects: 1,
      automaticRedispatch: false,
    },
    verifierPlan: {
      status: 'compiled_graph_settlement',
      independentOfMutationResponse: true,
      effectNodeId: effect.id,
      readbackNodeId: readback.id,
      settlementDigest: settlement.settlementDigest,
    },
    provenance: {
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      settlementDigest: settlement.settlementDigest,
      evidenceDigest: settlement.evidenceDigest,
      ...(authenticatedAdmission ? { adapterAdmissionDigest } : {}),
    },
    invalidationKeys: {
      artifactDigest: graph.artifactDigest,
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      settlementDigest: settlement.settlementDigest,
      effectNodeId,
      origin: graph.origin,
      sessionScopeId,
      securityPolicyVersion: authenticatedAdmission
        ? 'verified-action-lifecycle-authenticated-adapter-v1'
        : 'verified-action-lifecycle-v1',
      ...(authenticatedAdmission ? { adapterAdmissionDigest } : {}),
    },
    ...(authenticatedAdmission ? {
      adapterAdmission: authenticatedAdmission,
    } : {}),
  };
}

function declaredLifecyclePhase(graph, lifecycle, effectNodeId) {
  validateDeclaredPhaseLifecycle(graph, lifecycle);
  const phase = lifecycle.phases.find(item => item.effectNodeId === effectNodeId);
  const settlement = lifecycle.settlements.find(item => item.effectNodeId === effectNodeId);
  const effect = graph.nodes.find(node => node.id === effectNodeId);
  const readback = graph.nodes.find(node => node.id === phase?.readbackNodeId);
  const admittedClass = new Map([
    ['provision', 'reversible_write'],
    ['mutate', 'reversible_write'],
    ['compensate', 'idempotent_write'],
    ['cleanup', 'idempotent_write'],
  ]);
  if (!phase || !settlement || !effect || !readback
    || admittedClass.get(effect.role) !== effect.effect.class || phase.role !== effect.role
    || readback.role !== 'readback' || readback.method !== 'GET') {
    throw new OperationGraphActionLoweringError(
      'operation_graph_declared_lifecycle_action_subset_unsupported',
      'declared lifecycle effect is outside the natural owned-resource D3 contract',
    );
  }
  if (settlement.schema === 'apc-operation-graph-settlement.v1') {
    validateOperationGraphSettlement(graph, settlement);
  } else if (settlement.schema === 'apc-operation-graph-status-settlement.v1') {
    validateOperationGraphStatusSettlement(graph, settlement);
  } else if (settlement.schema === 'apc-operation-graph-correlation-settlement.v1') {
    validateOperationGraphCorrelationSettlement(graph, settlement);
  } else {
    throw new OperationGraphActionLoweringError(
      'operation_graph_declared_lifecycle_settlement_unsupported',
      'declared lifecycle settlement schema is unsupported',
    );
  }
  return { phase, settlement, effect, readback };
}

function expectedDeclaredLifecycleBody({
  graph,
  lifecycle,
  effectNodeId,
  sessionScopeId,
  signer,
  adapterAdmission = null,
}) {
  const { phase, settlement, effect, readback } = declaredLifecyclePhase(
    graph,
    lifecycle,
    effectNodeId,
  );
  validateSessionScope(sessionScopeId);
  const authenticatedAdmission = adapterAdmission === null ? null
    : validateAuthenticatedAdapterCapabilityBinding(adapterAdmission, {
      graph,
      lifecycle,
      effectNodeId,
      sessionScopeId,
      accountBinding: graph.accountBinding,
    });
  const adapterAdmissionDigest = authenticatedAdmission
    ? sha256(canonicalJson(authenticatedAdmission)) : null;
  const candidateDigest = sha256(canonicalJson({
    schema: 'apc-operation-graph-declared-lifecycle-action-candidate.v1',
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    settlementDigest: settlement.settlementDigest,
    effectNodeId,
    sessionScopeId,
    ...(authenticatedAdmission ? { adapterAdmissionDigest } : {}),
  }));
  return {
    schema: 'uwc-capability-body.v1',
    capabilityClass: 'effect_graph',
    compilerVersion: '0.8.0',
    securityPolicyVersion: authenticatedAdmission
      ? 'verified-action-declared-lifecycle-authenticated-adapter-v1'
      : 'verified-action-declared-lifecycle-v1',
    origin: graph.origin,
    sessionScopeId,
    artifactDigest: graph.artifactDigest,
    candidateDigest,
    issuedAtGeneration: signer.generation,
    argumentContract: {
      schema: 'apc-named-arguments.v1',
      names: [...graph.inputContract.names],
      valueType: 'string',
      maximumUtf8BytesEach: graph.inputContract.maximumUtf8BytesEach,
    },
    operationGraph: JSON.parse(canonicalJson(graph)),
    settlementPlan: JSON.parse(canonicalJson(settlement)),
    lifecyclePlan: JSON.parse(canonicalJson(lifecycle)),
    lifecyclePhase: JSON.parse(canonicalJson(phase)),
    effectModel: {
      classification: 'candidate_mutation',
      graphEffectClass: effect.effect.class,
      lifecycleEffectRole: effect.role,
      resourceClass: settlement.resourceClass,
      riskTier: 'D3',
      maximumEffects: 1,
      automaticRedispatch: false,
    },
    verifierPlan: {
      status: settlement.schema === 'apc-operation-graph-status-settlement.v1'
        ? 'compiled_graph_status_settlement'
        : settlement.schema === 'apc-operation-graph-correlation-settlement.v1'
          ? 'compiled_graph_correlation_settlement'
          : 'compiled_graph_settlement',
      independentOfMutationResponse: true,
      effectNodeId: effect.id,
      readbackNodeId: readback.id,
      settlementDigest: settlement.settlementDigest,
    },
    provenance: {
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      settlementDigest: settlement.settlementDigest,
      evidenceDigest: settlement.evidenceDigest,
      ...(authenticatedAdmission ? { adapterAdmissionDigest } : {}),
    },
    invalidationKeys: {
      artifactDigest: graph.artifactDigest,
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      settlementDigest: settlement.settlementDigest,
      effectNodeId,
      origin: graph.origin,
      sessionScopeId,
      securityPolicyVersion: authenticatedAdmission
        ? 'verified-action-declared-lifecycle-authenticated-adapter-v1'
        : 'verified-action-declared-lifecycle-v1',
      ...(authenticatedAdmission ? { adapterAdmissionDigest } : {}),
    },
    ...(authenticatedAdmission ? { adapterAdmission: authenticatedAdmission } : {}),
  };
}

export function lowerOperationGraphEffectCapability({ graph, settlement, sessionScopeId, signer } = {}) {
  if (!signer) {
    throw new OperationGraphActionLoweringError('operation_graph_action_signer_required', 'effect graph lowering requires the APC capability signer');
  }
  return signCapability(expectedBody({ graph, settlement, sessionScopeId, signer }), signer);
}

export function validateOperationGraphEffectCapability(envelope, {
  trustedKeyIds,
  origin,
  sessionScopeId,
  accountBinding,
} = {}) {
  const body = verifyCapability(envelope, { trustedKeyIds });
  if (body.capabilityClass !== 'effect_graph' || body.origin !== origin
    || body.sessionScopeId !== sessionScopeId || body.securityPolicyVersion !== 'verified-action-v1') {
    throw new OperationGraphActionLoweringError('operation_graph_action_capability_stale', 'effect graph capability scope is stale');
  }
  validateExecutableSubset(body.operationGraph, body.settlementPlan);
  if (canonicalJson(body.operationGraph.accountBinding) !== canonicalJson(accountBinding)) {
    throw new OperationGraphActionLoweringError('operation_graph_action_account_mismatch', 'effect graph capability account binding is stale');
  }
  const expected = expectedBody({
    graph: body.operationGraph,
    settlement: body.settlementPlan,
    sessionScopeId,
    signer: { generation: body.issuedAtGeneration },
  });
  if (canonicalJson(body) !== canonicalJson(expected)) {
    throw new OperationGraphActionLoweringError('operation_graph_action_capability_invalid', 'effect graph capability is not canonical');
  }
  return body;
}

export function lowerOperationGraphLifecycleEffectCapability({
  graph,
  lifecycle,
  effectNodeId,
  sessionScopeId,
  signer,
  adapterAdmission = null,
} = {}) {
  if (!signer) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_action_signer_required',
      'lifecycle effect lowering requires the APC capability signer',
    );
  }
  return signCapability(expectedLifecycleBody({
    graph, lifecycle, effectNodeId, sessionScopeId, signer, adapterAdmission,
  }), signer);
}

export function validateOperationGraphLifecycleEffectCapability(envelope, {
  trustedKeyIds,
  origin,
  sessionScopeId,
  accountBinding,
} = {}) {
  const body = verifyCapability(envelope, { trustedKeyIds });
  const authenticatedAdmission = body.adapterAdmission ?? null;
  const expectedPolicyVersion = authenticatedAdmission
    ? 'verified-action-lifecycle-authenticated-adapter-v1'
    : 'verified-action-lifecycle-v1';
  if (body.capabilityClass !== 'effect_graph' || body.origin !== origin
    || body.sessionScopeId !== sessionScopeId
    || body.securityPolicyVersion !== expectedPolicyVersion) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_lifecycle_action_capability_stale',
      'lifecycle effect capability scope is stale',
    );
  }
  lifecyclePhase(body.operationGraph, body.lifecyclePlan, body.lifecyclePhase?.effectNodeId);
  if (authenticatedAdmission) {
    validateAuthenticatedAdapterCapabilityBinding(authenticatedAdmission, {
      graph: body.operationGraph,
      lifecycle: body.lifecyclePlan,
      effectNodeId: body.lifecyclePhase?.effectNodeId,
      sessionScopeId,
      accountBinding,
    });
  }
  if (canonicalJson(body.operationGraph.accountBinding) !== canonicalJson(accountBinding)) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_action_account_mismatch',
      'lifecycle effect capability account binding is stale',
    );
  }
  const expected = expectedLifecycleBody({
    graph: body.operationGraph,
    lifecycle: body.lifecyclePlan,
    effectNodeId: body.lifecyclePhase.effectNodeId,
    sessionScopeId,
    signer: { generation: body.issuedAtGeneration },
    adapterAdmission: authenticatedAdmission,
  });
  if (canonicalJson(body) !== canonicalJson(expected)) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_lifecycle_action_capability_invalid',
      'lifecycle effect capability is not canonical',
    );
  }
  return body;
}

export function lowerOperationGraphDeclaredLifecycleEffectCapability({
  graph,
  lifecycle,
  effectNodeId,
  sessionScopeId,
  signer,
  adapterAdmission = null,
} = {}) {
  if (!signer) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_action_signer_required',
      'declared lifecycle effect lowering requires the APC capability signer',
    );
  }
  return signCapability(expectedDeclaredLifecycleBody({
    graph, lifecycle, effectNodeId, sessionScopeId, signer, adapterAdmission,
  }), signer);
}

export function validateOperationGraphDeclaredLifecycleEffectCapability(envelope, {
  trustedKeyIds,
  origin,
  sessionScopeId,
  accountBinding,
} = {}) {
  const body = verifyCapability(envelope, { trustedKeyIds });
  const authenticatedAdmission = body.adapterAdmission ?? null;
  const expectedPolicyVersion = authenticatedAdmission
    ? 'verified-action-declared-lifecycle-authenticated-adapter-v1'
    : 'verified-action-declared-lifecycle-v1';
  if (body.capabilityClass !== 'effect_graph' || body.origin !== origin
    || body.sessionScopeId !== sessionScopeId
    || body.securityPolicyVersion !== expectedPolicyVersion) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_declared_lifecycle_action_capability_stale',
      'declared lifecycle effect capability scope is stale',
    );
  }
  declaredLifecyclePhase(
    body.operationGraph,
    body.lifecyclePlan,
    body.lifecyclePhase?.effectNodeId,
  );
  if (authenticatedAdmission) {
    validateAuthenticatedAdapterCapabilityBinding(authenticatedAdmission, {
      graph: body.operationGraph,
      lifecycle: body.lifecyclePlan,
      effectNodeId: body.lifecyclePhase?.effectNodeId,
      sessionScopeId,
      accountBinding,
    });
  }
  if (canonicalJson(body.operationGraph.accountBinding) !== canonicalJson(accountBinding)) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_action_account_mismatch',
      'declared lifecycle effect capability account binding is stale',
    );
  }
  const expected = expectedDeclaredLifecycleBody({
    graph: body.operationGraph,
    lifecycle: body.lifecyclePlan,
    effectNodeId: body.lifecyclePhase.effectNodeId,
    sessionScopeId,
    signer: { generation: body.issuedAtGeneration },
    adapterAdmission: authenticatedAdmission,
  });
  if (canonicalJson(body) !== canonicalJson(expected)) {
    throw new OperationGraphActionLoweringError(
      'operation_graph_declared_lifecycle_action_capability_invalid',
      'declared lifecycle effect capability is not canonical',
    );
  }
  return body;
}

export function materializeOperationGraphActionRequest(graph, options) {
  const request = materializeOperationGraphNode(graph, options);
  const { nodeId, dispatchAuthority: _dispatchAuthority, ...fact } = request;
  return { operationId: nodeId, ...fact };
}
