import { createHash } from 'node:crypto';

import { adapterCandidateAccountSlot } from './adapter-candidate.mjs';
import {
  authenticatedAdapterCapabilityAccountBinding,
} from './authenticated-adapter-continuation.mjs';
import {
  validateAuthenticatedAdapterCapabilityAdmission,
} from './authenticated-adapter-capability-admission.mjs';
import {
  validateAuthenticatedAdapterFirstEdgeExecution,
} from './authenticated-adapter-first-edge-execution.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import {
  bindDevManifestInvocation,
  validateDevActionManifest,
} from './dev-action-manifest.mjs';
import {
  validateAuthenticatedAdapterCapabilityBinding,
  validateAuthenticatedAdapterContinuationClaim,
  validateOperationGraphDeclaredLifecycleEffectCapability,
} from './operation-graph-action-lowering.mjs';
import { operationGraphLifecycleTopologyDigest } from './operation-graph-lifecycle-recompile.mjs';

const CLAIM_SCHEMA = 'apc-authenticated-declared-adapter-continuation-claim.v1';
const RECEIPT_SCHEMA = 'apc-authenticated-declared-adapter-continuation-admission.v1';
const VERIFIER_VERSION = 'r43f10-declared-lifecycle-continuation-admission-v1';
const EXECUTION_SCHEMA = 'apc-authenticated-declared-adapter-continuation-execution.v1';
const EXECUTION_VERIFIER_VERSION = 'r43f10-declared-lifecycle-continuation-execution-v1';
const RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DECLARED-ADAPTER-CONTINUATION-ADMISSION-V1\0',
  'utf8',
);
const EXECUTION_RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DECLARED-ADAPTER-CONTINUATION-EXECUTION-V1\0',
  'utf8',
);
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const DECISION_ID = /^decision_sha256:[a-f0-9]{64}$/u;
const VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function hasAdapterTransport(session) {
  try {
    requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
      ],
    });
    return true;
  } catch {
    return false;
  }
}

export class AuthenticatedAdapterPhaseContinuationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedAdapterPhaseContinuationError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function receiptDigest(body) {
  return sha256(Buffer.concat([RECEIPT_DOMAIN, Buffer.from(canonicalJson(body), 'utf8')]));
}

function executionReceiptDigest(body) {
  return sha256(Buffer.concat([
    EXECUTION_RECEIPT_DOMAIN,
    Buffer.from(canonicalJson(body), 'utf8'),
  ]));
}

function checkedInputs({ admission, firstExecution, lifecycleRun }) {
  validateAuthenticatedAdapterCapabilityAdmission(admission);
  validateAuthenticatedAdapterFirstEdgeExecution(firstExecution);
  const payload = lifecycleRun?.payload;
  const phase = payload?.lifecycle?.phases?.[payload?.nextPhaseIndex];
  const settled = payload?.settledEdges?.[payload?.nextPhaseIndex - 1];
  if (admission.schema !== 'apc-authenticated-declared-adapter-capability-admission.v1'
    || firstExecution.schema
      !== 'apc-authenticated-declared-adapter-first-edge-execution.v1'
    || lifecycleRun?.phase !== 'ready' || payload?.nextPhaseIndex !== 1
    || payload?.activeChild !== null || payload?.settledEdges?.length !== 1
    || payload?.graph?.graphDigest !== firstExecution.binding.boundGraphDigest
    || payload?.lifecycle?.lifecycleDigest !== firstExecution.binding.boundLifecycleDigest
    || payload.lifecycle.schema !== 'apc-operation-graph-declared-lifecycle.v1'
    || operationGraphLifecycleTopologyDigest(payload.lifecycle)
      !== firstExecution.binding.lifecycleTopologyDigest
    || payload.lifecycle.invocationContract.contractDigest
      !== firstExecution.binding.invocationContractDigest
    || admission.binding.admissionId !== firstExecution.binding.admissionId
    || admission.lifecycleRunId !== lifecycleRun.runId
    || firstExecution.binding.lifecycleRunId !== lifecycleRun.runId
    || phase?.index !== 1 || phase?.role !== 'cleanup'
    || phase?.guard?.kind !== 'owned_fresh_state_assertion'
    || settled?.phaseIndex !== 0
    || settled?.evidenceLoopRootDigest !== firstExecution.settlement.evidenceLoopRootDigest
    || payload.privateContinuationContext?.phaseIndex !== 1
    || payload.privateContinuationContext?.projectionReferenceDigest
      !== sha256(canonicalJson(payload.verifiedResponseProjections))) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_durable_link_invalid',
      'authenticated continuation is detached from the settled declared first edge',
    );
  }
  return { payload, phase, settled };
}

export function bindSymbolicAuthenticatedAdapterContinuationManifest({
  manifest,
  admission,
  firstExecution,
  lifecycleRun,
  currentGraph,
  currentLifecycle,
  typedArguments,
  session,
  expectedIntent,
  nowMs = Date.now(),
} = {}) {
  const { payload, phase } = checkedInputs({ admission, firstExecution, lifecycleRun });
  if (!session || session.closed === true || !hasAdapterTransport(session)) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_session_invalid',
      'adapter continuation requires one live mediated session',
    );
  }
  const capabilityAccountBinding = authenticatedAdapterCapabilityAccountBinding(
    session.accountBinding,
  );
  if (session.origin !== payload.graph.origin
    || canonicalJson(capabilityAccountBinding) !== canonicalJson(payload.graph.accountBinding)) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_session_invalid',
      'adapter continuation session is detached from the bound account or origin',
    );
  }
  const symbolic = validateDevActionManifest(manifest, { nowMs });
  const currentPhase = currentLifecycle?.phases?.[phase.index];
  if (symbolic.body.action.tier !== 'D3'
    || symbolic.body.target.account.kind !== payload.graph.accountBinding.kind
    || symbolic.body.target.account.opaqueId !== adapterCandidateAccountSlot()
    || currentGraph?.graphDigest !== admission.binding.currentGraphDigest
    || currentLifecycle?.lifecycleDigest !== admission.binding.currentLifecycleDigest
    || symbolic.body.lifecycle.graphDigest !== currentGraph?.graphDigest
    || symbolic.body.lifecycle.lifecycleDigest !== currentLifecycle?.lifecycleDigest
    || symbolic.body.lifecycle.effectNodeId !== currentPhase?.effectNodeId
    || symbolic.body.lifecycle.settlementDigest !== currentPhase?.settlementDigest
    || currentPhase?.effectNodeId !== phase.effectNodeId
    || canonicalJson(symbolic.body.action.arguments) !== canonicalJson(typedArguments)
    || symbolic.body.action.intent !== expectedIntent) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_manifest_mismatch',
      'symbolic D3 manifest is not the exact next edge of the settled adapter invocation',
    );
  }
  const boundManifest = clone(symbolic.body);
  boundManifest.target.account = capabilityAccountBinding;
  boundManifest.action.semantics.declarationEvidenceSha256 = payload.lifecycle.lifecycleDigest;
  boundManifest.lifecycle = {
    graphDigest: payload.graph.graphDigest,
    lifecycleDigest: payload.lifecycle.lifecycleDigest,
    effectNodeId: phase.effectNodeId,
    settlementDigest: phase.settlementDigest,
  };
  const bound = validateDevActionManifest(boundManifest, { nowMs });
  bindDevManifestInvocation(bound, {
    url: bound.body.target.entryUrl,
    intent: expectedIntent,
    arguments: typedArguments,
    session: {
      origin: session.origin,
      entryUrl: session.entryUrl ?? session.origin,
      accountBinding: capabilityAccountBinding,
    },
  });
  return {
    symbolicManifestDigest: symbolic.manifestDigest,
    boundManifest: bound.body,
    boundManifestDigest: bound.manifestDigest,
  };
}

export function createAuthenticatedAdapterContinuationClaim({
  continuationId,
  admission,
  firstExecution,
  lifecycleRun,
  boundManifestDigest,
  session,
  ownerGeneration,
} = {}) {
  const { payload, phase, settled } = checkedInputs({
    admission,
    firstExecution,
    lifecycleRun,
  });
  if (!UUID.test(continuationId ?? '')
    || typeof ownerGeneration !== 'string' || ownerGeneration.length < 8
    || !session?.sessionScopeId) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_identity_invalid',
      'authenticated adapter continuation identity is invalid',
    );
  }
  const capabilityAccountBinding = authenticatedAdapterCapabilityAccountBinding(
    session.accountBinding,
  );
  if (session.origin !== payload.graph.origin
    || canonicalJson(capabilityAccountBinding) !== canonicalJson(payload.graph.accountBinding)) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_session_invalid',
      'adapter continuation session is detached from the bound account or origin',
    );
  }
  const claim = {
    schema: CLAIM_SCHEMA,
    continuationId,
    firstExecutionId: firstExecution.executionPermit.executionId,
    admissionId: admission.binding.admissionId,
    validationId: admission.binding.validationId,
    promotionId: admission.binding.promotionId,
    authFlowId: admission.binding.authFlowId,
    lifecycleRunId: lifecycleRun.runId,
    ownerGenerationDigest: sha256(ownerGeneration),
    sessionScopeDigest: sha256(session.sessionScopeId),
    accountBindingDigest: admission.binding.accountBindingDigest,
    argumentDigest: admission.binding.argumentDigest,
    boundGraphDigest: payload.graph.graphDigest,
    boundLifecycleDigest: payload.lifecycle.lifecycleDigest,
    boundManifestDigest,
    phaseIndex: phase.index,
    effectNodeId: phase.effectNodeId,
    effectRole: phase.role,
    guardKind: phase.guard.kind,
    guardNodeId: phase.guard.nodeId,
    readbackNodeId: phase.readbackNodeId,
    settlementDigest: phase.settlementDigest,
    priorEvidenceLoopRootDigest: settled.evidenceLoopRootDigest,
    projectionReferenceDigest: payload.privateContinuationContext.projectionReferenceDigest,
    firstExecutionReceiptDigest: firstExecution.receiptDigest,
    firstExecutionVerifierVersion: firstExecution.verifierVersion,
    admissionVerifierVersion: admission.verifierVersion,
    validationVerifierVersion: admission.binding.validationVerifierVersion,
    promotionVerifierVersion: admission.binding.promotionVerifierVersion,
    lifecycleShadowVerifierVersion: admission.binding.lifecycleShadowVerifierVersion,
    lifecycleTopologyDigest: admission.binding.lifecycleTopologyDigest,
    invocationContractDigest: admission.binding.invocationContractDigest,
  };
  return validateAuthenticatedAdapterContinuationClaim(claim);
}

export function validateAuthenticatedAdapterContinuationAdmission(receipt) {
  exactKeys(receipt, [
    'approval', 'binding', 'capability', 'decision', 'evidence', 'policy',
    'precondition', 'receiptDigest', 'schema', 'status', 'verifierVersion',
  ], 'authenticated adapter continuation admission');
  if (receipt.schema !== RECEIPT_SCHEMA || receipt.verifierVersion !== VERIFIER_VERSION
    || receipt.status !== 'adapter_continuation_ready'
    || !SHA256_HEX.test(receipt.receiptDigest ?? '')) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_admission_invalid',
      'authenticated adapter continuation admission header is invalid',
    );
  }
  exactKeys(receipt.binding, [
    ...[
      'accountBindingDigest', 'admissionId', 'admissionVerifierVersion', 'argumentDigest',
      'authFlowId', 'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
      'effectNodeId', 'effectRole', 'firstExecutionId', 'firstExecutionReceiptDigest',
      'firstExecutionVerifierVersion', 'guardKind', 'guardNodeId',
      'invocationContractDigest', 'lifecycleRunId', 'lifecycleShadowVerifierVersion',
      'continuationId', 'lifecycleTopologyDigest', 'ownerGenerationDigest',
      'phaseIndex', 'priorEvidenceLoopRootDigest', 'projectionReferenceDigest',
      'promotionId', 'promotionVerifierVersion', 'readbackNodeId', 'sessionScopeDigest',
      'settlementDigest', 'validationId', 'validationVerifierVersion',
    ],
    'symbolicManifestDigest',
  ], 'continuation.binding');
  const { symbolicManifestDigest, ...bindingClaim } = receipt.binding;
  const claim = validateAuthenticatedAdapterContinuationClaim({
    ...bindingClaim,
    schema: CLAIM_SCHEMA,
  });
  if (!SHA256_HEX.test(symbolicManifestDigest ?? '')) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_admission_invalid',
      'authenticated adapter continuation symbolic manifest digest is invalid',
    );
  }
  exactKeys(receipt.capability, [
    'bindingDigest', 'capabilityId', 'effectNodeId', 'effectRequestDigest',
    'effectRole', 'guardNodeId', 'readbackNodeId', 'signerKeyId',
  ], 'continuation.capability');
  if (!CAPABILITY_ID.test(receipt.capability.capabilityId ?? '')
    || !SHA256_HEX.test(receipt.capability.bindingDigest ?? '')
    || !SHA256_HEX.test(receipt.capability.effectRequestDigest ?? '')
    || receipt.capability.effectNodeId !== claim.effectNodeId
    || receipt.capability.effectRole !== claim.effectRole
    || receipt.capability.guardNodeId !== claim.guardNodeId
    || receipt.capability.readbackNodeId !== claim.readbackNodeId
    || typeof receipt.capability.signerKeyId !== 'string') {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_capability_invalid',
      'authenticated adapter continuation capability is invalid',
    );
  }
  exactKeys(receipt.policy, [
    'boundManifestDigest', 'decision', 'decisionId', 'inputDigest', 'tier',
  ], 'continuation.policy');
  if (!DECISION_ID.test(receipt.policy.decisionId ?? '')
    || receipt.policy.decision !== 'admit' || receipt.policy.tier !== 'D3'
    || !SHA256_HEX.test(receipt.policy.inputDigest ?? '')
    || receipt.policy.boundManifestDigest !== claim.boundManifestDigest) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_policy_invalid',
      'authenticated adapter continuation policy is invalid',
    );
  }
  exactKeys(receipt.precondition, [
    'evaluationDigest', 'identityComplete', 'operationId', 'outcome', 'requestDigest',
    'responseSha256', 'stateSatisfied', 'status',
  ], 'continuation.precondition');
  if (receipt.precondition.operationId !== claim.guardNodeId
    || receipt.precondition.outcome !== 'satisfied'
    || receipt.precondition.identityComplete !== true
    || receipt.precondition.stateSatisfied !== true
    || !Number.isSafeInteger(receipt.precondition.status)
    || receipt.precondition.status < 200 || receipt.precondition.status >= 300
    || [receipt.precondition.evaluationDigest, receipt.precondition.requestDigest,
      receipt.precondition.responseSha256].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_precondition_invalid',
      'authenticated adapter continuation fresh-state proof is invalid',
    );
  }
  exactKeys(receipt.approval, [
    'bodySha256', 'challenge', 'destinationOrigin', 'destinationPath', 'expiresMs', 'method',
  ], 'continuation.approval');
  if (!SHA256_HEX.test(receipt.approval.challenge ?? '')
    || !SHA256_HEX.test(receipt.approval.bodySha256 ?? '')
    || !Number.isSafeInteger(receipt.approval.expiresMs)
    || !/^[A-Z]+$/u.test(receipt.approval.method ?? '')
    || typeof receipt.approval.destinationOrigin !== 'string'
    || typeof receipt.approval.destinationPath !== 'string') {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_approval_invalid',
      'authenticated adapter continuation approval is invalid',
    );
  }
  exactKeys(receipt.evidence, [
    'authenticationMaterialIncluded', 'mutationRequests', 'preconditionTargetRequests',
    'rawTypedValuesIncluded', 'sessionReferencesIncluded',
  ], 'continuation.evidence');
  if (canonicalJson(receipt.evidence) !== canonicalJson({
    preconditionTargetRequests: 1,
    mutationRequests: 0,
    rawTypedValuesIncluded: false,
    sessionReferencesIncluded: false,
    authenticationMaterialIncluded: false,
  })) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_evidence_invalid',
      'authenticated adapter continuation admission leaks private state or claims mutation',
    );
  }
  exactKeys(receipt.decision, [
    'automaticAdvance', 'automaticRedispatch', 'mayDispatchEffect', 'mayIssueCapability',
    'continuationClaimed', 'warmReuseAuthority',
  ], 'continuation.decision');
  if (canonicalJson(receipt.decision) !== canonicalJson({
    continuationClaimed: true,
    mayIssueCapability: true,
    mayDispatchEffect: false,
    warmReuseAuthority: false,
    automaticAdvance: false,
    automaticRedispatch: false,
  })) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_authority_invalid',
      'authenticated adapter continuation admission exceeds its authority',
    );
  }
  const body = clone(receipt);
  delete body.receiptDigest;
  if (receipt.receiptDigest !== receiptDigest(body)) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_digest_invalid',
      'authenticated adapter continuation admission digest is stale',
    );
  }
  canonicalJson(receipt, { maxBytes: 128 * 1024 });
  return receipt;
}

export function buildAuthenticatedAdapterContinuationAdmission({
  claim,
  symbolicManifestDigest,
  lifecycleRun,
  job,
  recovery,
  signer,
  session,
} = {}) {
  validateAuthenticatedAdapterContinuationClaim(claim);
  const capability = recovery?.payload?.capability;
  const binding = recovery?.payload?.authenticatedAdapterAdmission;
  const decision = recovery?.payload?.devDecision;
  const before = recovery?.payload?.beforeReadback;
  const approval = job?.publicState?.approval;
  if (lifecycleRun?.phase !== 'edge_approval_required'
    || lifecycleRun.payload?.adapterPhaseClaim?.continuationId
      !== claim.continuationId
    || lifecycleRun.payload?.activeChild?.jobId !== job?.jobId
    || job?.phase !== 'approval_required' || !capability || !binding
    || !decision || !before || !approval) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_durable_link_invalid',
      'authenticated adapter continuation is detached from one prepared child',
    );
  }
  const body = validateOperationGraphDeclaredLifecycleEffectCapability(capability, {
    trustedKeyIds: [signer.keyId],
    origin: session.origin,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  validateAuthenticatedAdapterCapabilityBinding(binding, {
    graph: body.operationGraph,
    lifecycle: body.lifecyclePlan,
    effectNodeId: body.lifecyclePhase.effectNodeId,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  if (binding.schema !== 'apc-authenticated-declared-adapter-continuation-binding.v1'
    || binding.continuationId !== claim.continuationId
    || canonicalJson(binding) !== canonicalJson(body.adapterAdmission)) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_capability_invalid',
      'signed capability is detached from its phase continuation binding',
    );
  }
  const core = {
    schema: RECEIPT_SCHEMA,
    verifierVersion: VERIFIER_VERSION,
    status: 'adapter_continuation_ready',
    binding: {
      ...Object.fromEntries(Object.entries(claim).filter(([key]) => key !== 'schema')),
      symbolicManifestDigest,
    },
    capability: {
      capabilityId: capability.capabilityId,
      signerKeyId: capability.signature.keyId,
      bindingDigest: sha256(canonicalJson(binding)),
      effectNodeId: body.lifecyclePhase.effectNodeId,
      effectRole: body.lifecyclePhase.role,
      guardNodeId: body.lifecyclePhase.guard.nodeId,
      readbackNodeId: body.lifecyclePhase.readbackNodeId,
      effectRequestDigest: binding.effectRequestDigest,
    },
    policy: {
      decisionId: decision.decisionId,
      decision: decision.decision,
      tier: decision.tier,
      inputDigest: decision.inputDigest,
      boundManifestDigest: decision.manifestDigest,
    },
    precondition: clone(binding.precondition),
    approval: {
      challenge: approval.challenge,
      expiresMs: approval.expiresMs,
      method: approval.method,
      destinationOrigin: approval.destinationOrigin,
      destinationPath: approval.destinationPath,
      bodySha256: approval.bodySha256,
    },
    evidence: {
      preconditionTargetRequests: 1,
      mutationRequests: 0,
      rawTypedValuesIncluded: false,
      sessionReferencesIncluded: false,
      authenticationMaterialIncluded: false,
    },
    decision: {
      continuationClaimed: true,
      mayIssueCapability: true,
      mayDispatchEffect: false,
      warmReuseAuthority: false,
      automaticAdvance: false,
      automaticRedispatch: false,
    },
  };
  return validateAuthenticatedAdapterContinuationAdmission({
    ...core,
    receiptDigest: receiptDigest(core),
  });
}

export function validateAuthenticatedAdapterContinuationExecution(receipt) {
  exactKeys(receipt, [
    'authority', 'binding', 'effect', 'evidence', 'executionPermit', 'lifecycle',
    'receiptDigest', 'schema', 'settlement', 'status', 'verifierVersion',
  ], 'authenticated adapter continuation execution');
  if (receipt.schema !== EXECUTION_SCHEMA
    || receipt.verifierVersion !== EXECUTION_VERIFIER_VERSION
    || receipt.status !== 'lifecycle_settled'
    || !SHA256_HEX.test(receipt.receiptDigest ?? '')) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_invalid',
      'authenticated adapter continuation execution header is invalid',
    );
  }
  exactKeys(receipt.binding, [
    'admissionId', 'admissionVerifierVersion', 'authFlowId', 'boundGraphDigest',
    'boundLifecycleDigest', 'boundManifestDigest', 'capabilityId', 'childJobId',
    'continuationAdmissionReceiptDigest', 'continuationId',
    'continuationVerifierVersion', 'effectNodeId', 'firstExecutionId',
    'firstExecutionReceiptDigest', 'firstExecutionVerifierVersion',
    'invocationContractDigest', 'lifecycleRunId', 'lifecycleShadowVerifierVersion',
    'lifecycleTopologyDigest', 'phaseIndex', 'policyDecisionId', 'promotionId',
    'promotionVerifierVersion', 'settlementDigest', 'validationId',
    'validationVerifierVersion',
  ], 'continuation execution.binding');
  if (![receipt.binding.admissionId, receipt.binding.authFlowId,
    receipt.binding.childJobId, receipt.binding.continuationId,
    receipt.binding.firstExecutionId, receipt.binding.lifecycleRunId]
    .every(value => UUID.test(value ?? ''))
    || !CAPABILITY_ID.test(receipt.binding.capabilityId ?? '')
    || !DECISION_ID.test(receipt.binding.policyDecisionId ?? '')
    || !Number.isInteger(receipt.binding.phaseIndex)
    || receipt.binding.phaseIndex < 1 || receipt.binding.phaseIndex > 5
    || typeof receipt.binding.effectNodeId !== 'string'
    || !VALIDATION_ID.test(receipt.binding.validationId ?? '')
    || !PROMOTION_ID.test(receipt.binding.promotionId ?? '')
    || [
      receipt.binding.boundGraphDigest,
      receipt.binding.boundLifecycleDigest,
      receipt.binding.boundManifestDigest,
      receipt.binding.continuationAdmissionReceiptDigest,
      receipt.binding.firstExecutionReceiptDigest,
      receipt.binding.invocationContractDigest,
      receipt.binding.lifecycleTopologyDigest,
      receipt.binding.settlementDigest,
    ].some(value => !SHA256_HEX.test(value ?? ''))
    || receipt.binding.continuationVerifierVersion !== VERIFIER_VERSION
    || receipt.binding.firstExecutionVerifierVersion
      !== 'r43f9-declared-first-effect-execution-v1'
    || receipt.binding.admissionVerifierVersion
      !== 'r43f8-declared-first-guard-capability-admission-v1'
    || receipt.binding.validationVerifierVersion
      !== 'r43f7-declared-authenticated-adapter-continuation-v1'
    || receipt.binding.promotionVerifierVersion !== 'r43f6-declared-cartesian-promotion-v1'
    || receipt.binding.lifecycleShadowVerifierVersion
      !== 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1') {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_binding_invalid',
      'authenticated adapter continuation execution binding is invalid',
    );
  }
  exactKeys(receipt.executionPermit, [
    'approvalChallenge', 'approvalExpiresMs', 'continuationId', 'substitutionConsumed',
  ], 'continuation execution.executionPermit');
  if (receipt.executionPermit.continuationId !== receipt.binding.continuationId
    || !SHA256_HEX.test(receipt.executionPermit.approvalChallenge ?? '')
    || !Number.isSafeInteger(receipt.executionPermit.approvalExpiresMs)
    || receipt.executionPermit.substitutionConsumed !== true) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_permit_invalid',
      'authenticated adapter continuation execution permit is invalid',
    );
  }
  exactKeys(receipt.effect, [
    'attemptId', 'dispatchCount', 'effectKey', 'requestDigest', 'responseBytes',
    'responseSha256', 'responseStatus', 'transport',
  ], 'continuation execution.effect');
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
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_effect_invalid',
      'authenticated adapter continuation effect evidence is invalid',
    );
  }
  exactKeys(receipt.settlement, [
    'evaluationDigest', 'evidenceLoopRootDigest', 'identityComplete', 'outcome',
    'readbackOperationId', 'readbackRequestDigest', 'readbackResponseSha256',
    'readbackStatus', 'stateClassification', 'stateSatisfied', 'verified',
  ], 'continuation execution.settlement');
  if (receipt.settlement.verified !== true || receipt.settlement.outcome !== 'effect'
    || receipt.settlement.identityComplete !== true
    || receipt.settlement.stateSatisfied !== true
    || receipt.settlement.stateClassification !== 'expected'
    || ![404, 410].includes(receipt.settlement.readbackStatus)
    || typeof receipt.settlement.readbackOperationId !== 'string'
    || [receipt.settlement.evaluationDigest, receipt.settlement.evidenceLoopRootDigest,
      receipt.settlement.readbackRequestDigest, receipt.settlement.readbackResponseSha256]
      .some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_settlement_invalid',
      'authenticated adapter continuation lacks independently verified terminal absence',
    );
  }
  exactKeys(receipt.lifecycle, [
    'automaticAdvance', 'automaticRedispatch', 'cleanupAbsenceProved',
    'completedEffectNodeId', 'completedEffectRole', 'completedPhaseIndex',
    'lifecycleComplete', 'nextPhaseIndex', 'settledEdges',
  ], 'continuation execution.lifecycle');
  if (receipt.lifecycle.completedPhaseIndex !== receipt.binding.phaseIndex
    || receipt.lifecycle.completedEffectNodeId !== receipt.binding.effectNodeId
    || receipt.lifecycle.completedEffectRole !== 'cleanup'
    || receipt.lifecycle.nextPhaseIndex !== receipt.binding.phaseIndex + 1
    || receipt.lifecycle.settledEdges !== receipt.binding.phaseIndex + 1
    || receipt.lifecycle.lifecycleComplete !== true
    || receipt.lifecycle.cleanupAbsenceProved !== true
    || receipt.lifecycle.automaticAdvance !== false
    || receipt.lifecycle.automaticRedispatch !== false) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_cursor_invalid',
      'authenticated adapter continuation did not settle at the declared terminal boundary',
    );
  }
  exactKeys(receipt.evidence, [
    'authenticationMaterialIncluded', 'mutationRequests', 'postMutationReadbacks',
    'preconditionTargetRequests', 'rawTypedValuesIncluded', 'sessionReferencesIncluded',
  ], 'continuation execution.evidence');
  if (canonicalJson(receipt.evidence) !== canonicalJson({
    preconditionTargetRequests: 1,
    mutationRequests: 1,
    postMutationReadbacks: 1,
    rawTypedValuesIncluded: false,
    sessionReferencesIncluded: false,
    authenticationMaterialIncluded: false,
  })) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_evidence_invalid',
      'authenticated adapter continuation execution evidence exceeds its fixed boundary',
    );
  }
  exactKeys(receipt.authority, [
    'automaticAdvance', 'automaticRedispatch', 'productionAuthority',
    'warmReuseAuthority',
  ], 'continuation execution.authority');
  if (canonicalJson(receipt.authority) !== canonicalJson({
    automaticAdvance: false,
    automaticRedispatch: false,
    warmReuseAuthority: false,
    productionAuthority: false,
  })) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_authority_invalid',
      'authenticated adapter continuation execution exceeds its authority',
    );
  }
  const body = clone(receipt);
  delete body.receiptDigest;
  if (receipt.receiptDigest !== executionReceiptDigest(body)) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_digest_invalid',
      'authenticated adapter continuation execution receipt digest is stale',
    );
  }
  canonicalJson(receipt, { maxBytes: 128 * 1024 });
  return receipt;
}

export function buildAuthenticatedAdapterContinuationExecution({
  continuationId,
  admission,
  lifecycleRun,
  childJob,
} = {}) {
  validateAuthenticatedAdapterContinuationAdmission(admission);
  const child = childJob?.publicState;
  const phaseIndex = admission.binding.phaseIndex;
  const settled = lifecycleRun?.payload?.settledEdges?.[phaseIndex];
  if (continuationId !== admission.binding.continuationId
    || lifecycleRun?.phase !== 'complete'
    || lifecycleRun.publicState?.status !== 'complete'
    || lifecycleRun.payload?.nextPhaseIndex !== phaseIndex + 1
    || lifecycleRun.payload?.settledEdges?.length !== phaseIndex + 1
    || lifecycleRun.payload?.activeChild !== null
    || childJob?.phase !== 'verified' || child?.status !== 'verified'
    || child?.dispatchCount !== 1 || child?.dispatched !== true
    || child?.verified !== true
    || !new Set(['response_received', 'unknown_after_restart', 'ambiguous_error'])
      .has(child?.mutation?.transport)
    || child?.readback?.outcome !== 'effect'
    || ![404, 410].includes(child?.readback?.status)
    || child?.stateChange?.classification !== 'expected'
    || child?.evidenceLoop?.rootDigest !== lifecycleRun.publicState.evidenceLoopRootDigest
    || lifecycleRun.publicState.cleanupAbsenceProved !== true) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_durable_link_invalid',
      'authenticated adapter continuation is not one independently settled terminal edge',
    );
  }
  if (settled?.childJobId !== childJob.jobId
    || settled?.capabilityId !== admission.capability.capabilityId
    || settled?.effectNodeId !== admission.binding.effectNodeId
    || settled?.effectRole !== 'cleanup'
    || settled?.settlementDigest !== admission.binding.settlementDigest
    || settled?.evidenceLoopRootDigest !== child.evidenceLoop.rootDigest
    || child.capabilityId !== admission.capability.capabilityId
    || child.dev?.decisionId !== admission.policy.decisionId
    || child.dev?.manifestDigest !== admission.binding.boundManifestDigest
    || child.graph?.graphDigest !== admission.binding.boundGraphDigest
    || child.dev?.lifecycleDigest !== admission.binding.boundLifecycleDigest
    || child.requestDigest !== admission.capability.effectRequestDigest) {
    throw new AuthenticatedAdapterPhaseContinuationError(
      'authenticated_adapter_continuation_execution_durable_link_invalid',
      'authenticated adapter continuation is detached from its admitted phase capability',
    );
  }
  const core = {
    schema: EXECUTION_SCHEMA,
    verifierVersion: EXECUTION_VERIFIER_VERSION,
    status: 'lifecycle_settled',
    binding: {
      continuationId,
      admissionId: admission.binding.admissionId,
      firstExecutionId: admission.binding.firstExecutionId,
      authFlowId: admission.binding.authFlowId,
      lifecycleRunId: admission.binding.lifecycleRunId,
      childJobId: childJob.jobId,
      capabilityId: admission.capability.capabilityId,
      policyDecisionId: admission.policy.decisionId,
      validationId: admission.binding.validationId,
      promotionId: admission.binding.promotionId,
      phaseIndex,
      effectNodeId: admission.binding.effectNodeId,
      settlementDigest: admission.binding.settlementDigest,
      boundGraphDigest: admission.binding.boundGraphDigest,
      boundLifecycleDigest: admission.binding.boundLifecycleDigest,
      boundManifestDigest: admission.binding.boundManifestDigest,
      lifecycleTopologyDigest: admission.binding.lifecycleTopologyDigest,
      invocationContractDigest: admission.binding.invocationContractDigest,
      firstExecutionReceiptDigest: admission.binding.firstExecutionReceiptDigest,
      continuationAdmissionReceiptDigest: admission.receiptDigest,
      continuationVerifierVersion: admission.verifierVersion,
      firstExecutionVerifierVersion: admission.binding.firstExecutionVerifierVersion,
      admissionVerifierVersion: admission.binding.admissionVerifierVersion,
      validationVerifierVersion: admission.binding.validationVerifierVersion,
      promotionVerifierVersion: admission.binding.promotionVerifierVersion,
      lifecycleShadowVerifierVersion: admission.binding.lifecycleShadowVerifierVersion,
    },
    executionPermit: {
      continuationId,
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
    lifecycle: {
      completedPhaseIndex: phaseIndex,
      completedEffectNodeId: admission.binding.effectNodeId,
      completedEffectRole: 'cleanup',
      nextPhaseIndex: lifecycleRun.payload.nextPhaseIndex,
      settledEdges: lifecycleRun.payload.settledEdges.length,
      lifecycleComplete: true,
      cleanupAbsenceProved: true,
      automaticAdvance: false,
      automaticRedispatch: false,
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
      automaticAdvance: false,
      automaticRedispatch: false,
      warmReuseAuthority: false,
      productionAuthority: false,
    },
  };
  return validateAuthenticatedAdapterContinuationExecution({
    ...core,
    receiptDigest: executionReceiptDigest(core),
  });
}

export const authenticatedAdapterPhaseContinuationVersion = () => VERIFIER_VERSION;
