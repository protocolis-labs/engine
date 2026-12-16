import { createHash } from 'node:crypto';

import { adapterCandidateAccountSlot } from './adapter-candidate.mjs';
import {
  AdapterCurrentEvidenceError,
  compareAdapterPortableProgramCurrentEvidence,
} from './adapter-current-evidence.mjs';
import {
  AdapterPromotionError,
  applicationActionAdapterPromotionVerifierVersion,
  declaredAdapterPromotionVerifierVersion,
  verifyPromotedAdapter,
} from './adapter-promotion.mjs';
import { declaredAdapterLiveShadowLifecycleVerifierVersion } from './adapter-live-shadow-lifecycle.mjs';
import {
  applicationActionLiveShadowTrialVerifierVersion,
  applicationActionProgramTopologyDigest,
} from './application-action-live-shadow-evidence.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import {
  DeclaredInvocationContractError,
  validateDeclaredInvocationArguments,
} from './declared-invocation-contract.mjs';
import {
  DeclaredPhaseLifecycleError,
  validateDeclaredPhaseLifecycle,
} from './declared-phase-lifecycle.mjs';
import {
  compileOperationGraphCandidate,
  materializeOperationGraphNode,
  OperationGraphError,
  validateOperationGraph,
} from './operation-graph.mjs';
import {
  OperationGraphLifecycleError,
  validateOperationGraphLifecycle,
} from './operation-graph-lifecycle.mjs';
import {
  OperationGraphActionProgramError,
  validateOperationGraphActionProgram,
} from './operation-graph-action-program.mjs';
import {
  OperationGraphSettlementError,
} from './operation-graph-settlement.mjs';
import {
  isDeclaredPhaseLifecycle,
  isOperationGraphActionProgram,
  OperationGraphLifecycleRecompileError,
  operationGraphLifecycleTopologyDigest,
  recompileOperationGraphLifecycleForGraph,
} from './operation-graph-lifecycle-recompile.mjs';
import { OperationGraphStatusSettlementError } from './operation-graph-status-settlement.mjs';

const VERIFIER_VERSION = 'r40-authenticated-adapter-continuation-v1';
const DECLARED_VERIFIER_VERSION = 'r43f7-declared-authenticated-adapter-continuation-v1';
const ACTION_VERIFIER_VERSION = 'r43f32-action-authenticated-adapter-continuation-v1';
const LEGACY_SCHEMA = 'apc-authenticated-adapter-validation.v1';
const DECLARED_SCHEMA = 'apc-authenticated-declared-adapter-validation.v1';
const ACTION_SCHEMA = 'apc-authenticated-action-adapter-validation.v1';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const PROMOTION_KEY_ID = /^apc_promotion_key_sha256:[a-f0-9]{64}$/u;
const VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const ID_DOMAIN = Buffer.from('APC-AUTHENTICATED-ADAPTER-VALIDATION-ID-V1\0', 'utf8');
const DECLARED_ID_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DECLARED-ADAPTER-VALIDATION-ID-V1\0',
  'utf8',
);
const ACTION_ID_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ACTION-ADAPTER-VALIDATION-ID-V1\0',
  'utf8',
);
const ACTION_IDEMPOTENCY_BINDING_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ACTION-IDEMPOTENCY-REQUALIFICATION-BINDING-V1\0',
  'utf8',
);
const ROLE_ORDER = ['provision', 'mutate', 'compensate', 'cleanup'];
const CAPABILITY_ACCOUNT_PREFIX = 'apc-account-sha256:';
const EVIDENCE_ROOT_KEYS = [
  'artifact_identity',
  'destination_evidence',
  'origin_account',
  'request_contract',
  'response_contract',
  'verification_policy',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class AuthenticatedAdapterContinuationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedAdapterContinuationError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_validation_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_validation_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function validateArguments(graph, lifecycle, values) {
  if (isDeclaredPhaseLifecycle(lifecycle)) {
    try {
      return validateDeclaredInvocationArguments(graph, lifecycle.invocationContract, values);
    } catch (error) {
      if (error instanceof DeclaredInvocationContractError) {
        throw new AuthenticatedAdapterContinuationError(
          'adapter_session_arguments_invalid',
          error.message,
        );
      }
      throw error;
    }
  }
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(graph.inputContract.names)) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_arguments_invalid',
      `adapter arguments must be exactly: ${graph.inputContract.names.join(', ')}`,
    );
  }
  for (const name of graph.inputContract.names) {
    if (typeof values[name] !== 'string'
      || Buffer.byteLength(values[name], 'utf8') > graph.inputContract.maximumUtf8BytesEach) {
      throw new AuthenticatedAdapterContinuationError(
        'adapter_session_arguments_invalid',
        `adapter argument ${name} must be a bounded string`,
      );
    }
  }
  return clone(values);
}

function graphCandidate(graph, accountBinding) {
  return {
    schema: 'apc-operation-graph-candidate.v1',
    origin: graph.origin,
    accountBinding: clone(accountBinding),
    artifactDigest: graph.artifactDigest,
    inputContract: clone(graph.inputContract),
    maximumEffects: graph.maximumEffects,
    resources: clone(graph.resources),
    nodes: graph.nodes.map(({ index: _index, ...node }) => clone(node)),
    result: clone(graph.result),
  };
}

function bindCurrentProgram(currentGraph, currentLifecycle, accountBinding) {
  const graph = compileOperationGraphCandidate(graphCandidate(
    currentGraph,
    authenticatedAdapterCapabilityAccountBinding(accountBinding),
  ));
  const lifecycle = recompileOperationGraphLifecycleForGraph({
    graph,
    lifecycle: currentLifecycle,
    expectedLifecycle: currentLifecycle,
  });
  return { graph, lifecycle };
}

export function authenticatedAdapterCapabilityAccountBinding(accountBinding) {
  if (!accountBinding || typeof accountBinding !== 'object' || Array.isArray(accountBinding)
    || !['opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(accountBinding.kind)
    || typeof accountBinding.opaqueId !== 'string' || accountBinding.opaqueId.length === 0) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_account_mismatch',
      'authenticated adapter account binding is invalid',
    );
  }
  return {
    kind: accountBinding.kind,
    opaqueId: `${CAPABILITY_ACCOUNT_PREFIX}${sha256(canonicalJson(accountBinding))}`,
  };
}

function validateSession(session, expectedOrigin, expectedAccountKind) {
  let transportValid = false;
  try {
    requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
      ],
    });
    transportValid = true;
  } catch {}
  if (!session || typeof session !== 'object'
    || typeof session.sessionRef !== 'string' || session.sessionRef.length < 16
    || typeof session.sessionScopeId !== 'string' || session.sessionScopeId.length < 8
    || typeof session.origin !== 'string'
    || !session.accountBinding || typeof session.accountBinding !== 'object'
    || typeof session.accountBinding.opaqueId !== 'string'
    || session.accountBinding.opaqueId.length === 0
    || session.accountBinding.kind !== expectedAccountKind
    || session.origin !== expectedOrigin
    || transportValid !== true
    || session.closed === true
    || typeof session.acquire !== 'function'
    || typeof session.dispatch !== 'function') {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_binding_invalid',
      'promoted adapter does not match one live broker-owned session',
    );
  }
  return session;
}

function validationId(body, model = 'legacy') {
  const domain = model === 'action'
    ? ACTION_ID_DOMAIN : model === 'declared' ? DECLARED_ID_DOMAIN : ID_DOMAIN;
  return `apc_adapter_validation_sha256:${createHash('sha256')
    .update(Buffer.concat([
      domain,
      Buffer.from(canonicalJson(body), 'utf8'),
    ]))
    .digest('hex')}`;
}

function validationModel(validation) {
  if (validation?.schema === ACTION_SCHEMA) return 'action';
  if (validation?.schema === DECLARED_SCHEMA) return 'declared';
  return 'legacy';
}

function actionIdempotencyBindingDigest({
  promotionId,
  currentGraphDigest,
  currentLifecycleDigest,
  actionTopologyDigest,
  originDigest,
  accountBindingDigest,
  argumentDigest,
  baseEffectRequestDigest,
}) {
  return sha256(Buffer.concat([
    ACTION_IDEMPOTENCY_BINDING_DOMAIN,
    Buffer.from(canonicalJson({
      schema: 'apc-authenticated-action-idempotency-requalification-binding.v1',
      promotionId,
      currentGraphDigest,
      currentLifecycleDigest,
      actionTopologyDigest,
      originDigest,
      accountBindingDigest,
      argumentDigest,
      baseEffectRequestDigest,
    }), 'utf8'),
  ]));
}

function validateEvidenceRoots(roots, field) {
  exactKeys(roots, EVIDENCE_ROOT_KEYS, field);
  for (const key of EVIDENCE_ROOT_KEYS) requireSha256(roots[key], `${field}.${key}`);
}

export function validateAuthenticatedAdapterValidation(validation) {
  const model = validationModel(validation);
  const declared = model === 'declared';
  const action = model === 'action';
  exactKeys(validation, [
    'binding', 'continuation', 'currentEvidence', 'decision', 'evidence', 'invocation',
    'promotion', 'schema', 'status', 'validationId', 'verifierVersion',
    ...(action ? ['providerIdempotency'] : []),
  ], 'authenticated adapter validation');
  const expectedVerifierVersion = action
    ? ACTION_VERIFIER_VERSION : declared ? DECLARED_VERIFIER_VERSION : VERIFIER_VERSION;
  if (![LEGACY_SCHEMA, DECLARED_SCHEMA, ACTION_SCHEMA].includes(validation.schema)
    || validation.status !== 'adapter_validation_ready'
    || validation.verifierVersion !== expectedVerifierVersion
    || !VALIDATION_ID.test(validation.validationId ?? '')) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_validation_invalid',
      'authenticated adapter validation header is invalid',
    );
  }

  exactKeys(validation.promotion, [
    'portableProgramDigest', 'promotionGeneration', 'promotionId', 'promotionSignerKeyId',
    ...(declared ? [
      'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest', 'promotionVerifierVersion',
    ] : []),
    ...(action ? [
      'actionShadowVerifierVersion', 'actionTopologyDigest', 'promotionVerifierVersion',
    ] : []),
  ], 'validation.promotion');
  if (!PROMOTION_ID.test(validation.promotion.promotionId ?? '')
    || !PROMOTION_KEY_ID.test(validation.promotion.promotionSignerKeyId ?? '')
    || !Number.isInteger(validation.promotion.promotionGeneration)
    || validation.promotion.promotionGeneration < 1) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_promotion_invalid',
      'authenticated adapter validation promotion binding is invalid',
    );
  }
  requireSha256(validation.promotion.portableProgramDigest, 'validation portable program');
  if (declared && (
    validation.promotion.promotionVerifierVersion !== declaredAdapterPromotionVerifierVersion()
    || validation.promotion.lifecycleShadowVerifierVersion
      !== declaredAdapterLiveShadowLifecycleVerifierVersion()
  )) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_promotion_invalid',
      'authenticated declared adapter promotion proof model is invalid',
    );
  }
  if (declared) {
    requireSha256(validation.promotion.lifecycleTopologyDigest, 'validation lifecycle topology');
  }
  if (action && (
    validation.promotion.promotionVerifierVersion
      !== applicationActionAdapterPromotionVerifierVersion()
    || validation.promotion.actionShadowVerifierVersion
      !== applicationActionLiveShadowTrialVerifierVersion()
  )) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_promotion_invalid',
      'authenticated action adapter promotion proof model is invalid',
    );
  }
  if (action) {
    requireSha256(validation.promotion.actionTopologyDigest, 'validation action topology');
  }

  exactKeys(validation.currentEvidence, [
    'additiveResponseOutputsIgnored', 'comparisonDigest', 'currentArtifactDigest',
    'currentGraphDigest', 'currentLifecycleDigest', 'currentRoots', 'expectedRoots',
    'projectedPortableProgramDigest',
  ], 'validation.currentEvidence');
  for (const field of [
    'comparisonDigest', 'currentArtifactDigest', 'currentGraphDigest',
    'currentLifecycleDigest', 'projectedPortableProgramDigest',
  ]) requireSha256(validation.currentEvidence[field], `validation current evidence ${field}`);
  validateEvidenceRoots(validation.currentEvidence.currentRoots, 'validation.currentEvidence.currentRoots');
  validateEvidenceRoots(validation.currentEvidence.expectedRoots, 'validation.currentEvidence.expectedRoots');
  if (!Number.isInteger(validation.currentEvidence.additiveResponseOutputsIgnored)
    || validation.currentEvidence.additiveResponseOutputsIgnored < 0
    || validation.currentEvidence.projectedPortableProgramDigest
      !== validation.promotion.portableProgramDigest) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_current_evidence_invalid',
      'authenticated adapter current evidence is invalid',
    );
  }

  exactKeys(validation.binding, [
    'accountBindingDigest', 'accountBindingKindDigest', 'authFlowId', 'authenticationClass',
    'liveOwnerRequired', 'originDigest', 'ownerGenerationDigest', 'sessionScopeDigest',
  ], 'validation.binding');
  if (!UUID.test(validation.binding.authFlowId ?? '')
    || validation.binding.authenticationClass !== 'broker_owned_rendererless'
    || validation.binding.liveOwnerRequired !== true) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_binding_invalid',
      'authenticated adapter live-session binding is invalid',
    );
  }
  for (const field of [
    'accountBindingDigest', 'accountBindingKindDigest', 'originDigest',
    'ownerGenerationDigest', 'sessionScopeDigest',
  ]) requireSha256(validation.binding[field], `validation binding ${field}`);

  exactKeys(validation.invocation, declared ? [
    'argumentDigest', 'firstEffect', 'firstGuard', 'inputNames', 'invocationContractDigest',
  ] : action ? [
    'argumentDigest', 'firstEffectBase', 'firstGuard', 'inputNames',
  ] : [
    'argumentDigest', 'bodyBytes', 'firstEffectNodeId', 'firstEffectRole', 'inputNames',
    'method', 'requestDigest',
  ], 'validation.invocation');
  requireSha256(validation.invocation.argumentDigest, 'validation argument');
  if (declared) {
    requireSha256(validation.invocation.invocationContractDigest, 'validation invocation contract');
    exactKeys(validation.invocation.firstGuard, [
      'bodyBytes', 'expectedStatus', 'kind', 'method', 'nodeId', 'requestDigest',
    ], 'validation.invocation.firstGuard');
    exactKeys(validation.invocation.firstEffect, [
      'bodyBytes', 'method', 'nodeId', 'requestDigest', 'role',
    ], 'validation.invocation.firstEffect');
    requireSha256(validation.invocation.firstGuard.requestDigest, 'validation first guard request');
    requireSha256(validation.invocation.firstEffect.requestDigest, 'validation first effect request');
  } else if (action) {
    exactKeys(validation.invocation.firstGuard, [
      'bodyBytes', 'expectedStatus', 'kind', 'method', 'nodeId', 'requestDigest',
    ], 'validation.invocation.firstGuard');
    exactKeys(validation.invocation.firstEffectBase, [
      'bodyBytes', 'method', 'nodeId', 'providerIdempotencyIncluded', 'requestComplete',
      'requestDigest', 'role',
    ], 'validation.invocation.firstEffectBase');
    requireSha256(validation.invocation.firstGuard.requestDigest, 'validation first guard request');
    requireSha256(
      validation.invocation.firstEffectBase.requestDigest,
      'validation first effect base request',
    );
  } else {
    requireSha256(validation.invocation.requestDigest, 'validation first request');
  }
  if (!Array.isArray(validation.invocation.inputNames)
    || validation.invocation.inputNames.some(name => typeof name !== 'string')
    || canonicalJson(validation.invocation.inputNames)
      !== canonicalJson([...validation.invocation.inputNames].sort())
    || (declared
      ? validation.invocation.firstGuard.kind !== 'precondition_status'
        || typeof validation.invocation.firstGuard.nodeId !== 'string'
        || ![404, 410].includes(validation.invocation.firstGuard.expectedStatus)
        || !/^[A-Z]+$/u.test(validation.invocation.firstGuard.method ?? '')
        || !Number.isInteger(validation.invocation.firstGuard.bodyBytes)
        || validation.invocation.firstGuard.bodyBytes < 0
        || !ROLE_ORDER.includes(validation.invocation.firstEffect.role)
        || typeof validation.invocation.firstEffect.nodeId !== 'string'
        || !/^[A-Z]+$/u.test(validation.invocation.firstEffect.method ?? '')
        || !Number.isInteger(validation.invocation.firstEffect.bodyBytes)
        || validation.invocation.firstEffect.bodyBytes < 0
      : action
        ? validation.invocation.firstGuard.kind !== 'fresh_absence_readback_status'
          || typeof validation.invocation.firstGuard.nodeId !== 'string'
          || ![404, 410].includes(validation.invocation.firstGuard.expectedStatus)
          || validation.invocation.firstGuard.method !== 'GET'
          || !Number.isInteger(validation.invocation.firstGuard.bodyBytes)
          || validation.invocation.firstGuard.bodyBytes !== 0
          || validation.invocation.firstEffectBase.role !== 'provision'
          || typeof validation.invocation.firstEffectBase.nodeId !== 'string'
          || !['POST', 'PATCH'].includes(validation.invocation.firstEffectBase.method)
          || !Number.isInteger(validation.invocation.firstEffectBase.bodyBytes)
          || validation.invocation.firstEffectBase.bodyBytes < 0
          || validation.invocation.firstEffectBase.requestComplete !== false
          || validation.invocation.firstEffectBase.providerIdempotencyIncluded !== false
      : !ROLE_ORDER.includes(validation.invocation.firstEffectRole)
        || typeof validation.invocation.firstEffectNodeId !== 'string'
        || !/^[A-Z]+$/u.test(validation.invocation.method ?? '')
        || !Number.isInteger(validation.invocation.bodyBytes)
        || validation.invocation.bodyBytes < 0)) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_invocation_invalid',
      'authenticated adapter invocation binding is invalid',
    );
  }

  if (action) {
    exactKeys(validation.providerIdempotency, [
      'admissionGate', 'bindingDigest', 'fullEffectRequestIncluded',
      'identityDerivationRequiresCapabilityId', 'identityIncluded', 'proofBasis',
      'proofIncluded', 'proofMustBeCurrentAtAdmission', 'required', 'status',
    ], 'validation.providerIdempotency');
    requireSha256(
      validation.providerIdempotency.bindingDigest,
      'validation provider idempotency binding',
    );
    const expectedBindingDigest = actionIdempotencyBindingDigest({
      promotionId: validation.promotion.promotionId,
      currentGraphDigest: validation.currentEvidence.currentGraphDigest,
      currentLifecycleDigest: validation.currentEvidence.currentLifecycleDigest,
      actionTopologyDigest: validation.promotion.actionTopologyDigest,
      originDigest: validation.binding.originDigest,
      accountBindingDigest: validation.binding.accountBindingDigest,
      argumentDigest: validation.invocation.argumentDigest,
      baseEffectRequestDigest: validation.invocation.firstEffectBase.requestDigest,
    });
    if (canonicalJson(validation.providerIdempotency) !== canonicalJson({
      status: 'requalification_required',
      required: true,
      admissionGate: 'fresh_provider_idempotency_requalification',
      proofBasis: 'signed_provider_idempotency_contract',
      proofMustBeCurrentAtAdmission: true,
      identityDerivationRequiresCapabilityId: true,
      bindingDigest: expectedBindingDigest,
      proofIncluded: false,
      identityIncluded: false,
      fullEffectRequestIncluded: false,
    })) {
      throw new AuthenticatedAdapterContinuationError(
        'adapter_session_idempotency_boundary_invalid',
        'authenticated action validation launders or detaches provider idempotency authority',
      );
    }
  }

  exactKeys(validation.continuation, [
    'automaticAdvance', 'automaticRedispatch', 'cursorDigest', 'initialPhaseIndex',
    'ownerLossOutcome', 'phase',
    ...(declared ? ['lifecycleModel', 'naturalPhaseCount'] : []),
    ...(action ? ['actionPhaseCount', 'lifecycleModel'] : []),
  ], 'validation.continuation');
  requireSha256(validation.continuation.cursorDigest, 'validation continuation cursor');
  if (canonicalJson(validation.continuation) !== canonicalJson({
    phase: 'awaiting_capability_gate',
    initialPhaseIndex: 0,
    ...(declared ? {
      lifecycleModel: 'declared_natural_phases',
      naturalPhaseCount: validation.continuation.naturalPhaseCount,
    } : action ? {
      lifecycleModel: 'single_action_program',
      actionPhaseCount: 1,
    } : {}),
    cursorDigest: validation.continuation.cursorDigest,
    ownerLossOutcome: 'reauth_required',
    automaticAdvance: false,
    automaticRedispatch: false,
  }) || (declared && (!Number.isInteger(validation.continuation.naturalPhaseCount)
    || validation.continuation.naturalPhaseCount < 2
    || validation.continuation.naturalPhaseCount > 6))
    || (action && validation.continuation.actionPhaseCount !== 1)) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_continuation_invalid',
      'authenticated adapter continuation boundary is invalid',
    );
  }

  exactKeys(validation.evidence, [
    'authenticationMaterialIncluded',
    'binderMutationRequests', 'binderTargetRequests', 'materializedBodyIncluded',
    'opaqueTransportIncluded', 'rawTypedValuesIncluded',
    ...(action ? [
      'idempotencyIdentityIncluded', 'materializedEffectRequestIncluded',
      'providerIdempotencyProofIncluded',
    ] : []),
  ], 'validation.evidence');
  if (canonicalJson(validation.evidence) !== canonicalJson({
    binderTargetRequests: 0,
    binderMutationRequests: 0,
    rawTypedValuesIncluded: false,
    materializedBodyIncluded: false,
    opaqueTransportIncluded: false,
    authenticationMaterialIncluded: false,
    ...(action ? {
      providerIdempotencyProofIncluded: false,
      idempotencyIdentityIncluded: false,
      materializedEffectRequestIncluded: false,
    } : {}),
  })) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_evidence_invalid',
      'authenticated adapter validation leaks private material or claims traffic',
    );
  }

  exactKeys(validation.decision, [
    'accountBindingMatched', 'currentEvidenceMatched', 'effectDispatchAuthority',
    'firstFrontierMaterialized', 'mayIssueCapability', 'mayProceedToCapabilityGate',
    'mayStartLifecycle', 'sessionScopeMatched', 'typedArgumentsMatched', 'warmReuseAuthority',
    ...(action ? [
      'completeEffectRequestMaterialized', 'providerIdempotencyRequalificationRequired',
    ] : []),
  ], 'validation.decision');
  if (canonicalJson(validation.decision) !== canonicalJson({
    currentEvidenceMatched: true,
    accountBindingMatched: true,
    sessionScopeMatched: true,
    typedArgumentsMatched: true,
    firstFrontierMaterialized: true,
    mayProceedToCapabilityGate: true,
    mayIssueCapability: false,
    mayStartLifecycle: false,
    warmReuseAuthority: false,
    effectDispatchAuthority: false,
    ...(action ? {
      providerIdempotencyRequalificationRequired: true,
      completeEffectRequestMaterialized: false,
    } : {}),
  })) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_authority_invalid',
      'authenticated adapter validation exceeds its authority boundary',
    );
  }

  const body = clone(validation);
  delete body.validationId;
  if (validation.validationId !== validationId(body, model)) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_validation_digest_invalid',
      'authenticated adapter validation identity is stale',
    );
  }
  canonicalJson(validation, { maxBytes: 128 * 1024 });
  return validation;
}

export function bindPromotedAdapterToAuthenticatedSession({
  promotion,
  promotionTrust,
  currentGraph,
  currentLifecycle,
  session,
  arguments: suppliedArguments = {},
  authFlowId,
  ownerGeneration,
  journal,
} = {}) {
  let body;
  try {
    body = verifyPromotedAdapter(promotion, promotionTrust);
  } catch (error) {
    if (error instanceof AdapterPromotionError) {
      throw new AuthenticatedAdapterContinuationError(error.code, error.message);
    }
    throw error;
  }
  if (body.decision.mayEnterWarmValidation !== true
    || body.decision.mayIssueCapability !== false
    || body.decision.warmReuseAuthority !== false
    || body.decision.effectDispatchAuthority !== false) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_promotion_authority_invalid',
      'promoted adapter is not eligible for non-authoritative validation',
    );
  }
  const declared = body.verifierVersion === declaredAdapterPromotionVerifierVersion();
  const action = body.verifierVersion === applicationActionAdapterPromotionVerifierVersion();
  if (declared && (
    !isDeclaredPhaseLifecycle(body.portableProgram.lifecycle)
    || body.subject.lifecycleShadowVerifierVersion
      !== declaredAdapterLiveShadowLifecycleVerifierVersion()
    || body.subject.lifecycleTopologyDigest
      !== operationGraphLifecycleTopologyDigest(body.portableProgram.lifecycle)
  )) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_promotion_invalid',
      'promoted declared adapter proof model or topology is invalid',
    );
  }
  if (action && (
    !isOperationGraphActionProgram(body.portableProgram.lifecycle)
    || body.subject.actionShadowVerifierVersion
      !== applicationActionLiveShadowTrialVerifierVersion()
    || body.subject.actionTopologyDigest
      !== applicationActionProgramTopologyDigest(body.portableProgram.lifecycle)
  )) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_promotion_invalid',
      'promoted action adapter proof model or topology is invalid',
    );
  }
  if (!UUID.test(authFlowId ?? '')
    || typeof ownerGeneration !== 'string' || ownerGeneration.length < 8
    || Buffer.byteLength(ownerGeneration, 'utf8') > 256) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_continuation_invalid',
      'adapter validation requires one bounded auth-flow owner generation',
    );
  }
  try {
    validateOperationGraph(currentGraph);
    if (declared) validateDeclaredPhaseLifecycle(currentGraph, currentLifecycle);
    else if (action) validateOperationGraphActionProgram(currentGraph, currentLifecycle);
    else validateOperationGraphLifecycle(currentGraph, currentLifecycle);
  } catch (error) {
    throw new AuthenticatedAdapterContinuationError('adapter_session_current_evidence_invalid', error.message);
  }
  const expectedAccountKind = body.portableProgram.graph.accountBinding.kind;
  validateSession(session, currentGraph.origin, expectedAccountKind);
  if (currentGraph.accountBinding.kind !== expectedAccountKind
    || ![adapterCandidateAccountSlot(), session.accountBinding.opaqueId]
      .includes(currentGraph.accountBinding.opaqueId)) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_account_mismatch',
      'current graph is not symbolic or bound to the exact broker account',
    );
  }

  let comparison;
  try {
    comparison = compareAdapterPortableProgramCurrentEvidence({
      portableProgram: body.portableProgram,
      currentGraph,
      currentLifecycle,
    });
  } catch (error) {
    if (error instanceof AdapterCurrentEvidenceError) {
      throw new AuthenticatedAdapterContinuationError(error.code, error.message);
    }
    throw error;
  }
  if (!comparison.matched || comparison.mismatches.length !== 0
    || comparison.currentProjectedProgramDigest !== body.portableProgram.portableProgramDigest
    || currentGraph.artifactDigest !== body.subject.currentArtifactDigest
    || sha256(canonicalJson(currentGraph.origin)) !== body.subject.currentOriginDigest) {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_current_evidence_mismatch',
      'current compiler evidence does not match the promoted adapter',
    );
  }

  const typedArguments = validateArguments(currentGraph, currentLifecycle, suppliedArguments);
  let bound;
  let first;
  let firstGuard = null;
  try {
    bound = bindCurrentProgram(currentGraph, currentLifecycle, session.accountBinding);
    const phase = declared || action
      ? bound.lifecycle.phases[0] : bound.lifecycle.phaseContracts[0];
    if (declared || action) {
      const expectedGuardKind = action
        ? 'fresh_absence_readback_status' : 'precondition_status';
      if (phase.guard.kind !== expectedGuardKind) {
        throw new AuthenticatedAdapterContinuationError(
          'adapter_session_frontier_unresolved',
          'first lifecycle frontier is not the required absence guard',
        );
      }
      firstGuard = materializeOperationGraphNode(bound.graph, {
        nodeId: phase.guard.nodeId,
        arguments: typedArguments,
      });
    }
    first = materializeOperationGraphNode(bound.graph, {
      nodeId: phase.effectNodeId,
      arguments: typedArguments,
    });
  } catch (error) {
    if (error instanceof OperationGraphError || error instanceof OperationGraphLifecycleError
      || error instanceof OperationGraphSettlementError
      || error instanceof OperationGraphStatusSettlementError
      || error instanceof OperationGraphActionProgramError
      || error instanceof DeclaredPhaseLifecycleError
      || error instanceof DeclaredInvocationContractError
      || error instanceof OperationGraphLifecycleRecompileError) {
      throw new AuthenticatedAdapterContinuationError(
        'adapter_session_frontier_unresolved',
        `first lifecycle frontier did not materialize: ${error.message}`,
      );
    }
    throw error;
  }
  const firstPhase = declared || action
    ? bound.lifecycle.phases[0] : bound.lifecycle.phaseContracts[0];
  const originDigest = sha256(canonicalJson(session.origin));
  const accountBindingDigest = sha256(canonicalJson(session.accountBinding));
  const sessionScopeDigest = sha256(session.sessionScopeId);
  const ownerGenerationDigest = sha256(ownerGeneration);
  const argumentDigest = sha256(canonicalJson(typedArguments));
  const cursorCore = {
    schema: 'apc-authenticated-adapter-continuation-cursor.v1',
    promotionId: promotion.promotionId,
    boundGraphDigest: bound.graph.graphDigest,
    boundLifecycleDigest: bound.lifecycle.lifecycleDigest,
    accountBindingDigest,
    sessionScopeDigest,
    ownerGenerationDigest,
    argumentDigest,
    nextPhaseIndex: 0,
    nextEffectNodeId: firstPhase.effectNodeId,
    nextEffectRole: firstPhase.role,
    ...(declared ? {
      lifecycleModel: 'declared_natural_phases',
      lifecycleTopologyDigest: body.subject.lifecycleTopologyDigest,
      firstGuardNodeId: firstPhase.guard.nodeId,
      firstGuardExpectedStatus: firstPhase.guard.expectedStatus,
      firstGuardRequestDigest: firstGuard.requestDigest,
    } : action ? {
      lifecycleModel: 'single_action_program',
      actionTopologyDigest: body.subject.actionTopologyDigest,
      firstGuardNodeId: firstPhase.guard.nodeId,
      firstGuardExpectedStatus: firstPhase.guard.expectedStatus,
      firstGuardRequestDigest: firstGuard.requestDigest,
    } : {}),
  };
  const model = action ? 'action' : declared ? 'declared' : 'legacy';
  const providerIdempotencyBindingDigest = action
    ? actionIdempotencyBindingDigest({
      promotionId: promotion.promotionId,
      currentGraphDigest: currentGraph.graphDigest,
      currentLifecycleDigest: currentLifecycle.lifecycleDigest,
      actionTopologyDigest: body.subject.actionTopologyDigest,
      originDigest,
      accountBindingDigest,
      argumentDigest,
      baseEffectRequestDigest: first.requestDigest,
    }) : null;
  const core = {
    schema: action ? ACTION_SCHEMA : declared ? DECLARED_SCHEMA : LEGACY_SCHEMA,
    status: 'adapter_validation_ready',
    verifierVersion: action
      ? ACTION_VERIFIER_VERSION : declared ? DECLARED_VERIFIER_VERSION : VERIFIER_VERSION,
    promotion: {
      promotionId: promotion.promotionId,
      promotionGeneration: body.promotionGeneration,
      promotionSignerKeyId: promotion.signature.keyId,
      portableProgramDigest: body.portableProgram.portableProgramDigest,
      ...(declared ? {
        promotionVerifierVersion: body.verifierVersion,
        lifecycleShadowVerifierVersion: body.subject.lifecycleShadowVerifierVersion,
        lifecycleTopologyDigest: body.subject.lifecycleTopologyDigest,
      } : action ? {
        promotionVerifierVersion: body.verifierVersion,
        actionShadowVerifierVersion: body.subject.actionShadowVerifierVersion,
        actionTopologyDigest: body.subject.actionTopologyDigest,
      } : {}),
    },
    currentEvidence: {
      currentGraphDigest: currentGraph.graphDigest,
      currentLifecycleDigest: currentLifecycle.lifecycleDigest,
      currentArtifactDigest: currentGraph.artifactDigest,
      expectedRoots: clone(comparison.expectedRoots),
      currentRoots: clone(comparison.currentRoots),
      comparisonDigest: comparison.comparisonDigest,
      projectedPortableProgramDigest: comparison.currentProjectedProgramDigest,
      additiveResponseOutputsIgnored: comparison.additiveCurrentResponseOutputsIgnored,
    },
    binding: {
      authFlowId,
      authenticationClass: 'broker_owned_rendererless',
      originDigest,
      accountBindingDigest,
      accountBindingKindDigest: sha256(canonicalJson(session.accountBinding.kind)),
      sessionScopeDigest,
      ownerGenerationDigest,
      liveOwnerRequired: true,
    },
    invocation: declared ? {
      argumentDigest,
      inputNames: [...bound.graph.inputContract.names],
      invocationContractDigest: bound.lifecycle.invocationContract.contractDigest,
      firstGuard: {
        kind: firstPhase.guard.kind,
        nodeId: firstPhase.guard.nodeId,
        expectedStatus: firstPhase.guard.expectedStatus,
        method: firstGuard.method,
        requestDigest: firstGuard.requestDigest,
        bodyBytes: firstGuard.bodyBytes,
      },
      firstEffect: {
        nodeId: firstPhase.effectNodeId,
        role: firstPhase.role,
        method: first.method,
        requestDigest: first.requestDigest,
        bodyBytes: first.bodyBytes,
      },
    } : action ? {
      argumentDigest,
      inputNames: [...bound.graph.inputContract.names],
      firstGuard: {
        kind: firstPhase.guard.kind,
        nodeId: firstPhase.guard.nodeId,
        expectedStatus: firstPhase.guard.expectedStatus,
        method: firstGuard.method,
        requestDigest: firstGuard.requestDigest,
        bodyBytes: firstGuard.bodyBytes,
      },
      firstEffectBase: {
        nodeId: firstPhase.effectNodeId,
        role: firstPhase.role,
        method: first.method,
        requestDigest: first.requestDigest,
        bodyBytes: first.bodyBytes,
        providerIdempotencyIncluded: false,
        requestComplete: false,
      },
    } : {
      argumentDigest,
      inputNames: [...bound.graph.inputContract.names],
      firstEffectNodeId: firstPhase.effectNodeId,
      firstEffectRole: firstPhase.role,
      method: first.method,
      requestDigest: first.requestDigest,
      bodyBytes: first.bodyBytes,
    },
    ...(action ? {
      providerIdempotency: {
        status: 'requalification_required',
        required: true,
        admissionGate: 'fresh_provider_idempotency_requalification',
        proofBasis: 'signed_provider_idempotency_contract',
        proofMustBeCurrentAtAdmission: true,
        identityDerivationRequiresCapabilityId: true,
        bindingDigest: providerIdempotencyBindingDigest,
        proofIncluded: false,
        identityIncluded: false,
        fullEffectRequestIncluded: false,
      },
    } : {}),
    continuation: {
      phase: 'awaiting_capability_gate',
      initialPhaseIndex: 0,
      ...(declared ? {
        lifecycleModel: 'declared_natural_phases',
        naturalPhaseCount: bound.lifecycle.phases.length,
      } : action ? {
        lifecycleModel: 'single_action_program',
        actionPhaseCount: 1,
      } : {}),
      cursorDigest: sha256(canonicalJson(cursorCore)),
      ownerLossOutcome: 'reauth_required',
      automaticAdvance: false,
      automaticRedispatch: false,
    },
    evidence: {
      binderTargetRequests: 0,
      binderMutationRequests: 0,
      rawTypedValuesIncluded: false,
      materializedBodyIncluded: false,
      opaqueTransportIncluded: false,
      authenticationMaterialIncluded: false,
      ...(action ? {
        providerIdempotencyProofIncluded: false,
        idempotencyIdentityIncluded: false,
        materializedEffectRequestIncluded: false,
      } : {}),
    },
    decision: {
      currentEvidenceMatched: true,
      accountBindingMatched: true,
      sessionScopeMatched: true,
      typedArgumentsMatched: true,
      firstFrontierMaterialized: true,
      mayProceedToCapabilityGate: true,
      mayIssueCapability: false,
      mayStartLifecycle: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
      ...(action ? {
        providerIdempotencyRequalificationRequired: true,
        completeEffectRequestMaterialized: false,
      } : {}),
    },
  };
  const validation = { ...core, validationId: validationId(core, model) };
  validateAuthenticatedAdapterValidation(validation);
  if (!journal || typeof journal.recordAdapterSessionValidation !== 'function') {
    throw new AuthenticatedAdapterContinuationError(
      'adapter_session_journal_invalid',
      'authenticated adapter validation requires the APC attempt journal',
    );
  }
  const durable = journal.recordAdapterSessionValidation(validation);
  validateAuthenticatedAdapterValidation(durable.validation);
  return {
    validation: durable.validation,
    recorded: durable.recorded,
    replayed: durable.replayed,
    currentGraph: clone(currentGraph),
    currentLifecycle: clone(currentLifecycle),
    boundGraph: bound.graph,
    boundLifecycle: bound.lifecycle,
  };
}

export const authenticatedAdapterContinuationVersion = () => VERIFIER_VERSION;
export const declaredAuthenticatedAdapterContinuationVersion = () => DECLARED_VERIFIER_VERSION;
export const applicationActionAuthenticatedAdapterContinuationVersion = () => (
  ACTION_VERIFIER_VERSION
);
