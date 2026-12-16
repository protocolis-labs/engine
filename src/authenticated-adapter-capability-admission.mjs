import { createHash } from 'node:crypto';

import { adapterCandidateAccountSlot } from './adapter-candidate.mjs';
import {
  authenticatedAdapterCapabilityAccountBinding,
  validateAuthenticatedAdapterValidation,
} from './authenticated-adapter-continuation.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  compileAuthenticatedSessionTransportCapability,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import {
  bindDevManifestInvocation,
  validateDevActionManifest,
} from './dev-action-manifest.mjs';
import { verifyIdempotencyContractProof } from './idempotency-contract.mjs';
import { applicationActionProgramTopologyDigest } from './application-action-live-shadow-evidence.mjs';
import { validateOperationGraphActionProgram } from './operation-graph-action-program.mjs';
import {
  materializeOperationGraphActionRequest,
  validateAuthenticatedAdapterAdmissionClaim,
  validateAuthenticatedAdapterCapabilityBinding,
  validateOperationGraphDeclaredLifecycleEffectCapability,
  validateOperationGraphEffectCapability,
  validateOperationGraphLifecycleEffectCapability,
} from './operation-graph-action-lowering.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const DECISION_ID = /^decision_sha256:[a-f0-9]{64}$/u;
const RECEIPT_DOMAIN = Buffer.from('APC-AUTHENTICATED-ADAPTER-CAPABILITY-ADMISSION-V1\0', 'utf8');
const DECLARED_RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DECLARED-ADAPTER-CAPABILITY-ADMISSION-V1\0',
  'utf8',
);
const LEGACY_VALIDATION_SCHEMA = 'apc-authenticated-adapter-validation.v1';
const DECLARED_VALIDATION_SCHEMA = 'apc-authenticated-declared-adapter-validation.v1';
const LEGACY_CLAIM_SCHEMA = 'apc-authenticated-adapter-admission-claim.v1';
const DECLARED_CLAIM_SCHEMA = 'apc-authenticated-declared-adapter-admission-claim.v1';
const LEGACY_RECEIPT_SCHEMA = 'apc-authenticated-adapter-capability-admission.v1';
const DECLARED_RECEIPT_SCHEMA = 'apc-authenticated-declared-adapter-capability-admission.v1';
const DECLARED_VERIFIER_VERSION = 'r43f8-declared-first-guard-capability-admission-v1';
const ACTION_VALIDATION_SCHEMA = 'apc-authenticated-action-adapter-validation.v1';
const ACTION_CLAIM_SCHEMA = 'apc-authenticated-action-adapter-admission-claim.v1';
const ACTION_BINDING_SCHEMA = 'apc-authenticated-action-adapter-capability-binding.v1';
const ACTION_RECEIPT_SCHEMA = 'apc-authenticated-action-adapter-capability-admission.v1';
const ACTION_VERIFIER_VERSION = 'r43f33-action-provider-requalification-capability-admission-v1';
const ACTION_RECEIPT_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ACTION-ADAPTER-CAPABILITY-ADMISSION-V1\0',
  'utf8',
);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function checkedAdapterTransport(session) {
  return requireAuthenticatedSessionTransport(session, {
    requiredCapabilities: [
      AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
      AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
    ],
  });
}

function hasAdapterTransport(session) {
  try {
    checkedAdapterTransport(session);
    return true;
  } catch {
    return false;
  }
}

export class AuthenticatedAdapterCapabilityAdmissionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedAdapterCapabilityAdmissionError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function receiptDigest(body, declared = false) {
  return sha256(Buffer.concat([
    declared ? DECLARED_RECEIPT_DOMAIN : RECEIPT_DOMAIN,
    Buffer.from(canonicalJson(body), 'utf8'),
  ]));
}

function actionReceiptDigest(body) {
  return sha256(Buffer.concat([
    ACTION_RECEIPT_DOMAIN,
    Buffer.from(canonicalJson(body), 'utf8'),
  ]));
}

function requireActionValidation(validation) {
  validateAuthenticatedAdapterValidation(validation);
  if (validation.schema !== ACTION_VALIDATION_SCHEMA) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_admission_proof_model_invalid',
      'action capability admission requires the exact R43F-32 validation model',
    );
  }
  return validation;
}

function pathMatchesTemplate(pathname, template) {
  const actual = pathname.split('/');
  const expected = template.split('/');
  return actual.length === expected.length && expected.every((segment, index) => (
    /^\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}$/u.test(segment)
      ? actual[index].length > 0
      : actual[index] === segment
  ));
}

function declaredValidation(validation) {
  return validation?.schema === DECLARED_VALIDATION_SCHEMA;
}

function firstPhase(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1'
    ? lifecycle.phases?.[0] : lifecycle?.phaseContracts?.[0];
}

export function bindAuthenticatedActionAdmissionManifest({
  validation,
  boundGraph,
  actionProgram,
  typedArguments,
  session,
  expectedIntent,
  idempotencyProof,
  trustedIdempotencyKeyIds,
  expiresMs,
  nowMs = Date.now(),
} = {}) {
  requireActionValidation(validation);
  validateOperationGraphActionProgram(boundGraph, actionProgram);
  if (!session || session.closed === true
    || !hasAdapterTransport(session)
    || session.origin !== boundGraph.origin
    || canonicalJson(session.accountBinding) !== canonicalJson(boundGraph.accountBinding)
    || validation.promotion.actionTopologyDigest
      !== applicationActionProgramTopologyDigest(actionProgram)
    || validation.binding.sessionScopeDigest !== (
      session.sessionScopeId.match(/^apc-session-sha256:([a-f0-9]{64})$/u)?.[1]
        ?? sha256(session.sessionScopeId)
    )
    || validation.binding.accountBindingDigest
      !== boundGraph.accountBinding.opaqueId.match(/^apc-account-sha256:([a-f0-9]{64})$/u)?.[1]
    || canonicalJson(Object.keys(typedArguments ?? {}).sort())
      !== canonicalJson(boundGraph.inputContract.names)
    || validation.invocation.argumentDigest !== sha256(canonicalJson(typedArguments))
    || typeof expectedIntent !== 'string' || expectedIntent.length === 0
    || Buffer.byteLength(expectedIntent, 'utf8') > 2_048
    || !Number.isSafeInteger(expiresMs) || expiresMs <= nowMs) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_admission_binding_invalid',
      'action manifest synthesis is detached from the current validation, invocation, or live session',
    );
  }
  const phase = actionProgram.phases[0];
  const baseRequest = materializeOperationGraphActionRequest(boundGraph, {
    nodeId: phase.effectNodeId,
    arguments: typedArguments,
  });
  if (phase.role !== 'provision'
    || phase.guard.kind !== 'fresh_absence_readback_status'
    || validation.invocation.firstGuard.nodeId !== phase.guard.nodeId
    || validation.invocation.firstGuard.expectedStatus !== phase.guard.expectedStatus
    || validation.invocation.firstEffectBase.nodeId !== phase.effectNodeId
    || validation.invocation.firstEffectBase.requestDigest !== baseRequest.requestDigest
    || validation.invocation.firstEffectBase.bodyBytes !== baseRequest.bodyBytes
    || validation.invocation.firstEffectBase.method !== baseRequest.method) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_admission_request_stale',
      'current action program no longer materializes the R43F-32 base request and guard',
    );
  }
  let verifiedProof;
  try {
    verifiedProof = verifyIdempotencyContractProof(idempotencyProof, {
      trustedKeyIds: trustedIdempotencyKeyIds,
      nowMs,
    });
  } catch (error) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      error.code ?? 'authenticated_action_provider_proof_invalid',
      error.message,
    );
  }
  const contract = verifiedProof.body.contract;
  const effectTarget = new URL(baseRequest.url);
  if (canonicalJson(verifiedProof.body.scope.accountBinding)
      !== canonicalJson(boundGraph.accountBinding)
    || contract.operation.method !== baseRequest.method
    || contract.operation.origin !== boundGraph.origin
    || contract.operation.resourceClass !== actionProgram.resourceClass
    || effectTarget.search !== ''
    || !pathMatchesTemplate(effectTarget.pathname, contract.operation.pathTemplate)
    || verifiedProof.body.expiresMs < expiresMs) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_provider_proof_detached',
      'current provider proof does not cover this account, origin, operation, resource, and admission lifetime',
    );
  }
  const entryUrl = new URL(session.entryUrl ?? `${session.origin}/`).href;
  const manifest = {
    schema: 'apc-dev-action-manifest.v2',
    target: {
      entryUrl,
      allowedOrigins: [boundGraph.origin],
      account: clone(boundGraph.accountBinding),
    },
    action: {
      tier: 'D2',
      intent: expectedIntent,
      arguments: clone(typedArguments),
      resource: { class: actionProgram.resourceClass, maximumCardinality: 1 },
      semantics: {
        mode: 'idempotent_write',
        externalConsequence: true,
        financialValue: false,
        finality: 'temporary',
        declarationEvidenceSha256: verifiedProof.contractDigest,
      },
    },
    limits: { maximumMutationDispatches: 1, maximumEffects: 1 },
    evidence: {
      beforeReadback: true,
      afterReadback: true,
      independentReadback: true,
      exactStateEquality: false,
    },
    approval: { required: true, mode: 'exact_challenge' },
    expiresMs,
    idempotencyProof: clone(idempotencyProof),
  };
  const checked = validateDevActionManifest(manifest, {
    nowMs,
    trustedKeyIds: trustedIdempotencyKeyIds,
  });
  bindDevManifestInvocation(checked, {
    url: entryUrl,
    intent: expectedIntent,
    arguments: typedArguments,
    session,
  });
  const template = {
    schema: 'apc-authenticated-action-manifest-template.v1',
    validationId: validation.validationId,
    boundGraphDigest: boundGraph.graphDigest,
    boundLifecycleDigest: actionProgram.lifecycleDigest,
    actionTopologyDigest: validation.promotion.actionTopologyDigest,
    accountBindingDigest: validation.binding.accountBindingDigest,
    sessionScopeDigest: validation.binding.sessionScopeDigest,
    argumentDigest: validation.invocation.argumentDigest,
    intentDigest: sha256(expectedIntent),
    resourceClass: actionProgram.resourceClass,
    providerObligationBindingDigest: validation.providerIdempotency.bindingDigest,
  };
  return {
    actionManifestTemplateDigest: sha256(canonicalJson(template)),
    boundManifest: checked.body,
    boundManifestDigest: checked.manifestDigest,
    verifiedProof,
    providerProofSha256: sha256(canonicalJson(idempotencyProof)),
    proofRequalifiedAtMs: nowMs,
  };
}

export function bindSymbolicAuthenticatedAdapterManifest({
  manifest,
  validation,
  currentGraph,
  currentLifecycle,
  boundGraph,
  boundLifecycle,
  typedArguments,
  session,
  expectedIntent,
  nowMs = Date.now(),
} = {}) {
  validateAuthenticatedAdapterValidation(validation);
  const declared = declaredValidation(validation);
  if (!declared && validation.schema !== LEGACY_VALIDATION_SCHEMA) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_proof_model_unsupported',
      'authenticated adapter validation proof model is unsupported',
    );
  }
  if (!session || session.closed === true || !hasAdapterTransport(session)) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_session_invalid',
      'adapter admission requires the exact live R40 mediated session',
    );
  }
  const capabilityAccountBinding = authenticatedAdapterCapabilityAccountBinding(
    session.accountBinding,
  );
  if (validation.binding.accountBindingDigest !== sha256(canonicalJson(session.accountBinding))
    || canonicalJson(capabilityAccountBinding) !== canonicalJson(boundGraph?.accountBinding ?? null)
    || session.origin !== boundGraph?.origin) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_session_invalid',
      'adapter admission requires the exact live R40 mediated session',
    );
  }
  const symbolic = validateDevActionManifest(manifest, { nowMs });
  const symbolicAccount = symbolic.body.target.account;
  const currentFirstPhase = firstPhase(currentLifecycle);
  const boundFirstPhase = firstPhase(boundLifecycle);
  if (symbolic.body.action.tier !== 'D3'
    || symbolicAccount.kind !== boundGraph.accountBinding.kind
    || symbolicAccount.opaqueId !== adapterCandidateAccountSlot()
    || symbolic.body.lifecycle.graphDigest !== currentGraph?.graphDigest
    || symbolic.body.lifecycle.lifecycleDigest !== currentLifecycle?.lifecycleDigest
    || symbolic.body.lifecycle.effectNodeId !== currentFirstPhase?.effectNodeId
    || symbolic.body.lifecycle.settlementDigest
      !== currentFirstPhase?.settlementDigest
    || validation.currentEvidence.currentGraphDigest !== currentGraph?.graphDigest
    || validation.currentEvidence.currentLifecycleDigest !== currentLifecycle?.lifecycleDigest
    || boundFirstPhase?.effectNodeId !== currentFirstPhase?.effectNodeId
    || (declared && (
      currentLifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
      || boundLifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
      || validation.invocation.invocationContractDigest
        !== boundLifecycle.invocationContract?.contractDigest
      || validation.invocation.firstGuard.nodeId !== boundFirstPhase?.guard?.nodeId
      || validation.invocation.firstGuard.expectedStatus
        !== boundFirstPhase?.guard?.expectedStatus
      || validation.invocation.firstEffect.nodeId !== boundFirstPhase?.effectNodeId
    ))
    || canonicalJson(symbolic.body.action.arguments) !== canonicalJson(typedArguments)
    || symbolic.body.action.intent !== expectedIntent) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_manifest_mismatch',
      'symbolic D3 manifest is not the exact first edge of the live adapter invocation',
    );
  }
  const boundManifest = clone(symbolic.body);
  boundManifest.target.account = clone(capabilityAccountBinding);
  boundManifest.action.semantics.declarationEvidenceSha256 = boundLifecycle.lifecycleDigest;
  boundManifest.lifecycle = {
    graphDigest: boundGraph.graphDigest,
    lifecycleDigest: boundLifecycle.lifecycleDigest,
    effectNodeId: boundFirstPhase.effectNodeId,
    settlementDigest: boundFirstPhase.settlementDigest,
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

export function createAuthenticatedAdapterCapabilitySession({
  session,
  boundGraph,
  privacyScoped = false,
} = {}) {
  if (!session || session.closed === true || !hasAdapterTransport(session)
    || session.origin !== boundGraph?.origin) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_session_invalid',
      'authenticated adapter capability session is detached from its bound graph',
    );
  }
  const accountBinding = authenticatedAdapterCapabilityAccountBinding(session.accountBinding);
  if (canonicalJson(accountBinding) !== canonicalJson(boundGraph?.accountBinding ?? null)) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_session_invalid',
      'authenticated adapter capability session is detached from its bound graph',
    );
  }
  const sessionScopeId = privacyScoped
    ? `apc-session-sha256:${sha256(session.sessionScopeId)}`
    : session.sessionScopeId;
  const wrapper = {
    sessionRef: session.sessionRef,
    sessionScopeId,
    origin: session.origin,
    entryUrl: session.entryUrl ?? session.origin,
    accountBinding,
    providerName: 'apc_authenticated_adapter_capability_session',
    get closed() { return session.closed; },
    acquire: request => session.acquire(request),
    dispatch: request => session.dispatch(request),
    close: () => session.close(),
  };
  Object.defineProperty(wrapper, 'authenticatedTransportCapability', {
    value: compileAuthenticatedSessionTransportCapability({
      transportKind: checkedAdapterTransport(session).transportKind,
      capabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
      ],
      origin: wrapper.origin,
      sessionScopeId: wrapper.sessionScopeId,
      accountBinding: wrapper.accountBinding,
    }),
    enumerable: true,
    configurable: false,
    writable: false,
  });
  return wrapper;
}

export function createAuthenticatedAdapterAdmissionClaim({
  admissionId,
  validation,
  boundGraph,
  boundLifecycle,
  boundManifestDigest,
} = {}) {
  validateAuthenticatedAdapterValidation(validation);
  const declared = declaredValidation(validation);
  if (!declared && validation.schema !== LEGACY_VALIDATION_SCHEMA) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_proof_model_unsupported',
      'authenticated adapter validation proof model is unsupported',
    );
  }
  const claim = {
    schema: declared ? DECLARED_CLAIM_SCHEMA : LEGACY_CLAIM_SCHEMA,
    admissionId,
    validationId: validation.validationId,
    promotionId: validation.promotion.promotionId,
    authFlowId: validation.binding.authFlowId,
    ownerGenerationDigest: validation.binding.ownerGenerationDigest,
    sessionScopeDigest: validation.binding.sessionScopeDigest,
    accountBindingDigest: validation.binding.accountBindingDigest,
    argumentDigest: validation.invocation.argumentDigest,
    boundGraphDigest: boundGraph?.graphDigest,
    boundLifecycleDigest: boundLifecycle?.lifecycleDigest,
    boundManifestDigest,
    currentGraphDigest: validation.currentEvidence.currentGraphDigest,
    currentLifecycleDigest: validation.currentEvidence.currentLifecycleDigest,
    ...(declared ? {
      validationVerifierVersion: validation.verifierVersion,
      promotionVerifierVersion: validation.promotion.promotionVerifierVersion,
      lifecycleShadowVerifierVersion: validation.promotion.lifecycleShadowVerifierVersion,
      lifecycleTopologyDigest: validation.promotion.lifecycleTopologyDigest,
      invocationContractDigest: validation.invocation.invocationContractDigest,
      firstGuardNodeId: validation.invocation.firstGuard.nodeId,
      firstGuardExpectedStatus: validation.invocation.firstGuard.expectedStatus,
      firstGuardRequestDigest: validation.invocation.firstGuard.requestDigest,
      firstEffectRequestDigest: validation.invocation.firstEffect.requestDigest,
    } : {}),
  };
  return validateAuthenticatedAdapterAdmissionClaim(claim);
}

export function createAuthenticatedActionAdmissionClaim({
  admissionId,
  validation,
  boundGraph,
  actionProgram,
  manifestBinding,
} = {}) {
  requireActionValidation(validation);
  validateOperationGraphActionProgram(boundGraph, actionProgram);
  const phase = actionProgram.phases[0];
  const proof = manifestBinding?.verifiedProof;
  const claim = {
    schema: ACTION_CLAIM_SCHEMA,
    admissionId,
    validationId: validation.validationId,
    promotionId: validation.promotion.promotionId,
    authFlowId: validation.binding.authFlowId,
    ownerGenerationDigest: validation.binding.ownerGenerationDigest,
    sessionScopeDigest: validation.binding.sessionScopeDigest,
    accountBindingDigest: validation.binding.accountBindingDigest,
    argumentDigest: validation.invocation.argumentDigest,
    boundGraphDigest: boundGraph.graphDigest,
    boundLifecycleDigest: actionProgram.lifecycleDigest,
    boundManifestDigest: manifestBinding?.boundManifestDigest,
    currentGraphDigest: validation.currentEvidence.currentGraphDigest,
    currentLifecycleDigest: validation.currentEvidence.currentLifecycleDigest,
    validationVerifierVersion: validation.verifierVersion,
    promotionVerifierVersion: validation.promotion.promotionVerifierVersion,
    actionShadowVerifierVersion: validation.promotion.actionShadowVerifierVersion,
    actionTopologyDigest: validation.promotion.actionTopologyDigest,
    firstGuardNodeId: phase.guard.nodeId,
    firstGuardExpectedStatus: phase.guard.expectedStatus,
    firstGuardRequestDigest: validation.invocation.firstGuard.requestDigest,
    firstEffectNodeId: phase.effectNodeId,
    firstEffectMethod: validation.invocation.firstEffectBase.method,
    firstEffectBaseRequestDigest: validation.invocation.firstEffectBase.requestDigest,
    providerObligationBindingDigest: validation.providerIdempotency.bindingDigest,
    providerProofId: proof?.proofId,
    providerContractDigest: proof?.contractDigest,
    providerProofSha256: manifestBinding?.providerProofSha256,
    providerProofSignerKeyId: proof?.envelope?.signature?.keyId,
    providerProofExpiresMs: proof?.body?.expiresMs,
    actionManifestTemplateDigest: manifestBinding?.actionManifestTemplateDigest,
    intentDigest: sha256(manifestBinding?.boundManifest?.action?.intent ?? ''),
    resourceClass: actionProgram.resourceClass,
  };
  return validateAuthenticatedAdapterAdmissionClaim(claim);
}

export function validateAuthenticatedAdapterCapabilityAdmission(receipt) {
  if (receipt?.schema === ACTION_RECEIPT_SCHEMA) {
    exactKeys(receipt, [
      'approval', 'binding', 'capability', 'decision', 'evidence', 'jobId',
      'policy', 'receiptDigest', 'schema', 'status', 'verifierVersion',
    ], 'authenticated action adapter capability admission');
    if (receipt.verifierVersion !== ACTION_VERIFIER_VERSION
      || receipt.status !== 'action_capability_ready'
      || !UUID.test(receipt.jobId ?? '')
      || !SHA256_HEX.test(receipt.receiptDigest ?? '')) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_invalid',
        'authenticated action capability admission header is invalid',
      );
    }
    validateAuthenticatedAdapterCapabilityBinding(receipt.binding);
    if (receipt.binding.schema !== ACTION_BINDING_SCHEMA) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_binding_invalid',
        'authenticated action capability admission binding model is invalid',
      );
    }
    exactKeys(receipt.capability, [
      'bindingDigest', 'capabilityId', 'effectNodeId', 'readbackNodeId', 'signerKeyId',
    ], 'action admission.capability');
    if (!CAPABILITY_ID.test(receipt.capability.capabilityId ?? '')
      || !SHA256_HEX.test(receipt.capability.bindingDigest ?? '')
      || receipt.capability.bindingDigest !== sha256(canonicalJson(receipt.binding))
      || receipt.capability.effectNodeId !== receipt.binding.firstEffectNodeId
      || receipt.capability.readbackNodeId !== receipt.binding.firstReadbackNodeId
      || typeof receipt.capability.signerKeyId !== 'string') {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_capability_invalid',
        'authenticated action capability is detached from its completed binding',
      );
    }
    exactKeys(receipt.policy, [
      'boundManifestDigest', 'decision', 'decisionId', 'inputDigest', 'tier',
    ], 'action admission.policy');
    if (!DECISION_ID.test(receipt.policy.decisionId ?? '')
      || receipt.policy.decision !== 'admit' || receipt.policy.tier !== 'D2'
      || !SHA256_HEX.test(receipt.policy.inputDigest ?? '')
      || receipt.policy.boundManifestDigest !== receipt.binding.boundManifestDigest) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_policy_invalid',
        'authenticated action policy decision is invalid',
      );
    }
    exactKeys(receipt.approval, [
      'bodySha256', 'challenge', 'destinationOrigin', 'destinationPath', 'expiresMs',
      'method',
    ], 'action admission.approval');
    let approvalOriginValid = false;
    try {
      const origin = new URL(receipt.approval.destinationOrigin);
      approvalOriginValid = ['http:', 'https:'].includes(origin.protocol)
        && origin.origin === receipt.approval.destinationOrigin
        && !origin.username && !origin.password && !origin.hash;
    } catch {}
    if (!SHA256_HEX.test(receipt.approval.challenge ?? '')
      || !SHA256_HEX.test(receipt.approval.bodySha256 ?? '')
      || !Number.isSafeInteger(receipt.approval.expiresMs)
      || receipt.approval.method !== receipt.binding.firstEffectMethod
      || !approvalOriginValid
      || typeof receipt.approval.destinationPath !== 'string'
      || !receipt.approval.destinationPath.startsWith('/')) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_approval_invalid',
        'authenticated action approval is invalid',
      );
    }
    exactKeys(receipt.evidence, [
      'authenticationMaterialIncluded', 'completeEffectRequestBound',
      'idempotencyKeyIncluded', 'mutationRequests', 'preconditionTargetRequests',
      'providerProofIncluded', 'providerProofRequalified', 'rawTypedValuesIncluded',
      'sessionReferencesIncluded',
    ], 'action admission.evidence');
    if (canonicalJson(receipt.evidence) !== canonicalJson({
      preconditionTargetRequests: 1,
      mutationRequests: 0,
      providerProofRequalified: true,
      completeEffectRequestBound: true,
      providerProofIncluded: false,
      idempotencyKeyIncluded: false,
      rawTypedValuesIncluded: false,
      sessionReferencesIncluded: false,
      authenticationMaterialIncluded: false,
    })) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_evidence_invalid',
        'authenticated action admission evidence exceeds its boundary',
      );
    }
    exactKeys(receipt.decision, [
      'automaticAdvance', 'automaticRedispatch', 'mayDispatchEffect',
      'mayIssueCapability', 'mayRequestApproval', 'mayStartLifecycle',
      'validationConsumed', 'warmReuseAuthority',
    ], 'action admission.decision');
    if (canonicalJson(receipt.decision) !== canonicalJson({
      validationConsumed: true,
      mayIssueCapability: true,
      mayRequestApproval: true,
      mayStartLifecycle: false,
      mayDispatchEffect: false,
      warmReuseAuthority: false,
      automaticAdvance: false,
      automaticRedispatch: false,
    })) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_authority_invalid',
        'authenticated action capability admission exceeds its authority',
      );
    }
    const body = clone(receipt);
    delete body.receiptDigest;
    if (receipt.receiptDigest !== actionReceiptDigest(body)) {
      throw new AuthenticatedAdapterCapabilityAdmissionError(
        'authenticated_action_admission_digest_invalid',
        'authenticated action capability admission digest is stale',
      );
    }
    canonicalJson(receipt, { maxBytes: 128 * 1024 });
    return receipt;
  }
  const declared = receipt?.schema === DECLARED_RECEIPT_SCHEMA;
  exactKeys(receipt, [
    'approval', 'binding', 'capability', 'decision', 'evidence', 'lifecycleRunId',
    'policy', 'precondition', 'receiptDigest', 'schema', 'status',
    ...(declared ? ['verifierVersion'] : []),
  ], 'authenticated adapter capability admission');
  if (![LEGACY_RECEIPT_SCHEMA, DECLARED_RECEIPT_SCHEMA].includes(receipt.schema)
    || (declared && receipt.verifierVersion !== DECLARED_VERIFIER_VERSION)
    || receipt.status !== 'adapter_capability_ready'
    || !UUID.test(receipt.lifecycleRunId ?? '')
    || !SHA256_HEX.test(receipt.receiptDigest ?? '')) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_invalid',
      'authenticated adapter capability admission header is invalid',
    );
  }
  exactKeys(receipt.binding, [
    'accountBindingDigest', 'admissionId', 'argumentDigest', 'authFlowId',
    'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
    'currentGraphDigest', 'currentLifecycleDigest',
    'ownerGenerationDigest', 'promotionId', 'sessionScopeDigest',
    'symbolicManifestDigest', 'validationId',
    ...(declared ? [
      'firstEffectRequestDigest', 'firstGuardExpectedStatus', 'firstGuardNodeId',
      'firstGuardRequestDigest', 'invocationContractDigest',
      'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest',
      'promotionVerifierVersion', 'validationVerifierVersion',
    ] : []),
  ], 'admission.binding');
  if (!UUID.test(receipt.binding.admissionId ?? '') || !UUID.test(receipt.binding.authFlowId ?? '')
    || !VALIDATION_ID.test(receipt.binding.validationId ?? '')
    || !PROMOTION_ID.test(receipt.binding.promotionId ?? '')
    || [
      receipt.binding.accountBindingDigest, receipt.binding.argumentDigest,
      receipt.binding.boundGraphDigest, receipt.binding.boundLifecycleDigest,
      receipt.binding.boundManifestDigest, receipt.binding.currentGraphDigest,
      receipt.binding.currentLifecycleDigest, receipt.binding.ownerGenerationDigest,
      receipt.binding.sessionScopeDigest, receipt.binding.symbolicManifestDigest,
      ...(declared ? [
        receipt.binding.firstEffectRequestDigest,
        receipt.binding.firstGuardRequestDigest,
        receipt.binding.invocationContractDigest,
        receipt.binding.lifecycleTopologyDigest,
      ] : []),
    ].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_binding_invalid',
      'authenticated adapter capability admission binding is invalid',
    );
  }
  if (declared && (
    receipt.binding.validationVerifierVersion
      !== 'r43f7-declared-authenticated-adapter-continuation-v1'
    || receipt.binding.promotionVerifierVersion !== 'r43f6-declared-cartesian-promotion-v1'
    || receipt.binding.lifecycleShadowVerifierVersion
      !== 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
    || typeof receipt.binding.firstGuardNodeId !== 'string'
    || ![404, 410].includes(receipt.binding.firstGuardExpectedStatus)
  )) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_binding_invalid',
      'declared adapter capability admission proof binding is invalid',
    );
  }
  exactKeys(receipt.capability, [
    'bindingDigest', 'capabilityId', 'firstEffectNodeId', 'firstEffectRole',
    'firstReadbackNodeId', 'signerKeyId',
    ...(declared ? ['firstGuardNodeId'] : []),
  ], 'admission.capability');
  if (!CAPABILITY_ID.test(receipt.capability.capabilityId ?? '')
    || !SHA256_HEX.test(receipt.capability.bindingDigest ?? '')
    || receipt.capability.firstEffectRole !== 'provision'
    || typeof receipt.capability.firstEffectNodeId !== 'string'
    || typeof receipt.capability.firstReadbackNodeId !== 'string'
    || (declared && (receipt.capability.firstGuardNodeId
      !== receipt.binding.firstGuardNodeId))
    || typeof receipt.capability.signerKeyId !== 'string') {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_capability_invalid',
      'authenticated adapter capability binding is invalid',
    );
  }
  exactKeys(receipt.policy, [
    'boundManifestDigest', 'decision', 'decisionId', 'inputDigest', 'tier',
  ], 'admission.policy');
  if (!DECISION_ID.test(receipt.policy.decisionId ?? '') || receipt.policy.decision !== 'admit'
    || receipt.policy.tier !== 'D3' || !SHA256_HEX.test(receipt.policy.inputDigest ?? '')
    || receipt.policy.boundManifestDigest !== receipt.binding.boundManifestDigest) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_policy_invalid',
      'authenticated adapter policy decision is invalid',
    );
  }
  exactKeys(receipt.precondition, [
    'absenceProved', 'operationId', 'requestDigest', 'responseSha256', 'status',
    ...(declared ? ['expectedStatus'] : []),
  ], 'admission.precondition');
  if (receipt.precondition.operationId !== (declared
    ? receipt.capability.firstGuardNodeId : receipt.capability.firstReadbackNodeId)
    || receipt.precondition.status !== (declared
      ? receipt.precondition.expectedStatus : 404)
    || (declared && (
      receipt.precondition.expectedStatus !== receipt.binding.firstGuardExpectedStatus
      || receipt.precondition.requestDigest !== receipt.binding.firstGuardRequestDigest
    ))
    || receipt.precondition.absenceProved !== true
    || !SHA256_HEX.test(receipt.precondition.requestDigest ?? '')
    || !SHA256_HEX.test(receipt.precondition.responseSha256 ?? '')) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_precondition_invalid',
      'authenticated adapter absence precondition is invalid',
    );
  }
  exactKeys(receipt.approval, [
    'bodySha256', 'challenge', 'destinationOrigin', 'destinationPath', 'expiresMs',
    'method',
  ], 'admission.approval');
  let approvalOriginValid = false;
  try {
    const origin = new URL(receipt.approval.destinationOrigin);
    approvalOriginValid = ['http:', 'https:'].includes(origin.protocol)
      && origin.origin === receipt.approval.destinationOrigin
      && !origin.username && !origin.password && !origin.hash;
  } catch {}
  if (!SHA256_HEX.test(receipt.approval.challenge ?? '')
    || !SHA256_HEX.test(receipt.approval.bodySha256 ?? '')
    || !Number.isSafeInteger(receipt.approval.expiresMs)
    || !/^[A-Z]+$/u.test(receipt.approval.method ?? '')
    || !approvalOriginValid
    || typeof receipt.approval.destinationPath !== 'string'
    || !receipt.approval.destinationPath.startsWith('/')
    || Buffer.byteLength(receipt.approval.destinationPath, 'utf8') > 4_096) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_approval_invalid',
      'authenticated adapter approval request is invalid',
    );
  }
  exactKeys(receipt.evidence, [
    'authenticationMaterialIncluded', 'mutationRequests', 'preconditionTargetRequests',
    'rawTypedValuesIncluded', 'sessionReferencesIncluded',
  ], 'admission.evidence');
  if (canonicalJson(receipt.evidence) !== canonicalJson({
    preconditionTargetRequests: 1,
    mutationRequests: 0,
    rawTypedValuesIncluded: false,
    sessionReferencesIncluded: false,
    authenticationMaterialIncluded: false,
  })) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_evidence_invalid',
      'authenticated adapter admission evidence exceeds its boundary',
    );
  }
  exactKeys(receipt.decision, [
    'automaticAdvance', 'automaticRedispatch', 'mayDispatchEffect', 'mayIssueCapability',
    'mayStartLifecycle', 'validationConsumed', 'warmReuseAuthority',
  ], 'admission.decision');
  if (canonicalJson(receipt.decision) !== canonicalJson({
    validationConsumed: true,
    mayIssueCapability: true,
    mayStartLifecycle: true,
    mayDispatchEffect: false,
    warmReuseAuthority: false,
    automaticAdvance: false,
    automaticRedispatch: false,
  })) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_authority_invalid',
      'authenticated adapter capability admission exceeds its authority',
    );
  }
  const body = clone(receipt);
  delete body.receiptDigest;
  if (receipt.receiptDigest !== receiptDigest(body, declared)) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_digest_invalid',
      'authenticated adapter capability admission digest is stale',
    );
  }
  canonicalJson(receipt, { maxBytes: 128 * 1024 });
  return receipt;
}

export function buildAuthenticatedAdapterCapabilityAdmission({
  claim,
  symbolicManifestDigest,
  lifecycleRun,
  job,
  recovery,
  signer,
  session,
} = {}) {
  validateAuthenticatedAdapterAdmissionClaim(claim);
  const declared = claim.schema === DECLARED_CLAIM_SCHEMA;
  const capability = recovery?.payload?.capability;
  const admissionBinding = recovery?.payload?.authenticatedAdapterAdmission;
  const devDecision = recovery?.payload?.devDecision;
  const beforeReadback = recovery?.payload?.beforeReadback;
  const approval = job?.publicState?.approval;
  if (!lifecycleRun || lifecycleRun.phase !== 'edge_approval_required'
    || !job || job.phase !== 'approval_required'
    || !capability || !admissionBinding || !devDecision || !beforeReadback || !approval
    || lifecycleRun.payload?.activeChild?.jobId !== job.jobId
    || lifecycleRun.payload?.adapterAdmissionClaim?.admissionId !== claim.admissionId
    || job.capabilityId !== capability.capabilityId) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_durable_link_invalid',
      'authenticated adapter admission is not durably linked to one prepared R30 child',
    );
  }
  const capabilityBody = (declared
    ? validateOperationGraphDeclaredLifecycleEffectCapability
    : validateOperationGraphLifecycleEffectCapability)(capability, {
    trustedKeyIds: [signer.keyId],
    origin: session.origin,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  validateAuthenticatedAdapterCapabilityBinding(admissionBinding, {
    graph: capabilityBody.operationGraph,
    lifecycle: capabilityBody.lifecyclePlan,
    effectNodeId: capabilityBody.lifecyclePhase.effectNodeId,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  if (canonicalJson(admissionBinding) !== canonicalJson(capabilityBody.adapterAdmission)
    || canonicalJson(admissionBinding).includes(session.sessionRef)) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_adapter_admission_capability_invalid',
      'signed capability is detached from its private admission binding',
    );
  }
  const core = {
    schema: declared ? DECLARED_RECEIPT_SCHEMA : LEGACY_RECEIPT_SCHEMA,
    ...(declared ? { verifierVersion: DECLARED_VERIFIER_VERSION } : {}),
    status: 'adapter_capability_ready',
    lifecycleRunId: lifecycleRun.runId,
    binding: {
      admissionId: claim.admissionId,
      validationId: claim.validationId,
      promotionId: claim.promotionId,
      authFlowId: claim.authFlowId,
      ownerGenerationDigest: claim.ownerGenerationDigest,
      sessionScopeDigest: claim.sessionScopeDigest,
      accountBindingDigest: claim.accountBindingDigest,
      argumentDigest: claim.argumentDigest,
      symbolicManifestDigest,
      boundGraphDigest: claim.boundGraphDigest,
      boundLifecycleDigest: claim.boundLifecycleDigest,
      boundManifestDigest: claim.boundManifestDigest,
      currentGraphDigest: claim.currentGraphDigest,
      currentLifecycleDigest: claim.currentLifecycleDigest,
      ...(declared ? {
        validationVerifierVersion: claim.validationVerifierVersion,
        promotionVerifierVersion: claim.promotionVerifierVersion,
        lifecycleShadowVerifierVersion: claim.lifecycleShadowVerifierVersion,
        lifecycleTopologyDigest: claim.lifecycleTopologyDigest,
        invocationContractDigest: claim.invocationContractDigest,
        firstGuardNodeId: claim.firstGuardNodeId,
        firstGuardExpectedStatus: claim.firstGuardExpectedStatus,
        firstGuardRequestDigest: claim.firstGuardRequestDigest,
        firstEffectRequestDigest: claim.firstEffectRequestDigest,
      } : {}),
    },
    capability: {
      capabilityId: capability.capabilityId,
      signerKeyId: capability.signature.keyId,
      bindingDigest: sha256(canonicalJson(admissionBinding)),
      firstEffectNodeId: capabilityBody.lifecyclePhase.effectNodeId,
      firstEffectRole: capabilityBody.lifecyclePhase.role,
      firstReadbackNodeId: capabilityBody.lifecyclePhase.readbackNodeId,
      ...(declared ? { firstGuardNodeId: capabilityBody.lifecyclePhase.guard.nodeId } : {}),
    },
    policy: {
      decisionId: devDecision.decisionId,
      decision: devDecision.decision,
      tier: devDecision.tier,
      inputDigest: devDecision.inputDigest,
      boundManifestDigest: devDecision.manifestDigest,
    },
    precondition: clone(admissionBinding.precondition),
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
      validationConsumed: true,
      mayIssueCapability: true,
      mayStartLifecycle: true,
      mayDispatchEffect: false,
      warmReuseAuthority: false,
      automaticAdvance: false,
      automaticRedispatch: false,
    },
  };
  const receipt = { ...core, receiptDigest: receiptDigest(core, declared) };
  return validateAuthenticatedAdapterCapabilityAdmission(receipt);
}

export function buildAuthenticatedActionCapabilityAdmission({
  claim,
  actionProgram,
  job,
  recovery,
  signer,
  session,
} = {}) {
  validateAuthenticatedAdapterAdmissionClaim(claim);
  if (claim.schema !== ACTION_CLAIM_SCHEMA) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_admission_claim_invalid',
      'action admission receipt requires the exact action claim',
    );
  }
  const payload = recovery?.payload;
  const capability = payload?.capability;
  const binding = payload?.authenticatedAdapterAdmission;
  const decision = payload?.devDecision;
  const identity = payload?.idempotencyIdentity;
  const approval = job?.publicState?.approval;
  if (!job || job.phase !== 'approval_required' || !payload || !capability
    || !binding || !decision || !identity || !approval
    || recovery.jobId !== job.jobId || job.capabilityId !== capability.capabilityId
    || binding.schema !== ACTION_BINDING_SCHEMA
    || Object.entries(claim).some(([key, value]) => key !== 'schema'
      && canonicalJson(binding[key]) !== canonicalJson(value))) {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_admission_durable_link_invalid',
      'authenticated action admission is detached from its prepared direct D2 job',
    );
  }
  const capabilityBody = validateOperationGraphEffectCapability(capability, {
    trustedKeyIds: [signer.keyId],
    origin: session.origin,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  validateOperationGraphActionProgram(capabilityBody.operationGraph, actionProgram);
  validateAuthenticatedAdapterCapabilityBinding(binding, {
    graph: capabilityBody.operationGraph,
    lifecycle: actionProgram,
    effectNodeId: capabilityBody.settlementPlan.effectNodeId,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  if (binding.completeEffectRequestDigest !== payload.requestEvidence?.requestDigest
    || binding.idempotencyIdentityId !== identity.identityId
    || binding.idempotencyKeyDigest !== identity.keyDigest
    || binding.idempotencyRequestFingerprint !== identity.requestFingerprint
    || binding.providerProofId !== identity.proofId
    || binding.providerContractDigest !== identity.contractDigest
    || binding.precondition.requestDigest !== payload.beforeReadback?.requestDigest
    || binding.precondition.responseSha256 !== payload.beforeReadback?.responseSha256
    || decision.manifestDigest !== binding.boundManifestDigest
    || decision.tier !== 'D2' || decision.decision !== 'admit') {
    throw new AuthenticatedAdapterCapabilityAdmissionError(
      'authenticated_action_admission_durable_link_invalid',
      'authenticated action proof, request, guard, policy, and identity are detached',
    );
  }
  const core = {
    schema: ACTION_RECEIPT_SCHEMA,
    verifierVersion: ACTION_VERIFIER_VERSION,
    status: 'action_capability_ready',
    jobId: job.jobId,
    binding: clone(binding),
    capability: {
      capabilityId: capability.capabilityId,
      signerKeyId: capability.signature.keyId,
      bindingDigest: sha256(canonicalJson(binding)),
      effectNodeId: capabilityBody.settlementPlan.effectNodeId,
      readbackNodeId: capabilityBody.settlementPlan.readbackNodeId,
    },
    policy: {
      decisionId: decision.decisionId,
      decision: decision.decision,
      tier: decision.tier,
      inputDigest: decision.inputDigest,
      boundManifestDigest: decision.manifestDigest,
    },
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
      providerProofRequalified: true,
      completeEffectRequestBound: true,
      providerProofIncluded: false,
      idempotencyKeyIncluded: false,
      rawTypedValuesIncluded: false,
      sessionReferencesIncluded: false,
      authenticationMaterialIncluded: false,
    },
    decision: {
      validationConsumed: true,
      mayIssueCapability: true,
      mayRequestApproval: true,
      mayStartLifecycle: false,
      mayDispatchEffect: false,
      warmReuseAuthority: false,
      automaticAdvance: false,
      automaticRedispatch: false,
    },
  };
  return validateAuthenticatedAdapterCapabilityAdmission({
    ...core,
    receiptDigest: actionReceiptDigest(core),
  });
}

export const authenticatedAdapterCapabilityAdmissionVersion = () => (
  'r41-authenticated-first-edge-capability-admission-v1'
);

export const declaredAuthenticatedAdapterCapabilityAdmissionVersion = () => (
  DECLARED_VERIFIER_VERSION
);

export const actionAuthenticatedAdapterCapabilityAdmissionVersion = () => (
  ACTION_VERIFIER_VERSION
);
