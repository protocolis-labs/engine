import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { verifyIdempotencyContractProof } from './idempotency-contract.mjs';
import { validateAuthenticatedAdapterCapabilityBinding } from './operation-graph-action-lowering.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const TIERS = new Set(['D0', 'D1', 'D2', 'D3', 'D4']);
const D1_MODES = new Set(['dry_run', 'validation', 'no_op']);
const MAX_MANIFEST_LIFETIME_MS = 24 * 60 * 60 * 1_000;

export class DevActionManifestError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DevActionManifestError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function boundedString(value, field, maximum = 2_048) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    throw new DevActionManifestError('dev_manifest_invalid', `${field} must be a bounded nonempty string`);
  }
  return value;
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new DevActionManifestError('dev_manifest_invalid', `${field} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (canonicalJson(actual) !== canonicalJson(wanted)) {
    throw new DevActionManifestError('dev_manifest_invalid', `${field} fields must be exactly: ${wanted.join(', ')}`);
  }
}

function canonicalOrigin(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new DevActionManifestError('dev_manifest_origin_invalid', `${field} is not a URL origin`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== value
    || parsed.username || parsed.password || parsed.hash) {
    throw new DevActionManifestError('dev_manifest_origin_invalid', `${field} must be a canonical HTTP(S) origin`);
  }
  return parsed.origin;
}

function canonicalEntryUrl(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new DevActionManifestError('dev_manifest_url_invalid', 'target.entryUrl is invalid');
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) {
    throw new DevActionManifestError('dev_manifest_url_invalid', 'target.entryUrl must be a canonical HTTP(S) URL without credentials or fragment');
  }
  return parsed.href;
}

function typedArguments(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new DevActionManifestError('dev_manifest_arguments_invalid', 'action.arguments must be an object');
  }
  const result = {};
  for (const name of Object.keys(value).sort()) {
    if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(name)) {
      throw new DevActionManifestError('dev_manifest_arguments_invalid', `invalid argument name: ${name}`);
    }
    const item = value[name];
    if (typeof item !== 'string' || Buffer.byteLength(item, 'utf8') > 4_096) {
      throw new DevActionManifestError('dev_manifest_arguments_invalid', `argument ${name} must be a bounded string`);
    }
    result[name] = item;
  }
  return result;
}

function validateAccount(account, tier) {
  exactKeys(account, ['kind', 'opaqueId'], 'target.account');
  if (!['public_anonymous', 'public_credential_free', 'opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(account.kind)) {
    throw new DevActionManifestError('dev_manifest_account_invalid', 'target.account kind is unsupported');
  }
  boundedString(account.opaqueId, 'target.account.opaqueId', 256);
  if (tier !== 'D0' && account.kind === 'public_anonymous') {
    throw new DevActionManifestError('dev_manifest_account_invalid', 'mutating dev tiers require a broker- or conformance-bound test account');
  }
  return { kind: account.kind, opaqueId: account.opaqueId };
}

export function validateDevActionManifest(input, { nowMs = Date.now(), trustedKeyIds = null } = {}) {
  if (input?.schema === 'apc-dev-action-manifest.v1') {
    exactKeys(input, ['action', 'approval', 'evidence', 'expiresMs', 'limits', 'schema', 'target'], 'manifest');
  } else if (input?.schema === 'apc-dev-action-manifest.v2') {
    exactKeys(input, [
      'action',
      'approval',
      'evidence',
      'expiresMs',
      'idempotencyProof',
      'limits',
      'schema',
      'target',
    ], 'manifest');
  } else if (input?.schema === 'apc-dev-action-manifest.v3') {
    exactKeys(input, [
      'action',
      'approval',
      'evidence',
      'expiresMs',
      'lifecycle',
      'limits',
      'schema',
      'target',
    ], 'manifest');
  } else {
    throw new DevActionManifestError('dev_manifest_schema_invalid', 'unsupported dev action manifest schema');
  }
  exactKeys(input.target, ['account', 'allowedOrigins', 'entryUrl'], 'target');
  const entryUrl = canonicalEntryUrl(input.target.entryUrl);
  if (!Array.isArray(input.target.allowedOrigins) || input.target.allowedOrigins.length < 1
    || input.target.allowedOrigins.length > 8) {
    throw new DevActionManifestError('dev_manifest_origin_invalid', 'target.allowedOrigins must contain 1-8 exact origins');
  }
  const allowedOrigins = [...new Set(input.target.allowedOrigins.map((origin, index) => canonicalOrigin(origin, `target.allowedOrigins[${index}]`)))].sort();
  if (allowedOrigins.length !== input.target.allowedOrigins.length || !allowedOrigins.includes(new URL(entryUrl).origin)) {
    throw new DevActionManifestError('dev_manifest_origin_invalid', 'allowed origins must be unique and include the entry URL origin');
  }

  exactKeys(input.action, ['arguments', 'intent', 'resource', 'semantics', 'tier'], 'action');
  if (!TIERS.has(input.action.tier)) throw new DevActionManifestError('dev_manifest_tier_invalid', 'action.tier is invalid');
  const tier = input.action.tier;
  const account = validateAccount(input.target.account, tier);
  const entryOrigin = new URL(entryUrl).origin;
  if (account.kind === 'public_credential_free'
    && (new URL(entryUrl).protocol !== 'https:' || account.opaqueId !== `public:${entryOrigin}`)) {
    throw new DevActionManifestError(
      'dev_manifest_account_invalid',
      'public credential-free account binding must name the exact HTTPS entry origin',
    );
  }
  const intent = boundedString(input.action.intent, 'action.intent');
  const args = typedArguments(input.action.arguments);
  exactKeys(input.action.resource, ['class', 'maximumCardinality'], 'action.resource');
  const resourceClass = boundedString(input.action.resource.class, 'action.resource.class', 256);
  if (!Number.isInteger(input.action.resource.maximumCardinality)
    || input.action.resource.maximumCardinality < 1 || input.action.resource.maximumCardinality > 100) {
    throw new DevActionManifestError('dev_manifest_cardinality_invalid', 'resource.maximumCardinality must be 1-100');
  }

  exactKeys(input.action.semantics, [
    'declarationEvidenceSha256',
    'externalConsequence',
    'financialValue',
    'finality',
    'mode',
  ], 'action.semantics');
  const semantics = input.action.semantics;
  if (!['read', 'dry_run', 'validation', 'no_op', 'idempotent_write', 'reversible_write', 'consequential'].includes(semantics.mode)) {
    throw new DevActionManifestError('dev_manifest_semantics_invalid', 'action.semantics.mode is unsupported');
  }
  if (typeof semantics.externalConsequence !== 'boolean' || typeof semantics.financialValue !== 'boolean'
    || !['none', 'temporary', 'final'].includes(semantics.finality)) {
    throw new DevActionManifestError('dev_manifest_semantics_invalid', 'action semantics must explicitly classify consequence, financial value, and finality');
  }
  if (semantics.declarationEvidenceSha256 !== null && !SHA256_HEX.test(semantics.declarationEvidenceSha256 ?? '')) {
    throw new DevActionManifestError('dev_manifest_semantics_invalid', 'declaration evidence must be null or SHA-256 hex');
  }

  exactKeys(input.limits, ['maximumEffects', 'maximumMutationDispatches'], 'limits');
  if (!Number.isInteger(input.limits.maximumMutationDispatches) || input.limits.maximumMutationDispatches < 0
    || input.limits.maximumMutationDispatches > 1 || !Number.isInteger(input.limits.maximumEffects)
    || input.limits.maximumEffects < 0 || input.limits.maximumEffects > 1) {
    throw new DevActionManifestError('dev_manifest_limits_invalid', 'dev v1 permits at most one mutation dispatch and one effect');
  }
  exactKeys(input.evidence, ['afterReadback', 'beforeReadback', 'exactStateEquality', 'independentReadback'], 'evidence');
  if (!Object.values(input.evidence).every(value => typeof value === 'boolean')) {
    throw new DevActionManifestError('dev_manifest_evidence_invalid', 'all evidence obligations must be booleans');
  }
  exactKeys(input.approval, ['mode', 'required'], 'approval');
  if (typeof input.approval.required !== 'boolean' || !['none', 'exact_challenge'].includes(input.approval.mode)) {
    throw new DevActionManifestError('dev_manifest_approval_invalid', 'approval policy is invalid');
  }
  if (!Number.isSafeInteger(input.expiresMs) || input.expiresMs <= nowMs
    || input.expiresMs - nowMs > MAX_MANIFEST_LIFETIME_MS) {
    throw new DevActionManifestError('dev_manifest_expiry_invalid', 'manifest must expire within the next 24 hours');
  }

  if (tier === 'D0') {
    if (semantics.mode !== 'read' || semantics.externalConsequence || semantics.financialValue
      || semantics.finality !== 'none' || input.limits.maximumMutationDispatches !== 0
      || input.limits.maximumEffects !== 0 || input.approval.required || input.approval.mode !== 'none') {
      throw new DevActionManifestError('dev_d0_policy_refused', 'D0 is read-only and carries no mutation or approval authority');
    }
  } else if (tier === 'D1') {
    if (!D1_MODES.has(semantics.mode) || !SHA256_HEX.test(semantics.declarationEvidenceSha256 ?? '')
      || semantics.externalConsequence || semantics.financialValue || semantics.finality !== 'none'
      || input.action.resource.maximumCardinality !== 1
      || input.limits.maximumMutationDispatches !== 1 || input.limits.maximumEffects !== 0
      || !input.evidence.beforeReadback || !input.evidence.afterReadback
      || !input.evidence.independentReadback || !input.evidence.exactStateEquality
      || !input.approval.required || input.approval.mode !== 'exact_challenge') {
      throw new DevActionManifestError('dev_d1_policy_refused', 'D1 requires declared no-effect semantics, one bounded request, exact before/after independent readback, and exact approval');
    }
  } else if (tier === 'D2') {
    if (input.schema !== 'apc-dev-action-manifest.v2') {
      throw new DevActionManifestError('dev_tier_not_enabled', 'D2 requires the proof-bearing v2 manifest');
    }
    if (semantics.mode !== 'idempotent_write'
      || !SHA256_HEX.test(semantics.declarationEvidenceSha256 ?? '')
      || semantics.externalConsequence !== true || semantics.financialValue
      || semantics.finality !== 'temporary'
      || input.action.resource.maximumCardinality !== 1
      || input.limits.maximumMutationDispatches !== 1 || input.limits.maximumEffects !== 1
      || !input.evidence.beforeReadback || !input.evidence.afterReadback
      || !input.evidence.independentReadback || input.evidence.exactStateEquality
      || !input.approval.required || input.approval.mode !== 'exact_challenge') {
      throw new DevActionManifestError(
        'dev_d2_policy_refused',
        'D2 requires one temporary idempotent effect, exact approval, and independent before/after readback',
      );
    }
  } else if (tier === 'D3') {
    if (input.schema !== 'apc-dev-action-manifest.v3') {
      throw new DevActionManifestError('dev_tier_not_enabled', 'D3 requires the lifecycle-bound v3 manifest');
    }
    if (!['idempotent_write', 'reversible_write'].includes(semantics.mode)
      || !SHA256_HEX.test(semantics.declarationEvidenceSha256 ?? '')
      || semantics.externalConsequence !== true || semantics.financialValue
      || semantics.finality !== 'temporary'
      || input.action.resource.maximumCardinality !== 1
      || input.limits.maximumMutationDispatches !== 1 || input.limits.maximumEffects !== 1
      || !input.evidence.beforeReadback || !input.evidence.afterReadback
      || !input.evidence.independentReadback || input.evidence.exactStateEquality
      || !input.approval.required || input.approval.mode !== 'exact_challenge') {
      throw new DevActionManifestError(
        'dev_d3_policy_refused',
        'D3 requires one temporary lifecycle-bound effect, exact approval, a compiled freshness guard, and independent before/after readback',
      );
    }
    exactKeys(input.lifecycle, ['effectNodeId', 'graphDigest', 'lifecycleDigest', 'settlementDigest'], 'lifecycle');
    for (const [field, value] of Object.entries(input.lifecycle)) {
      if ((field === 'effectNodeId' && (typeof value !== 'string' || value.length === 0 || value.length > 128))
        || (field !== 'effectNodeId' && !SHA256_HEX.test(value ?? ''))) {
        throw new DevActionManifestError('dev_d3_lifecycle_invalid', `lifecycle.${field} is invalid`);
      }
    }
    if (semantics.declarationEvidenceSha256 !== input.lifecycle.lifecycleDigest) {
      throw new DevActionManifestError(
        'dev_d3_lifecycle_invalid',
        'D3 declaration evidence must be the exact compiled lifecycle digest',
      );
    }
  } else {
    throw new DevActionManifestError('dev_tier_not_enabled', `${tier} is intentionally closed in the current dev lane`);
  }

  let idempotencyProof = null;
  if (tier === 'D2') {
    try {
      idempotencyProof = verifyIdempotencyContractProof(input.idempotencyProof, { trustedKeyIds, nowMs });
    } catch (error) {
      throw new DevActionManifestError(error.code ?? 'idempotency_proof_invalid', error.message);
    }
    const proofBody = idempotencyProof.body;
    if (canonicalJson(proofBody.scope.accountBinding) !== canonicalJson(account)
      || proofBody.contract.operation.origin !== new URL(entryUrl).origin
      || proofBody.contract.operation.resourceClass !== resourceClass
      || proofBody.expiresMs < input.expiresMs
      || semantics.declarationEvidenceSha256 !== idempotencyProof.contractDigest) {
      throw new DevActionManifestError(
        'dev_d2_proof_scope_mismatch',
        'D2 proof does not cover the manifest account, origin, resource, lifetime, and declaration root',
      );
    }
  }

  const body = {
    schema: input.schema,
    target: { entryUrl, allowedOrigins, account },
    action: {
      tier,
      intent,
      arguments: args,
      resource: { class: resourceClass, maximumCardinality: input.action.resource.maximumCardinality },
      semantics: {
        mode: semantics.mode,
        externalConsequence: semantics.externalConsequence,
        financialValue: semantics.financialValue,
        finality: semantics.finality,
        declarationEvidenceSha256: semantics.declarationEvidenceSha256,
      },
    },
    limits: { ...input.limits },
    evidence: { ...input.evidence },
    approval: { ...input.approval },
    expiresMs: input.expiresMs,
    ...(tier === 'D2' ? { idempotencyProof: input.idempotencyProof } : {}),
    ...(tier === 'D3' ? { lifecycle: { ...input.lifecycle } } : {}),
  };
  const manifestDigest = sha256(canonicalJson(body));
  return {
    body,
    manifestDigest,
    argumentDigest: sha256(canonicalJson(args)),
    idempotencyProof,
  };
}

export function bindDevManifestInvocation(validatedManifest, {
  url,
  intent,
  arguments: suppliedArguments,
  session,
} = {}) {
  if (!validatedManifest?.body || !SHA256_HEX.test(validatedManifest.manifestDigest ?? '')) {
    throw new DevActionManifestError('dev_manifest_unvalidated', 'dev execution requires a validated manifest');
  }
  let entryUrl;
  try {
    entryUrl = new URL(url).href;
  } catch {
    throw new DevActionManifestError('dev_manifest_url_invalid', 'execution URL is invalid');
  }
  const manifest = validatedManifest.body;
  if (entryUrl !== manifest.target.entryUrl || intent !== manifest.action.intent
    || canonicalJson(suppliedArguments) !== canonicalJson(manifest.action.arguments)) {
    throw new DevActionManifestError('dev_manifest_invocation_mismatch', 'URL, intent, or typed arguments differ from the exact manifest');
  }
  if (!session || session.origin !== new URL(entryUrl).origin
    || canonicalJson(session.accountBinding ?? null) !== canonicalJson(manifest.target.account)) {
    throw new DevActionManifestError('dev_manifest_account_mismatch', 'mediated session is not the exact account and origin named by the manifest');
  }
  return true;
}

export function decideDevAction({
  validatedManifest,
  capabilityId,
  capabilityBody,
  mutationOperation,
  mutationRequest,
  session,
  idempotencyIdentity = null,
  authenticatedAdapterAdmission = null,
  nowMs = Date.now(),
} = {}) {
  if (!validatedManifest?.body || !SHA256_HEX.test(validatedManifest.manifestDigest ?? '')) {
    throw new DevActionManifestError('dev_manifest_unvalidated', 'dev policy requires a validated manifest');
  }
  const manifest = validatedManifest.body;
  if (!['D1', 'D2', 'D3'].includes(manifest.action.tier)) {
    throw new DevActionManifestError('dev_action_engine_tier_invalid', 'verified-action engine accepts D1, proof-gated D2, and lifecycle-bound D3 manifests');
  }
  if (nowMs > manifest.expiresMs) throw new DevActionManifestError('dev_manifest_expired', 'dev manifest has expired');
  if (manifest.target.entryUrl !== session.entryUrl && manifest.target.entryUrl !== session.entryUrl?.href) {
    const sessionEntryOrigin = session.origin;
    if (new URL(manifest.target.entryUrl).origin !== sessionEntryOrigin) {
      throw new DevActionManifestError('dev_manifest_session_mismatch', 'manifest entry URL is outside the mediated session');
    }
  }
  if (!manifest.target.allowedOrigins.includes(capabilityBody.origin)
    || new URL(mutationRequest.url).origin !== capabilityBody.origin) {
    throw new DevActionManifestError('dev_manifest_origin_mismatch', 'compiled action destination is outside the manifest origin allowlist');
  }
  if (canonicalJson(session.accountBinding ?? null) !== canonicalJson(manifest.target.account)) {
    throw new DevActionManifestError('dev_manifest_account_mismatch', 'mediated session account does not match the manifest account binding');
  }
  if (capabilityBody.effectModel.classification !== 'candidate_mutation'
    || mutationOperation.role !== 'mutation' || ['GET', 'HEAD'].includes(mutationRequest.method)) {
    throw new DevActionManifestError('dev_manifest_operation_mismatch', 'compiled operation is not the one bounded mutation required by the dev action manifest');
  }
  if (manifest.action.tier === 'D2'
    && (!idempotencyIdentity
      || idempotencyIdentity.schema !== 'apc-idempotency-identity.v1'
      || idempotencyIdentity.proofId !== validatedManifest.idempotencyProof?.proofId
      || idempotencyIdentity.contractDigest !== validatedManifest.idempotencyProof?.contractDigest
      || idempotencyIdentity.automaticRedispatch !== false)) {
    throw new DevActionManifestError('dev_d2_idempotency_binding_invalid', 'D2 requires an exact proof-bound idempotency identity');
  }
  if (manifest.action.tier === 'D2' && authenticatedAdapterAdmission !== null) {
    try {
      validateAuthenticatedAdapterCapabilityBinding(authenticatedAdapterAdmission);
    } catch (error) {
      throw new DevActionManifestError(
        'authenticated_adapter_policy_binding_invalid',
        error.message,
      );
    }
    if (authenticatedAdapterAdmission.schema
      !== 'apc-authenticated-action-adapter-capability-binding.v1'
      || authenticatedAdapterAdmission.boundManifestDigest
        !== validatedManifest.manifestDigest
      || authenticatedAdapterAdmission.idempotencyIdentityId
        !== idempotencyIdentity.identityId) {
      throw new DevActionManifestError(
        'authenticated_adapter_policy_binding_invalid',
        'D2 policy input is detached from its authenticated action admission',
      );
    }
  }
  if (manifest.action.tier === 'D3') {
    const lifecycle = manifest.lifecycle;
    const lifecycleRole = capabilityBody.effectModel?.lifecycleEffectRole;
    const declaredLifecycle = capabilityBody.lifecyclePlan?.schema
      === 'apc-operation-graph-declared-lifecycle.v1';
    const roleClass = new Map(declaredLifecycle ? [
      ['provision', 'reversible_write'],
      ['mutate', 'reversible_write'],
      ['compensate', 'idempotent_write'],
      ['cleanup', 'idempotent_write'],
    ] : [
      ['provision', 'idempotent_write'],
      ['mutate', 'reversible_write'],
      ['compensate', 'idempotent_write'],
      ['cleanup', 'idempotent_write'],
    ]);
    const capabilityAdmission = capabilityBody.adapterAdmission ?? null;
    const expectedPolicyVersion = declaredLifecycle
      ? capabilityAdmission
        ? 'verified-action-declared-lifecycle-authenticated-adapter-v1'
        : 'verified-action-declared-lifecycle-v1'
      : capabilityAdmission
        ? 'verified-action-lifecycle-authenticated-adapter-v1'
        : 'verified-action-lifecycle-v1';
    if (capabilityBody.securityPolicyVersion !== expectedPolicyVersion
      || capabilityBody.effectModel?.riskTier !== 'D3'
      || capabilityBody.lifecyclePlan?.lifecycleDigest !== lifecycle.lifecycleDigest
      || capabilityBody.operationGraph?.graphDigest !== lifecycle.graphDigest
      || capabilityBody.lifecyclePhase?.effectNodeId !== lifecycle.effectNodeId
      || capabilityBody.settlementPlan?.settlementDigest !== lifecycle.settlementDigest
      || !roleClass.has(lifecycleRole)
      || roleClass.get(lifecycleRole) !== capabilityBody.effectModel?.graphEffectClass
      || capabilityBody.effectModel?.graphEffectClass !== manifest.action.semantics.mode) {
      throw new DevActionManifestError(
        'dev_d3_lifecycle_binding_invalid',
        'D3 manifest does not bind the exact compiled lifecycle capability and effect role',
      );
    }
    if ((capabilityAdmission === null) !== (authenticatedAdapterAdmission === null)
      || (capabilityAdmission !== null
        && canonicalJson(capabilityAdmission) !== canonicalJson(authenticatedAdapterAdmission))) {
      throw new DevActionManifestError(
        'authenticated_adapter_policy_binding_invalid',
        'D3 policy input is detached from its authenticated adapter admission',
      );
    }
  }
  const decisionInput = {
    schema: 'apc-dev-policy-input.v1',
    principal: manifest.target.account,
    action: {
      tier: manifest.action.tier,
      mode: manifest.action.semantics.mode,
      intentSha256: sha256(manifest.action.intent),
      argumentDigest: validatedManifest.argumentDigest,
    },
    resource: {
      origin: capabilityBody.origin,
      class: manifest.action.resource.class,
      maximumCardinality: manifest.action.resource.maximumCardinality,
    },
    context: {
      manifestDigest: validatedManifest.manifestDigest,
      capabilityId,
      operationId: mutationOperation.id,
      requestDigest: mutationRequest.requestDigest,
      sessionScopeId: capabilityBody.sessionScopeId,
      declarationEvidenceSha256: manifest.action.semantics.declarationEvidenceSha256,
      expiresMs: manifest.expiresMs,
      idempotencyIdentityId: idempotencyIdentity?.identityId ?? null,
      idempotencyProofId: idempotencyIdentity?.proofId ?? null,
      ...(authenticatedAdapterAdmission ? {
        adapterAdmissionId: authenticatedAdapterAdmission.admissionId,
        adapterValidationId: authenticatedAdapterAdmission.validationId,
        adapterAdmissionDigest: sha256(canonicalJson(authenticatedAdapterAdmission)),
        adapterOwnerGenerationDigest: authenticatedAdapterAdmission.ownerGenerationDigest,
        adapterSessionScopeDigest: authenticatedAdapterAdmission.sessionScopeDigest,
        adapterAccountBindingDigest: authenticatedAdapterAdmission.accountBindingDigest,
        adapterPreconditionRequestDigest:
          authenticatedAdapterAdmission.precondition.requestDigest,
        adapterPreconditionResponseSha256:
          authenticatedAdapterAdmission.precondition.responseSha256,
      } : {}),
    },
  };
  const decisionDigest = sha256(canonicalJson(decisionInput));
  return {
    schema: 'apc-dev-policy-decision.v1',
    decisionId: `decision_sha256:${decisionDigest}`,
    decision: 'admit',
    tier: manifest.action.tier,
    manifestDigest: validatedManifest.manifestDigest,
    inputDigest: decisionDigest,
    obligations: {
      maximumMutationDispatches: 1,
      maximumEffects: ['D2', 'D3'].includes(manifest.action.tier) ? 1 : 0,
      exactApproval: true,
      independentBeforeAfterReadback: true,
      exactStateEquality: manifest.action.tier === 'D1',
      ...(manifest.action.tier === 'D2' ? {
        proofBoundIdempotency: true,
        automaticRedispatch: false,
        ...(authenticatedAdapterAdmission ? {
          authenticatedAdapterValidationConsumed: true,
          liveOwnerBound: true,
          providerProofRequalified: true,
        } : {}),
      } : {}),
      ...(manifest.action.tier === 'D3' ? {
        lifecycleBound: true,
        ...(capabilityBody.lifecyclePlan?.schema === 'apc-operation-graph-declared-lifecycle.v1'
          ? { freshOwnedStateGuarded: true }
          : { generationGuarded: true }),
        automaticAdvance: false,
        automaticRedispatch: false,
        ...(authenticatedAdapterAdmission ? {
          authenticatedAdapterValidationConsumed: true,
          liveOwnerBound: true,
        } : {}),
      } : {}),
    },
  };
}

function chainEvent(previousEventDigest, ordinal, kind, payload) {
  const payloadDigest = sha256(canonicalJson(payload));
  const eventDigest = sha256(canonicalJson({ ordinal, kind, payloadDigest, previousEventDigest }));
  return { ordinal, kind, payload, payloadDigest, previousEventDigest, eventDigest };
}

export function createActionEvidenceLoop({
  decision,
  capabilityId,
  operationId,
  intention,
  request,
  approval,
  before,
  response,
  stateChange,
  readback,
  settlement,
  continuationCursor,
} = {}) {
  if (decision?.schema !== 'apc-dev-policy-decision.v1' || decision.decision !== 'admit') {
    throw new DevActionManifestError('dev_evidence_decision_invalid', 'evidence loop requires an admitted dev decision');
  }
  const ordered = [
    ['intended_action', intention],
    ['authorized_request', { ...request, approval }],
    ['before_observation', before],
    ['response', response],
    ['state_change', stateChange],
    ['independent_readback', readback],
    ['settlement', settlement],
  ];
  const events = [];
  let previousEventDigest = sha256(canonicalJson({
    schema: 'apc-action-evidence-loop.v1',
    decisionId: decision.decisionId,
    manifestDigest: decision.manifestDigest,
    capabilityId,
    operationId,
  }));
  for (const [kind, payload] of ordered) {
    const event = chainEvent(previousEventDigest, events.length, kind, payload);
    events.push(event);
    previousEventDigest = event.eventDigest;
  }
  const rootDigest = sha256(canonicalJson({
    decisionId: decision.decisionId,
    manifestDigest: decision.manifestDigest,
    capabilityId,
    operationId,
    continuationCursor,
    eventDigests: events.map(event => event.eventDigest),
  }));
  return {
    schema: 'apc-action-evidence-loop.v1',
    decisionId: decision.decisionId,
    manifestDigest: decision.manifestDigest,
    capabilityId,
    operationId,
    continuationCursor,
    events,
    rootDigest,
  };
}

export function validateActionEvidenceLoop(loop) {
  if (!loop || loop.schema !== 'apc-action-evidence-loop.v1'
    || !/^decision_sha256:[a-f0-9]{64}$/u.test(loop.decisionId ?? '')
    || !SHA256_HEX.test(loop.manifestDigest ?? '')
    || typeof loop.capabilityId !== 'string' || typeof loop.operationId !== 'string'
    || !Array.isArray(loop.events) || loop.events.length !== 7
    || !SHA256_HEX.test(loop.rootDigest ?? '')) {
    throw new DevActionManifestError('dev_evidence_loop_invalid', 'evidence loop envelope is invalid');
  }
  let previousEventDigest = sha256(canonicalJson({
    schema: loop.schema,
    decisionId: loop.decisionId,
    manifestDigest: loop.manifestDigest,
    capabilityId: loop.capabilityId,
    operationId: loop.operationId,
  }));
  for (let ordinal = 0; ordinal < loop.events.length; ordinal += 1) {
    const event = loop.events[ordinal];
    if (!event || event.ordinal !== ordinal || typeof event.kind !== 'string'
      || event.previousEventDigest !== previousEventDigest) {
      throw new DevActionManifestError('dev_evidence_chain_invalid', 'evidence event ordering or predecessor is invalid');
    }
    const payloadDigest = sha256(canonicalJson(event.payload));
    const eventDigest = sha256(canonicalJson({ ordinal, kind: event.kind, payloadDigest, previousEventDigest }));
    if (event.payloadDigest !== payloadDigest || event.eventDigest !== eventDigest) {
      throw new DevActionManifestError('dev_evidence_chain_invalid', 'evidence event digest is invalid');
    }
    previousEventDigest = eventDigest;
  }
  const rootDigest = sha256(canonicalJson({
    decisionId: loop.decisionId,
    manifestDigest: loop.manifestDigest,
    capabilityId: loop.capabilityId,
    operationId: loop.operationId,
    continuationCursor: loop.continuationCursor,
    eventDigests: loop.events.map(event => event.eventDigest),
  }));
  if (rootDigest !== loop.rootDigest) {
    throw new DevActionManifestError('dev_evidence_root_invalid', 'evidence loop root digest is invalid');
  }
  return true;
}
