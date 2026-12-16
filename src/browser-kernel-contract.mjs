import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

export const BROWSER_KERNEL_FLOW_GRANT_SCHEMA = 'apc-browser-kernel-flow-grant.v1';
export const BROWSER_KERNEL_OBSERVATION_SCHEMA = 'apc-browser-kernel-observation.v2';
export const BROWSER_KERNEL_TARGET_REVALIDATION_SCHEMA =
  'apc-browser-kernel-target-revalidation.v1';
export const BROWSER_KERNEL_EVENT_SCHEMA = 'apc-browser-kernel-event.v1';
export const BROWSER_KERNEL_PERFORMANCE_SCHEMA = 'apc-browser-kernel-performance.v1';

// A login flow may consume at most three separately authorized factor grants:
// the initial OTP plus two human-supplied retries after explicit rejection.
// Credential authority remains strictly one-use.
export const BROWSER_KERNEL_MAX_FACTOR_DISPATCHES = 3;

export const BROWSER_KERNEL_SEMANTIC_STATES = Object.freeze([
  'credential_form',
  'factor_selection',
  'otp_challenge',
  'factor_rejected',
  'push_wait',
  'webauthn_challenge',
  'authenticated_application',
  'public_application',
  'captcha',
  'automation_blocked',
  'unknown',
]);

export const BROWSER_KERNEL_POC_BUDGETS = Object.freeze({
  commands: 512,
  observations: 256,
  egressRequests: 2_048,
  wireBytes: 256 * 1024 * 1024,
  topLevelCommits: 16,
  redirects: 32,
  semanticActions: 48,
  credentialDispatches: 1,
  factorDispatches: BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
  applicationMutations: 0,
  contexts: 1,
  pages: 2,
  frames: 32,
  workers: 36,
  openSockets: 8,
  rssBytes: 2 * 1024 * 1024 * 1024,
  pids: 256,
  profileBytes: 512 * 1024 * 1024,
  wallTimeMs: 5 * 60 * 1_000,
  // Federated login applications can spend most of a minute loading and
  // defining their component controls after the credential redirect. This
  // remains bounded by the private transport's fixed one-minute RPC ceiling.
  commandDeadlineMs: 60 * 1_000,
  actionDeadlineMs: 10 * 1_000,
  teardownDeadlineMs: 5 * 1_000,
});

export const BROWSER_KERNEL_HARD_BUDGETS = Object.freeze({
  commands: 4_096,
  observations: 4_096,
  egressRequests: 16_384,
  wireBytes: 2 * 1024 * 1024 * 1024,
  topLevelCommits: 128,
  redirects: 256,
  semanticActions: 512,
  credentialDispatches: 1,
  factorDispatches: BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
  applicationMutations: 64,
  contexts: 1,
  pages: 8,
  frames: 128,
  workers: 256,
  openSockets: 128,
  rssBytes: 8 * 1024 * 1024 * 1024,
  pids: 1_024,
  profileBytes: 2 * 1024 * 1024 * 1024,
  wallTimeMs: 60 * 60 * 1_000,
  commandDeadlineMs: 5 * 60 * 1_000,
  actionDeadlineMs: 60 * 1_000,
  teardownDeadlineMs: 30 * 1_000,
});

export const BROWSER_KERNEL_COUNTER_KEYS = Object.freeze([
  'contexts',
  'pages',
  'frames',
  'workers',
  'openSockets',
  'topLevelCommits',
  'redirects',
  'egressRequests',
  'wireBytes',
  'credentialDispatches',
  'factorDispatches',
  'applicationMutations',
  'rssBytes',
  'pids',
  'profileBytes',
]);

const BUDGET_KEYS = Object.freeze(Object.keys(BROWSER_KERNEL_POC_BUDGETS));
const EFFECT_CLASSES = new Set(['authentication', 'read', 'reversible', 'consequential']);
const ACTION_CLASSES = new Set([
  'credential', 'factor_selection', 'factor', 'read', 'application',
]);
const ACTIONABILITY_CLASSES = new Set(['atomic_dispatch', 'activation']);
const OBSERVATION_OUTCOMES = new Set(['state', 'error', 'crash']);
const AUTHENTICATION_EVIDENCE_CLASS = 'credential_causal_effective_fresh_session';
const REFERENCE_KINDS = new Set(['field', 'control', 'frame', 'page']);
const REFERENCE_PURPOSES = new Set([
  'username', 'password', 'submit_credentials', 'select_otp', 'select_push',
  'select_webauthn', 'otp', 'submit_factor', 'continue', 'fresh_read',
  'follow_read',
]);
const REFERENCE_ACTIONS = new Set(['fill', 'activate']);
const REFERENCE_GRANT_CLASSES = new Set([
  'username', 'password', 'otp', 'webauthn_assertion',
]);
const ACTION_REFERENCE_PURPOSES = new Map([
  ['credential', new Set(['username', 'password', 'submit_credentials'])],
  ['factor_selection', new Set([
    'select_otp', 'select_push', 'select_webauthn', 'continue',
  ])],
  ['factor', new Set(['select_push', 'otp', 'submit_factor', 'continue'])],
  ['read', new Set(['continue', 'fresh_read', 'follow_read'])],
  ['application', new Set(['continue'])],
]);
const FILL_GRANT_BY_PURPOSE = new Map([
  ['username', 'username'],
  ['password', 'password'],
  ['otp', 'otp'],
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');
const digest = (domain, value) => sha256(`${domain}\0${canonicalJson(value)}`);

export class BrowserKernelContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelContractError';
    this.code = code;
  }
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    throw new BrowserKernelContractError(
      'browser_kernel_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function checkedUuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    throw new BrowserKernelContractError(
      'browser_kernel_identity_invalid',
      `${field} must be a UUID`,
    );
  }
  return value;
}

function checkedSha256(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    throw new BrowserKernelContractError(
      'browser_kernel_commitment_invalid',
      `${field} must be a lowercase SHA-256 commitment${nullable ? ' or null' : ''}`,
    );
  }
  return value;
}

function checkedSafeId(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    throw new BrowserKernelContractError(
      'browser_kernel_identifier_invalid',
      `${field} must be a bounded identifier${nullable ? ' or null' : ''}`,
    );
  }
  return value;
}

function checkedInteger(value, field, { minimum = 0, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new BrowserKernelContractError(
      'browser_kernel_number_invalid',
      `${field} must be an integer from ${minimum} through ${maximum}`,
    );
  }
  return value;
}

function frozenRecord(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozenRecord));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, frozenRecord(item)]),
  ));
}

function checkedAuthenticationJournalAttemptIds(value) {
  if (!Array.isArray(value) || value.length !== 3) {
    throw new BrowserKernelContractError(
      'browser_kernel_authentication_verification_invalid',
      'journalAttemptIds must contain exactly three ordered attempts',
    );
  }
  const normalized = value.map((attemptId, index) => (
    checkedUuid(attemptId, `journalAttemptIds[${index}]`)
  ));
  if (new Set(normalized).size !== normalized.length) {
    throw new BrowserKernelContractError(
      'browser_kernel_authentication_verification_invalid',
      'journalAttemptIds must contain three distinct attempts in transaction order',
    );
  }
  return Object.freeze(normalized);
}

export function validateBrowserKernelBudgets(budgets) {
  exactKeys(budgets, BUDGET_KEYS, 'browser kernel budgets');
  const normalized = {};
  for (const key of BUDGET_KEYS) {
    normalized[key] = checkedInteger(budgets[key], `budgets.${key}`, {
      minimum: ['credentialDispatches', 'factorDispatches', 'applicationMutations']
        .includes(key) ? 0 : 1,
      maximum: BROWSER_KERNEL_HARD_BUDGETS[key],
    });
  }
  return frozenRecord(normalized);
}

export function browserKernelFlowGrantDigest(grant) {
  const normalized = validateBrowserKernelFlowGrant(grant);
  return digest('APC-BROWSER-KERNEL-FLOW-GRANT-V1', normalized);
}

export function validateBrowserKernelFlowGrant(grant, { nowMs = null } = {}) {
  exactKeys(grant, [
    'schema',
    'leaseId',
    'flowId',
    'principalScopeSha256',
    'targetOriginSha256',
    'intentSha256',
    'effectClass',
    'authoritySha256',
    'policySha256',
    'capabilityProfileSha256',
    'componentSetSha256',
    'imageSha256',
    'issuedAtMs',
    'expiresAtMs',
    'budgets',
    'browserAuthority',
  ], 'browser kernel flow grant');
  if (grant.schema !== BROWSER_KERNEL_FLOW_GRANT_SCHEMA
    || grant.browserAuthority !== false
    || !EFFECT_CLASSES.has(grant.effectClass)) {
    throw new BrowserKernelContractError(
      'browser_kernel_flow_grant_invalid',
      'browser kernel flow grant header or authority boundary is invalid',
    );
  }
  const budgets = validateBrowserKernelBudgets(grant.budgets);
  const normalized = {
    schema: BROWSER_KERNEL_FLOW_GRANT_SCHEMA,
    leaseId: checkedUuid(grant.leaseId, 'leaseId'),
    flowId: checkedUuid(grant.flowId, 'flowId'),
    principalScopeSha256: checkedSha256(grant.principalScopeSha256, 'principalScopeSha256'),
    targetOriginSha256: checkedSha256(grant.targetOriginSha256, 'targetOriginSha256'),
    intentSha256: checkedSha256(grant.intentSha256, 'intentSha256'),
    effectClass: grant.effectClass,
    authoritySha256: checkedSha256(grant.authoritySha256, 'authoritySha256'),
    policySha256: checkedSha256(grant.policySha256, 'policySha256'),
    capabilityProfileSha256: checkedSha256(
      grant.capabilityProfileSha256, 'capabilityProfileSha256',
    ),
    componentSetSha256: checkedSha256(grant.componentSetSha256, 'componentSetSha256'),
    imageSha256: checkedSha256(grant.imageSha256, 'imageSha256'),
    issuedAtMs: checkedInteger(grant.issuedAtMs, 'issuedAtMs'),
    expiresAtMs: checkedInteger(grant.expiresAtMs, 'expiresAtMs'),
    budgets,
    browserAuthority: false,
  };
  if (['authentication', 'read'].includes(normalized.effectClass)
    && normalized.budgets.applicationMutations !== 0) {
    throw new BrowserKernelContractError(
      'browser_kernel_flow_grant_effect_budget_invalid',
      'authentication and read flows cannot carry application-mutation budget',
    );
  }
  if (normalized.expiresAtMs <= normalized.issuedAtMs
    || normalized.expiresAtMs - normalized.issuedAtMs > budgets.wallTimeMs) {
    throw new BrowserKernelContractError(
      'browser_kernel_flow_grant_lifetime_invalid',
      'flow grant lifetime must be positive and inside its wall-time budget',
    );
  }
  if (nowMs !== null && (!Number.isSafeInteger(nowMs) || nowMs < normalized.issuedAtMs
    || nowMs >= normalized.expiresAtMs)) {
    throw new BrowserKernelContractError(
      'browser_kernel_flow_grant_not_current',
      'flow grant is not current at the trusted time',
    );
  }
  return frozenRecord(normalized);
}

export function validateBrowserKernelActionGrant(grant, {
  nowMs = null,
  flowGrant = null,
} = {}) {
  exactKeys(grant, [
    'schema',
    'attemptId',
    'leaseId',
    'actionClass',
    'inputSha256',
    'authoritySha256',
    'issuedAtMs',
    'expiresAtMs',
    'oneUse',
    'browserAuthority',
  ], 'browser kernel action grant');
  const normalized = {
    schema: grant.schema,
    attemptId: checkedUuid(grant.attemptId, 'attemptId'),
    leaseId: checkedUuid(grant.leaseId, 'leaseId'),
    actionClass: grant.actionClass,
    inputSha256: checkedSha256(grant.inputSha256, 'inputSha256'),
    authoritySha256: checkedSha256(grant.authoritySha256, 'authoritySha256'),
    issuedAtMs: checkedInteger(grant.issuedAtMs, 'issuedAtMs'),
    expiresAtMs: checkedInteger(grant.expiresAtMs, 'expiresAtMs'),
    oneUse: grant.oneUse,
    browserAuthority: grant.browserAuthority,
  };
  if (normalized.schema !== 'apc-browser-kernel-action-grant.v1'
    || !ACTION_CLASSES.has(normalized.actionClass)
    || normalized.oneUse !== true
    || normalized.browserAuthority !== false
    || normalized.expiresAtMs <= normalized.issuedAtMs) {
    throw new BrowserKernelContractError(
      'browser_kernel_action_grant_invalid',
      'browser kernel action grant header, class, lifetime, or authority boundary is invalid',
    );
  }
  if (flowGrant !== null) {
    const flow = validateBrowserKernelFlowGrant(flowGrant);
    if (normalized.leaseId !== flow.leaseId
      || normalized.authoritySha256 !== flow.authoritySha256
      || normalized.issuedAtMs < flow.issuedAtMs
      || normalized.expiresAtMs > flow.expiresAtMs) {
      throw new BrowserKernelContractError(
        'browser_kernel_action_grant_binding_invalid',
        'action grant differs from its flow lease, authority, or lifetime',
      );
    }
  }
  if (nowMs !== null && (!Number.isSafeInteger(nowMs)
    || nowMs < normalized.issuedAtMs || nowMs >= normalized.expiresAtMs)) {
    throw new BrowserKernelContractError(
      'browser_kernel_action_grant_not_current',
      'action grant is not current at the trusted time',
    );
  }
  return frozenRecord(normalized);
}

export function browserKernelActionGrantDigest(grant) {
  const normalized = validateBrowserKernelActionGrant(grant);
  return digest('APC-BROWSER-KERNEL-ACTION-GRANT-V1', normalized);
}

export function validateBrowserKernelAttemptPreparation(preparation, {
  attemptId,
  leaseId,
  actionClass,
  actionGrantSha256,
  revalidationSha256,
  observation,
  nowMs,
} = {}) {
  exactKeys(preparation, [
    'schema',
    'attemptId',
    'leaseId',
    'actionClass',
    'observationSha256',
    'originHmacSha256',
    'pathHmacSha256',
    'actionGrantSha256',
    'revalidationSha256',
    'bindings',
    'browserAuthority',
  ], 'browser kernel attempt preparation');
  if (!Array.isArray(preparation.bindings) || preparation.bindings.length < 1
    || preparation.bindings.length > 8) {
    throw new BrowserKernelContractError(
      'browser_kernel_attempt_preparation_invalid',
      'attempt preparation requires one through eight control bindings',
    );
  }
  const normalizedObservation = observation === undefined
    ? null : validateNormalizedBrowserKernelObservation(observation);
  const allowedPurposes = ACTION_REFERENCE_PURPOSES.get(preparation.actionClass);
  const seen = new Set();
  const bindings = preparation.bindings.map((binding, index) => {
    exactKeys(binding, ['refId', 'epoch'], `bindings[${index}]`);
    const normalized = {
      refId: checkedSafeId(binding.refId, `bindings[${index}].refId`),
      epoch: checkedInteger(binding.epoch, `bindings[${index}].epoch`, { minimum: 1 }),
    };
    const reference = normalizedObservation?.references.find(item => item.refId === normalized.refId);
    if (seen.has(normalized.refId) || normalizedObservation && (
      !reference || reference.kind !== 'control' || reference.epoch !== normalized.epoch
      || !allowedPurposes?.has(reference.purpose)
      || nowMs !== undefined && reference.expiresAtMs <= nowMs
    )) {
      throw new BrowserKernelContractError(
        'browser_kernel_attempt_preparation_reference_invalid',
        'attempt preparation contains a duplicate, stale, or unauthorized control reference',
      );
    }
    seen.add(normalized.refId);
    return normalized;
  });
  const normalized = {
    schema: preparation.schema,
    attemptId: checkedUuid(preparation.attemptId, 'attemptId'),
    leaseId: checkedUuid(preparation.leaseId, 'leaseId'),
    actionClass: preparation.actionClass,
    observationSha256: checkedSha256(
      preparation.observationSha256,
      'observationSha256',
    ),
    originHmacSha256: checkedSha256(preparation.originHmacSha256, 'originHmacSha256'),
    pathHmacSha256: checkedSha256(preparation.pathHmacSha256, 'pathHmacSha256'),
    actionGrantSha256: checkedSha256(
      preparation.actionGrantSha256,
      'actionGrantSha256',
    ),
    revalidationSha256: checkedSha256(
      preparation.revalidationSha256,
      'revalidationSha256',
    ),
    bindings: frozenRecord(bindings),
    browserAuthority: preparation.browserAuthority,
  };
  if (normalized.schema !== 'apc-browser-kernel-attempt-preparation.v1'
    || !ACTION_CLASSES.has(normalized.actionClass)
    || normalized.browserAuthority !== false
    || attemptId !== undefined && normalized.attemptId !== attemptId
    || leaseId !== undefined && normalized.leaseId !== leaseId
    || actionClass !== undefined && normalized.actionClass !== actionClass
    || actionGrantSha256 !== undefined
      && normalized.actionGrantSha256 !== actionGrantSha256
    || revalidationSha256 !== undefined
      && normalized.revalidationSha256 !== revalidationSha256
    || normalizedObservation && (
      normalized.observationSha256 !== normalizedObservation.observationSha256
      || normalized.originHmacSha256 !== normalizedObservation.originHmacSha256
      || normalized.pathHmacSha256 !== normalizedObservation.pathHmacSha256
    ) || nowMs !== undefined && (!Number.isSafeInteger(nowMs) || nowMs < 0)) {
    throw new BrowserKernelContractError(
      'browser_kernel_attempt_preparation_binding_invalid',
      'attempt preparation is detached from its grant, revalidation, observation, origin, path, or authority class',
    );
  }
  const boundReferences = normalized.bindings.map(binding => (
    normalizedObservation?.references.find(reference => reference.refId === binding.refId)
  )).filter(Boolean);
  if (normalizedObservation && boundReferences.some(reference => (
    reference.action === 'fill'
      ? FILL_GRANT_BY_PURPOSE.get(reference.purpose) !== reference.grantClass
      : reference.grantClass !== null
  )) || normalizedObservation
    && ['factor_selection', 'read', 'application'].includes(normalized.actionClass)
    && boundReferences.some(reference => reference.action === 'fill')) {
    throw new BrowserKernelContractError(
      'browser_kernel_attempt_preparation_reference_invalid',
      'attempt preparation violates the closed purpose/action/custody matrix',
    );
  }
  if (normalizedObservation
    && ['credential', 'factor_selection', 'factor', 'application'].includes(normalized.actionClass)
    && !boundReferences.some(reference => reference.action === 'activate')) {
    throw new BrowserKernelContractError(
      'browser_kernel_attempt_preparation_reference_invalid',
      'dispatching attempt preparation requires an authorized activation control',
    );
  }
  return frozenRecord(normalized);
}

export function browserKernelAttemptPreparationDigest(preparation) {
  return digest(
    'APC-BROWSER-KERNEL-ATTEMPT-PREPARATION-V1',
    validateBrowserKernelAttemptPreparation(preparation),
  );
}

export function validateBrowserKernelDispatchPermit(permit, {
  attemptId,
  leaseId,
  actionGrantSha256,
  preparationSha256,
  nowMs,
} = {}) {
  exactKeys(permit, [
    'schema', 'attemptId', 'leaseId', 'actionGrantSha256',
    'preparationSha256', 'expiresAtMs', 'issuedAfterDurableIntent', 'oneUse',
    'browserAuthority',
  ], 'browser kernel dispatch permit');
  const normalized = {
    schema: permit.schema,
    attemptId: checkedUuid(permit.attemptId, 'attemptId'),
    leaseId: checkedUuid(permit.leaseId, 'leaseId'),
    actionGrantSha256: checkedSha256(permit.actionGrantSha256, 'actionGrantSha256'),
    preparationSha256: checkedSha256(permit.preparationSha256, 'preparationSha256'),
    expiresAtMs: checkedInteger(permit.expiresAtMs, 'expiresAtMs', { minimum: 1 }),
    issuedAfterDurableIntent: permit.issuedAfterDurableIntent,
    oneUse: permit.oneUse,
    browserAuthority: permit.browserAuthority,
  };
  if (normalized.schema !== 'apc-browser-kernel-dispatch-permit.v1'
    || normalized.issuedAfterDurableIntent !== true || normalized.oneUse !== true
    || normalized.browserAuthority !== false
    || attemptId !== undefined && normalized.attemptId !== attemptId
    || leaseId !== undefined && normalized.leaseId !== leaseId
    || actionGrantSha256 !== undefined
      && normalized.actionGrantSha256 !== actionGrantSha256
    || preparationSha256 !== undefined
      && normalized.preparationSha256 !== preparationSha256
    || nowMs !== undefined && (!Number.isSafeInteger(nowMs) || nowMs < 0
      || nowMs >= normalized.expiresAtMs)) {
    throw new BrowserKernelContractError(
      'browser_kernel_dispatch_permit_invalid',
      'dispatch permit is not bound to the exact durable intent and one-use attempt',
    );
  }
  return frozenRecord(normalized);
}

export function browserKernelDispatchPermitDigest(permit) {
  return digest(
    'APC-BROWSER-KERNEL-DISPATCH-PERMIT-V1',
    validateBrowserKernelDispatchPermit(permit),
  );
}

export function validateBrowserKernelSterileAttestation(attestation) {
  exactKeys(attestation, [
    'schema',
    'componentSetSha256',
    'imageSha256',
    'policySha256',
    'capabilityProfileSha256',
    'browserSandboxEnabled',
    'outerBoundaryActive',
    'debuggingEndpoint',
    'networkAuthority',
    'contextCount',
    'pageCount',
    'principalBound',
    'profileMode',
    'observedAtMs',
  ], 'browser kernel sterile attestation');
  const normalized = {
    schema: attestation.schema,
    componentSetSha256: checkedSha256(attestation.componentSetSha256, 'componentSetSha256'),
    imageSha256: checkedSha256(attestation.imageSha256, 'imageSha256'),
    policySha256: checkedSha256(attestation.policySha256, 'policySha256'),
    capabilityProfileSha256: checkedSha256(
      attestation.capabilityProfileSha256, 'capabilityProfileSha256',
    ),
    browserSandboxEnabled: attestation.browserSandboxEnabled,
    outerBoundaryActive: attestation.outerBoundaryActive,
    debuggingEndpoint: attestation.debuggingEndpoint,
    networkAuthority: attestation.networkAuthority,
    contextCount: checkedInteger(attestation.contextCount, 'contextCount'),
    pageCount: checkedInteger(attestation.pageCount, 'pageCount'),
    principalBound: attestation.principalBound,
    profileMode: attestation.profileMode,
    observedAtMs: checkedInteger(attestation.observedAtMs, 'observedAtMs'),
  };
  if (normalized.schema !== 'apc-browser-kernel-sterile-attestation.v1'
    || normalized.browserSandboxEnabled !== true
    || normalized.outerBoundaryActive !== true
    || normalized.debuggingEndpoint !== 'none'
    || normalized.networkAuthority !== 'none'
    || normalized.contextCount !== 0
    || normalized.pageCount !== 0
    || normalized.principalBound !== false
    || normalized.profileMode !== 'tmpfs') {
    throw new BrowserKernelContractError(
      'browser_kernel_sterile_attestation_invalid',
      'worker is not a sandboxed, networkless, context-free sterile slot',
    );
  }
  return frozenRecord(normalized);
}

function validateCounters(counters) {
  exactKeys(counters, BROWSER_KERNEL_COUNTER_KEYS, 'browser kernel observation counters');
  return frozenRecord(Object.fromEntries(BROWSER_KERNEL_COUNTER_KEYS.map(key => [
    key,
    checkedInteger(counters[key], `counters.${key}`, {
      maximum: BROWSER_KERNEL_HARD_BUDGETS[key],
    }),
  ])));
}

function validateReferences(references, observedAtMs) {
  if (!Array.isArray(references) || references.length > 256) {
    throw new BrowserKernelContractError(
      'browser_kernel_references_invalid',
      'observation references must be a bounded array',
    );
  }
  const seen = new Set();
  return frozenRecord(references.map((reference, index) => {
    exactKeys(reference, [
      'refId', 'kind', 'purpose', 'action', 'grantClass', 'epoch',
      'frameLineageSha256', 'semanticDigestSha256', 'resolverRecipeSha256',
      'expiresAtMs',
    ], `references[${index}]`);
    if (!REFERENCE_KINDS.has(reference.kind)) {
      throw new BrowserKernelContractError(
        'browser_kernel_reference_kind_invalid',
        `references[${index}].kind is unsupported`,
      );
    }
    const normalized = {
      refId: checkedSafeId(reference.refId, `references[${index}].refId`),
      kind: reference.kind,
      purpose: reference.purpose,
      action: reference.action,
      grantClass: reference.grantClass,
      epoch: checkedInteger(reference.epoch, `references[${index}].epoch`, { minimum: 1 }),
      frameLineageSha256: checkedSha256(
        reference.frameLineageSha256,
        `references[${index}].frameLineageSha256`,
        { nullable: true },
      ),
      semanticDigestSha256: checkedSha256(
        reference.semanticDigestSha256,
        `references[${index}].semanticDigestSha256`,
        { nullable: true },
      ),
      resolverRecipeSha256: checkedSha256(
        reference.resolverRecipeSha256,
        `references[${index}].resolverRecipeSha256`,
        { nullable: true },
      ),
      expiresAtMs: checkedInteger(reference.expiresAtMs, `references[${index}].expiresAtMs`),
    };
    if (normalized.kind === 'control') {
      if (!REFERENCE_PURPOSES.has(normalized.purpose)
        || !REFERENCE_ACTIONS.has(normalized.action)
        || normalized.action === 'fill'
          && !REFERENCE_GRANT_CLASSES.has(normalized.grantClass)
        || normalized.action === 'activate' && normalized.grantClass !== null
        || normalized.frameLineageSha256 === null
        || normalized.semanticDigestSha256 === null
        || normalized.resolverRecipeSha256 === null) {
        throw new BrowserKernelContractError(
          'browser_kernel_reference_semantics_invalid',
          'control reference has invalid fixed semantic metadata',
        );
      }
    } else if (normalized.purpose !== null || normalized.action !== null
      || normalized.grantClass !== null || normalized.frameLineageSha256 !== null
      || normalized.semanticDigestSha256 !== null
      || normalized.resolverRecipeSha256 !== null) {
      throw new BrowserKernelContractError(
        'browser_kernel_reference_semantics_invalid',
        'non-control reference may not claim control semantics',
      );
    }
    if (normalized.expiresAtMs <= observedAtMs || seen.has(normalized.refId)) {
      throw new BrowserKernelContractError(
        'browser_kernel_reference_invalid',
        'observation references must be unique and current',
      );
    }
    seen.add(normalized.refId);
    return normalized;
  }));
}

export function normalizeBrowserKernelObservation(observation) {
  exactKeys(observation, [
    'schema',
    'leaseId',
    'sourceSequence',
    'observedAtMs',
    'semanticState',
    'outcome',
    'reasonCode',
    'originHmacSha256',
    'pathHmacSha256',
    'documentGeneration',
    'viewGeneration',
    'semanticSnapshotSha256',
    'contextLineageSha256',
    'references',
    'counters',
    'flags',
  ], 'browser kernel observation');
  exactKeys(observation.flags, [
    'browserSandboxEnabled',
    'outerBoundaryActive',
    'egressProxyActive',
  ], 'browser kernel observation flags');
  if (observation.schema !== BROWSER_KERNEL_OBSERVATION_SCHEMA
    || !BROWSER_KERNEL_SEMANTIC_STATES.includes(observation.semanticState)
    || !OBSERVATION_OUTCOMES.has(observation.outcome)
    || observation.flags.browserSandboxEnabled !== true
    || observation.flags.outerBoundaryActive !== true
    || observation.flags.egressProxyActive !== true) {
    throw new BrowserKernelContractError(
      'browser_kernel_observation_invalid',
      'browser kernel observation header, semantic state, outcome, or containment flags are invalid',
    );
  }
  const observedAtMs = checkedInteger(observation.observedAtMs, 'observedAtMs');
  const normalized = {
    schema: BROWSER_KERNEL_OBSERVATION_SCHEMA,
    leaseId: checkedUuid(observation.leaseId, 'leaseId'),
    sourceSequence: checkedInteger(observation.sourceSequence, 'sourceSequence'),
    observedAtMs,
    semanticState: observation.semanticState,
    outcome: observation.outcome,
    reasonCode: checkedSafeId(observation.reasonCode, 'reasonCode', { nullable: true }),
    originHmacSha256: checkedSha256(observation.originHmacSha256, 'originHmacSha256', { nullable: true }),
    pathHmacSha256: checkedSha256(observation.pathHmacSha256, 'pathHmacSha256', { nullable: true }),
    documentGeneration: checkedInteger(
      observation.documentGeneration,
      'documentGeneration',
      { minimum: 1 },
    ),
    viewGeneration: checkedInteger(
      observation.viewGeneration,
      'viewGeneration',
      { minimum: 1 },
    ),
    semanticSnapshotSha256: checkedSha256(
      observation.semanticSnapshotSha256,
      'semanticSnapshotSha256',
    ),
    contextLineageSha256: checkedSha256(
      observation.contextLineageSha256,
      'contextLineageSha256',
    ),
    references: validateReferences(observation.references, observedAtMs),
    counters: validateCounters(observation.counters),
    flags: {
      browserSandboxEnabled: true,
      outerBoundaryActive: true,
      egressProxyActive: true,
    },
  };
  if ((normalized.outcome === 'state') !== (normalized.reasonCode === null)) {
    throw new BrowserKernelContractError(
      'browser_kernel_observation_reason_invalid',
      'state observations forbid a reason code and error/crash observations require one',
    );
  }
  const core = frozenRecord(normalized);
  return frozenRecord({
    ...core,
    observationSha256: digest('APC-BROWSER-KERNEL-OBSERVATION-V2', core),
  });
}

export function validateNormalizedBrowserKernelObservation(observation) {
  exactKeys(observation, [
    'schema',
    'leaseId',
    'sourceSequence',
    'observedAtMs',
    'semanticState',
    'outcome',
    'reasonCode',
    'originHmacSha256',
    'pathHmacSha256',
    'documentGeneration',
    'viewGeneration',
    'semanticSnapshotSha256',
    'contextLineageSha256',
    'references',
    'counters',
    'flags',
    'observationSha256',
  ], 'normalized browser kernel observation');
  const { observationSha256, ...core } = observation;
  const normalized = normalizeBrowserKernelObservation(core);
  if (normalized.observationSha256 !== observationSha256
    || canonicalJson(normalized) !== canonicalJson(observation)) {
    throw new BrowserKernelContractError(
      'browser_kernel_observation_commitment_invalid',
      'normalized browser kernel observation is noncanonical or has a stale commitment',
    );
  }
  return normalized;
}

function validateRevalidationBindings(bindings) {
  if (!Array.isArray(bindings) || bindings.length < 1 || bindings.length > 8) {
    throw new BrowserKernelContractError(
      'browser_kernel_target_revalidation_invalid',
      'target revalidation requires one through eight bindings',
    );
  }
  const sourceRefs = new Set();
  const currentRefs = new Set();
  return frozenRecord(bindings.map((binding, index) => {
    exactKeys(binding, [
      'sourceRefId', 'currentRefId', 'frameLineageSha256',
      'semanticDigestSha256', 'resolverRecipeSha256',
    ], `target revalidation bindings[${index}]`);
    const normalized = {
      sourceRefId: checkedSafeId(binding.sourceRefId, `bindings[${index}].sourceRefId`),
      currentRefId: checkedSafeId(binding.currentRefId, `bindings[${index}].currentRefId`),
      frameLineageSha256: checkedSha256(
        binding.frameLineageSha256,
        `bindings[${index}].frameLineageSha256`,
      ),
      semanticDigestSha256: checkedSha256(
        binding.semanticDigestSha256,
        `bindings[${index}].semanticDigestSha256`,
      ),
      resolverRecipeSha256: checkedSha256(
        binding.resolverRecipeSha256,
        `bindings[${index}].resolverRecipeSha256`,
      ),
    };
    if (sourceRefs.has(normalized.sourceRefId) || currentRefs.has(normalized.currentRefId)) {
      throw new BrowserKernelContractError(
        'browser_kernel_target_revalidation_invalid',
        'target revalidation bindings must be one-to-one',
      );
    }
    sourceRefs.add(normalized.sourceRefId);
    currentRefs.add(normalized.currentRefId);
    return normalized;
  }));
}

export function normalizeBrowserKernelTargetRevalidation(revalidation, {
  sourceObservation,
  observation,
} = {}) {
  exactKeys(revalidation, [
    'schema', 'leaseId', 'revalidationId',
    'sourceObservationSha256', 'observationSha256',
    'sourceDocumentGeneration', 'sourceViewGeneration',
    'finalDocumentGeneration', 'finalViewGeneration',
    'semanticSnapshotSha256', 'contextLineageSha256', 'bindings',
    'actionabilityClass', 'candidateOnly', 'browserAuthority',
  ], 'browser kernel target revalidation');
  const bindings = validateRevalidationBindings(revalidation.bindings);
  const source = sourceObservation === undefined
    ? null : validateNormalizedBrowserKernelObservation(sourceObservation);
  const current = observation === undefined
    ? null : validateNormalizedBrowserKernelObservation(observation);
  const normalized = {
    schema: revalidation.schema,
    leaseId: checkedUuid(revalidation.leaseId, 'leaseId'),
    revalidationId: checkedUuid(revalidation.revalidationId, 'revalidationId'),
    sourceObservationSha256: checkedSha256(
      revalidation.sourceObservationSha256,
      'sourceObservationSha256',
    ),
    observationSha256: checkedSha256(
      revalidation.observationSha256,
      'observationSha256',
    ),
    sourceDocumentGeneration: checkedInteger(
      revalidation.sourceDocumentGeneration,
      'sourceDocumentGeneration',
      { minimum: 1 },
    ),
    sourceViewGeneration: checkedInteger(
      revalidation.sourceViewGeneration,
      'sourceViewGeneration',
      { minimum: 1 },
    ),
    finalDocumentGeneration: checkedInteger(
      revalidation.finalDocumentGeneration,
      'finalDocumentGeneration',
      { minimum: 1 },
    ),
    finalViewGeneration: checkedInteger(
      revalidation.finalViewGeneration,
      'finalViewGeneration',
      { minimum: 1 },
    ),
    semanticSnapshotSha256: checkedSha256(
      revalidation.semanticSnapshotSha256,
      'semanticSnapshotSha256',
    ),
    contextLineageSha256: checkedSha256(
      revalidation.contextLineageSha256,
      'contextLineageSha256',
    ),
    bindings,
    actionabilityClass: revalidation.actionabilityClass,
    candidateOnly: revalidation.candidateOnly,
    browserAuthority: revalidation.browserAuthority,
  };
  if (normalized.schema !== BROWSER_KERNEL_TARGET_REVALIDATION_SCHEMA
    || !ACTIONABILITY_CLASSES.has(normalized.actionabilityClass)
    || normalized.candidateOnly !== true || normalized.browserAuthority !== false
    || source && (
      normalized.leaseId !== source.leaseId
      || normalized.sourceObservationSha256 !== source.observationSha256
      || normalized.sourceDocumentGeneration !== source.documentGeneration
      || normalized.sourceViewGeneration !== source.viewGeneration
      || bindings.some(binding => {
        const reference = source.references.find(item => item.refId === binding.sourceRefId);
        return !reference || reference.kind !== 'control'
          || reference.frameLineageSha256 !== binding.frameLineageSha256
          || reference.semanticDigestSha256 !== binding.semanticDigestSha256
          || reference.resolverRecipeSha256 !== binding.resolverRecipeSha256;
      })
    ) || current && (
      normalized.leaseId !== current.leaseId
      || normalized.observationSha256 !== current.observationSha256
      || normalized.finalDocumentGeneration !== current.documentGeneration
      || normalized.finalViewGeneration !== current.viewGeneration
      || normalized.semanticSnapshotSha256 !== current.semanticSnapshotSha256
      || normalized.contextLineageSha256 !== current.contextLineageSha256
      || bindings.some(binding => {
        const reference = current.references.find(item => item.refId === binding.currentRefId);
        return !reference || reference.kind !== 'control'
          || reference.frameLineageSha256 !== binding.frameLineageSha256
          || reference.semanticDigestSha256 !== binding.semanticDigestSha256
          || reference.resolverRecipeSha256 !== binding.resolverRecipeSha256;
      })
    )) {
    throw new BrowserKernelContractError(
      'browser_kernel_target_revalidation_invalid',
      'target revalidation is stale, semantically changed, or detached from its observations',
    );
  }
  const core = frozenRecord(normalized);
  return frozenRecord({
    ...core,
    revalidationSha256: digest('APC-BROWSER-KERNEL-TARGET-REVALIDATION-V1', core),
  });
}

export function validateBrowserKernelTargetRevalidation(revalidation, options = {}) {
  exactKeys(revalidation, [
    'schema', 'leaseId', 'revalidationId',
    'sourceObservationSha256', 'observationSha256',
    'sourceDocumentGeneration', 'sourceViewGeneration',
    'finalDocumentGeneration', 'finalViewGeneration',
    'semanticSnapshotSha256', 'contextLineageSha256', 'bindings',
    'actionabilityClass', 'candidateOnly', 'browserAuthority', 'revalidationSha256',
  ], 'normalized browser kernel target revalidation');
  const { revalidationSha256, ...core } = revalidation;
  const normalized = normalizeBrowserKernelTargetRevalidation(core, options);
  if (normalized.revalidationSha256 !== revalidationSha256
    || canonicalJson(normalized) !== canonicalJson(revalidation)) {
    throw new BrowserKernelContractError(
      'browser_kernel_target_revalidation_commitment_invalid',
      'target revalidation is noncanonical or has a stale commitment',
    );
  }
  return normalized;
}

export function validateBrowserKernelDispatchWitness(witness, {
  attemptId,
  leaseId,
  actionClass,
  actionGrantSha256,
  preparationSha256,
  originHmacSha256,
  pathHmacSha256,
} = {}) {
  exactKeys(witness, [
    'schema',
    'attemptId',
    'leaseId',
    'actionClass',
    'actionGrantSha256',
    'preparationSha256',
    'originHmacSha256',
    'pathHmacSha256',
    'proxySequence',
    'requestHmacSha256',
    'bytesLeftBoundary',
    'observedAtMs',
  ], 'browser kernel dispatch witness');
  const normalized = {
    schema: witness.schema,
    attemptId: checkedUuid(witness.attemptId, 'attemptId'),
    leaseId: checkedUuid(witness.leaseId, 'leaseId'),
    actionClass: witness.actionClass,
    actionGrantSha256: checkedSha256(witness.actionGrantSha256, 'actionGrantSha256'),
    preparationSha256: checkedSha256(witness.preparationSha256, 'preparationSha256'),
    originHmacSha256: checkedSha256(witness.originHmacSha256, 'originHmacSha256'),
    pathHmacSha256: checkedSha256(witness.pathHmacSha256, 'pathHmacSha256'),
    proxySequence: checkedInteger(witness.proxySequence, 'proxySequence'),
    requestHmacSha256: checkedSha256(witness.requestHmacSha256, 'requestHmacSha256'),
    bytesLeftBoundary: witness.bytesLeftBoundary,
    observedAtMs: checkedInteger(witness.observedAtMs, 'observedAtMs'),
  };
  if (normalized.schema !== 'apc-browser-kernel-dispatch-witness.v1'
    || !ACTION_CLASSES.has(normalized.actionClass)
    || normalized.bytesLeftBoundary !== true
    || attemptId !== undefined && normalized.attemptId !== attemptId
    || leaseId !== undefined && normalized.leaseId !== leaseId
    || actionClass !== undefined && normalized.actionClass !== actionClass
    || actionGrantSha256 !== undefined
      && normalized.actionGrantSha256 !== actionGrantSha256
    || preparationSha256 !== undefined
      && normalized.preparationSha256 !== preparationSha256
    || originHmacSha256 !== undefined
      && normalized.originHmacSha256 !== originHmacSha256
    || pathHmacSha256 !== undefined
      && normalized.pathHmacSha256 !== pathHmacSha256) {
    throw new BrowserKernelContractError(
      'browser_kernel_dispatch_witness_invalid',
      'dispatch witness is invalid or detached from the active attempt',
    );
  }
  return frozenRecord(normalized);
}

export function validateBrowserKernelZeroEgressWitness(witness, {
  attemptId,
  leaseId,
  actionClass,
  actionGrantSha256,
  preparationSha256,
  originHmacSha256,
  pathHmacSha256,
} = {}) {
  exactKeys(witness, [
    'schema', 'attemptId', 'leaseId', 'actionClass', 'actionGrantSha256',
    'preparationSha256', 'originHmacSha256', 'pathHmacSha256',
    'proxySequence', 'zeroEgressHmacSha256', 'bytesLeftBoundary', 'observedAtMs',
  ], 'browser kernel zero-egress witness');
  const normalized = {
    schema: witness.schema,
    attemptId: checkedUuid(witness.attemptId, 'attemptId'),
    leaseId: checkedUuid(witness.leaseId, 'leaseId'),
    actionClass: witness.actionClass,
    actionGrantSha256: checkedSha256(witness.actionGrantSha256, 'actionGrantSha256'),
    preparationSha256: checkedSha256(witness.preparationSha256, 'preparationSha256'),
    originHmacSha256: checkedSha256(witness.originHmacSha256, 'originHmacSha256'),
    pathHmacSha256: checkedSha256(witness.pathHmacSha256, 'pathHmacSha256'),
    proxySequence: checkedInteger(witness.proxySequence, 'proxySequence'),
    zeroEgressHmacSha256: checkedSha256(
      witness.zeroEgressHmacSha256,
      'zeroEgressHmacSha256',
    ),
    bytesLeftBoundary: witness.bytesLeftBoundary,
    observedAtMs: checkedInteger(witness.observedAtMs, 'observedAtMs'),
  };
  if (normalized.schema !== 'apc-browser-kernel-zero-egress-witness.v1'
    || !ACTION_CLASSES.has(normalized.actionClass)
    || normalized.bytesLeftBoundary !== false
    || attemptId !== undefined && normalized.attemptId !== attemptId
    || leaseId !== undefined && normalized.leaseId !== leaseId
    || actionClass !== undefined && normalized.actionClass !== actionClass
    || actionGrantSha256 !== undefined
      && normalized.actionGrantSha256 !== actionGrantSha256
    || preparationSha256 !== undefined
      && normalized.preparationSha256 !== preparationSha256
    || originHmacSha256 !== undefined
      && normalized.originHmacSha256 !== originHmacSha256
    || pathHmacSha256 !== undefined
      && normalized.pathHmacSha256 !== pathHmacSha256) {
    throw new BrowserKernelContractError(
      'browser_kernel_zero_egress_witness_invalid',
      'zero-egress witness is invalid or detached from the pre-action attempt',
    );
  }
  return frozenRecord(normalized);
}

export function validateBrowserKernelTeardownAttestation(attestation, {
  leaseId,
  slotId,
  teardownOperationSha256,
  nowMs,
  deadlineMs,
} = {}) {
  exactKeys(attestation, [
    'schema',
    'slotId',
    'leaseId',
    'teardownOperationSha256',
    'egressRevoked',
    'ipcClosed',
    'processTreeGone',
    'sandboxGone',
    'profileGone',
    'postCloseActivityCount',
    'observedAtMs',
  ], 'browser kernel teardown attestation');
  const normalized = {
    schema: attestation.schema,
    slotId: checkedUuid(attestation.slotId, 'slotId'),
    leaseId: attestation.leaseId === null
      ? null : checkedUuid(attestation.leaseId, 'leaseId'),
    teardownOperationSha256: checkedSha256(
      attestation.teardownOperationSha256,
      'teardownOperationSha256',
    ),
    egressRevoked: attestation.egressRevoked,
    ipcClosed: attestation.ipcClosed,
    processTreeGone: attestation.processTreeGone,
    sandboxGone: attestation.sandboxGone,
    profileGone: attestation.profileGone,
    postCloseActivityCount: checkedInteger(
      attestation.postCloseActivityCount,
      'postCloseActivityCount',
    ),
    observedAtMs: checkedInteger(attestation.observedAtMs, 'observedAtMs'),
  };
  if (normalized.schema !== 'apc-browser-kernel-teardown-attestation.v1'
    || leaseId !== undefined && normalized.leaseId !== leaseId) {
    throw new BrowserKernelContractError(
      'browser_kernel_teardown_attestation_invalid',
      'teardown attestation is invalid or detached from the lease',
    );
  }
  if (slotId !== undefined && normalized.slotId !== slotId
    || teardownOperationSha256 !== undefined
      && normalized.teardownOperationSha256 !== teardownOperationSha256
    || nowMs !== undefined && normalized.observedAtMs > nowMs
    || deadlineMs !== undefined && normalized.observedAtMs > deadlineMs) {
    throw new BrowserKernelContractError(
      'browser_kernel_teardown_attestation_binding_invalid',
      'teardown attestation is cross-slot, replayed, future-dated, or outside its operation',
    );
  }
  const complete = normalized.egressRevoked === true
    && normalized.ipcClosed === true
    && normalized.processTreeGone === true
    && normalized.sandboxGone === true
    && normalized.profileGone === true
    && normalized.postCloseActivityCount === 0;
  return frozenRecord({ ...normalized, complete });
}

export function validateBrowserKernelAuthenticationVerification(verification, {
  flowGrant = null,
} = {}) {
  exactKeys(verification, [
    'schema',
    'leaseId',
    'flowId',
    'observationSha256',
    'accountBindingSha256',
    'evidenceClass',
    'sessionEvidenceSha256',
    'transactionId',
    'targetOriginSha256',
    'credentialDispatchAttemptId',
    'credentialDispatchProxySequence',
    'carrierEffectEvidenceSha256',
    'effectivenessEvidenceSha256',
    'protectedResourceHmacSha256',
    'journalAttemptIds',
    'sourceDocumentGeneration',
    'finalDocumentGeneration',
    'verificationSha256',
    'sameContext',
    'freshRead',
    'candidateOnly',
    'browserAuthority',
  ], 'browser kernel authentication verification');
  const normalized = {
    schema: verification.schema,
    leaseId: checkedUuid(verification.leaseId, 'leaseId'),
    flowId: checkedUuid(verification.flowId, 'flowId'),
    observationSha256: checkedSha256(
      verification.observationSha256,
      'observationSha256',
    ),
    accountBindingSha256: checkedSha256(
      verification.accountBindingSha256,
      'accountBindingSha256',
    ),
    evidenceClass: verification.evidenceClass,
    sessionEvidenceSha256: checkedSha256(
      verification.sessionEvidenceSha256,
      'sessionEvidenceSha256',
    ),
    transactionId: checkedUuid(verification.transactionId, 'transactionId'),
    targetOriginSha256: checkedSha256(
      verification.targetOriginSha256,
      'targetOriginSha256',
    ),
    credentialDispatchAttemptId: checkedUuid(
      verification.credentialDispatchAttemptId,
      'credentialDispatchAttemptId',
    ),
    credentialDispatchProxySequence: checkedInteger(
      verification.credentialDispatchProxySequence,
      'credentialDispatchProxySequence',
    ),
    carrierEffectEvidenceSha256: checkedSha256(
      verification.carrierEffectEvidenceSha256,
      'carrierEffectEvidenceSha256',
    ),
    effectivenessEvidenceSha256: checkedSha256(
      verification.effectivenessEvidenceSha256,
      'effectivenessEvidenceSha256',
    ),
    protectedResourceHmacSha256: checkedSha256(
      verification.protectedResourceHmacSha256,
      'protectedResourceHmacSha256',
    ),
    journalAttemptIds: checkedAuthenticationJournalAttemptIds(
      verification.journalAttemptIds,
    ),
    sourceDocumentGeneration: checkedInteger(
      verification.sourceDocumentGeneration,
      'sourceDocumentGeneration',
    ),
    finalDocumentGeneration: checkedInteger(
      verification.finalDocumentGeneration,
      'finalDocumentGeneration',
    ),
    verificationSha256: checkedSha256(
      verification.verificationSha256,
      'verificationSha256',
    ),
    sameContext: verification.sameContext,
    freshRead: verification.freshRead,
    candidateOnly: verification.candidateOnly,
    browserAuthority: verification.browserAuthority,
  };
  if (normalized.schema !== 'apc-browser-kernel-authentication-verification.v1'
    || normalized.evidenceClass !== AUTHENTICATION_EVIDENCE_CLASS
    || normalized.finalDocumentGeneration <= normalized.sourceDocumentGeneration
    || normalized.sameContext !== true
    || normalized.freshRead !== true
    || normalized.candidateOnly !== true
    || normalized.browserAuthority !== false) {
    throw new BrowserKernelContractError(
      'browser_kernel_authentication_verification_invalid',
      'authentication verification is not a fresh same-context APC verifier candidate',
    );
  }
  if (flowGrant !== null) {
    const flow = validateBrowserKernelFlowGrant(flowGrant);
    if (normalized.leaseId !== flow.leaseId || normalized.flowId !== flow.flowId
      || normalized.targetOriginSha256 !== flow.targetOriginSha256) {
      throw new BrowserKernelContractError(
        'browser_kernel_authentication_verification_binding_invalid',
        'authentication verification differs from the active flow',
      );
    }
  }
  return frozenRecord(normalized);
}

export function classifyBrowserKernelAttemptRecovery(attempt) {
  const phase = attempt?.kind === 'interaction' ? attempt.phase : null;
  const table = {
    planned: ['safe_to_abandon', false, 'fresh_authority_required'],
    approval_durable: ['safe_to_abandon', false, 'fresh_authority_required'],
    dispatch_intent_durable: ['uncertain_no_redispatch', false, 'independent_readback_only'],
    dispatching: ['uncertain_no_redispatch', false, 'independent_readback_only'],
    verifying: ['verify_only', false, 'independent_verification_only'],
    response_recorded: ['verify_only', false, 'independent_verification_only'],
    verified: ['terminal_verified', false, 'none'],
    failed: ['terminal_failed', false, 'fresh_authority_required'],
    unknown_outcome: ['terminal_uncertain', false, 'independent_readback_only'],
  };
  const row = table[phase];
  if (!row) {
    throw new BrowserKernelContractError(
      'browser_kernel_attempt_recovery_invalid',
      'attempt is not one browser-kernel-compatible interaction attempt',
    );
  }
  return frozenRecord({
    schema: 'apc-browser-kernel-attempt-recovery.v1',
    attemptId: checkedUuid(attempt.attemptId, 'attemptId'),
    phase,
    classification: row[0],
    automaticRedispatch: row[1],
    recovery: row[2],
  });
}

export function browserKernelContractVersion() {
  return 'b3-browser-kernel-contract-v2';
}
