import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const SAFE_METHODS = new Set(['GET', 'HEAD']);
// OPTIONS admits CORS preflights: bodyless, effect-free browser-issued
// requests that precede any cross-origin action with custom headers. The
// actual effect request carries its own transition and authorization.
const METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS']);
const TRANSITION_KINDS = new Set([
  'initial_navigation', 'redirect_navigation', 'authentication_continuation', 'subresource',
  'frame_navigation', 'popup_navigation', 'worker_request',
  'service_worker_request', 'websocket', 'stream',
]);
const PAGE_ROLES = new Set(['main', 'popup', 'background']);
const FRAME_ROLES = new Set([
  'top', 'same_origin_child', 'cross_origin_child', 'worker', 'service_worker',
]);
const CREDENTIAL_MODES = new Set(['omit', 'same_origin', 'include']);
const DISPATCH_CLASSES = new Set(['credential', 'factor', 'nonsecret']);
const ADDRESS_CLASSES = new Set(['public', 'loopback_test']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const ACTION_DISPATCH_CLASS = new Map([
  ['credential', 'credential'],
  ['factor_selection', 'factor'],
  ['factor', 'factor'],
  ['read', 'nonsecret'],
  ['application', 'nonsecret'],
]);
const REQUEST_KEYS = Object.freeze([
  'schema', 'leaseId', 'requestedOriginSha256s', 'requestedOriginGraphSha256',
  'requestedPolicySha256', 'transition', 'validatedInteractionAttempt',
  'candidateOnly', 'browserAuthority', 'transitionAuthority',
]);
const TRANSITION_KEYS = Object.freeze([
  'schema', 'leaseId', 'transitionId', 'parentTransitionId', 'sequence',
  'transitionKind', 'pageRole', 'frameRole', 'attemptId', 'method',
  'dispatchClass', 'actionGrantSha256', 'sourceDocumentGeneration',
  'sourceDocumentOriginSha256', 'sourceDocumentPathHmacSha256',
  'effectiveMethod', 'redirectFromStatus', 'sourceOriginSha256',
  'destinationOriginSha256', 'pathHmacSha256', 'dnsDecisionSha256',
  'resolvedAddressClass', 'credentialMode', 'credentialsForwarded',
  'originGraphEdgeSha256', 'observedAtMs', 'deadlineAtMs', 'candidateOnly',
]);
const ATTEMPT_KEYS = Object.freeze([
  'schema', 'attemptId', 'leaseId', 'inputSha256', 'phase', 'events',
  'durableIntentChronology',
]);
const EVENT_KEYS = Object.freeze(['ordinal', 'phase', 'detail', 'createdMs']);
const CHRONOLOGY_KEYS = Object.freeze(['ordinal', 'eventSha256', 'createdMs']);
const EVENT_PHASES = Object.freeze([
  'planned', 'approval_durable', 'dispatch_intent_durable',
]);
const DETAIL_KEYS = Object.freeze({
  planned: Object.freeze({
    required: Object.freeze([
      'browserKernelLeaseId', 'actionClass', 'automaticRedispatch',
    ]),
    optional: Object.freeze(['authoritySha256']),
  }),
  approval_durable: Object.freeze({
    required: Object.freeze([
      'browserKernelLeaseId', 'actionClass', 'actionGrantSha256',
      'automaticRedispatch',
    ]),
    optional: Object.freeze([]),
  }),
  dispatch_intent_durable: Object.freeze({
    required: Object.freeze([
      'browserKernelLeaseId', 'actionClass', 'actionGrantSha256',
      'automaticRedispatch',
    ]),
    optional: Object.freeze(['expiresAtMs']),
  }),
});
const AUTHORITY_NEGATIVES = Object.freeze({
  candidateOnly: true,
  authorized: false,
  installedAuthority: false,
  transitionAuthority: false,
  browserAuthority: false,
  networkAuthority: false,
  originAuthority: false,
  policyAuthority: false,
  dnsAuthority: false,
  attemptAuthority: false,
  credentialAuthority: false,
  credentialForwardingAuthority: false,
  dispatchAuthority: false,
  pathAuthority: false,
  recipientAuthority: false,
  requestAuthority: false,
  sequenceAuthority: false,
  freshnessAttested: false,
  currentnessAttested: false,
  replayChecked: false,
  lineageAttested: false,
  privateValuesIncluded: false,
});

export class BrowserKernelTransitionCandidateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelTransitionCandidateError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelTransitionCandidateError(code, message);
}

function inputFailure(message) {
  fail('browser_kernel_transition_candidate_input_invalid', message);
}

function inertInputFailure() {
  inputFailure('transition candidate evaluation request contains malformed inert data');
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: inertInputFailure,
    code: 'browser_kernel_transition_candidate_input_invalid',
    field,
  });
}

function identity(value, field, nullable = false) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !UUID.test(value)) {
    inputFailure(`${field} must be a UUID-shaped non-authority identifier`);
  }
  return value;
}

function digest(value, field, nullable = false) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256.test(value)) {
    inputFailure(`${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    inputFailure(`${field} is outside its structural bound`);
  }
  return value;
}

function domainDigest(label, value) {
  let canonical;
  try {
    canonical = canonicalJson(value);
  } catch {
    inertInputFailure();
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-${label}-V1\0${canonical}`)
    .digest('hex');
}

function checkedRequestedOrigins(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) {
    inputFailure('requestedOriginSha256s must be a bounded standard array');
  }
  value.forEach((item, index) => digest(item, `requestedOriginSha256s[${index}]`));
  if (new Set(value).size !== value.length
    || value.some((item, index) => index > 0 && value[index - 1] >= item)) {
    inputFailure('requestedOriginSha256s must be sorted and unique');
  }
  return Object.freeze([...value]);
}

function redirectMethodAllowed(status, method, effectiveMethod) {
  if ([307, 308].includes(status)) return method === effectiveMethod;
  if (status === 303) {
    return SAFE_METHODS.has(method) ? effectiveMethod === method : effectiveMethod === 'GET';
  }
  return method === 'POST' ? effectiveMethod === 'GET' : method === effectiveMethod;
}

function checkedTransition(raw, leaseId, requestedOrigins) {
  const transition = exact(raw, TRANSITION_KEYS, 'outer transition candidate');
  if (transition.schema !== 'apc-browser-kernel-outer-transition-candidate.v1'
    || transition.leaseId !== leaseId
    || transition.candidateOnly !== true
    || !TRANSITION_KINDS.has(transition.transitionKind)
    || !PAGE_ROLES.has(transition.pageRole)
    || !FRAME_ROLES.has(transition.frameRole)
    || !METHODS.has(transition.method)
    || !METHODS.has(transition.effectiveMethod)
    || !CREDENTIAL_MODES.has(transition.credentialMode)
    || !ADDRESS_CLASSES.has(transition.resolvedAddressClass)
    || typeof transition.credentialsForwarded !== 'boolean') {
    inputFailure('outer transition candidate is unsupported or detached');
  }
  identity(transition.transitionId, 'transition.transitionId');
  identity(transition.parentTransitionId, 'transition.parentTransitionId', true);
  identity(transition.attemptId, 'transition.attemptId', true);
  integer(transition.sequence, 'transition.sequence');
  integer(transition.observedAtMs, 'transition.observedAtMs');
  integer(transition.deadlineAtMs, 'transition.deadlineAtMs', 1);
  if (transition.observedAtMs >= transition.deadlineAtMs) {
    inputFailure('outer transition candidate has no positive claimed time interval');
  }
  if (transition.dispatchClass !== null && !DISPATCH_CLASSES.has(transition.dispatchClass)) {
    inputFailure('transition.dispatchClass is unsupported');
  }
  digest(transition.actionGrantSha256, 'transition.actionGrantSha256', true);
  if (transition.sourceDocumentGeneration !== null) {
    integer(transition.sourceDocumentGeneration, 'transition.sourceDocumentGeneration', 1);
  }
  digest(transition.sourceDocumentOriginSha256, 'transition.sourceDocumentOriginSha256', true);
  digest(transition.sourceDocumentPathHmacSha256,
    'transition.sourceDocumentPathHmacSha256', true);
  digest(transition.sourceOriginSha256, 'transition.sourceOriginSha256', true);
  for (const field of [
    'destinationOriginSha256', 'pathHmacSha256', 'dnsDecisionSha256',
    'originGraphEdgeSha256',
  ]) digest(transition[field], `transition.${field}`);

  const protectedTransition = transition.attemptId !== null;
  if (protectedTransition !== (transition.dispatchClass !== null)
    || protectedTransition !== (transition.actionGrantSha256 !== null)
    || protectedTransition !== (transition.sourceDocumentGeneration !== null)
    || protectedTransition !== (transition.sourceDocumentOriginSha256 !== null)
    || protectedTransition !== (transition.sourceDocumentPathHmacSha256 !== null)
    || transition.credentialsForwarded && transition.credentialMode !== 'include') {
    inputFailure('outer transition candidate protection fields are inconsistent');
  }

  const isContinuation = ['redirect_navigation', 'authentication_continuation']
    .includes(transition.transitionKind);
  if (isContinuation) {
    if (transition.parentTransitionId === null || transition.redirectFromStatus === null
      || transition.sequence < 1
      || transition.parentTransitionId === transition.transitionId) {
      inputFailure('outer transition candidate parent fields are inconsistent');
    }
  } else if (transition.parentTransitionId !== null
    || transition.redirectFromStatus !== null
    || transition.method !== transition.effectiveMethod) {
    inputFailure('non-continuation transition carries continuation state');
  }
  if (transition.transitionKind === 'redirect_navigation'
    && (!REDIRECT_STATUSES.has(transition.redirectFromStatus)
      || !redirectMethodAllowed(
        transition.redirectFromStatus,
        transition.method,
        transition.effectiveMethod,
      ))) {
    inputFailure('redirect transition method semantics are invalid');
  }
  if (transition.transitionKind === 'authentication_continuation'
    && (transition.redirectFromStatus !== 200
      || transition.method !== 'POST' || transition.effectiveMethod !== 'POST')) {
    inputFailure('authentication continuation semantics are invalid');
  }

  const workerFrame = transition.frameRole === 'worker';
  const serviceWorkerFrame = transition.frameRole === 'service_worker';
  if (transition.transitionKind === 'worker_request') {
    if (!workerFrame || transition.pageRole !== 'background') {
      inputFailure('worker transition roles are inconsistent');
    }
  } else if (workerFrame) {
    inputFailure('worker frame role requires a worker transition');
  }
  if (transition.transitionKind === 'service_worker_request') {
    if (!serviceWorkerFrame || transition.pageRole !== 'background') {
      inputFailure('service-worker transition roles are inconsistent');
    }
  } else if (serviceWorkerFrame) {
    inputFailure('service-worker frame role requires a service-worker transition');
  }
  if (transition.transitionKind === 'popup_navigation'
    && (transition.pageRole !== 'popup' || transition.frameRole !== 'top')) {
    inputFailure('popup transition roles are inconsistent');
  }

  for (const [field, value] of [
    ['sourceOriginSha256', transition.sourceOriginSha256],
    ['sourceDocumentOriginSha256', transition.sourceDocumentOriginSha256],
    ['destinationOriginSha256', transition.destinationOriginSha256],
  ]) {
    if (value !== null && !requestedOrigins.has(value)) {
      inputFailure(`transition.${field} is outside the caller-requested origin set`);
    }
  }
  return transition;
}

function checkedDetail(raw, phase, leaseId) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)
    || Object.getPrototypeOf(raw) !== Object.prototype) {
    inputFailure(`${phase} event detail is not an inert plain record`);
  }
  const shape = DETAIL_KEYS[phase];
  const keys = Object.keys(raw).sort();
  const allowed = new Set([...shape.required, ...shape.optional]);
  if (shape.required.some(key => !Object.hasOwn(raw, key))
    || keys.some(key => !allowed.has(key))) {
    inputFailure(`${phase} event detail has an invalid fixed shape`);
  }
  const detail = exact(raw, keys, `${phase} event detail`);
  if (detail.browserKernelLeaseId !== leaseId
    || !ACTION_DISPATCH_CLASS.has(detail.actionClass)) {
    inputFailure(`${phase} event detail is detached from the requested lease`);
  }
  if (detail.automaticRedispatch !== false) {
    inputFailure(`${phase} automaticRedispatch must remain disabled`);
  }
  if (Object.hasOwn(detail, 'authoritySha256')) {
    digest(detail.authoritySha256, `${phase}.authoritySha256`);
  }
  if (Object.hasOwn(detail, 'actionGrantSha256')) {
    digest(detail.actionGrantSha256, `${phase}.actionGrantSha256`);
  }
  if (Object.hasOwn(detail, 'expiresAtMs')) {
    integer(detail.expiresAtMs, `${phase}.expiresAtMs`, 1);
  }
  return detail;
}

function checkedAttemptEvidence(raw, transition) {
  const evidence = exact(raw, ATTEMPT_KEYS, 'validated interaction-attempt evidence');
  if (evidence.schema !== 'apc-browser-kernel-validated-interaction-attempt.v1'
    || evidence.leaseId !== transition.leaseId
    || evidence.attemptId !== transition.attemptId
    || evidence.phase !== 'dispatch_intent_durable') {
    inputFailure('validated interaction-attempt evidence is detached');
  }
  identity(evidence.attemptId, 'validatedInteractionAttempt.attemptId');
  digest(evidence.inputSha256, 'validatedInteractionAttempt.inputSha256');
  if (!Array.isArray(evidence.events) || evidence.events.length !== EVENT_PHASES.length) {
    inputFailure('validated interaction-attempt evidence has an invalid event sequence');
  }

  let previousCreatedMs = null;
  let actionClass = null;
  let actionGrantSha256 = null;
  let durableIntent = null;
  for (let index = 0; index < evidence.events.length; index += 1) {
    const event = exact(evidence.events[index], EVENT_KEYS,
      `validated interaction-attempt event ${index}`);
    if (event.ordinal !== index || event.phase !== EVENT_PHASES[index]) {
      inputFailure('validated interaction-attempt evidence is missing or reordered');
    }
    integer(event.createdMs, `validatedInteractionAttempt.events[${index}].createdMs`);
    if (previousCreatedMs !== null && event.createdMs < previousCreatedMs) {
      inputFailure('validated interaction-attempt event time regressed');
    }
    const detail = checkedDetail(event.detail, event.phase, transition.leaseId);
    if (actionClass === null) actionClass = detail.actionClass;
    if (detail.actionClass !== actionClass) {
      inputFailure('validated interaction-attempt action class changed');
    }
    if (Object.hasOwn(detail, 'actionGrantSha256')) {
      if (actionGrantSha256 === null) actionGrantSha256 = detail.actionGrantSha256;
      if (detail.actionGrantSha256 !== actionGrantSha256) {
        inputFailure('validated interaction-attempt action grant changed');
      }
    }
    if (event.phase === 'dispatch_intent_durable') {
      durableIntent = Object.freeze({ event, detail });
    }
    previousCreatedMs = event.createdMs;
  }

  const chronology = exact(
    evidence.durableIntentChronology,
    CHRONOLOGY_KEYS,
    'validated interaction-attempt durable chronology',
  );
  integer(chronology.ordinal, 'validatedInteractionAttempt.durableIntentChronology.ordinal', 1);
  integer(chronology.createdMs,
    'validatedInteractionAttempt.durableIntentChronology.createdMs');
  digest(chronology.eventSha256,
    'validatedInteractionAttempt.durableIntentChronology.eventSha256');
  if (chronology.createdMs !== durableIntent.event.createdMs
    || durableIntent.event.createdMs > transition.observedAtMs
    || actionGrantSha256 !== transition.actionGrantSha256
    || ACTION_DISPATCH_CLASS.get(actionClass) !== transition.dispatchClass) {
    inputFailure('validated interaction-attempt evidence does not match the transition');
  }

  const claimedIntentExpiresAtMs = Object.hasOwn(durableIntent.detail, 'expiresAtMs')
    ? durableIntent.detail.expiresAtMs : null;
  if (claimedIntentExpiresAtMs !== null
    && (claimedIntentExpiresAtMs <= durableIntent.event.createdMs
      || claimedIntentExpiresAtMs <= transition.observedAtMs)) {
    inputFailure('validated interaction-attempt expiry claim is structurally exhausted');
  }

  if (actionClass === 'read') {
    if (!SAFE_METHODS.has(transition.effectiveMethod)
      || transition.transitionKind !== 'initial_navigation'
      || transition.frameRole !== 'top') {
      inputFailure('read intent is incompatible with the transition shape');
    }
  } else if (['credential', 'factor_selection', 'factor'].includes(actionClass)) {
    if (transition.effectiveMethod !== 'POST'
      || !['initial_navigation', 'authentication_continuation']
        .includes(transition.transitionKind)
      || transition.frameRole !== 'top'
      || transition.pageRole === 'background') {
      inputFailure('credential or factor intent is incompatible with the transition shape');
    }
  }

  return Object.freeze({
    evidence,
    actionClass,
    claimedIntentExpiresAtMs,
  });
}

function candidateClass(transition, attempt) {
  if (attempt !== null) {
    if (attempt.actionClass === 'read') return 'attempt_labeled_read_candidate';
    if (['credential', 'factor_selection', 'factor'].includes(attempt.actionClass)) {
      return 'attempt_labeled_submission_candidate';
    }
    return 'attempt_labeled_application_candidate';
  }
  if (SAFE_METHODS.has(transition.effectiveMethod)) return 'safe_method_candidate';
  if (transition.parentTransitionId !== null) return 'requires_private_lineage';
  inputFailure('unsafe transition has neither durable intent evidence nor a parent lineage claim');
}

/**
 * Synchronously evaluates inert transition and validated-attempt data. The
 * result is a deterministic candidate description, never a decision, permit,
 * freshness statement, replay check, lineage proof, or installed authority.
 */
export function evaluateBrowserKernelTransitionCandidate(value) {
  if (arguments.length !== 1) {
    inputFailure('transition candidate evaluator accepts exactly one request');
  }
  const request = exact(value, REQUEST_KEYS, 'transition candidate evaluation request');
  if (request.schema !== 'apc-browser-kernel-transition-evaluation-request.v1'
    || request.candidateOnly !== true
    || request.browserAuthority !== false
    || request.transitionAuthority !== false) {
    inputFailure('transition candidate evaluation request is not authority-negative');
  }
  identity(request.leaseId, 'leaseId');
  digest(request.requestedOriginGraphSha256, 'requestedOriginGraphSha256');
  digest(request.requestedPolicySha256, 'requestedPolicySha256');
  const requestedOriginSha256s = checkedRequestedOrigins(request.requestedOriginSha256s);
  const transition = checkedTransition(
    request.transition,
    request.leaseId,
    new Set(requestedOriginSha256s),
  );

  let attempt = null;
  if (transition.attemptId === null) {
    if (request.validatedInteractionAttempt !== null) {
      inputFailure('unprotected transition carries unrelated attempt evidence');
    }
  } else {
    if (request.validatedInteractionAttempt === null) {
      inputFailure('protected transition lacks validated attempt data');
    }
    attempt = checkedAttemptEvidence(request.validatedInteractionAttempt, transition);
  }

  const result = {
    schema: 'apc-browser-kernel-transition-evaluation-candidate.v1',
    leaseId: request.leaseId,
    transitionId: transition.transitionId,
    transitionSha256: domainDigest('TRANSITION-CANDIDATE', transition),
    claimedInteractionAttemptSha256: attempt === null ? null
      : domainDigest('VALIDATED-INTERACTION-ATTEMPT-CANDIDATE', attempt.evidence),
    candidateClass: candidateClass(transition, attempt),
    requestedOriginSetSha256: domainDigest(
      'REQUESTED-ORIGIN-SET-CANDIDATE',
      requestedOriginSha256s,
    ),
    claimedOriginGraphSha256: request.requestedOriginGraphSha256,
    claimedPolicySha256: request.requestedPolicySha256,
    claimedSequence: transition.sequence,
    claimedObservedAtMs: transition.observedAtMs,
    claimedDeadlineAtMs: transition.deadlineAtMs,
    claimedIntentExpiresAtMs: attempt?.claimedIntentExpiresAtMs ?? null,
    currentnessCheckRequired: true,
    replayCheckRequired: true,
    lineageCheckRequired: transition.parentTransitionId !== null,
    attemptSourceCheckRequired: attempt !== null,
    originProvenanceCheckRequired: true,
    policyProvenanceCheckRequired: true,
    dnsCheckRequired: true,
    pathCheckRequired: true,
    credentialForwardingCheckRequired: true,
    recipientBindingRequired: true,
    sequenceCheckRequired: true,
    ...AUTHORITY_NEGATIVES,
  };
  return Object.freeze(result);
}

export function browserKernelTransitionCandidateEvaluatorVersion() {
  return 'candidate-browser-kernel-transition-evaluator-v1';
}
