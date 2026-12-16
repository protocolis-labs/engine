import { createHash, randomUUID } from 'node:crypto';
import { TextDecoder } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { BROWSER_KERNEL_MAX_FACTOR_DISPATCHES } from './browser-kernel-contract.mjs';
import { validateBrowserKernelGuardianContainmentPhase } from './browser-kernel-guardian-containment-phase.mjs';
import { validateBrowserKernelGuardianWorkerResult } from './browser-kernel-guardian-worker-result.mjs';
import { validateNoAuthReadGoalContract } from './rendered-state-context-graph.mjs';
import { CONTEXT_GRAPH_READBACK_SCHEMA, contextGraphDigest, validateContextGraph } from './semantic-controller-contracts.mjs';

export const BROWSER_KERNEL_PROTOCOL_ID = 'apc.browser-kernel.private.v2';
export const BROWSER_KERNEL_REQUEST_SCHEMA = 'apc-browser-kernel-request.v2';
export const BROWSER_KERNEL_RESPONSE_SCHEMA = 'apc-browser-kernel-response.v2';
export const BROWSER_KERNEL_OBSERVATION_SCHEMA = 'apc-browser-kernel-protocol-observation.v2';

export const BROWSER_KERNEL_OPERATIONS = Object.freeze([
  'worker.attest',
  'lease.bind',
  'context.open',
  'page.navigate',
  'artifact.acquire',
  'application.read',
  'state.observe',
  'state.resolve',
  'state.revalidate',
  'state.readback',
  'control.dispatch',
  'control.activate',
  'state.await',
  'session.probe',
  'session.checkpoint',
  'context.close',
  'worker.destroy',
]);

export const BROWSER_KERNEL_STATES = Object.freeze([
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

export const BROWSER_KERNEL_LIMITS = Object.freeze({
  maxFrameBytes: 128 * 1024,
  maxUrlBytes: 4 * 1024,
  maxControls: 16,
  maxExpectedStates: 8,
  maxFrames: 32,
  maxWorkers: 32,
  // Observation-scoped ceilings: ad-saturated pages legitimately carry
  // far more cross-origin frames and workers than any interaction surface
  // needs. An observation within these bounds survives as READ-ONLY —
  // every registered control is dropped, so nothing beyond the frozen
  // interaction budget above is ever dispatchable.
  maxObservationFrames: 96,
  maxObservationWorkers: 96,
  maxPendingRequests: 2_048,
  maxSequence: 1_000_000,
  maxWaitMs: 90_000,
});

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
// A worker reference is an opaque commitment, never worker-selected prose. In
// particular, this prevents a compromised renderer/adapter from using the
// control-handle field as a raw credential or DOM-text exfiltration channel.
const HANDLE = /^bkctl:[a-f0-9]{64}$/u;
const OPERATION_SET = new Set(BROWSER_KERNEL_OPERATIONS);
const STATE_SET = new Set(BROWSER_KERNEL_STATES);
const LIFECYCLE_SET = new Set([
  'attested_unbound',
  'principal_bound',
  'context_active',
  'factor_wait',
  'authenticated',
  'sealing',
  'destroyed',
  'quarantined',
]);
const FACTOR_STATES = new Set([
  'factor_selection',
  'otp_challenge',
  'factor_rejected',
  'push_wait',
  'webauthn_challenge',
]);
const CONTROL_ROLES = new Set(['button', 'checkbox', 'combobox', 'link', 'page', 'radio', 'textbox']);
const CONTROL_PURPOSES = new Set([
  'username', 'password', 'submit_credentials', 'select_otp', 'select_push',
  'select_webauthn', 'otp', 'submit_factor', 'continue', 'fresh_read', 'follow_read',
]);
const GRANT_CLASSES = new Set(['username', 'password', 'otp', 'webauthn_assertion']);
const CONTROL_SEMANTICS = new Map([
  ['username', Object.freeze({
    action: 'fill', grantClass: 'username', roles: new Set(['textbox']),
  })],
  ['password', Object.freeze({
    action: 'fill', grantClass: 'password', roles: new Set(['textbox']),
  })],
  ['otp', Object.freeze({
    action: 'fill', grantClass: 'otp', roles: new Set(['textbox']),
  })],
  ['submit_credentials', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['button']),
  })],
  ['select_otp', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['button', 'combobox', 'radio']),
  })],
  ['select_push', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['button', 'combobox', 'radio']),
  })],
  ['select_webauthn', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['button', 'combobox', 'radio']),
  })],
  ['submit_factor', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['button']),
  })],
  ['continue', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['button', 'link']),
  })],
  ['fresh_read', Object.freeze({
    // A challenge recovery is a bounded reload of the already-witnessed main
    // document. It is not a synthetic DOM button or link.
    action: 'activate', grantClass: null, roles: new Set(['page']),
  })],
  ['follow_read', Object.freeze({
    action: 'activate', grantClass: null, roles: new Set(['link']),
  })],
]);
const UNCERTAIN_DISPATCH_CODES = new Set([
  'factor_dispatch_uncertain',
  'secret_dispatch_uncertain',
]);
const OBSERVATION_PURPOSES = new Set([
  'progress', 'factor', 'authentication_verification', 'fresh_read_verification',
]);
const FORBIDDEN_NORMALIZED_KEYS = new Set([
  'authorization',
  'body',
  'consoletext',
  'cookievalue',
  'credentialvalue',
  'dom',
  'exceptiontext',
  'factorvalue',
  'har',
  'html',
  'otpvalue',
  'pagesource',
  'password',
  'raw',
  'rawdom',
  'screenshot',
  'secret',
  'selector',
  'storagestate',
  'trace',
  'video',
  'xpath',
]);

const REQUEST_KEYS = Object.freeze([
  'schema', 'protocol', 'requestId', 'leaseId', 'sequence', 'operation',
  'deadlineAtMs', 'authority', 'payload',
]);
const RESPONSE_KEYS = Object.freeze([
  'schema', 'protocol', 'requestId', 'leaseId', 'sequence', 'operation',
  'status', 'result', 'error',
]);
const AUTHORITY_KEYS = Object.freeze([
  'policySha256', 'allowedOriginGraphSha256', 'intentSha256',
  'authorityLeaseSha256', 'journalAttemptSha256',
]);
const OBSERVATION_KEYS = Object.freeze([
  'schema', 'observationId', 'lifecycle', 'state', 'documentGeneration',
  'viewGeneration', 'semanticSnapshotSha256', 'contextLineageSha256',
  'originSha256', 'controls', 'frameCount', 'workerCount', 'pendingRequestCount',
  'popupCount', 'dispatchCounts', 'candidateOnly', 'topologyScope',
]);
const ERROR_CONTRACT = Object.freeze({
  authority_missing: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'APC authority was not admitted' }),
  budget_exhausted: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel budget was exhausted' }),
  readback_input_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The private readback request was not admitted' }),
  readback_transition: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The private readback observation is no longer current' }),
  readback_namespace_unproved: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The private readback namespace could not be established' }),
  readback_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The private readback evidence is unavailable' }),
  readback_cleanup_unproved: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The private readback cleanup could not be established' }),
  context_crashed: Object.freeze({ retryClass: 'after_read', stateClass: 'unknown', message: 'The Browser Kernel context crashed' }),
  factor_dispatch_uncertain: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The factor dispatch outcome is uncertain' }),
  invalid_frame: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The Browser Kernel frame is invalid' }),
  policy_uncertain: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The Browser Kernel policy decision is uncertain' }),
  secret_dispatch_uncertain: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The credential dispatch outcome is uncertain' }),
  semantic_state_unknown: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel could not classify the current state' }),
  semantic_control_absent: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel found no unique site-neutral authentication continuation' }),
  semantic_control_ambiguous: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel found multiple competing authentication continuations' }),
  semantic_target_stale: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel semantic target is no longer current' }),
  semantic_target_not_actionable: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel semantic target is not currently actionable' }),
  semantic_controls_unavailable: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel could not inventory the bounded semantic control surface' }),
  semantic_origin_unavailable: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel could not classify the current document origin' }),
  semantic_observation_deadline_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The Browser Kernel deadline expired before one semantic observation could begin' }),
  semantic_observation_shape_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel produced an invalid observation envelope' }),
  semantic_observation_state_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel produced an invalid semantic state or lifecycle' }),
  semantic_observation_generation_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel produced an invalid document generation' }),
  semantic_observation_controls_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel produced an invalid semantic control inventory' }),
  semantic_observation_topology_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel produced invalid page topology counters' }),
  semantic_observation_proxy_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel produced invalid proxy or dispatch counters' }),
  semantic_worker_internal_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel failed inside the semantic worker boundary' }),
  semantic_origin_unadmitted: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The current authentication origin is outside the admitted origin graph' }),
  semantic_policy_unavailable: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel could not obtain the current origin policy classification' }),
  semantic_proxy_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel could not join the current outer proxy state' }),
  semantic_status_unavailable: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel could not classify the bounded semantic status surface' }),
  semantic_topology_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel could not classify the current page topology' }),
  semantic_transition_unavailable: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'The Browser Kernel observed only an unsupported nonterminal semantic transition' }),
  semantic_script_csp_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap was blocked by its content-security policy' }),
  semantic_script_crypto_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed at a browser cryptography dependency' }),
  semantic_script_storage_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed at a browser storage dependency' }),
  semantic_script_network_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed at a network dependency' }),
  semantic_script_syntax_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed to parse' }),
  semantic_script_syntax_html_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap received markup where JavaScript was required' }),
  semantic_script_syntax_module_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap used module syntax in an incompatible script context' }),
  semantic_script_syntax_truncated_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap ended before a complete program was received' }),
  semantic_script_syntax_regex_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap contained an invalid regular expression' }),
  semantic_script_syntax_invalid_token_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap contained an invalid encoded token' }),
  semantic_script_syntax_empty_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap raised a syntax error without diagnostic detail' }),
  semantic_script_syntax_redeclaration_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated a duplicate declaration' }),
  semantic_script_syntax_function_name_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated an invalid function declaration' }),
  semantic_script_syntax_assignment_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated an invalid assignment target' }),
  semantic_script_syntax_context_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated code for an incompatible execution context' }),
  semantic_script_syntax_missing_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated an incomplete expression' }),
  semantic_script_syntax_identifier_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated an unexpected identifier' }),
  semantic_script_syntax_number_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated an invalid number' }),
  semantic_script_syntax_character_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap generated an invalid character' }),
  semantic_script_syntax_json_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed while parsing generated JSON' }),
  semantic_script_syntax_json_markup_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed markup as JSON' }),
  semantic_script_syntax_json_empty_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed an empty value as JSON' }),
  semantic_script_syntax_json_undefined_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed an undefined value as JSON' }),
  semantic_script_syntax_json_structured_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed malformed structured JSON' }),
  semantic_script_syntax_json_quoted_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed a malformed quoted JSON value' }),
  semantic_script_syntax_json_scalar_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed a malformed scalar JSON value' }),
  semantic_script_syntax_json_nonstring_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script parsed a non-string value as JSON' }),
  semantic_script_syntax_json_response_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication framework failed while decoding a JSON response' }),
  semantic_script_syntax_json_theme_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication framework failed while decoding its theme state' }),
  semantic_script_syntax_json_component_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication framework failed while decoding component state' }),
  semantic_script_syntax_json_application_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication framework failed while decoding application state' }),
  semantic_script_syntax_generated_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed while compiling generated code' }),
  semantic_script_reference_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap referenced an unavailable runtime value' }),
  semantic_script_type_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap encountered an incompatible runtime value' }),
  semantic_script_unknown_unavailable: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authentication script bootstrap failed before producing semantic controls' }),
  session_verification_input_invalid: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authenticated session verifier input was invalid' }),
  session_verification_origin_mismatch: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The authenticated session committed outside the expected application origin' }),
  session_verification_policy_refused: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'APC did not admit the page as an authenticated application candidate' }),
  session_verification_read_failed: Object.freeze({ retryClass: 'after_read', stateClass: 'unknown', message: 'The fresh authenticated session read could not be proved' }),
  session_verification_semantics_absent: Object.freeze({ retryClass: 'after_read', stateClass: 'unchanged', message: 'Site-neutral authenticated application semantics were absent' }),
  teardown_failed: Object.freeze({ retryClass: 'never', stateClass: 'unknown', message: 'The Browser Kernel teardown could not be verified' }),
  worker_attestation_failed: Object.freeze({ retryClass: 'never', stateClass: 'unchanged', message: 'The Browser Kernel worker attestation failed' }),
});

export class BrowserKernelContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelContractError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelContractError(code, message);
}

function object(value, code = 'browser_kernel_shape_invalid') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(code, 'Browser Kernel value must be an object');
  }
  return value;
}

function exactKeys(value, expected, code = 'browser_kernel_shape_invalid') {
  object(value, code);
  const keys = Object.keys(value);
  if (keys.length !== expected.length || expected.some(key => !Object.hasOwn(value, key))) {
    fail(code, 'Browser Kernel object has an invalid fixed shape');
  }
}

function boundJson(value, depth = 0, count = { value: 0 }) {
  count.value += 1;
  if (depth > 12 || count.value > 4_096) {
    fail('browser_kernel_frame_invalid', 'Browser Kernel frame exceeds structural bounds');
  }
  if (value === null || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) fail('browser_kernel_frame_invalid', 'Invalid frame number');
    return;
  }
  if (typeof value === 'string') {
    if (Buffer.byteLength(value, 'utf8') > 8 * 1024 || /\u0000/u.test(value)) {
      fail('browser_kernel_frame_invalid', 'Invalid frame text');
    }
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > 128) fail('browser_kernel_frame_invalid', 'Frame array is too large');
    for (const item of value) boundJson(item, depth + 1, count);
    return;
  }
  object(value, 'browser_kernel_frame_invalid');
  if (Object.keys(value).length > 128) fail('browser_kernel_frame_invalid', 'Frame object is too large');
  for (const [key, item] of Object.entries(value)) {
    const normalizedKey = key.replace(/[^A-Za-z0-9]/gu, '').toLowerCase();
    if (FORBIDDEN_NORMALIZED_KEYS.has(normalizedKey)) {
      fail('browser_kernel_raw_state_forbidden', 'Raw browser or secret material is forbidden');
    }
    boundJson(item, depth + 1, count);
  }
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_value_invalid', `${field} must be a UUID`);
  }
  return value;
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_value_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function handle(value, field) {
  if (typeof value !== 'string' || !HANDLE.test(value)) {
    fail('browser_kernel_value_invalid', `${field} is invalid`);
  }
  return value;
}

function integer(value, field, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_value_invalid', `${field} is out of bounds`);
  }
  return value;
}

function member(value, allowed, field) {
  if (typeof value !== 'string' || !allowed.has(value)) {
    fail('browser_kernel_value_invalid', `${field} is invalid`);
  }
  return value;
}

function validateAuthority(authority) {
  exactKeys(authority, AUTHORITY_KEYS);
  for (const key of AUTHORITY_KEYS) sha256(authority[key], `authority.${key}`);
}

function validateUrl(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > BROWSER_KERNEL_LIMITS.maxUrlBytes) {
    fail('browser_kernel_url_invalid', 'Navigation URL is invalid');
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('browser_kernel_url_invalid', 'Navigation URL is invalid');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)
    || parsed.username || parsed.password || parsed.hash) {
    fail('browser_kernel_url_invalid', 'Navigation URL is invalid');
  }
}

function intentTerms(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8
    || new Set(value).size !== value.length
    || value.some(term => typeof term !== 'string'
      || !/^[a-z0-9][a-z0-9_-]{0,31}$/u.test(term))) {
    fail('browser_kernel_value_invalid', 'payload.intentTerms is invalid');
  }
  return value;
}

function operationPayload(operation, payload, { unboundGuardianDestroy = false } = {}) {
  if (operation === 'worker.attest') {
    const keys = ['expectedWorkerImageSha256', 'expectedBrowserBinarySha256', 'expectedControllerSha256', 'expectedContractSha256'];
    exactKeys(payload, keys);
    for (const key of keys) sha256(payload[key], `payload.${key}`);
  } else if (operation === 'lease.bind') {
    const keys = ['principalBindingSha256', 'custodyGenerationSha256', 'authorizationLeaseSha256'];
    exactKeys(payload, keys);
    for (const key of keys) sha256(payload[key], `payload.${key}`);
  } else if (operation === 'context.open') {
    exactKeys(payload, [
      'environmentProfileSha256', 'persistent', 'activePageLimit',
      'sessionCapsuleRefSha256', 'sessionRestorePermitSha256',
    ]);
    sha256(payload.environmentProfileSha256, 'payload.environmentProfileSha256');
    if (payload.sessionCapsuleRefSha256 !== null) {
      sha256(payload.sessionCapsuleRefSha256, 'payload.sessionCapsuleRefSha256');
      sha256(payload.sessionRestorePermitSha256, 'payload.sessionRestorePermitSha256');
    } else if (payload.sessionRestorePermitSha256 !== null) {
      fail('browser_kernel_context_policy_invalid', 'Session restore permit is detached');
    }
    if (payload.persistent !== false || payload.activePageLimit !== 1) {
      fail('browser_kernel_context_policy_invalid', 'Context must be nonpersistent and single-page');
    }
  } else if (operation === 'page.navigate') {
    exactKeys(payload, ['url', 'navigationPermitSha256', 'waitUntil']);
    validateUrl(payload.url);
    sha256(payload.navigationPermitSha256, 'payload.navigationPermitSha256');
    member(payload.waitUntil, new Set(['commit', 'domcontentloaded', 'load']), 'payload.waitUntil');
  } else if (operation === 'artifact.acquire') {
    exactKeys(payload, ['url', 'acquisitionPermitSha256', 'timeoutMs']);
    validateUrl(payload.url);
    sha256(payload.acquisitionPermitSha256, 'payload.acquisitionPermitSha256');
    integer(payload.timeoutMs, 'payload.timeoutMs', 1, BROWSER_KERNEL_LIMITS.maxWaitMs);
  } else if (operation === 'application.read') {
    exactKeys(payload, ['url', 'applicationReadPermitSha256', 'timeoutMs']);
    validateUrl(payload.url);
    sha256(payload.applicationReadPermitSha256, 'payload.applicationReadPermitSha256');
    integer(payload.timeoutMs, 'payload.timeoutMs', 1, BROWSER_KERNEL_LIMITS.maxWaitMs);
  } else if (operation === 'state.observe') {
    exactKeys(payload, ['purpose', 'maximumControls']);
    member(payload.purpose, OBSERVATION_PURPOSES, 'payload.purpose');
    integer(payload.maximumControls, 'payload.maximumControls', 0, BROWSER_KERNEL_LIMITS.maxControls);
  } else if (operation === 'state.resolve') {
    exactKeys(payload, ['affordanceClass', 'intentTerms', 'maximumControls']);
    if (payload.affordanceClass !== 'read_navigation') {
      fail('browser_kernel_value_invalid', 'payload.affordanceClass is invalid');
    }
    intentTerms(payload.intentTerms);
    if (payload.maximumControls !== 1) {
      fail('browser_kernel_value_invalid', 'payload.maximumControls must be one');
    }
  } else if (operation === 'state.readback') {
    exactKeys(payload, ['goalContract', 'subjectPhrases', 'observationId', 'documentGeneration',
      'viewGeneration', 'semanticSnapshotSha256', 'contextLineageSha256']);
    uuid(payload.observationId, 'payload.observationId');
    for (const field of ['documentGeneration', 'viewGeneration']) {
      integer(payload[field], `payload.${field}`, 1, BROWSER_KERNEL_LIMITS.maxSequence);
    }
    sha256(payload.semanticSnapshotSha256, 'payload.semanticSnapshotSha256');
    sha256(payload.contextLineageSha256, 'payload.contextLineageSha256');
    let goal;
    try { goal = validateNoAuthReadGoalContract(payload.goalContract); } catch {
      fail('browser_kernel_value_invalid', 'Readback requires a canonical no-auth read goal');
    }
    const predicates = [...goal.processPredicates, ...goal.outcomePredicates];
    const subjects = new Set(predicates.map(value => value.subjectSha256));
    if (predicates.some(value => value.operator !== 'exists')
      || goal.originTransitionPolicy.mode !== 'same_origin_only'
      || goal.originTransitionPolicy.allowedOriginSha256.length !== 1
      || goal.originTransitionPolicy.allowedOriginSha256[0] !== goal.exactStartApplication.originSha256
      || goal.originTransitionPolicy.startOriginSha256 !== goal.exactStartApplication.originSha256
      || !Array.isArray(payload.subjectPhrases) || payload.subjectPhrases.length < 1
      || payload.subjectPhrases.length > 128 || new Set(payload.subjectPhrases).size !== payload.subjectPhrases.length
      || payload.subjectPhrases.some(value => typeof value !== 'string' || value.length < 1 || value.length > 2048
        || !subjects.has(createHash('sha256').update(value).digest('hex')))) {
      fail('browser_kernel_value_invalid', 'Readback phrases or origin policy are not bound to the goal');
    }
  } else if (operation === 'state.revalidate') {
    exactKeys(payload, [
      'observationId', 'documentGeneration', 'viewGeneration',
      'semanticSnapshotSha256', 'contextLineageSha256', 'bindings',
      'actionabilityClass',
    ]);
    uuid(payload.observationId, 'payload.observationId');
    integer(
      payload.documentGeneration,
      'payload.documentGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    integer(
      payload.viewGeneration,
      'payload.viewGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    sha256(payload.semanticSnapshotSha256, 'payload.semanticSnapshotSha256');
    sha256(payload.contextLineageSha256, 'payload.contextLineageSha256');
    if (!Array.isArray(payload.bindings) || payload.bindings.length < 1
      || payload.bindings.length > 8) {
      fail('browser_kernel_value_invalid', 'payload.bindings is invalid');
    }
    const seen = new Set();
    for (const [index, binding] of payload.bindings.entries()) {
      exactKeys(binding, [
        'controlHandle', 'frameLineageSha256', 'semanticDigestSha256',
        'resolverRecipeSha256',
      ]);
      handle(binding.controlHandle, `payload.bindings[${index}].controlHandle`);
      for (const field of [
        'frameLineageSha256', 'semanticDigestSha256', 'resolverRecipeSha256',
      ]) sha256(binding[field], `payload.bindings[${index}].${field}`);
      if (seen.has(binding.controlHandle)) {
        fail('browser_kernel_value_invalid', 'payload.bindings contains a duplicate handle');
      }
      seen.add(binding.controlHandle);
    }
    member(
      payload.actionabilityClass,
      new Set(['atomic_dispatch', 'activation']),
      'payload.actionabilityClass',
    );
  } else if (operation === 'control.dispatch') {
    exactKeys(payload, [
      'observationId', 'dispatchClass', 'fills', 'activation', 'attemptId',
      'actionPermitSha256', 'revalidationSha256', 'egressMode', 'stopOnFirstEgress',
    ]);
    uuid(payload.observationId, 'payload.observationId');
    member(payload.dispatchClass, new Set(['credential', 'factor']), 'payload.dispatchClass');
    if (!Array.isArray(payload.fills) || payload.fills.length < 1 || payload.fills.length > 3) {
      fail('browser_kernel_value_invalid', 'payload.fills is invalid');
    }
    for (const [index, fill] of payload.fills.entries()) {
      exactKeys(fill, ['controlHandle', 'grantSlotId', 'grantClass']);
      handle(fill.controlHandle, `payload.fills[${index}].controlHandle`);
      uuid(fill.grantSlotId, `payload.fills[${index}].grantSlotId`);
      member(fill.grantClass, GRANT_CLASSES, `payload.fills[${index}].grantClass`);
    }
    const grantSequence = payload.fills.map(fill => fill.grantClass).join(',');
    if (new Set(payload.fills.map(fill => fill.controlHandle)).size !== payload.fills.length
      || new Set(payload.fills.map(fill => fill.grantSlotId)).size !== payload.fills.length
      || new Set(payload.fills.map(fill => fill.grantClass)).size !== payload.fills.length
      || payload.dispatchClass === 'credential'
        && !new Set(['username', 'password', 'username,password']).has(grantSequence)
      || payload.dispatchClass === 'factor'
        && grantSequence !== 'otp') {
      fail('browser_kernel_value_invalid', 'payload.fills violates the atomic custody matrix');
    }
    exactKeys(payload.activation, ['controlHandle', 'activationKind']);
    handle(payload.activation.controlHandle, 'payload.activation.controlHandle');
    if (payload.fills.some(fill => fill.controlHandle === payload.activation.controlHandle)) {
      fail('browser_kernel_value_invalid', 'payload activation must be distinct from fill controls');
    }
    member(payload.activation.activationKind, new Set(['submit']), 'payload.activation.activationKind');
    uuid(payload.attemptId, 'payload.attemptId');
    sha256(payload.actionPermitSha256, 'payload.actionPermitSha256');
    sha256(payload.revalidationSha256, 'payload.revalidationSha256');
    if (payload.egressMode !== 'proxy_guarded_atomic' || payload.stopOnFirstEgress !== true) {
      fail('browser_kernel_value_invalid', 'payload.egressMode is invalid');
    }
  } else if (operation === 'control.activate') {
    exactKeys(payload, [
      'observationId', 'controlHandle', 'activationKind', 'dispatchClass',
      'attemptId', 'actionPermitSha256', 'revalidationSha256',
    ]);
    uuid(payload.observationId, 'payload.observationId');
    handle(payload.controlHandle, 'payload.controlHandle');
    member(payload.activationKind, new Set(['select', 'continue', 'reload', 'follow_read']), 'payload.activationKind');
    member(payload.dispatchClass, new Set(['nonsecret', 'factor']), 'payload.dispatchClass');
    if (payload.activationKind === 'follow_read' && payload.dispatchClass !== 'nonsecret') {
      fail('browser_kernel_value_invalid', 'follow-read activation must be nonsecret');
    }
    if (payload.activationKind === 'reload' && payload.dispatchClass !== 'nonsecret') {
      fail('browser_kernel_value_invalid', 'fresh-read activation must be nonsecret');
    }
    uuid(payload.attemptId, 'payload.attemptId');
    sha256(payload.actionPermitSha256, 'payload.actionPermitSha256');
    sha256(payload.revalidationSha256, 'payload.revalidationSha256');
  } else if (operation === 'state.await') {
    exactKeys(payload, [
      'expectedStates', 'timeoutMs',
      ...(Object.hasOwn(payload, 'timeoutDisposition') ? ['timeoutDisposition'] : []),
    ]);
    if (!Array.isArray(payload.expectedStates) || payload.expectedStates.length < 1
      || payload.expectedStates.length > BROWSER_KERNEL_LIMITS.maxExpectedStates
      || payload.expectedStates.some(state => !STATE_SET.has(state))
      || new Set(payload.expectedStates).size !== payload.expectedStates.length) {
      fail('browser_kernel_value_invalid', 'payload.expectedStates is invalid');
    }
    integer(payload.timeoutMs, 'payload.timeoutMs', 1, BROWSER_KERNEL_LIMITS.maxWaitMs);
    if (Object.hasOwn(payload, 'timeoutDisposition')) {
      member(payload.timeoutDisposition, new Set(['observe_current_challenge']),
        'payload.timeoutDisposition');
    }
  } else if (operation === 'session.probe') {
    exactKeys(payload, [
      'verificationClass', 'verificationPermitSha256', 'freshnessNonceSha256',
      'expectedApplicationOriginSha256',
    ]);
    member(payload.verificationClass, new Set(['authenticated_main_page', 'fresh_same_context_read']), 'payload.verificationClass');
    sha256(payload.verificationPermitSha256, 'payload.verificationPermitSha256');
    sha256(payload.freshnessNonceSha256, 'payload.freshnessNonceSha256');
    sha256(payload.expectedApplicationOriginSha256, 'payload.expectedApplicationOriginSha256');
  } else if (operation === 'session.checkpoint') {
    exactKeys(payload, ['checkpointPermitSha256']);
    sha256(payload.checkpointPermitSha256, 'payload.checkpointPermitSha256');
  } else if (operation === 'context.close') {
    exactKeys(payload, ['reason']);
    member(payload.reason, new Set(['completed', 'failed', 'cancelled', 'budget_exhausted', 'policy_refused', 'uncertain']), 'payload.reason');
  } else if (operation === 'worker.destroy' && unboundGuardianDestroy) {
    exactKeys(payload, ['reason', 'guardianPhase']);
    member(payload.reason, new Set(['completed', 'failed', 'cancelled', 'quarantined']), 'payload.reason');
    const guardianPhase = validateBrowserKernelGuardianContainmentPhase(payload.guardianPhase);
    if (guardianPhase.phase !== 'root_observed_unbound') {
      fail('browser_kernel_request_invalid', 'Guardian worker destroy requires an observed phase');
    }
  } else {
    exactKeys(payload, ['reason']);
    member(payload.reason, new Set(['completed', 'failed', 'cancelled', 'quarantined']), 'payload.reason');
  }
}

export function validateBrowserKernelRequest(request) {
  exactKeys(request, REQUEST_KEYS, 'browser_kernel_request_invalid');
  boundJson(request);
  if (request.schema !== BROWSER_KERNEL_REQUEST_SCHEMA
    || request.protocol !== BROWSER_KERNEL_PROTOCOL_ID
    || !OPERATION_SET.has(request.operation)) {
    fail('browser_kernel_request_invalid', 'Browser Kernel request header is invalid');
  }
  uuid(request.requestId, 'requestId');
  integer(request.sequence, 'sequence', 0, BROWSER_KERNEL_LIMITS.maxSequence);
  integer(request.deadlineAtMs, 'deadlineAtMs');
  const unboundGuardianDestroy = request.operation === 'worker.destroy'
    && request.leaseId === null && request.authority === null;
  if (request.operation === 'worker.attest') {
    if (request.leaseId !== null || request.sequence !== 0 || request.authority !== null) {
      fail('browser_kernel_request_invalid', 'Worker attestation must be unbound');
    }
  } else if (unboundGuardianDestroy) {
    if (request.sequence === 0) {
      fail('browser_kernel_request_invalid', 'Unbound Guardian destroy sequence must be positive');
    }
  } else {
    uuid(request.leaseId, 'leaseId');
    if (request.sequence === 0) fail('browser_kernel_request_invalid', 'Bound request sequence must be positive');
    validateAuthority(request.authority);
  }
  operationPayload(request.operation, request.payload, { unboundGuardianDestroy });
  return request;
}

export function createBrowserKernelRequest({
  leaseId, sequence, operation, deadlineAtMs, authority, payload, requestId = randomUUID(),
}) {
  return validateBrowserKernelRequest({
    schema: BROWSER_KERNEL_REQUEST_SCHEMA,
    protocol: BROWSER_KERNEL_PROTOCOL_ID,
    requestId,
    leaseId,
    sequence,
    operation,
    deadlineAtMs,
    authority,
    payload,
  });
}

function validateControl(control, documentOriginSha256) {
  const hasReadLabelEvidence = Object.hasOwn(object(control), 'readLabelEvidence');
  const hasReadStructureEvidence = Object.hasOwn(control, 'readStructureEvidence');
  exactKeys(control, [
    'handle', 'frameOriginSha256', 'frameLineageSha256',
    'semanticDigestSha256', 'resolverRecipeSha256',
    'role', 'purpose', 'action', 'grantClass',
    ...(hasReadLabelEvidence ? ['readLabelEvidence'] : []),
    ...(hasReadStructureEvidence ? ['readStructureEvidence'] : []),
  ]);
  handle(control.handle, 'control.handle');
  sha256(control.frameOriginSha256, 'control.frameOriginSha256');
  sha256(control.frameLineageSha256, 'control.frameLineageSha256');
  sha256(control.semanticDigestSha256, 'control.semanticDigestSha256');
  sha256(control.resolverRecipeSha256, 'control.resolverRecipeSha256');
  // The first POC intentionally admits only top-level-origin controls. A
  // future cross-origin-frame family needs a separate APC proxy/frame witness;
  // worker claims alone can never authorize secret delivery to another frame.
  if (control.frameOriginSha256 !== documentOriginSha256) {
    fail('browser_kernel_observation_invalid', 'Actionable cross-origin frame control is unsupported');
  }
  member(control.role, CONTROL_ROLES, 'control.role');
  member(control.purpose, CONTROL_PURPOSES, 'control.purpose');
  member(control.action, new Set(['fill', 'activate']), 'control.action');
  if (control.action === 'fill') member(control.grantClass, GRANT_CLASSES, 'control.grantClass');
  else if (control.grantClass !== null) fail('browser_kernel_observation_invalid', 'Activation control has a grant class');
  const semantics = CONTROL_SEMANTICS.get(control.purpose);
  if (!semantics || control.action !== semantics.action
    || control.grantClass !== semantics.grantClass
    || !semantics.roles.has(control.role)) {
    fail(
      'browser_kernel_observation_invalid',
      'Control role, purpose, action, and custody class violate the closed semantic matrix',
    );
  }
  // Additive candidate metadata only: legacy/generic controls do not acquire
  // evidence by omission, and a later R3 projector must require this profile.
  if (hasReadLabelEvidence) {
    const evidence = control.readLabelEvidence;
    exactKeys(evidence, [
      'schema', 'labelSurfaceSha256', 'semanticTokenSha256', 'candidateOnly', 'browserAuthority',
    ], 'browser_kernel_observation_invalid');
    sha256(evidence.labelSurfaceSha256, 'readLabelEvidence.labelSurfaceSha256');
    if (control.purpose !== 'follow_read'
      || evidence.schema !== 'apc-browser-kernel-read-label-evidence.v1'
      || evidence.candidateOnly !== true || evidence.browserAuthority !== false
      || !Array.isArray(evidence.semanticTokenSha256)
      || evidence.semanticTokenSha256.length < 1 || evidence.semanticTokenSha256.length > 64) {
      fail('browser_kernel_observation_invalid', 'Read label evidence is invalid');
    }
    evidence.semanticTokenSha256.forEach((token, index, tokens) => {
      sha256(token, 'readLabelEvidence.semanticTokenSha256');
      if (index > 0 && tokens[index - 1] >= token) {
        fail('browser_kernel_observation_invalid', 'Read label commitments must be sorted and unique');
      }
    });
  }
  if (hasReadStructureEvidence) {
    const evidence = control.readStructureEvidence;
    exactKeys(evidence, ['schema', 'geometryClass', 'formAncestorPresent', 'box',
      'state', 'candidateOnly', 'browserAuthority'], 'browser_kernel_observation_invalid');
    exactKeys(evidence.box, ['x', 'y', 'width', 'height'], 'browser_kernel_observation_invalid');
    if (control.purpose !== 'follow_read' || !hasReadLabelEvidence
      || evidence.schema !== 'apc-browser-kernel-read-structure-evidence.v1'
      || !['inline', 'document', 'dialog', 'fixed_overlay'].includes(evidence.geometryClass)
      || typeof evidence.formAncestorPresent !== 'boolean'
      || JSON.stringify(evidence.state) !== '["enabled","visible"]'
      || evidence.candidateOnly !== true || evidence.browserAuthority !== false
      || Object.values(evidence.box).some(value => !Number.isFinite(value)
        || Object.is(value, -0) || value < 0 || value > 10_000_000)
      || evidence.box.width <= 0 || evidence.box.height <= 0) {
      fail('browser_kernel_observation_invalid', 'Read structure evidence is invalid');
    }
  }
}

function validateObservation(value) {
  exactKeys(value, OBSERVATION_KEYS, 'browser_kernel_observation_invalid');
  boundJson(value);
  if (value.schema !== BROWSER_KERNEL_OBSERVATION_SCHEMA) {
    fail('browser_kernel_observation_invalid', 'Observation schema is invalid');
  }
  // A read-only observation (topology beyond the interaction budget but
  // within the observation ceiling) carries no dispatch identity at all.
  const readOnly = value.topologyScope === 'read_only';
  if (readOnly) {
    if (value.observationId !== null) {
      fail('browser_kernel_observation_invalid', 'Read-only observation carries a dispatch identity');
    }
  } else {
    uuid(value.observationId, 'observationId');
    if (value.topologyScope !== 'full') {
      fail('browser_kernel_observation_invalid', 'Observation topology scope is invalid');
    }
  }
  if (readOnly && value.controls.length !== 0) {
    fail('browser_kernel_observation_invalid', 'Read-only observation carries controls');
  }
  member(value.lifecycle, LIFECYCLE_SET, 'lifecycle');
  member(value.state, STATE_SET, 'state');
  integer(value.documentGeneration, 'documentGeneration', 1, BROWSER_KERNEL_LIMITS.maxSequence);
  integer(value.viewGeneration, 'viewGeneration', 1, BROWSER_KERNEL_LIMITS.maxSequence);
  sha256(value.semanticSnapshotSha256, 'semanticSnapshotSha256');
  sha256(value.contextLineageSha256, 'contextLineageSha256');
  sha256(value.originSha256, 'originSha256');
  if (!Array.isArray(value.controls) || value.controls.length > BROWSER_KERNEL_LIMITS.maxControls) {
    fail('browser_kernel_observation_invalid', 'Controls are invalid');
  }
  value.controls.forEach(control => validateControl(control, value.originSha256));
  if (new Set(value.controls.map(control => control.handle)).size !== value.controls.length) {
    fail('browser_kernel_observation_invalid', 'Control handles are not unique');
  }
  integer(value.frameCount, 'frameCount', 1, BROWSER_KERNEL_LIMITS.maxObservationFrames);
  integer(value.workerCount, 'workerCount', 0, BROWSER_KERNEL_LIMITS.maxObservationWorkers);
  integer(value.pendingRequestCount, 'pendingRequestCount', 0, BROWSER_KERNEL_LIMITS.maxPendingRequests);
  integer(value.popupCount, 'popupCount', 0, 0);
  exactKeys(value.dispatchCounts, ['credential', 'factor', 'application']);
  integer(value.dispatchCounts.credential, 'dispatchCounts.credential', 0, 1);
  integer(
    value.dispatchCounts.factor,
    'dispatchCounts.factor',
    0,
    BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
  );
  integer(value.dispatchCounts.application, 'dispatchCounts.application', 0, 64);
  if (value.candidateOnly !== true) {
    fail('browser_kernel_observation_invalid', 'Worker observation cannot claim authority');
  }
  const expectedLifecycle = value.state === 'authenticated_application'
    ? 'authenticated' : FACTOR_STATES.has(value.state) ? 'factor_wait' : 'context_active';
  if (value.lifecycle !== expectedLifecycle) {
    fail('browser_kernel_observation_invalid', 'Observation state and lifecycle disagree');
  }
  return value;
}

function validatePreActionRefusal(result, request) {
  exactKeys(result, [
    'attemptId', 'egressDisposition', 'outcome', 'refusalCode',
    'dispatchCountDelta', 'privateValueUseCountDelta', 'candidateOnly',
  ], 'browser_kernel_response_invalid');
  uuid(result.attemptId, 'attemptId');
  member(result.refusalCode, new Set(['stale', 'not_actionable']), 'refusalCode');
  integer(result.dispatchCountDelta, 'dispatchCountDelta', 0, 0);
  integer(result.privateValueUseCountDelta, 'privateValueUseCountDelta', 0, 0);
  if (result.attemptId !== request.payload.attemptId
    || result.egressDisposition !== 'none'
    || result.outcome !== 'pre_action_refused'
    || result.candidateOnly !== true) {
    fail('browser_kernel_response_invalid', 'Pre-action refusal is invalid or detached');
  }
}

// Observed R3 engine trial, not the caller's actionabilityClass echo. This is
// candidate evidence at an event point, not a promise of future actionability
// or a classification of the action's application/network effects.
function validateR3ActionabilityWitness(witness, { request, revalidation, observation }) {
  exactKeys(witness, ['schema', 'sourceControlHandle', 'currentControlHandle', 'finalObservationId',
    'documentGeneration', 'viewGeneration', 'semanticSnapshotSha256', 'contextLineageSha256',
    'frameLineageSha256', 'semanticDigestSha256', 'resolverRecipeSha256', 'structureSha256',
    'trialStartedAtMs', 'trialCompletedAtMs', 'postTrialCheckedAtMs', 'expiresAtMs',
    'engineHitTargetAtTrial', 'sameNodeAfterTrial', 'candidateOnly', 'grantsAuthority', 'browserAuthority'],
  'browser_kernel_response_invalid');
  const binding = revalidation.bindings[0];
  const control = observation.controls.find(item => item.handle === witness.currentControlHandle);
  if (witness.schema !== 'apc-browser-kernel-r3-actionability-witness.v1'
    || revalidation.actionabilityClass !== 'activation' || revalidation.bindings.length !== 1
    || observation.state !== 'public_application' || observation.controls.length !== 1
    || !control || control.role !== 'link' || control.purpose !== 'follow_read'
    || control.action !== 'activate' || control.grantClass !== null || !control.readStructureEvidence
    || witness.sourceControlHandle !== binding.sourceControlHandle
    || witness.currentControlHandle !== binding.currentControlHandle
    || witness.finalObservationId !== observation.observationId
    || witness.documentGeneration !== observation.documentGeneration
    || witness.viewGeneration !== observation.viewGeneration
    || witness.semanticSnapshotSha256 !== observation.semanticSnapshotSha256
    || witness.contextLineageSha256 !== observation.contextLineageSha256
    || ['frameLineageSha256', 'semanticDigestSha256', 'resolverRecipeSha256'].some(key => witness[key] !== control[key])
    || witness.structureSha256 !== createHash('sha256').update(
      `APC-BROWSER-KERNEL-R3-READ-STRUCTURE-V1\0${canonicalJson(control.readStructureEvidence)}`,
    ).digest('hex')
    || witness.expiresAtMs !== request.deadlineAtMs
    || witness.engineHitTargetAtTrial !== true || witness.sameNodeAfterTrial !== true
    || witness.candidateOnly !== true || witness.grantsAuthority !== false || witness.browserAuthority !== false) {
    fail('browser_kernel_response_invalid', 'R3 actionability witness is detached or grants authority');
  }
  integer(witness.trialStartedAtMs, 'actionability.trialStartedAtMs', 1, witness.expiresAtMs - 1);
  integer(witness.trialCompletedAtMs, 'actionability.trialCompletedAtMs', witness.trialStartedAtMs, witness.expiresAtMs - 1);
  integer(witness.postTrialCheckedAtMs, 'actionability.postTrialCheckedAtMs', witness.trialCompletedAtMs, witness.expiresAtMs - 1);
}

function validateSuccess(result, request) {
  if (request.operation === 'worker.attest') {
    if (result?.schema === 'apc-browser-kernel-guardian-worker-result.v1') {
      const guardian = validateBrowserKernelGuardianWorkerResult(result);
      if (guardian.lifecycle !== 'guardian_observed_unbound'
        || guardian.components.workerImageSha256 !== request.payload.expectedWorkerImageSha256
        || guardian.components.browserBinarySha256 !== request.payload.expectedBrowserBinarySha256
        || guardian.components.controllerSha256 !== request.payload.expectedControllerSha256
        || guardian.components.contractSha256 !== request.payload.expectedContractSha256) {
        fail('browser_kernel_response_invalid', 'Guardian worker observation differs from the exact requested component set');
      }
      return;
    }
    const keys = [
      'lifecycle', 'workerImageSha256', 'browserBinarySha256', 'controllerSha256',
      'contractSha256', 'headlessMode', 'sandboxEnabled', 'displayServerPresent',
      'debugEndpointExposed', 'guestPostlaunchAttestationSha256', 'candidateOnly',
    ];
    exactKeys(result, keys, 'browser_kernel_response_invalid');
    if (result.lifecycle !== 'attested_unbound' || result.headlessMode !== 'fully_headless'
      || result.sandboxEnabled !== true || result.displayServerPresent !== false
      || result.debugEndpointExposed !== false || result.candidateOnly !== true) fail('browser_kernel_response_invalid', 'Worker attestation result is invalid');
    for (const key of [
      'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
      'guestPostlaunchAttestationSha256',
    ]) sha256(result[key], key);
    if (result.workerImageSha256 !== request.payload.expectedWorkerImageSha256
      || result.browserBinarySha256 !== request.payload.expectedBrowserBinarySha256
      || result.controllerSha256 !== request.payload.expectedControllerSha256
      || result.contractSha256 !== request.payload.expectedContractSha256) {
      fail('browser_kernel_response_invalid', 'Worker attestation differs from the exact requested component set');
    }
  } else if (request.operation === 'lease.bind') {
    exactKeys(result, ['lifecycle', 'principalBindingSha256', 'candidateOnly'], 'browser_kernel_response_invalid');
    if (result.lifecycle !== 'principal_bound' || result.candidateOnly !== true) {
      fail('browser_kernel_response_invalid', 'Lease bind result is invalid');
    }
    sha256(result.principalBindingSha256, 'principalBindingSha256');
    if (result.principalBindingSha256 !== request.payload.principalBindingSha256) {
      fail('browser_kernel_response_invalid', 'Lease bind principal does not match');
    }
  } else if (request.operation === 'context.open') {
    exactKeys(result, ['lifecycle', 'contextId', 'candidateOnly'], 'browser_kernel_response_invalid');
    if (result.lifecycle !== 'context_active' || result.candidateOnly !== true) {
      fail('browser_kernel_response_invalid', 'Context open result is invalid');
    }
    uuid(result.contextId, 'contextId');
  } else if (request.operation === 'page.navigate') {
    exactKeys(result, [
      'lifecycle', 'navigationId', 'documentGeneration', 'committedOriginSha256',
      'redirectCount', 'candidateOnly',
    ], 'browser_kernel_response_invalid');
    if (result.lifecycle !== 'context_active' || result.candidateOnly !== true) {
      fail('browser_kernel_response_invalid', 'Navigation result is invalid');
    }
    uuid(result.navigationId, 'navigationId');
    integer(result.documentGeneration, 'documentGeneration', 1, BROWSER_KERNEL_LIMITS.maxSequence);
    sha256(result.committedOriginSha256, 'committedOriginSha256');
    integer(result.redirectCount, 'redirectCount', 0, 32);
  } else if (['state.observe', 'state.await'].includes(request.operation)) {
    validateObservation(result);
  } else if (request.operation === 'state.readback') {
    exactKeys(result, ['schema', 'observationId', 'semanticSnapshotSha256', 'documentGeneration',
      'viewGeneration', 'contextLineageSha256', 'snapshotSha256', 'contextGraph',
      'contextGraphSha256', 'capturedAtMs', 'candidateOnly', 'browserAuthority', 'grantsAuthority'],
    'browser_kernel_response_invalid');
    if (result.schema !== 'apc-browser-kernel-r3-static-readback-capture.v1'
      || result.candidateOnly !== true || result.browserAuthority !== false || result.grantsAuthority !== false
      || ['observationId', 'semanticSnapshotSha256', 'documentGeneration', 'viewGeneration', 'contextLineageSha256']
        .some(field => result[field] !== request.payload[field])) {
      fail('browser_kernel_response_invalid', 'Readback result is detached from its requested observation');
    }
    integer(result.capturedAtMs, 'capturedAtMs', 1, request.deadlineAtMs - 1);
    sha256(result.snapshotSha256, 'snapshotSha256');
    sha256(result.contextGraphSha256, 'contextGraphSha256');
    let graph;
    try {
      graph = validateContextGraph(result.contextGraph, { goalContract: request.payload.goalContract });
      if (contextGraphDigest(graph, { goalContract: request.payload.goalContract }) !== result.contextGraphSha256) {
        fail('browser_kernel_response_invalid', 'Readback graph digest is detached');
      }
    } catch {
      fail('browser_kernel_response_invalid', 'Readback graph is invalid or detached');
    }
    const context = graph.contexts[0];
    const subjects = new Set(request.payload.subjectPhrases.map(value => createHash('sha256').update(value).digest('hex')));
    if (graph.schema !== CONTEXT_GRAPH_READBACK_SCHEMA || graph.contexts.length !== 1
      || graph.targets.length !== 0 || graph.deltas.length !== 0 || graph.pendingNavigationClass !== 'none'
      || graph.observationEpoch < 1 || graph.viewGeneration !== result.viewGeneration
      || context.contextId !== graph.topLevelContextId || context.parentContextId !== null
      || context.openerContextId !== null || context.openerLineage.length !== 0
      || canonicalJson(context.frameLineage) !== canonicalJson([context.contextId])
      || context.accountScopeSha256 !== null || context.documentGeneration !== result.documentGeneration
      || context.contextViewGeneration !== result.viewGeneration
      || context.exactOriginSha256 !== request.payload.goalContract.exactStartApplication.originSha256
      || graph.readbackFacts.some(fact => fact.goalSubjectSha256.length === 0
        || fact.goalSubjectSha256.some(subject => !subjects.has(subject)) || fact.observedValueSha256.length !== 0)) {
      fail('browser_kernel_response_invalid', 'Readback graph is outside the exact private static capture profile');
    }
  } else if (request.operation === 'state.resolve') {
    exactKeys(result, ['observation', 'candidate'], 'browser_kernel_response_invalid');
    validateObservation(result.observation);
    exactKeys(result.candidate, [
      'schema', 'controlHandle', 'targetUrl', 'targetUrlSha256', 'originSha256',
      'pathSha256', 'method', 'intentTermsSha256', 'candidateOnly',
      'browserAuthority',
    ], 'browser_kernel_response_invalid');
    const candidate = result.candidate;
    validateUrl(candidate.targetUrl);
    handle(candidate.controlHandle, 'candidate.controlHandle');
    for (const field of [
      'targetUrlSha256', 'originSha256', 'pathSha256', 'intentTermsSha256',
    ]) sha256(candidate[field], `candidate.${field}`);
    const target = new URL(candidate.targetUrl);
    const expectedTermsSha256 = createHash('sha256')
      .update(`APC-BROWSER-KERNEL-INTENT-TERMS-V1\0${request.payload.intentTerms.join('\0')}`)
      .digest('hex');
    if (!['authenticated_application', 'public_application'].includes(result.observation.state)
      || result.observation.controls.length !== 1
      || result.observation.controls[0].handle !== candidate.controlHandle
      || result.observation.controls[0].purpose !== 'follow_read'
      || candidate.schema !== 'apc-browser-kernel-read-affordance-candidate.v1'
      || candidate.targetUrlSha256 !== createHash('sha256').update(candidate.targetUrl).digest('hex')
      || candidate.originSha256 !== createHash('sha256').update(target.origin).digest('hex')
      || candidate.pathSha256 !== createHash('sha256').update(`${target.pathname}${target.search}`).digest('hex')
      || candidate.intentTermsSha256 !== expectedTermsSha256
      || candidate.method !== 'GET' || candidate.candidateOnly !== true
      || candidate.browserAuthority !== false) {
      fail('browser_kernel_response_invalid', 'Read-affordance candidate is invalid');
    }
  } else if (request.operation === 'artifact.acquire') {
    exactKeys(result, [
      'schema', 'acquisitionPermitSha256', 'targetUrlSha256',
      'sourceDocumentGeneration', 'candidateOnly', 'browserAuthority',
    ], 'browser_kernel_response_invalid');
    integer(result.sourceDocumentGeneration, 'sourceDocumentGeneration', 1, BROWSER_KERNEL_LIMITS.maxSequence);
    sha256(result.acquisitionPermitSha256, 'acquisitionPermitSha256');
    sha256(result.targetUrlSha256, 'targetUrlSha256');
    if (result.schema !== 'apc-browser-kernel-artifact-acquisition-result.v1'
      || result.acquisitionPermitSha256 !== request.payload.acquisitionPermitSha256
      || result.targetUrlSha256 !== createHash('sha256').update(request.payload.url).digest('hex')
      || result.candidateOnly !== true || result.browserAuthority !== false) {
      fail('browser_kernel_response_invalid', 'Artifact acquisition result is invalid');
    }
  } else if (request.operation === 'application.read') {
    exactKeys(result, [
      'schema', 'applicationReadPermitSha256', 'targetUrlSha256',
      'sourceDocumentGeneration', 'candidateOnly', 'browserAuthority',
    ], 'browser_kernel_response_invalid');
    integer(result.sourceDocumentGeneration, 'sourceDocumentGeneration', 1, BROWSER_KERNEL_LIMITS.maxSequence);
    sha256(result.applicationReadPermitSha256, 'applicationReadPermitSha256');
    sha256(result.targetUrlSha256, 'targetUrlSha256');
    if (result.schema !== 'apc-browser-kernel-application-read-result.v1'
      || result.applicationReadPermitSha256 !== request.payload.applicationReadPermitSha256
      || result.targetUrlSha256 !== createHash('sha256').update(request.payload.url).digest('hex')
      || result.candidateOnly !== true || result.browserAuthority !== false) {
      fail('browser_kernel_response_invalid', 'Application read result is invalid');
    }
  } else if (request.operation === 'state.revalidate') {
    exactKeys(result, ['observation', 'revalidation'], 'browser_kernel_response_invalid');
    validateObservation(result.observation);
    const hasActionabilityWitness = Object.hasOwn(object(result.revalidation), 'actionabilityWitness');
    exactKeys(result.revalidation, [
      'schema', 'revalidationId', 'sourceObservationId',
      'sourceDocumentGeneration', 'sourceViewGeneration',
      'finalObservationId', 'finalDocumentGeneration', 'finalViewGeneration',
      'semanticSnapshotSha256', 'contextLineageSha256', 'bindings',
      'actionabilityClass', 'candidateOnly', 'browserAuthority',
      ...(hasActionabilityWitness ? ['actionabilityWitness'] : []),
    ], 'browser_kernel_response_invalid');
    const revalidation = result.revalidation;
    if (!Array.isArray(revalidation.bindings)
      || revalidation.bindings.length !== request.payload.bindings.length) {
      fail('browser_kernel_response_invalid', 'Target revalidation bindings are incomplete');
    }
    uuid(revalidation.revalidationId, 'revalidation.revalidationId');
    uuid(revalidation.sourceObservationId, 'revalidation.sourceObservationId');
    uuid(revalidation.finalObservationId, 'revalidation.finalObservationId');
    integer(
      revalidation.sourceDocumentGeneration,
      'revalidation.sourceDocumentGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    integer(
      revalidation.sourceViewGeneration,
      'revalidation.sourceViewGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    integer(
      revalidation.finalDocumentGeneration,
      'revalidation.finalDocumentGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    integer(
      revalidation.finalViewGeneration,
      'revalidation.finalViewGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    sha256(revalidation.semanticSnapshotSha256, 'revalidation.semanticSnapshotSha256');
    sha256(revalidation.contextLineageSha256, 'revalidation.contextLineageSha256');
    member(
      revalidation.actionabilityClass,
      new Set(['atomic_dispatch', 'activation']),
      'revalidation.actionabilityClass',
    );
    const sourceHandles = new Set();
    const currentHandles = new Set();
    for (const [index, binding] of revalidation.bindings.entries()) {
      exactKeys(binding, [
        'sourceControlHandle', 'currentControlHandle', 'frameLineageSha256',
        'semanticDigestSha256', 'resolverRecipeSha256',
      ], 'browser_kernel_response_invalid');
      handle(binding.sourceControlHandle, `revalidation.bindings[${index}].sourceControlHandle`);
      handle(binding.currentControlHandle, `revalidation.bindings[${index}].currentControlHandle`);
      for (const field of [
        'frameLineageSha256', 'semanticDigestSha256', 'resolverRecipeSha256',
      ]) sha256(binding[field], `revalidation.bindings[${index}].${field}`);
      const requested = request.payload.bindings.find(item => (
        item.controlHandle === binding.sourceControlHandle
      ));
      const current = result.observation.controls.find(item => (
        item.handle === binding.currentControlHandle
      ));
      if (!requested || !current
        || requested.frameLineageSha256 !== binding.frameLineageSha256
        || requested.semanticDigestSha256 !== binding.semanticDigestSha256
        || requested.resolverRecipeSha256 !== binding.resolverRecipeSha256
        || current.frameLineageSha256 !== binding.frameLineageSha256
        || current.semanticDigestSha256 !== binding.semanticDigestSha256
        || current.resolverRecipeSha256 !== binding.resolverRecipeSha256
        || sourceHandles.has(binding.sourceControlHandle)
        || currentHandles.has(binding.currentControlHandle)) {
        fail('browser_kernel_response_invalid', 'Target revalidation binding changed semantic identity');
      }
      sourceHandles.add(binding.sourceControlHandle);
      currentHandles.add(binding.currentControlHandle);
    }
    if (revalidation.schema !== 'apc-browser-kernel-target-revalidation.v1'
      || revalidation.sourceObservationId !== request.payload.observationId
      || revalidation.sourceDocumentGeneration !== request.payload.documentGeneration
      || revalidation.sourceViewGeneration !== request.payload.viewGeneration
      || revalidation.finalObservationId !== result.observation.observationId
      || revalidation.finalDocumentGeneration !== result.observation.documentGeneration
      || revalidation.finalViewGeneration !== result.observation.viewGeneration
      || revalidation.semanticSnapshotSha256 !== result.observation.semanticSnapshotSha256
      || revalidation.contextLineageSha256 !== result.observation.contextLineageSha256
      || revalidation.actionabilityClass !== request.payload.actionabilityClass
      || revalidation.candidateOnly !== true || revalidation.browserAuthority !== false) {
      fail('browser_kernel_response_invalid', 'Target revalidation is stale or detached');
    }
    if (hasActionabilityWitness) validateR3ActionabilityWitness(revalidation.actionabilityWitness, {
      request, revalidation, observation: result.observation,
    });
  } else if (request.operation === 'session.probe') {
    exactKeys(result, [
      'observation', 'sourceDocumentGeneration', 'finalDocumentGeneration',
      'sameContext', 'freshRead', 'candidateOnly',
    ], 'browser_kernel_response_invalid');
    integer(
      result.sourceDocumentGeneration,
      'sourceDocumentGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    integer(
      result.finalDocumentGeneration,
      'finalDocumentGeneration',
      1,
      BROWSER_KERNEL_LIMITS.maxSequence,
    );
    const freshRead = request.payload.verificationClass === 'fresh_same_context_read';
    if (result.sameContext !== true || result.candidateOnly !== true
      || result.freshRead !== freshRead
      || freshRead && result.finalDocumentGeneration <= result.sourceDocumentGeneration
      || !freshRead && result.finalDocumentGeneration !== result.sourceDocumentGeneration) {
      fail('browser_kernel_response_invalid', 'Session probe result is invalid');
    }
    validateObservation(result.observation);
    if (result.observation.state !== 'authenticated_application'
      || result.observation.documentGeneration !== result.finalDocumentGeneration) {
      fail('browser_kernel_response_invalid', 'Session probe is not a current application-page candidate');
    }
  } else if (request.operation === 'session.checkpoint') {
    exactKeys(result, [
      'lifecycle', 'capsuleRefSha256', 'candidateOnly',
    ], 'browser_kernel_response_invalid');
    sha256(result.capsuleRefSha256, 'capsuleRefSha256');
    if (result.lifecycle !== 'context_active' || result.candidateOnly !== true) {
      fail('browser_kernel_response_invalid', 'Session checkpoint result is invalid');
    }
  } else if (request.operation === 'control.dispatch') {
    if (result?.outcome === 'pre_action_refused') {
      validatePreActionRefusal(result, request);
    } else {
      exactKeys(result, [
        'attemptId', 'egressDisposition', 'candidateOnly',
      ], 'browser_kernel_response_invalid');
      uuid(result.attemptId, 'attemptId');
      if (result.attemptId !== request.payload.attemptId
        || result.egressDisposition !== 'proxy_witness_required'
        || result.candidateOnly !== true) {
        fail('browser_kernel_response_invalid', 'Atomic dispatch result is invalid');
      }
    }
  } else if (request.operation === 'control.activate') {
    if (result?.outcome === 'pre_action_refused') {
      validatePreActionRefusal(result, request);
    } else {
      exactKeys(result, [
        'attemptId', 'dispatchCountDelta', 'outcome', 'documentGeneration', 'candidateOnly',
      ], 'browser_kernel_response_invalid');
      uuid(result.attemptId, 'attemptId');
      member(result.outcome, new Set(['dispatched', 'no_dispatch']), 'outcome');
      integer(result.dispatchCountDelta, 'dispatchCountDelta', 0, 1);
      integer(result.documentGeneration, 'documentGeneration', 1, BROWSER_KERNEL_LIMITS.maxSequence);
      if (result.attemptId !== request.payload.attemptId || result.candidateOnly !== true
        || (result.outcome === 'dispatched') !== (result.dispatchCountDelta === 1)) {
        fail('browser_kernel_response_invalid', 'Activation result is invalid');
      }
    }
  } else if (request.operation === 'context.close') {
    exactKeys(result, [
      'lifecycle', 'contextDestroyed', 'candidateOnly',
    ], 'browser_kernel_response_invalid');
    if (result.lifecycle !== 'sealing' || result.contextDestroyed !== true
      || result.candidateOnly !== true) {
      fail('browser_kernel_response_invalid', 'Context close result is invalid');
    }
  } else {
    const unboundGuardianDestroy = request.leaseId === null && request.authority === null;
    if (unboundGuardianDestroy) {
      const guardian = validateBrowserKernelGuardianWorkerResult(result);
      const prior = validateBrowserKernelGuardianContainmentPhase(request.payload.guardianPhase);
      if (guardian.lifecycle !== 'guardian_root_settled'
        || Object.entries(prior).some(([key, value]) => key !== 'phase'
          && guardian.guardianPhase[key] !== value)) {
        fail('browser_kernel_response_invalid', 'Guardian worker destroy result is not settled');
      }
      return;
    }
    exactKeys(result, [
      'lifecycle', 'browserProcessTreeGone', 'browserContextGone',
      'profileDestroyed', 'guestTeardownAttestationSha256', 'candidateOnly',
    ], 'browser_kernel_response_invalid');
    if (result.lifecycle !== 'guest_destroyed' || result.browserProcessTreeGone !== true
      || result.browserContextGone !== true || result.profileDestroyed !== true
      || result.candidateOnly !== true) {
      fail('browser_kernel_response_invalid', 'Worker destroy result is invalid');
    }
    sha256(result.guestTeardownAttestationSha256, 'guestTeardownAttestationSha256');
  }
}

function validateError(error, status) {
  exactKeys(error, ['code', 'retryClass', 'stateClass', 'message'], 'browser_kernel_response_invalid');
  const expected = ERROR_CONTRACT[error.code];
  if (!expected || error.retryClass !== expected.retryClass
    || error.stateClass !== expected.stateClass || error.message !== expected.message
    || status === 'uncertain' && error.stateClass !== 'unknown'
    || UNCERTAIN_DISPATCH_CODES.has(error.code) && status !== 'uncertain') {
    fail('browser_kernel_response_invalid', 'Browser Kernel error is outside the closed vocabulary');
  }
}

export function validateBrowserKernelResponse(response, { request } = {}) {
  exactKeys(response, RESPONSE_KEYS, 'browser_kernel_response_invalid');
  boundJson(response);
  if (response.schema !== BROWSER_KERNEL_RESPONSE_SCHEMA
    || response.protocol !== BROWSER_KERNEL_PROTOCOL_ID
    || !OPERATION_SET.has(response.operation)
    || !new Set(['ok', 'refused', 'uncertain', 'fatal']).has(response.status)) {
    fail('browser_kernel_response_invalid', 'Browser Kernel response header is invalid');
  }
  uuid(response.requestId, 'requestId');
  if (response.leaseId !== null) uuid(response.leaseId, 'leaseId');
  integer(response.sequence, 'sequence', 0, BROWSER_KERNEL_LIMITS.maxSequence);
  if (!request) fail('browser_kernel_response_invalid', 'Response validation requires its exact request');
  validateBrowserKernelRequest(request);
  if (response.requestId !== request.requestId || response.leaseId !== request.leaseId
    || response.sequence !== request.sequence || response.operation !== request.operation) {
    fail('browser_kernel_response_invalid', 'Response is detached from its request');
  }
  if (response.status === 'ok') {
    if (response.error !== null) fail('browser_kernel_response_invalid', 'Successful response has an error');
    validateSuccess(response.result, request);
  } else {
    if (response.result !== null) fail('browser_kernel_response_invalid', 'Failed response has a result');
    validateError(response.error, response.status);
  }
  return response;
}

export function createBrowserKernelSuccess(request, result) {
  validateBrowserKernelRequest(request);
  return validateBrowserKernelResponse({
    schema: BROWSER_KERNEL_RESPONSE_SCHEMA,
    protocol: BROWSER_KERNEL_PROTOCOL_ID,
    requestId: request.requestId,
    leaseId: request.leaseId,
    sequence: request.sequence,
    operation: request.operation,
    status: 'ok',
    result,
    error: null,
  }, { request });
}

export function createBrowserKernelFailure(request, { status, code }) {
  validateBrowserKernelRequest(request);
  const expected = ERROR_CONTRACT[code];
  if (!expected || !['refused', 'uncertain', 'fatal'].includes(status)) {
    fail('browser_kernel_response_invalid', 'Failure contract is invalid');
  }
  return validateBrowserKernelResponse({
    schema: BROWSER_KERNEL_RESPONSE_SCHEMA,
    protocol: BROWSER_KERNEL_PROTOCOL_ID,
    requestId: request.requestId,
    leaseId: request.leaseId,
    sequence: request.sequence,
    operation: request.operation,
    status,
    result: null,
    error: { code, ...expected },
  }, { request });
}

function encodeFrame(value, validate) {
  validate(value);
  const payload = Buffer.from(canonicalJson(value), 'utf8');
  if (payload.length > BROWSER_KERNEL_LIMITS.maxFrameBytes) {
    fail('browser_kernel_frame_too_large', 'Browser Kernel frame is too large');
  }
  const framed = Buffer.allocUnsafe(payload.length + 4);
  framed.writeUInt32BE(payload.length, 0);
  payload.copy(framed, 4);
  return framed;
}

function decodeFrame(frame, validate) {
  if (!Buffer.isBuffer(frame) && !(frame instanceof Uint8Array)) {
    fail('browser_kernel_frame_invalid', 'Browser Kernel frame must be bytes');
  }
  const bytes = Buffer.from(frame);
  if (bytes.length < 4) fail('browser_kernel_frame_invalid', 'Browser Kernel frame is truncated');
  const length = bytes.readUInt32BE(0);
  if (length > BROWSER_KERNEL_LIMITS.maxFrameBytes) {
    fail('browser_kernel_frame_too_large', 'Browser Kernel frame is too large');
  }
  if (bytes.length !== length + 4) fail('browser_kernel_frame_invalid', 'Browser Kernel frame length is invalid');
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
  } catch {
    fail('browser_kernel_frame_invalid', 'Browser Kernel frame text is invalid');
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail('browser_kernel_frame_invalid', 'Browser Kernel frame JSON is invalid');
  }
  if (canonicalJson(parsed) !== text) {
    fail('browser_kernel_frame_invalid', 'Browser Kernel frame is not canonical JSON');
  }
  return validate(parsed);
}

export function encodeBrowserKernelRequestFrame(request) {
  return encodeFrame(request, validateBrowserKernelRequest);
}

export function decodeBrowserKernelRequestFrame(frame) {
  return decodeFrame(frame, validateBrowserKernelRequest);
}

export function encodeBrowserKernelResponseFrame(response, { request } = {}) {
  return encodeFrame(response, value => validateBrowserKernelResponse(value, { request }));
}

export function decodeBrowserKernelResponseFrame(frame, { request } = {}) {
  return decodeFrame(frame, value => validateBrowserKernelResponse(value, { request }));
}
