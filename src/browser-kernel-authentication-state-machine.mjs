import { BROWSER_KERNEL_MAX_FACTOR_DISPATCHES } from './browser-kernel-contract.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

/**
 * Candidate-only, inert requirements model. It is not authentication,
 * credential-dispatch, factor-dispatch, or session-verification authority.
 */
export const BROWSER_KERNEL_AUTHENTICATION_STATE_SCHEMA =
  'apc-browser-kernel-authentication-requirements-state.v3';
export const BROWSER_KERNEL_AUTHENTICATION_PROPOSAL_SCHEMA =
  'apc-browser-kernel-authentication-requirements-proposal.v1';
export const BROWSER_KERNEL_AUTHENTICATION_RESULT_SCHEMA =
  'apc-browser-kernel-authentication-requirements-result.v1';

export const BROWSER_KERNEL_AUTHENTICATION_STAGES = Object.freeze([
  'entry', 'identifier', 'password', 'continue', 'factor_inventory',
  'factor_selection', 'otp_challenge', 'factor_rejected', 'push_wait',
  'webauthn_required', 'authenticated_candidate', 'refused', 'uncertain',
]);
export const BROWSER_KERNEL_AUTHENTICATION_EVENTS = Object.freeze([
  'observation', 'refused', 'dispatch_uncertain',
]);
export const BROWSER_KERNEL_AUTHENTICATION_PROPOSALS = Object.freeze([
  'observation_required', 'credential_dispatch_required', 'credential_continue_required',
  'continue_activation_required', 'factor_selection_required', 'factor_dispatch_required',
  'factor_retry_approval_required', 'push_completion_observation_required',
  'webauthn_authorization_required', 'session_verification_required',
  'stop_refused', 'stop_uncertain', 'none',
]);

const STAGES = new Set(BROWSER_KERNEL_AUTHENTICATION_STAGES);
const EVENTS = new Set(BROWSER_KERNEL_AUTHENTICATION_EVENTS);
const PROPOSALS = new Set(BROWSER_KERNEL_AUTHENTICATION_PROPOSALS);
const OBSERVED_STAGES = new Set([
  'entry', 'identifier', 'password', 'continue', 'factor_inventory',
  'factor_selection', 'otp_challenge', 'factor_rejected', 'push_wait',
  'webauthn_required', 'authenticated_candidate',
]);
const ALLOWED_OBSERVATIONS = new Map([
  ['entry', new Set(OBSERVED_STAGES)],
  ['identifier', new Set([
    'identifier', 'password', 'continue', 'factor_inventory', 'factor_selection',
    'otp_challenge', 'webauthn_required', 'authenticated_candidate',
  ])],
  ['password', new Set([
    'password', 'continue', 'factor_inventory', 'factor_selection',
    'otp_challenge', 'webauthn_required', 'authenticated_candidate',
  ])],
  ['continue', new Set([
    'continue', 'factor_inventory', 'factor_selection',
    'otp_challenge', 'webauthn_required', 'authenticated_candidate',
  ])],
  ['factor_inventory', new Set([
    'factor_inventory', 'factor_selection', 'otp_challenge', 'webauthn_required',
    'authenticated_candidate',
  ])],
  ['factor_selection', new Set([
    'factor_selection', 'otp_challenge', 'push_wait',
    'webauthn_required', 'authenticated_candidate',
  ])],
  ['otp_challenge', new Set([
    'otp_challenge', 'factor_rejected', 'authenticated_candidate',
  ])],
  ['factor_rejected', new Set(['factor_rejected'])],
  ['push_wait', new Set([
    'push_wait', 'authenticated_candidate',
  ])],
  ['webauthn_required', new Set([
    'webauthn_required', 'authenticated_candidate',
  ])],
  ['authenticated_candidate', new Set(['authenticated_candidate'])],
]);
const FACTORS = new Set(['otp', 'push', 'webauthn']);
const TERMINAL_STAGES = new Set(['refused', 'uncertain']);
const REFUSAL_REASONS = new Set([
  'automation_blocked', 'captcha', 'challenge_rejected', 'deadline_exceeded',
  'policy_refused', 'semantic_unsupported', 'transition_budget_exceeded',
]);
const UNCERTAIN_REASONS = new Set([
  'credential_dispatch_uncertain', 'factor_dispatch_uncertain', 'unwitnessed_push_challenge',
]);
const STATE_KEYS = Object.freeze([
  'schema', 'stage', 'startedAtMs', 'deadlineAtMs', 'lastEventAtMs',
  'maxTransitions', 'transitionCount', 'observationEpoch', 'maxFactorDispatches',
  'availableFactors', 'selectedFactor', 'sessionVerification', 'reasonCode', 'terminal',
  'candidateOnly', 'browserAuthority', 'authenticationAuthority', 'dispatchAuthority',
]);
const CONFIG_KEYS = Object.freeze([
  'startedAtMs', 'deadlineAtMs', 'maxTransitions', 'initialObservationEpoch',
  'maxFactorDispatches',
]);
const PUBLIC_FLAGS = Object.freeze({
  candidateOnly: true,
  browserAuthority: false,
  authenticationAuthority: false,
  dispatchAuthority: false,
});

export class BrowserKernelAuthenticationStateMachineError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelAuthenticationStateMachineError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelAuthenticationStateMachineError(code, message);
}

function exact(value, keys, field, code = 'browser_kernel_authentication_state_shape_invalid') {
  return snapshotBrowserKernelExactRecord(value, keys, { fail, code, field });
}

function shallow(value, field) {
  const snapshot = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_authentication_configuration_invalid',
    field,
  });
  if (Object.keys(snapshot).some(key => !CONFIG_KEYS.includes(key))) {
    fail('browser_kernel_authentication_configuration_invalid',
      `${field} contains an unsupported field`);
  }
  return snapshot;
}

function integer(value, field, { minimum = 0, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_authentication_state_number_invalid',
      `${field} must be an integer from ${minimum} through ${maximum}`);
  }
  return value;
}

function factorList(value, field) {
  if (!Array.isArray(value) || value.length > FACTORS.size
    || value.some(item => !FACTORS.has(item))
    || new Set(value).size !== value.length
    || [...value].sort().join(',') !== value.join(',')) {
    fail('browser_kernel_authentication_factor_inventory_invalid',
      `${field} must be a sorted unique supported factor inventory`);
  }
  return Object.freeze([...value]);
}

function checkedState(value) {
  const state = exact(value, STATE_KEYS, 'authentication requirements state');
  if (state.schema !== BROWSER_KERNEL_AUTHENTICATION_STATE_SCHEMA
    || !STAGES.has(state.stage)
    || state.candidateOnly !== true
    || state.browserAuthority !== false
    || state.authenticationAuthority !== false
    || state.dispatchAuthority !== false) {
    fail('browser_kernel_authentication_state_invalid', 'authentication requirements state is unsupported');
  }
  integer(state.startedAtMs, 'state.startedAtMs');
  integer(state.deadlineAtMs, 'state.deadlineAtMs', { minimum: state.startedAtMs + 1 });
  integer(state.lastEventAtMs, 'state.lastEventAtMs', {
    minimum: state.startedAtMs,
    maximum: state.deadlineAtMs,
  });
  integer(state.maxTransitions, 'state.maxTransitions', { minimum: 1, maximum: 512 });
  integer(state.transitionCount, 'state.transitionCount', { maximum: state.maxTransitions });
  integer(state.observationEpoch, 'state.observationEpoch', { maximum: 1_000_000 });
  integer(state.maxFactorDispatches, 'state.maxFactorDispatches', {
    minimum: 1,
    maximum: BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
  });
  factorList(state.availableFactors, 'state.availableFactors');
  if (state.selectedFactor !== null && !FACTORS.has(state.selectedFactor)) {
    fail('browser_kernel_authentication_state_invalid', 'selected factor is invalid');
  }
  if (state.selectedFactor !== null && state.availableFactors.length > 0
    && !state.availableFactors.includes(state.selectedFactor)) {
    fail('browser_kernel_authentication_state_invalid', 'selected factor was not inventoried');
  }
  if (!['not_required', 'required'].includes(state.sessionVerification)
    || (state.sessionVerification === 'required' && state.stage !== 'authenticated_candidate')) {
    fail('browser_kernel_authentication_state_invalid', 'session verification state is invalid');
  }
  if (state.reasonCode !== null
    && !REFUSAL_REASONS.has(state.reasonCode)
    && !UNCERTAIN_REASONS.has(state.reasonCode)) {
    fail('browser_kernel_authentication_state_invalid', 'terminal reason is invalid');
  }
  if (state.terminal !== TERMINAL_STAGES.has(state.stage)
    || (TERMINAL_STAGES.has(state.stage) && state.reasonCode === null)
    || (!TERMINAL_STAGES.has(state.stage) && state.reasonCode !== null)) {
    fail('browser_kernel_authentication_state_invalid', 'authentication requirements invariants failed');
  }
  return state;
}

function checkedEvent(value) {
  const header = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_authentication_event_invalid',
    field: 'authentication requirements event',
  });
  if (!EVENTS.has(header.type)) {
    fail('browser_kernel_authentication_event_invalid', 'event is not part of the candidate vocabulary');
  }
  const shapes = {
    observation: [
      'type', 'atMs', 'observationEpoch', 'current', 'observedStage', 'availableFactors',
    ],
    refused: ['type', 'atMs', 'observationEpoch', 'reasonCode'],
    dispatch_uncertain: ['type', 'atMs', 'observationEpoch', 'dispatchClass'],
  };
  return exact(value, shapes[header.type], `${header.type} event`,
    'browser_kernel_authentication_event_invalid');
}

function publicState(state) {
  return Object.freeze({
    ...state,
    availableFactors: Object.freeze([...state.availableFactors]),
    ...PUBLIC_FLAGS,
  });
}

function proposal(type, state, factor = null) {
  if (!PROPOSALS.has(type) || (factor !== null && !FACTORS.has(factor))) {
    fail('browser_kernel_authentication_proposal_invalid', 'candidate selected an invalid proposal');
  }
  return Object.freeze({
    schema: BROWSER_KERNEL_AUTHENTICATION_PROPOSAL_SCHEMA,
    type,
    stage: state.stage,
    observationEpoch: state.observationEpoch,
    factor,
    ...PUBLIC_FLAGS,
  });
}

function proposalFor(state) {
  switch (state.stage) {
    case 'entry': return proposal('observation_required', state);
    case 'identifier': return proposal('credential_dispatch_required', state);
    case 'password': return proposal('credential_continue_required', state);
    case 'continue': return proposal('continue_activation_required', state);
    case 'factor_inventory':
    case 'factor_selection': return proposal('factor_selection_required', state);
    case 'otp_challenge': return proposal('factor_dispatch_required', state, 'otp');
    case 'factor_rejected': return proposal('factor_retry_approval_required', state, 'otp');
    case 'push_wait': return proposal('push_completion_observation_required', state, 'push');
    case 'webauthn_required': return proposal('webauthn_authorization_required', state, 'webauthn');
    case 'authenticated_candidate': return proposal('session_verification_required', state);
    case 'refused': return proposal('stop_refused', state);
    case 'uncertain': return proposal('stop_uncertain', state);
    default: return proposal('none', state);
  }
}

function result(state) {
  const normalized = publicState(checkedState(state));
  return Object.freeze({
    schema: BROWSER_KERNEL_AUTHENTICATION_RESULT_SCHEMA,
    state: normalized,
    proposal: proposalFor(normalized),
    ...PUBLIC_FLAGS,
  });
}

function terminate(state, { stage, reasonCode, atMs, transitionCount }) {
  return result({
    ...state,
    stage,
    lastEventAtMs: Math.min(atMs, state.deadlineAtMs),
    transitionCount,
    reasonCode,
    terminal: true,
    sessionVerification: 'not_required',
  });
}

function nextBase(state, atMs) {
  return {
    ...state,
    lastEventAtMs: atMs,
    transitionCount: state.transitionCount + 1,
  };
}

function currentEventTime(state, event) {
  const atMs = integer(event.atMs, 'event.atMs');
  if (atMs < state.startedAtMs || atMs < state.lastEventAtMs) {
    fail('browser_kernel_authentication_event_not_current', 'event time precedes the current reducer state');
  }
  return atMs;
}

function currentEpoch(state, event) {
  const epoch = integer(event.observationEpoch, 'event.observationEpoch');
  if (epoch !== state.observationEpoch) {
    fail('browser_kernel_authentication_event_not_current', 'event is not bound to the current observation epoch');
  }
}

function observe(state, event, atMs) {
  if (event.current !== true) {
    fail('browser_kernel_authentication_observation_not_current',
      'observation must carry an affirmative currentness claim');
  }
  const epoch = integer(event.observationEpoch, 'event.observationEpoch', { maximum: 1_000_000 });
  if (epoch <= state.observationEpoch) {
    fail('browser_kernel_authentication_observation_replayed',
      'observation epoch must advance monotonically');
  }
  if (!OBSERVED_STAGES.has(event.observedStage)) {
    fail('browser_kernel_authentication_observation_invalid',
      'observation stage is not part of the closed candidate vocabulary');
  }
  const inventory = factorList(event.availableFactors, 'event.availableFactors');
  const inventoriesFactors = ['factor_inventory', 'factor_selection'].includes(event.observedStage);
  if ((inventoriesFactors && inventory.length === 0)
    || (!inventoriesFactors && inventory.length !== 0)) {
    fail('browser_kernel_authentication_factor_inventory_invalid',
      'factor inventory is allowed only on an explicit nonempty inventory state');
  }
  if (!ALLOWED_OBSERVATIONS.get(state.stage)?.has(event.observedStage)) {
    return terminate(state, {
      stage: 'refused',
      reasonCode: 'semantic_unsupported',
      atMs,
      transitionCount: state.transitionCount + 1,
    });
  }
  if (event.observedStage === 'push_wait' && state.stage !== 'factor_selection') {
    return terminate(state, {
      stage: 'uncertain',
      reasonCode: 'unwitnessed_push_challenge',
      atMs,
      transitionCount: state.transitionCount + 1,
    });
  }
  if (event.observedStage === 'factor_rejected'
    && (state.stage !== 'otp_challenge' && state.stage !== 'factor_rejected')) {
    return terminate(state, {
      stage: 'refused',
      reasonCode: 'semantic_unsupported',
      atMs,
      transitionCount: state.transitionCount + 1,
    });
  }
  const selectedFactor = event.observedStage === 'otp_challenge'
    ? 'otp'
    : event.observedStage === 'push_wait'
      ? 'push'
      : event.observedStage === 'webauthn_required'
        ? 'webauthn'
        : state.selectedFactor;
  return result({
    ...nextBase(state, atMs),
    stage: event.observedStage,
    observationEpoch: epoch,
    availableFactors: inventoriesFactors ? inventory : state.availableFactors,
    selectedFactor,
    sessionVerification: event.observedStage === 'authenticated_candidate' ? 'required' : 'not_required',
  });
}

export function createBrowserKernelAuthenticationState(options = {}) {
  const configuration = shallow(options, 'authentication requirements configuration');
  const startedAtMs = configuration.startedAtMs;
  const deadlineAtMs = configuration.deadlineAtMs;
  const maxTransitions = configuration.maxTransitions ?? 48;
  const initialObservationEpoch = configuration.initialObservationEpoch ?? 0;
  const maxFactorDispatches = configuration.maxFactorDispatches
    ?? BROWSER_KERNEL_MAX_FACTOR_DISPATCHES;
  integer(startedAtMs, 'startedAtMs');
  integer(deadlineAtMs, 'deadlineAtMs', { minimum: startedAtMs + 1 });
  integer(maxTransitions, 'maxTransitions', { minimum: 1, maximum: 512 });
  integer(initialObservationEpoch, 'initialObservationEpoch', { maximum: 1_000_000 });
  integer(maxFactorDispatches, 'maxFactorDispatches', {
    minimum: 1,
    maximum: BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
  });
  return result({
    schema: BROWSER_KERNEL_AUTHENTICATION_STATE_SCHEMA,
    stage: 'entry',
    startedAtMs,
    deadlineAtMs,
    lastEventAtMs: startedAtMs,
    maxTransitions,
    transitionCount: 0,
    observationEpoch: initialObservationEpoch,
    maxFactorDispatches,
    availableFactors: Object.freeze([]),
    selectedFactor: null,
    sessionVerification: 'not_required',
    reasonCode: null,
    terminal: false,
    ...PUBLIC_FLAGS,
  });
}

export function reduceBrowserKernelAuthenticationState(inputState, inputEvent) {
  const state = checkedState(inputState);
  if (state.terminal) {
    fail('browser_kernel_authentication_state_terminal',
      'terminal authentication requirements state cannot be retried or advanced');
  }
  const event = checkedEvent(inputEvent);
  const atMs = currentEventTime(state, event);
  if (atMs > state.deadlineAtMs) {
    return terminate(state, {
      stage: 'refused',
      reasonCode: 'deadline_exceeded',
      atMs,
      transitionCount: Math.min(state.maxTransitions, state.transitionCount + 1),
    });
  }
  if (state.transitionCount + 1 >= state.maxTransitions) {
    return terminate(state, {
      stage: 'refused',
      reasonCode: 'transition_budget_exceeded',
      atMs,
      transitionCount: state.maxTransitions,
    });
  }
  if (event.type === 'observation') return observe(state, event, atMs);
  currentEpoch(state, event);
  if (event.type === 'refused') {
    if (!REFUSAL_REASONS.has(event.reasonCode)) {
      fail('browser_kernel_authentication_event_invalid', 'refusal reason is unsupported');
    }
    return terminate(state, {
      stage: 'refused',
      reasonCode: event.reasonCode,
      atMs,
      transitionCount: state.transitionCount + 1,
    });
  }
  if (!['credential', 'factor'].includes(event.dispatchClass)) {
    fail('browser_kernel_authentication_event_invalid', 'dispatch class is unsupported');
  }
  return terminate(state, {
    stage: 'uncertain',
    reasonCode: `${event.dispatchClass}_dispatch_uncertain`,
    atMs,
    transitionCount: state.transitionCount + 1,
  });
}

export function browserKernelAuthenticationStateMachineVersion() {
  return 'candidate-browser-kernel-authentication-requirements-v1';
}
