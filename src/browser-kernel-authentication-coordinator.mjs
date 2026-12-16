import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { browserKernelSessionEffectivenessProofVersion } from './browser-kernel-session-effectiveness-version.mjs';
import {
  BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
  browserKernelActionGrantDigest,
  browserKernelFlowGrantDigest,
  validateBrowserKernelActionGrant,
  validateBrowserKernelFlowGrant,
} from './browser-kernel-contract.mjs';
import {
  createBrowserKernelAuthenticationState,
  reduceBrowserKernelAuthenticationState,
} from './browser-kernel-authentication-state-machine.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const FACTOR_METHODS = Object.freeze([
  Object.freeze({ method: 'otp', purpose: 'select_otp' }),
  Object.freeze({ method: 'push', purpose: 'select_push' }),
  Object.freeze({ method: 'webauthn', purpose: 'select_webauthn' }),
]);
const PURPOSES = Object.freeze({
  credential: Object.freeze(['username', 'password', 'submit_credentials']),
  factor: Object.freeze(['otp', 'submit_factor']),
});
const CREDENTIAL_EXPECTED_STATES = Object.freeze([
  'factor_selection', 'otp_challenge', 'push_wait',
  'webauthn_challenge', 'authenticated_application', 'captcha',
  'automation_blocked',
]);
const CONTINUE_EXPECTED_STATES = Object.freeze([
  'credential_form', ...CREDENTIAL_EXPECTED_STATES,
]);
const INITIAL_EXPECTED_STATES = Object.freeze([
  'credential_form', 'factor_selection', 'otp_challenge', 'push_wait',
  'webauthn_challenge', 'authenticated_application', 'captcha',
  'automation_blocked',
]);
const INITIAL_CHALLENGE_PROGRESS_STATES = Object.freeze(
  INITIAL_EXPECTED_STATES.filter(state => !['captcha', 'automation_blocked', 'unknown'].includes(state)),
);
const FACTOR_EXPECTED_STATES = Object.freeze([
  'factor_selection', 'otp_challenge', 'factor_rejected', 'push_wait', 'webauthn_challenge',
  'authenticated_application', 'captcha', 'automation_blocked', 'unknown',
]);
const PUSH_PROGRESS_STATES = Object.freeze(
  FACTOR_EXPECTED_STATES.filter(state => state !== 'push_wait'),
);
const OTP_EXPECTED_STATES = Object.freeze([
  'otp_challenge', 'factor_selection', 'authenticated_application', 'captcha',
  'automation_blocked', 'unknown',
]);
const PUSH_EXPECTED_STATES = Object.freeze([
  'push_wait', 'factor_selection', 'authenticated_application', 'captcha',
  'automation_blocked', 'unknown',
]);

export class BrowserKernelAuthenticationCoordinatorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelAuthenticationCoordinatorError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelAuthenticationCoordinatorError(code, message);
}

// Private invocation bookkeeping, not a public reducer or a source of grants.
// The exported v3 requirements model deliberately cannot accept dispatch or
// verification events. Keep its semantic checks, but retain actual invocation
// progress here, reachable only from the coordinator's journal/proof joins.
const COORDINATOR_STATES = new WeakMap();
function coordinatorState(requirements, progress) {
  const state = Object.freeze({ ...requirements.state, ...progress,
    schema: 'apc-browser-kernel-coordinator-state.v1',
    stage: progress.verified ? 'authenticated' : requirements.state.stage,
    terminal: progress.verified || requirements.state.terminal,
    browserAuthority: false, authenticationAuthority: false, dispatchAuthority: false,
  });
  COORDINATOR_STATES.set(state, { requirements, progress: Object.freeze({ ...progress }) });
  return Object.freeze({ state, action: requirements.proposal });
}
function createCoordinatorAuthenticationState({ initialCredentialDispatches,
  initialFactorDispatches, ...options }) {
  if (![initialCredentialDispatches, initialFactorDispatches].every(Number.isSafeInteger)
    || initialCredentialDispatches < 0 || initialCredentialDispatches > 1
    || initialFactorDispatches < 0 || initialFactorDispatches > options.maxFactorDispatches) {
    fail('browser_kernel_authentication_configuration_invalid', 'private dispatch counters are invalid');
  }
  return coordinatorState(createBrowserKernelAuthenticationState(options), {
    credentialDispatches: initialCredentialDispatches, factorDispatches: initialFactorDispatches,
    credentialTransaction: initialCredentialDispatches === 0 ? 'not_started' : 'closed',
    factorAttemptState: initialFactorDispatches === 0 ? 'available' : 'consumed',
    pushWitnessed: false, verificationStarted: false, verified: false,
  });
}
function reduceCoordinatorAuthenticationState(state, event) {
  const owned = COORDINATOR_STATES.get(state);
  if (!owned || state.terminal) {
    fail('browser_kernel_authentication_state_terminal', 'private authentication state is absent or terminal');
  }
  let requirements = owned.requirements;
  const progress = { ...owned.progress };
  if (['observation', 'refused', 'dispatch_uncertain'].includes(event.type)) {
    if (event.type === 'observation' && event.observedStage === 'push_wait'
      && !progress.pushWitnessed) {
      return coordinatorState(reduceBrowserKernelAuthenticationState(requirements.state, {
        type: 'dispatch_uncertain', atMs: event.atMs,
        observationEpoch: requirements.state.observationEpoch, dispatchClass: 'factor',
      }), progress);
    }
    requirements = reduceBrowserKernelAuthenticationState(requirements.state, event);
    if (event.type === 'observation' && progress.credentialTransaction === 'active') {
      // The installed supervisor admits one credential dispatch. Returning to
      // a credential form is not permission to continue or retry that effect.
      progress.credentialTransaction = 'closed';
    }
    if (requirements.state.stage === 'factor_rejected') progress.factorAttemptState = 'rejected';
    return coordinatorState(requirements, progress);
  }
  const prior = requirements.state;
  if (!Number.isSafeInteger(event.atMs) || event.atMs < prior.lastEventAtMs
    || event.observationEpoch !== prior.observationEpoch) {
    fail('browser_kernel_authentication_event_not_current', 'private event is not current');
  }
  if (event.atMs >= prior.deadlineAtMs || prior.transitionCount + 1 >= prior.maxTransitions) {
    return coordinatorState(reduceBrowserKernelAuthenticationState(prior, {
      type: 'refused', atMs: event.atMs, observationEpoch: prior.observationEpoch,
      reasonCode: event.atMs >= prior.deadlineAtMs ? 'deadline_exceeded' : 'transition_budget_exceeded',
    }), progress);
  }
  const next = { ...prior, lastEventAtMs: event.atMs, transitionCount: prior.transitionCount + 1 };
  const refuse = () => fail('browser_kernel_authentication_event_invalid', 'private authentication transition is invalid');
  switch (event.type) {
    case 'initial_challenge_read_witnessed':
      if (prior.stage !== 'entry' || progress.credentialDispatches !== 0
        || progress.factorDispatches !== 0 || progress.credentialTransaction !== 'not_started') refuse();
      // A settled read is progress accounting only, never credential evidence.
      break;
    case 'precredential_continue_witnessed':
      if (prior.stage !== 'continue' || progress.credentialDispatches !== 0
        || progress.credentialTransaction !== 'not_started') refuse();
      // A settled, proxy-witnessed read may reveal the initial credential
      // controls. Preserve the epoch, elapsed time, and transition budget;
      // this is not a fresh invocation or permission to repeat credentials.
      next.stage = 'entry';
      break;
    case 'credential_dispatch_started':
      if (!['identifier', 'password'].includes(prior.stage) || progress.credentialDispatches !== 0
        || progress.credentialTransaction !== 'not_started') refuse();
      progress.credentialDispatches = 1;
      progress.credentialTransaction = 'active';
      break;
    case 'factor_selected':
      if (!['factor_inventory', 'factor_selection'].includes(prior.stage)
        || !prior.availableFactors.includes(event.factor) || progress.factorAttemptState !== 'available') refuse();
      next.selectedFactor = event.factor;
      // The requirements model remains a candidate. Only the following
      // supervisor-witnessed dispatch can count a push request.
      next.stage = 'factor_selection';
      break;
    case 'factor_dispatch_witnessed':
      if (!['otp', 'push'].includes(event.factor) || progress.factorAttemptState !== 'available'
        || progress.factorDispatches >= prior.maxFactorDispatches
        || event.factor === 'otp' && prior.stage !== 'otp_challenge'
        || event.factor === 'push' && (prior.stage !== 'factor_selection' || prior.selectedFactor !== 'push')) refuse();
      progress.factorDispatches += 1;
      progress.factorAttemptState = 'consumed';
      progress.pushWitnessed = event.factor === 'push';
      break;
    case 'factor_retry_authorized':
      if (prior.stage !== 'factor_rejected' || progress.factorAttemptState !== 'rejected'
        || progress.factorDispatches >= prior.maxFactorDispatches) refuse();
      // Only the coordinator's retained settlement + fresh distinct custody
      // binding reaches this cut. Counts never reset and no dispatch occurs.
      progress.factorAttemptState = 'available';
      next.stage = 'otp_challenge';
      next.selectedFactor = 'otp';
      break;
    case 'push_completed':
      if (prior.stage !== 'push_wait' || !progress.pushWitnessed || progress.factorDispatches < 1) refuse();
      break;
    case 'verification_started':
      if (prior.stage !== 'authenticated_candidate' || progress.verificationStarted) refuse();
      progress.verificationStarted = true;
      break;
    case 'session_verified':
      if (prior.stage !== 'authenticated_candidate' || !progress.verificationStarted
        || progress.credentialDispatches !== 1 || event.sameContext !== true
        || event.freshRead !== true || event.sessionEffectivenessVerified !== true) refuse();
      // This records completion of the existing independent proof join, not
      // acceptance: the supervisor must still consume that exact proof below.
      progress.verified = true;
      break;
    default: refuse();
  }
  requirements = Object.freeze({ ...requirements, state: Object.freeze(next) });
  return coordinatorState(requirements, progress);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_authentication_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail(
      'browser_kernel_authentication_verification_unavailable',
      `${field} has an invalid fixed shape`,
    );
  }
  return value;
}

function digest(value) {
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-AUTHENTICATION-COORDINATOR-V1\0${canonicalJson(value)}`)
    .digest('hex');
}

function checkedSha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_authentication_input_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function checkedSlot(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_authentication_input_invalid', `${field} must be an opaque custody slot`);
  }
  return value;
}

function exactReferences(observation, purposes) {
  const selected = purposes.map(purpose => {
    const matches = observation?.references?.filter(reference => reference.purpose === purpose) ?? [];
    if (matches.length !== 1) {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        `the current semantic state does not expose exactly one ${purpose} control`,
      );
    }
    return matches[0];
  });
  if (new Set(selected.map(reference => reference.refId)).size !== selected.length) {
    fail('browser_kernel_authentication_semantics_unsupported', 'control references are not unique');
  }
  return selected;
}

function availableFactorMethods(observation) {
  const methods = [];
  for (const candidate of FACTOR_METHODS) {
    const matches = observation?.references?.filter(
      reference => reference.purpose === candidate.purpose,
    ) ?? [];
    if (matches.length > 1) {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        `the current semantic state exposes ambiguous ${candidate.method} controls`,
      );
    }
    if (matches.length === 1) methods.push(candidate.method);
  }
  if (methods.length < 1) {
    fail(
      'browser_kernel_authentication_semantics_unsupported',
      'the factor-selection state exposes no supported factor method',
    );
  }
  return Object.freeze(methods);
}

function referencesFor(observation, purpose) {
  return observation?.references?.filter(reference => reference.purpose === purpose) ?? [];
}

function mapReferencesBySemanticPurpose(sourceObservation, nextObservation, refIds) {
  const mapping = new Map();
  for (const refId of refIds) {
    const source = sourceObservation?.references?.find(reference => reference.refId === refId);
    const matches = nextObservation?.references?.filter(reference => (
      source && reference.purpose === source.purpose
      && reference.action === source.action
      && reference.grantClass === source.grantClass
    )) ?? [];
    if (!source || matches.length !== 1) return null;
    mapping.set(refId, matches[0].refId);
  }
  return mapping;
}

function mapReferencesFromRevalidation(refIds, revalidation) {
  const mapping = new Map(
    revalidation?.bindings?.map(binding => [binding.sourceRefId, binding.currentRefId]) ?? [],
  );
  if (mapping.size !== refIds.length || refIds.some(refId => !mapping.has(refId))) {
    fail(
      'browser_kernel_authentication_revalidation_invalid',
      'fresh target revalidation did not preserve every intended semantic reference',
    );
  }
  return mapping;
}

function remapMaterialization(materialization, mapping) {
  const remapped = { ...materialization };
  if (Object.hasOwn(remapped, 'refId')) remapped.refId = mapping.get(remapped.refId);
  if (Object.hasOwn(remapped, 'activationRefId')) {
    remapped.activationRefId = mapping.get(remapped.activationRefId);
  }
  if (Array.isArray(remapped.fillBindings)) {
    remapped.fillBindings = remapped.fillBindings.map(binding => ({
      ...binding,
      refId: mapping.get(binding.refId),
    }));
  }
  if (Object.values(remapped).some(value => value === undefined)
    || remapped.fillBindings?.some(binding => binding.refId === undefined)) {
    fail(
      'browser_kernel_authentication_revalidation_invalid',
      'action materialization could not be rebound to the fresh semantic targets',
    );
  }
  return Object.freeze(remapped);
}

function safePreActionError(error) {
  return error?.code === 'browser_kernel_authentication_pre_action_refused';
}

function revalidationReadRetry(error) {
  return ['semantic_target_stale', 'semantic_target_not_actionable']
    .includes(error?.code);
}

function observationStage(observation) {
  if (observation?.outcome !== undefined && observation.outcome !== 'state') {
    return Object.freeze({ refused: 'semantic_unsupported' });
  }
  if (observation.semanticState === 'captcha') {
    return Object.freeze({ refused: 'captcha' });
  }
  if (observation.semanticState === 'automation_blocked') {
    return Object.freeze({ refused: 'automation_blocked' });
  }
  if (observation.semanticState === 'unknown') {
    return Object.freeze({ refused: 'semantic_unsupported' });
  }
  if (observation.semanticState === 'credential_form') {
    const usernames = referencesFor(observation, 'username');
    const passwords = referencesFor(observation, 'password');
    const submits = referencesFor(observation, 'submit_credentials');
    const continuations = referencesFor(observation, 'continue');
    if ([usernames, passwords, submits, continuations].some(matches => matches.length > 1)) {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        'the credential state exposes ambiguous staged controls',
      );
    }
    if (submits.length === 1 && (usernames.length === 1 || passwords.length === 1)) {
      return Object.freeze({
        observedStage: passwords.length === 1 ? 'password' : 'identifier',
        availableFactors: Object.freeze([]),
      });
    }
    if (continuations.length === 1
      && usernames.length === 0 && passwords.length === 0 && submits.length === 0) {
      return Object.freeze({
        observedStage: 'continue', availableFactors: Object.freeze([]),
      });
    }
    fail(
      'browser_kernel_authentication_semantics_unsupported',
      'the credential state cannot be represented by the bounded staged-authentication ABI',
    );
  }
  if (observation.semanticState === 'factor_selection') {
    const inventory = availableFactorMethods(observation);
    return Object.freeze({
      observedStage: 'factor_selection', availableFactors: inventory,
    });
  }
  const stages = new Map([
    ['otp_challenge', 'otp_challenge'],
    ['factor_rejected', 'factor_rejected'],
    ['push_wait', 'push_wait'],
    ['webauthn_challenge', 'webauthn_required'],
    ['authenticated_application', 'authenticated_candidate'],
  ]);
  const observedStage = stages.get(observation.semanticState);
  if (!observedStage) return Object.freeze({ refused: 'semantic_unsupported' });
  return Object.freeze({ observedStage, availableFactors: Object.freeze([]) });
}

/**
 * APC-owned orchestration for the narrow generic authentication state machine.
 * The coordinator sees committed semantic references and opaque custody slots
 * only. It never receives browser objects, selectors, DOM, cookies, traces, or
 * secret values, and it never retries a consequential dispatch.
 */
export class BrowserKernelAuthenticationCoordinator {
  #adapter;
  #attestAuthentication;
  #attestAttempt;
  #clock;
  #credentialDispatch = null;
  #flow;
  #flowGrant;
  #flowGrantSha256;
  #issueActionGrant;
  #initialChallengeWaitConsumed = false;
  #initialChallengeRecoveryConsumed = false;
  #initialChallengeRecoveryUnclosed = false;
  #running = false;
  #pendingFactorRetry = null;
  #retryMachine = null;
  #supervisor;
  #verifySessionEffectiveness;

  constructor({
    flow,
    supervisor,
    adapter,
    flowGrant,
    issueActionGrant,
    attestAttempt,
    attestAuthentication,
    verifySessionEffectiveness,
    clock = Date.now,
  } = {}) {
    callable(flow?.observe, 'flow.observe');
    callable(flow?.awaitState, 'flow.awaitState');
    callable(flow?.revalidateTargets, 'flow.revalidateTargets');
    callable(flow?.executeAction, 'flow.executeAction');
    callable(flow?.probeSession, 'flow.probeSession');
    callable(supervisor?.snapshot, 'supervisor.snapshot');
    callable(supervisor?.beginAttempt, 'supervisor.beginAttempt');
    callable(supervisor?.grantAttempt, 'supervisor.grantAttempt');
    callable(supervisor?.prepareAttempt, 'supervisor.prepareAttempt');
    callable(supervisor?.commitDispatchIntent, 'supervisor.commitDispatchIntent');
    callable(supervisor?.observeAttempt, 'supervisor.observeAttempt');
    callable(supervisor?.settleAttempt, 'supervisor.settleAttempt');
    callable(supervisor?.markAttemptUncertain, 'supervisor.markAttemptUncertain');
    callable(supervisor?.transitionLifecycle, 'supervisor.transitionLifecycle');
    callable(supervisor?.acceptAuthenticationVerification, 'supervisor.acceptAuthenticationVerification');
    callable(adapter?.createAttemptPreparation, 'adapter.createAttemptPreparation');
    this.#flow = flow;
    this.#supervisor = supervisor;
    this.#adapter = adapter;
    this.#clock = callable(clock, 'clock');
    this.#issueActionGrant = callable(issueActionGrant, 'issueActionGrant');
    this.#attestAttempt = callable(attestAttempt, 'attestAttempt');
    this.#attestAuthentication = callable(attestAuthentication, 'attestAuthentication');
    this.#verifySessionEffectiveness = callable(
      verifySessionEffectiveness,
      'verifySessionEffectiveness',
    );
    this.#flowGrant = validateBrowserKernelFlowGrant(flowGrant, { nowMs: this.#clock() });
    this.#flowGrantSha256 = browserKernelFlowGrantDigest(this.#flowGrant);
  }

  #command(operation) {
    const now = this.#clock();
    const action = operation.startsWith('attempt.');
    const maximum = action
      ? this.#flowGrant.budgets.actionDeadlineMs
      : this.#flowGrant.budgets.commandDeadlineMs;
    return Object.freeze({
      schema: 'apc-browser-kernel-command.v1',
      slotId: this.#supervisor.snapshot().slotId,
      leaseId: this.#flowGrant.leaseId,
      flowGrantSha256: this.#flowGrantSha256,
      authoritySha256: this.#flowGrant.authoritySha256,
      sequence: this.#supervisor.nextSequence,
      deadlineMs: Math.min(now + maximum, this.#flowGrant.expiresAtMs),
      operation,
    });
  }

  async #observe({ expectedStates = null, timeoutMs = 15_000, timeoutDisposition } = {}) {
    const sourceSequence = this.#supervisor.snapshot().nextSourceSequence;
    const options = {
      command: this.#command('observation.record'), sourceSequence, timeoutMs,
    };
    return expectedStates === null
      ? this.#flow.observe(options)
      : this.#flow.awaitState({ ...options, expectedStates,
        ...(timeoutDisposition === undefined ? {} : { timeoutDisposition }) });
  }

  #preDispatchChallengeSnapshot(snapshot) {
    return snapshot?.state === 'active'
      && snapshot.leaseId === this.#flowGrant.leaseId
      && snapshot.flowId === this.#flowGrant.flowId
      && snapshot.flowGrantSha256 === this.#flowGrantSha256
      && snapshot.activeAttempt === null
      && snapshot.usage?.credentialDispatches === 0
      && snapshot.usage?.factorDispatches === 0;
  }

  #assertInitialChallengeWaitCurrent(initialSnapshot) {
    const snapshot = this.#supervisor.snapshot();
    if (this.#supervisor.state !== 'active'
      || !this.#preDispatchChallengeSnapshot(snapshot)
      || snapshot.slotId !== initialSnapshot.slotId
      || this.#credentialDispatch !== null || this.#pendingFactorRetry !== null
      || this.#retryMachine !== null || this.#clock() >= this.#flowGrant.expiresAtMs) {
      fail('browser_kernel_authentication_challenge_wait_state_changed',
        'initial challenge wait lost its current pre-dispatch state');
    }
    return snapshot;
  }

  #assertInitialChallengeRecoveryCurrent(initialSnapshot, attemptId = null) {
    const snapshot = this.#supervisor.snapshot();
    const active = snapshot.activeAttempt;
    if (this.#supervisor.state !== 'active'
      || !this.#preDispatchChallengeSnapshot({ ...snapshot, activeAttempt: null })
      || snapshot.slotId !== initialSnapshot.slotId
      || (attemptId === null ? active !== null
        : active?.attemptId !== attemptId || active?.actionClass !== 'read')
      || this.#credentialDispatch !== null || this.#pendingFactorRetry !== null
      || this.#retryMachine !== null || this.#clock() >= this.#flowGrant.expiresAtMs) {
      fail('browser_kernel_authentication_challenge_recovery_state_changed',
        'initial challenge recovery lost its exact pre-credential invocation');
    }
    return snapshot;
  }

  #requireInitialChallengeRecoveryCapacity(machine, snapshot, beforeDispatch = false) {
    if (machine) this.#requireAuthenticationCapacity(machine, 2); // witnessed read + resulting observation
    const usage = snapshot.usage;
    const budgets = this.#flowGrant.budgets;
    // Nine commands cover revalidation through settlement; retain one for the
    // resulting pause/disposition. Outer egress still enforces every request.
    if (!Number.isSafeInteger(this.#supervisor.nextSequence)
      || this.#supervisor.nextSequence < 0
      || this.#supervisor.nextSequence + (beforeDispatch ? 5 : 10) > budgets.commands
      || !Number.isSafeInteger(snapshot.nextSourceSequence) || snapshot.nextSourceSequence < 0
      || snapshot.nextSourceSequence + (beforeDispatch ? 1 : 2) > budgets.observations
      || ['semanticActions', 'egressRequests', 'wireBytes', 'topLevelCommits'].some(key => (
        !Number.isSafeInteger(usage?.[key]) || usage[key] < 0 || usage[key] >= budgets[key]
      ))
      || Math.min(budgets.commandDeadlineMs, this.#flowGrant.expiresAtMs - this.#clock()) <= 1_000
      || budgets.actionDeadlineMs < 1) {
      fail('browser_kernel_authentication_challenge_recovery_budget_unavailable',
        'initial challenge recovery cannot reserve its bounded read and settlement');
    }
  }

  async #recoverInitialChallenge({ machine, observation, initialSnapshot }) {
    // This bit is consumed before revalidation/grant/transport awaits and is
    // never restored, including safely refused or ambiguous outcomes.
    this.#initialChallengeRecoveryConsumed = true;
    const snapshot = this.#assertInitialChallengeRecoveryCurrent(initialSnapshot);
    this.#requireInitialChallengeRecoveryCapacity(machine, snapshot);
    const [freshRead] = exactReferences(observation, ['fresh_read']);
    if (freshRead.kind !== 'control' || freshRead.action !== 'activate' || freshRead.grantClass !== null) {
      fail('browser_kernel_authentication_semantics_unsupported',
        'initial challenge recovery requires its current page read reference');
    }
    this.#initialChallengeRecoveryUnclosed = true;
    const selected = await this.#attempt({
      actionClass: 'read', observation, refIds: [freshRead.refId],
      custodyBindingSha256: digest({ initialChallengeRead: observation.observationSha256 }),
      materialization: { operation: 'control.activate', refId: freshRead.refId, activationKind: 'reload' },
      expectedStates: INITIAL_EXPECTED_STATES, maxCycles: 1, initialChallengeSnapshot: initialSnapshot,
    });
    this.#assertInitialChallengeRecoveryCurrent(initialSnapshot);
    if (selected.actionOutcome !== 'dispatch_witnessed') {
      fail('browser_kernel_authentication_dispatch_uncertain',
        'initial challenge recovery did not close with a proxy-witnessed read');
    }
    const next = this.#authenticationStateEvent(machine, 'initial_challenge_read_witnessed');
    this.#initialChallengeRecoveryUnclosed = false;
    return Object.freeze({ machine: next, observation: selected.observation });
  }

  async #attempt({ actionClass, observation, refIds, materialization,
    custodyBindingSha256, expectedStates, maxCycles = 2, initialChallengeSnapshot = null }) {
    let sourceObservation = observation;
    let sourceRefIds = [...refIds];
    let sourceMaterialization = materialization;
    const actionabilityClass = materialization.operation === 'control.dispatch'
      ? 'atomic_dispatch' : 'activation';
    for (let actionCycle = 0; actionCycle < maxCycles; actionCycle += 1) {
      if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot);
      let fresh;
      try {
        fresh = await this.#flow.revalidateTargets({
          command: this.#command('observation.record'),
          sourceSequence: this.#supervisor.snapshot().nextSourceSequence,
          observation: sourceObservation,
          refIds: sourceRefIds,
          actionabilityClass,
          timeoutMs: initialChallengeSnapshot
            ? Math.min(10_000, this.#flowGrant.budgets.commandDeadlineMs - 1_000,
              this.#flowGrant.expiresAtMs - this.#clock() - 1_000)
            : Math.min(10_000, Math.max(1, this.#flowGrant.expiresAtMs - this.#clock())),
        });
        if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot);
      } catch (error) {
        if (!revalidationReadRetry(error)) throw error;
        if (actionCycle + 1 >= maxCycles) {
          fail(
            'browser_kernel_authentication_pre_action_refused',
            `semantic target remained unavailable before authority: ${error.code}`,
          );
        }
        const replanned = await this.#observe({
          expectedStates: Object.freeze([
            ...new Set([sourceObservation.semanticState, ...expectedStates]),
          ]),
          timeoutMs: 15_000,
        });
        const mapping = mapReferencesBySemanticPurpose(
          sourceObservation,
          replanned,
          sourceRefIds,
        );
        if (mapping === null) {
          fail(
            'browser_kernel_authentication_pre_action_refused',
            `semantic target changed before authority: ${error.code}`,
          );
        }
        sourceMaterialization = remapMaterialization(sourceMaterialization, mapping);
        sourceRefIds = sourceRefIds.map(refId => mapping.get(refId));
        sourceObservation = replanned;
        continue;
      }
      const currentObservation = fresh?.observation;
      const revalidation = fresh?.revalidation;
      const mapping = mapReferencesFromRevalidation(sourceRefIds, revalidation);
      const currentRefIds = sourceRefIds.map(refId => mapping.get(refId));
      const currentMaterialization = remapMaterialization(sourceMaterialization, mapping);
      const inputSha256 = digest({
        actionClass,
        observationSha256: currentObservation.observationSha256,
        revalidationSha256: revalidation.revalidationSha256,
        refIds: currentRefIds,
        custodyBindingSha256,
      });
      const attemptId = this.#supervisor.beginAttempt(this.#command('attempt.begin'), {
        inputSha256,
        actionClass,
        authoritySha256: this.#flowGrant.authoritySha256,
      });
      const issued = await this.#issueActionGrant(Object.freeze({
        schema: 'apc-browser-kernel-action-grant-candidate.v1',
        attemptId,
        leaseId: this.#flowGrant.leaseId,
        actionClass,
        inputSha256,
        authoritySha256: this.#flowGrant.authoritySha256,
        latestObservationSha256: currentObservation.observationSha256,
        candidateOnly: true,
        browserAuthority: false,
      }));
      if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot, attemptId);
      const actionGrant = validateBrowserKernelActionGrant(issued, {
        nowMs: this.#clock(), flowGrant: this.#flowGrant,
      });
      this.#supervisor.grantAttempt(
        this.#command('attempt.grant'),
        { attemptId, actionGrant },
      );
      const actionGrantSha256 = browserKernelActionGrantDigest(actionGrant);
      const preparation = this.#adapter.createAttemptPreparation({
        attemptId,
        actionClass,
        actionGrantSha256,
        observation: currentObservation,
        revalidation,
        refIds: currentRefIds,
      });
      this.#supervisor.prepareAttempt(this.#command('attempt.prepare'), {
        attemptId, preparation, revalidation,
      });
      const dispatchPermit = this.#supervisor.commitDispatchIntent(
        this.#command('attempt.intent'), { attemptId },
      );
      if (initialChallengeSnapshot) {
        this.#requireInitialChallengeRecoveryCapacity(null,
          this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot, attemptId), true);
      }
      const action = await this.#flow.executeAction({
        attemptId,
        actionGrantSha256,
        observation: currentObservation,
        revalidation,
        materialization: currentMaterialization,
        dispatchPermit,
        witnessCommand: this.#command(
          actionClass === 'factor_selection' ? 'attempt.zero_egress' : 'attempt.witness',
        ),
        zeroEgressCommand: this.#command('attempt.zero_egress'),
        uncertainCommand: this.#command('attempt.uncertain'),
      });
      if (action?.outcome === 'pre_action_refused') {
        this.#supervisor.settleAttempt(this.#command('attempt.settle'), {
          attemptId, outcome: 'failed', verificationSha256: null,
        });
        if (actionCycle + 1 < maxCycles) {
          const replanned = await this.#observe({
            expectedStates: Object.freeze([
              ...new Set([currentObservation.semanticState, ...expectedStates]),
            ]),
            timeoutMs: 15_000,
          });
          const retryMapping = mapReferencesBySemanticPurpose(
            currentObservation,
            replanned,
            currentRefIds,
          );
          if (retryMapping !== null) {
            sourceMaterialization = remapMaterialization(
              currentMaterialization,
              retryMapping,
            );
            sourceRefIds = currentRefIds.map(refId => retryMapping.get(refId));
            sourceObservation = replanned;
            continue;
          }
        }
        fail(
          'browser_kernel_authentication_pre_action_refused',
          `fresh action target was safely refused before egress: ${action.refusalCode}`,
        );
      }
      if (!['dispatch_witnessed', 'zero_egress_witnessed'].includes(action?.outcome)) {
        fail('browser_kernel_authentication_dispatch_uncertain', 'the action did not close with an exact proxy witness');
      }
      let after;
      try {
        if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot, attemptId);
        // A live federated credential POST can take longer than the generic
        // observation window while the IdP completes its redirect chain and
        // hydrates the factor page. Keep the one dispatch, but give that exact
        // post-dispatch observation enough of the existing command deadline.
        after = await this.#observe({
          expectedStates,
          timeoutMs: initialChallengeSnapshot
            ? Math.min(15_000, this.#flowGrant.budgets.commandDeadlineMs - 1_000,
              this.#flowGrant.expiresAtMs - this.#clock() - 1_000)
            : actionClass === 'credential'
            ? Math.min(60_000, Math.max(1, this.#flowGrant.expiresAtMs - this.#clock()))
            : 15_000,
        });
        if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot, attemptId);
      } catch (error) {
        if (action.outcome !== 'zero_egress_witnessed') {
          this.#supervisor.markAttemptUncertain(this.#command('attempt.uncertain'), {
            attemptId,
            reasonCode: actionClass === 'credential'
              ? 'secret_dispatch_uncertain'
              : ['factor_selection', 'factor'].includes(actionClass)
                ? 'factor_dispatch_uncertain' : 'nonsecret_dispatch_uncertain',
          });
        }
        throw error;
      }
      this.#supervisor.observeAttempt(this.#command('attempt.observe'), {
        attemptId, observationSha256: after.observationSha256,
      });
      let verificationSha256;
      try {
        verificationSha256 = await this.#attestAttempt(Object.freeze({
          schema: 'apc-browser-kernel-attempt-verification-candidate.v1',
          attemptId,
          leaseId: this.#flowGrant.leaseId,
          actionClass,
          beforeObservationSha256: currentObservation.observationSha256,
          afterObservationSha256: after.observationSha256,
          actionOutcome: action.outcome,
          candidateOnly: true,
          browserAuthority: false,
        }));
        if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot, attemptId);
        checkedSha256(verificationSha256, 'attempt verification');
      } catch (error) {
        this.#supervisor.settleAttempt(this.#command('attempt.settle'), {
          attemptId, outcome: 'failed', verificationSha256: null,
        });
        throw error;
      }
      this.#supervisor.settleAttempt(this.#command('attempt.settle'), {
        attemptId, outcome: 'verified', verificationSha256,
      });
      if (initialChallengeSnapshot) this.#assertInitialChallengeRecoveryCurrent(initialChallengeSnapshot);
      if (actionClass === 'credential') {
        if (action.outcome !== 'dispatch_witnessed'
          || !Number.isSafeInteger(action.witness?.proxySequence)) {
          fail(
            'browser_kernel_authentication_dispatch_uncertain',
            'credential dispatch has no exact proxy sequence',
          );
        }
        this.#credentialDispatch = Object.freeze({
          attemptId,
          proxySequence: action.witness.proxySequence,
        });
      }
      return Object.freeze({
        observation: after,
        actionOutcome: action.outcome,
        attemptId,
        verificationSha256,
        proxySequence: action.witness?.proxySequence ?? null,
      });
    }
    fail(
      'browser_kernel_authentication_pre_action_refused',
      'fresh action target remained stale after one bounded reobserve cycle',
    );
  }

  #authenticationStateEvent(machine, type, fields = {}) {
    const next = reduceCoordinatorAuthenticationState(machine.state, {
      type,
      atMs: this.#clock(),
      observationEpoch: machine.state.observationEpoch,
      ...fields,
    });
    // Uncertainty is recorded only in catch paths that immediately rethrow
    // the original failure. Do not replace that diagnostic with bookkeeping.
    if (next.state.terminal && next.state.stage !== 'authenticated'
      && type !== 'dispatch_uncertain') this.#stopped(next);
    return next;
  }

  #requireAuthenticationCapacity(machine, transitions) {
    const state = machine.state;
    const now = this.#clock();
    if (state.terminal || now >= state.deadlineAtMs
      || state.transitionCount + transitions >= state.maxTransitions) {
      this.#authenticationStateEvent(machine, 'refused', {
        reasonCode: now >= state.deadlineAtMs
          ? 'deadline_exceeded' : 'transition_budget_exceeded',
      });
    }
    // run() serialization keeps this reservation local to the invocation.
    // Witness/accounting events still occur only after the actual effect.
  }

  #authenticationObservation(machine, observation) {
    const semantic = observationStage(observation);
    if (semantic.refused) {
      return this.#authenticationStateEvent(machine, 'refused', {
        reasonCode: semantic.refused,
      });
    }
    return reduceCoordinatorAuthenticationState(machine.state, {
      type: 'observation',
      atMs: this.#clock(),
      observationEpoch: machine.state.observationEpoch + 1,
      current: true,
      observedStage: semantic.observedStage,
      availableFactors: semantic.availableFactors,
    });
  }

  #stopped(machine) {
    if (machine.state.stage === 'uncertain') {
      fail(
        'browser_kernel_authentication_dispatch_uncertain',
        `authentication stopped without replay: ${machine.state.reasonCode}`,
      );
    }
    fail(
      'browser_kernel_authentication_state_unsupported',
      `authentication stopped at the bounded semantic state: ${machine.state.reasonCode}`,
    );
  }

  async #dispatchCredentials({ machine, observation, usernameSlotId, passwordSlotId,
    credentialCustodyBindingSha256 }) {
    this.#requireAuthenticationCapacity(machine, 2); // dispatch start + resulting observation
    const username = referencesFor(observation, 'username');
    const password = referencesFor(observation, 'password');
    const submit = referencesFor(observation, 'submit_credentials');
    if (submit.length !== 1 || username.length > 1 || password.length > 1
      || (username.length + password.length) < 1) {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        'the current staged credential state is ambiguous or incomplete',
      );
    }
    if (username.length === 1 && usernameSlotId === null) {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        'the staged identifier control has no APC custody slot',
      );
    }
    if (password.length === 1 && passwordSlotId === null) {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        'the staged password control has no APC custody slot',
      );
    }
    if (machine.state.credentialDispatches !== 0
      || machine.state.credentialTransaction !== 'not_started') {
      fail(
        'browser_kernel_authentication_semantics_unsupported',
        'the one-use credential transaction cannot accept another dispatch',
      );
    }
    const nextMachine = this.#authenticationStateEvent(machine, 'credential_dispatch_started');
    const fill = [...username, ...password];
    let result;
    try {
      result = await this.#attempt({
        actionClass: 'credential', observation,
        refIds: [...fill, ...submit].map(reference => reference.refId),
        custodyBindingSha256: credentialCustodyBindingSha256,
        materialization: {
          operation: 'control.dispatch',
          fillBindings: fill.map(reference => ({
            refId: reference.refId,
            grantSlotId: reference.purpose === 'username' ? usernameSlotId : passwordSlotId,
          })),
          activationRefId: submit[0].refId,
          activationKind: 'submit',
        },
        expectedStates: CREDENTIAL_EXPECTED_STATES,
      });
    } catch (error) {
      // The supervisor journal is the durable dispatch truth. The reducer also
      // becomes terminal so this invocation can never continue or redispatch.
      if (!safePreActionError(error)) {
        this.#authenticationStateEvent(nextMachine, 'dispatch_uncertain', {
          dispatchClass: 'credential',
        });
      }
      throw error;
    }
    return Object.freeze({
      machine: nextMachine,
      observation: result.observation,
    });
  }

  async #activateContinue({ machine, observation }) {
    this.#requireAuthenticationCapacity(machine, 2); // witnessed read + resulting observation
    if (machine.state.credentialDispatches !== 0
      || machine.state.credentialTransaction !== 'not_started') {
      fail('browser_kernel_authentication_semantics_unsupported',
        'precredential continuation cannot run after credential dispatch');
    }
    const [continuation] = exactReferences(observation, ['continue']);
    const selected = await this.#attempt({
      actionClass: 'read', observation,
      refIds: [continuation.refId],
      custodyBindingSha256: digest({ continuation: machine.state.observationEpoch }),
      materialization: {
        operation: 'control.activate', refId: continuation.refId,
        activationKind: 'continue',
      },
      expectedStates: CONTINUE_EXPECTED_STATES,
    });
    if (selected.actionOutcome !== 'dispatch_witnessed') {
      fail(
        'browser_kernel_authentication_dispatch_uncertain',
        'pre-credential continuation did not close with a proxy-witnessed read',
      );
    }
    return Object.freeze({
      machine: this.#authenticationStateEvent(machine, 'precredential_continue_witnessed'),
      observation: selected.observation,
    });
  }

  async #selectFactor({ machine, observation, factor }) {
    this.#requireAuthenticationCapacity(machine, factor === 'push' ? 3 : 2);
    let nextMachine = this.#authenticationStateEvent(machine, 'factor_selected', { factor });
    if (factor === 'webauthn') {
      fail(
        'browser_kernel_authentication_authenticator_unavailable',
        'WebAuthn requires an APC-authorized authenticator capability',
      );
    }
    const purpose = FACTOR_METHODS.find(candidate => candidate.method === factor).purpose;
    const [selection] = exactReferences(observation, [purpose]);
    let selected;
    try {
      selected = await this.#attempt({
        actionClass: factor === 'push' ? 'factor' : 'factor_selection', observation,
        refIds: [selection.refId],
        custodyBindingSha256: digest({ factor: `${factor}_selection` }),
        materialization: {
          operation: 'control.activate', refId: selection.refId,
          activationKind: 'select',
        },
        expectedStates: factor === 'push' ? PUSH_EXPECTED_STATES : OTP_EXPECTED_STATES,
      });
    } catch (error) {
      if (factor === 'push' && !safePreActionError(error)) {
        this.#authenticationStateEvent(nextMachine, 'dispatch_uncertain', {
          dispatchClass: 'factor',
        });
      }
      throw error;
    }
    if (factor === 'push') {
      if (selected.actionOutcome !== 'dispatch_witnessed') {
        fail(
          'browser_kernel_authentication_push_dispatch_unproved',
          'push selection did not close with a proxy-proved factor dispatch',
        );
      }
      nextMachine = this.#authenticationStateEvent(nextMachine, 'factor_dispatch_witnessed', {
        factor: 'push',
      });
      if (selected.observation.semanticState === 'factor_selection') {
        fail(
          'browser_kernel_authentication_push_continuation_unsupported',
          'push selection requires an additional supported continuation control',
        );
      }
    }
    return Object.freeze({ machine: nextMachine, observation: selected.observation });
  }

  async #dispatchOtp({ machine, observation, otpSlotId, factorCustodyBindingSha256 }) {
    this.#requireAuthenticationCapacity(machine, 2); // dispatch witness + resulting observation
    checkedSlot(otpSlotId, 'otpSlotId');
    checkedSha256(factorCustodyBindingSha256, 'factorCustodyBindingSha256');
    const references = exactReferences(observation, PURPOSES.factor);
    let result;
    try {
      result = await this.#attempt({
        actionClass: 'factor', observation,
        refIds: references.map(reference => reference.refId),
        custodyBindingSha256: factorCustodyBindingSha256,
        materialization: {
          operation: 'control.dispatch',
          fillBindings: [{ refId: references[0].refId, grantSlotId: otpSlotId }],
          activationRefId: references[1].refId,
          activationKind: 'submit',
        },
        expectedStates: [
          'factor_rejected', 'factor_selection', 'authenticated_application',
          'captcha', 'automation_blocked', 'unknown',
        ],
      });
    } catch (error) {
      if (!safePreActionError(error)) {
        this.#authenticationStateEvent(machine, 'dispatch_uncertain', {
          dispatchClass: 'factor',
        });
      }
      throw error;
    }
    return Object.freeze({
      machine: this.#authenticationStateEvent(machine, 'factor_dispatch_witnessed', {
        factor: 'otp',
      }),
      observation: result.observation,
      attemptId: result.attemptId,
      factorSlotId: otpSlotId,
      verificationSha256: result.verificationSha256,
    });
  }

  async #verifyAuthenticatedCandidate({ machine, verificationPermitSha256,
    freshnessNonceSha256, expectedAccountBindingSha256,
    expectedApplicationOriginSha256, entryObservation }) {
    this.#requireAuthenticationCapacity(machine, 2); // verification start + proof join
    machine = this.#authenticationStateEvent(machine, 'verification_started');
    if (!entryObservation
      || entryObservation.semanticState !== 'authenticated_application'
      || !SHA256.test(entryObservation.observationSha256 ?? '')) {
      fail(
        'browser_kernel_authentication_verification_unavailable',
        'authentication candidate has no current APC observation',
      );
    }
    if (!this.#credentialDispatch) {
      fail(
        'browser_kernel_authentication_verification_unavailable',
        'authentication has no unique verified credential dispatch',
      );
    }
    const proof = await this.#verifySessionEffectiveness(Object.freeze({
      schema: 'apc-browser-kernel-session-effectiveness-candidate.v1',
      entryObservation,
      targetOriginSha256: expectedApplicationOriginSha256,
      credentialDispatchAttemptId: this.#credentialDispatch.attemptId,
      credentialDispatchProxySequence: this.#credentialDispatch.proxySequence,
      verificationPermitSha256,
      freshnessNonceSha256,
      expiresAtMs: Math.min(
        this.#flowGrant.expiresAtMs,
        this.#clock() + this.#flowGrant.budgets.commandDeadlineMs,
      ),
      browserAuthority: false,
    }));
    const proofVersion = browserKernelSessionEffectivenessProofVersion(proof);
    const probe = proofVersion === null ? null : proof.probe;
    if (proofVersion === null
      || proof.status !== 'effectiveness_verified_pending_consumption'
      || proof.evidenceClass !== 'credential_causal_effective_fresh_session'
      || proof.leaseId !== this.#flowGrant.leaseId
      || proof.flowId !== this.#flowGrant.flowId
      || proof.targetOriginSha256 !== expectedApplicationOriginSha256
      || proof.credentialDispatchAttemptId !== this.#credentialDispatch.attemptId
      || proof.credentialDispatchProxySequence !== this.#credentialDispatch.proxySequence
      || proof.entryObservationSha256 !== entryObservation.observationSha256
      || !SHA256.test(proof.freshObservationSha256 ?? '')
      || !SHA256.test(proof.sessionEvidenceSha256 ?? '')
      || !SHA256.test(proof.carrierEffectEvidenceSha256 ?? '')
      || !SHA256.test(proof.effectivenessEvidenceSha256 ?? '')
      || !SHA256.test(proof.protectedResourceHmacSha256 ?? '')
      || !Array.isArray(proof.journalAttemptIds)
      || proof.journalAttemptIds.length !== 3
      || probe?.sameContext !== true || probe?.freshRead !== true
      || probe?.candidateOnly !== true
      || probe?.observation?.observationSha256 !== proof.freshObservationSha256
      || proof.browserAuthority !== false) {
      fail(
        'browser_kernel_authentication_verification_unavailable',
        'session-effectiveness proof is absent, detached, or contradictory',
      );
    }
    const verificationSha256 = await this.#attestAuthentication(Object.freeze({
      schema: 'apc-browser-kernel-authentication-verification-candidate.v1',
      leaseId: this.#flowGrant.leaseId,
      flowId: this.#flowGrant.flowId,
      transactionId: proof.transactionId,
      observationSha256: proof.freshObservationSha256,
      accountBindingSha256: expectedAccountBindingSha256,
      targetOriginSha256: proof.targetOriginSha256,
      credentialDispatchAttemptId: proof.credentialDispatchAttemptId,
      credentialDispatchProxySequence: proof.credentialDispatchProxySequence,
      evidenceClass: proof.evidenceClass,
      sessionEvidenceSha256: proof.sessionEvidenceSha256,
      carrierEffectEvidenceSha256: proof.carrierEffectEvidenceSha256,
      effectivenessEvidenceSha256: proof.effectivenessEvidenceSha256,
      protectedResourceHmacSha256: proof.protectedResourceHmacSha256,
      journalAttemptIds: proof.journalAttemptIds,
      sourceDocumentGeneration: proof.sourceDocumentGeneration,
      finalDocumentGeneration: proof.finalDocumentGeneration,
      sessionEffectivenessProof: proof,
      sameContext: probe.sameContext,
      freshRead: probe.freshRead,
      candidateOnly: true,
      browserAuthority: false,
    }));
    checkedSha256(verificationSha256, 'authentication verification');
    machine = this.#authenticationStateEvent(machine, 'session_verified', {
      sameContext: probe.sameContext === true,
      freshRead: probe.freshRead === true,
      sessionEffectivenessVerified: true,
    });
    if (machine.state.stage !== 'authenticated') this.#stopped(machine);
    const verified = this.#supervisor.acceptAuthenticationVerification(
      this.#command('authentication.verify'),
      {
        schema: 'apc-browser-kernel-authentication-verification.v1',
        leaseId: this.#flowGrant.leaseId,
        flowId: this.#flowGrant.flowId,
        observationSha256: proof.freshObservationSha256,
        accountBindingSha256: expectedAccountBindingSha256,
        transactionId: proof.transactionId,
        targetOriginSha256: proof.targetOriginSha256,
        credentialDispatchAttemptId: proof.credentialDispatchAttemptId,
        credentialDispatchProxySequence: proof.credentialDispatchProxySequence,
        evidenceClass: proof.evidenceClass,
        sessionEvidenceSha256: proof.sessionEvidenceSha256,
        carrierEffectEvidenceSha256: proof.carrierEffectEvidenceSha256,
        effectivenessEvidenceSha256: proof.effectivenessEvidenceSha256,
        protectedResourceHmacSha256: proof.protectedResourceHmacSha256,
        journalAttemptIds: proof.journalAttemptIds,
        sourceDocumentGeneration: proof.sourceDocumentGeneration,
        finalDocumentGeneration: proof.finalDocumentGeneration,
        verificationSha256,
        sameContext: true,
        freshRead: true,
        candidateOnly: true,
        browserAuthority: false,
      },
    );
    return Object.freeze({
      status: 'authenticated_verified',
      flowId: verified.flowId,
      accountBindingSha256: verified.accountBindingSha256,
      observationSha256: verified.observationSha256,
      sameContext: true,
      freshRead: true,
      browserAuthority: false,
    });
  }

  async run(input = {}) {
    if (this.#running) fail('browser_kernel_authentication_phase_invalid', 'one authentication invocation is already active');
    this.#running = true;
    try { return await this.#run(input); }
    finally { this.#running = false; }
  }

  async #run({
    usernameSlotId,
    passwordSlotId,
    credentialCustodyBindingSha256,
    otpSlotId = null,
    factorMethod = null,
    factorCustodyBindingSha256 = null,
    verificationPermitSha256,
    freshnessNonceSha256,
    expectedAccountBindingSha256,
    expectedApplicationOriginSha256,
  } = {}) {
    if (this.#initialChallengeRecoveryUnclosed) {
      fail('browser_kernel_authentication_phase_invalid',
        'initial challenge recovery has no confirmed settled continuation');
    }
    checkedSha256(verificationPermitSha256, 'verificationPermitSha256');
    checkedSha256(freshnessNonceSha256, 'freshnessNonceSha256');
    checkedSha256(expectedAccountBindingSha256, 'expectedAccountBindingSha256');
    checkedSha256(expectedApplicationOriginSha256, 'expectedApplicationOriginSha256');
    if (factorMethod !== null && !['push', 'webauthn'].includes(factorMethod)) {
      fail('browser_kernel_authentication_input_invalid', 'factorMethod is unsupported');
    }
    if (!['active', 'waiting_factor'].includes(this.#supervisor.state)) {
      fail('browser_kernel_authentication_phase_invalid', 'authentication requires one active APC-owned flow');
    }
    if (this.#supervisor.state === 'active') {
      checkedSlot(passwordSlotId, 'passwordSlotId');
      if (usernameSlotId !== null && usernameSlotId !== undefined) {
        checkedSlot(usernameSlotId, 'usernameSlotId');
      }
      checkedSha256(credentialCustodyBindingSha256, 'credentialCustodyBindingSha256');
    }

    const initialSnapshot = this.#supervisor.snapshot();
    const initialCredentialDispatches = initialSnapshot.usage?.credentialDispatches ?? 0;
    const initialFactorDispatches = initialSnapshot.usage?.factorDispatches ?? 0;
    const maxFactorDispatches = Math.min(
      BROWSER_KERNEL_MAX_FACTOR_DISPATCHES,
      this.#flowGrant.budgets.factorDispatches,
    );
    if (maxFactorDispatches < 1) {
      fail(
        'browser_kernel_authentication_factor_unavailable',
        'authentication flow has no factor dispatch authority',
      );
    }
    let pendingFactorRetry = this.#pendingFactorRetry;
    let machine = this.#retryMachine ?? createCoordinatorAuthenticationState({
      startedAtMs: this.#clock(),
      deadlineAtMs: this.#flowGrant.expiresAtMs,
      maxTransitions: Math.min(512, this.#flowGrant.budgets.semanticActions),
      initialCredentialDispatches,
      initialFactorDispatches,
      maxFactorDispatches,
    });
    // Initial documents may finish `load` before their generic controls are
    // hydrated. Wait only for a supported semantic state; `unknown` never
    // becomes progress and no action or credential authority is consumed.
    let observation = await this.#observe({
      expectedStates: pendingFactorRetry === null
        ? INITIAL_EXPECTED_STATES
        : Object.freeze([
          'factor_rejected', 'captcha', 'automation_blocked', 'unknown',
        ]),
      timeoutMs: Math.min(
        15_000,
        Math.max(1, this.#flowGrant.expiresAtMs - this.#clock()),
      ),
    });
    if (['captcha', 'automation_blocked'].includes(observation?.semanticState)
      && !this.#initialChallengeWaitConsumed) {
      // A self-clearing initial interstitial gets one passive wait in this
      // coordinator's lifetime, not an action, reload, or credential retry.
      // Consume before any await, including a failed or raced observation.
      this.#initialChallengeWaitConsumed = true;
      if (this.#preDispatchChallengeSnapshot(initialSnapshot)
        && pendingFactorRetry === null && this.#retryMachine === null
        && this.#credentialDispatch === null) {
        const current = this.#assertInitialChallengeWaitCurrent(initialSnapshot);
        // The private state.await client adds 1s for response framing. Reserve
        // it within both existing command and lease deadlines, without changing
        // the runtime timeout or reinterpreting any worker/transport failure.
        const timeoutMs = Math.min(15_000,
          this.#flowGrant.budgets.commandDeadlineMs - 1_000,
          this.#flowGrant.expiresAtMs - this.#clock() - 1_000);
        if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1
          || !Number.isSafeInteger(current.nextSourceSequence) || current.nextSourceSequence < 0
          || current.nextSourceSequence >= this.#flowGrant.budgets.observations
          || !Number.isSafeInteger(this.#supervisor.nextSequence) || this.#supervisor.nextSequence < 0
          || this.#supervisor.nextSequence >= this.#flowGrant.budgets.commands) {
          fail('browser_kernel_authentication_challenge_wait_budget_unavailable',
            'initial challenge wait has no remaining observation or deadline budget');
        }
        observation = await this.#observe({ expectedStates: INITIAL_CHALLENGE_PROGRESS_STATES, timeoutMs,
          timeoutDisposition: 'observe_current_challenge' });
        this.#assertInitialChallengeWaitCurrent(initialSnapshot);
        if (['captcha', 'automation_blocked'].includes(observation?.semanticState)
          && !this.#initialChallengeRecoveryConsumed
          && referencesFor(observation, 'fresh_read').length > 0) {
          ({ machine, observation } = await this.#recoverInitialChallenge({ machine, observation, initialSnapshot }));
        }
      }
    }
    let turns = 0;
    let latestFactorAttempt = null;
    while (turns < this.#flowGrant.budgets.semanticActions) {
      turns += 1;
      if (observation?.semanticState === 'factor_rejected'
        && latestFactorAttempt === null && pendingFactorRetry === null) {
        fail('browser_kernel_authentication_state_unsupported',
          'factor rejection has no retained current settled attempt');
      }
      machine = this.#authenticationObservation(machine, observation);
      if (machine.state.terminal) this.#stopped(machine);

      if (machine.state.stage === 'factor_rejected') {
        const snapshot = this.#supervisor.snapshot();
        if (snapshot.activeAttempt !== null
          || snapshot.usage?.factorDispatches !== machine.state.factorDispatches) {
          fail(
            'browser_kernel_authentication_dispatch_uncertain',
            'factor rejection is not joined to one settled witnessed attempt',
          );
        }
        if (pendingFactorRetry !== null) {
          if (otpSlotId === null) {
            this.#retryMachine = machine;
            return Object.freeze({
              status: 'factor_required',
              factor: 'otp',
              availableFactors: Object.freeze(['otp']),
              browserAuthority: false,
            });
          }
          checkedSlot(otpSlotId, 'otpSlotId');
          checkedSha256(factorCustodyBindingSha256, 'factorCustodyBindingSha256');
          const settlement = pendingFactorRetry.settlement;
          if (observation.semanticState !== 'factor_rejected'
            || pendingFactorRetry.factorDispatches !== machine.state.factorDispatches
            || settlement.attemptId !== pendingFactorRetry.factorAttemptId
            || settlement.factorSlotId !== pendingFactorRetry.factorSlotId
            || settlement.outcome !== 'provider_rejected'
            || settlement.durableSettlement !== true
            || settlement.automaticRedispatch !== false
            || settlement.browserAuthority !== false
            || otpSlotId === pendingFactorRetry.factorSlotId
            || factorCustodyBindingSha256 === pendingFactorRetry.factorCustodyBindingSha256) {
            fail(
              'browser_kernel_authentication_factor_retry_invalid',
              'new factor authority does not match one settled current rejection',
            );
          }
          machine = this.#authenticationStateEvent(machine, 'factor_retry_authorized');
          this.#pendingFactorRetry = null;
          this.#retryMachine = null;
          pendingFactorRetry = null;
        } else {
          if (latestFactorAttempt === null) {
            fail(
              'browser_kernel_authentication_factor_retry_invalid',
              'factor rejection has no current settled attempt',
            );
          }
          const settlement = Object.freeze({
            schema: 'apc-browser-kernel-factor-rejection-settlement.v1',
            attemptId: latestFactorAttempt.attemptId,
            factorSlotId: latestFactorAttempt.factorSlotId,
            observationSha256: observation.observationSha256,
            verificationSha256: latestFactorAttempt.verificationSha256,
            outcome: 'provider_rejected',
            durableSettlement: true,
            automaticRedispatch: false,
            browserAuthority: false,
          });
          this.#retryMachine = machine;
          this.#pendingFactorRetry = Object.freeze({
            factorAttemptId: latestFactorAttempt.attemptId,
            factorSlotId: latestFactorAttempt.factorSlotId,
            factorCustodyBindingSha256: latestFactorAttempt.factorCustodyBindingSha256,
            factorDispatches: machine.state.factorDispatches,
            settlement,
          });
          return Object.freeze({
            status: 'factor_rejected',
            factor: 'otp',
            availableFactors: Object.freeze(['otp']),
            factorAttemptId: latestFactorAttempt.attemptId,
            factorDispatches: machine.state.factorDispatches,
            factorRejectionSettlement: settlement,
            automaticRedispatch: false,
            browserAuthority: false,
          });
        }
      }

      if (['factor_inventory', 'factor_selection', 'otp_challenge', 'push_wait',
        'webauthn_required'].includes(machine.state.stage)
        && this.#supervisor.state === 'active') {
        this.#supervisor.transitionLifecycle(
          this.#command('lifecycle.transition'), 'waiting_factor',
        );
      }

      if (machine.state.stage === 'identifier' || machine.state.stage === 'password') {
        if (machine.state.stage === 'identifier') {
          fail(
            'browser_kernel_authentication_staged_credentials_unsupported',
            'identifier-first authentication requires a second credential dispatch that the current one-use supervisor grant forbids',
          );
        }
        if (machine.state.credentialDispatches > 0
          && machine.state.credentialTransaction !== 'active') {
          fail(
            'browser_kernel_authentication_semantics_unsupported',
            'the staged credential transaction is no longer open',
          );
        }
        const dispatched = await this.#dispatchCredentials({
          machine, observation, usernameSlotId, passwordSlotId,
          credentialCustodyBindingSha256,
        });
        machine = dispatched.machine;
        observation = dispatched.observation;
        continue;
      }

      if (machine.state.stage === 'continue') {
        const continued = await this.#activateContinue({ machine, observation });
        machine = continued.machine;
        observation = continued.observation;
        continue;
      }

      if (machine.state.stage === 'factor_inventory'
        || machine.state.stage === 'factor_selection') {
        const availableFactors = machine.state.availableFactors;
        if (otpSlotId === null && factorMethod === null) {
          return Object.freeze({
            status: 'factor_required',
            factor: availableFactors.includes('otp') ? 'otp' : null,
            availableFactors,
            browserAuthority: false,
          });
        }
        const selectedFactor = otpSlotId === null ? factorMethod : 'otp';
        if (!availableFactors.includes(selectedFactor)) {
          fail(
            'browser_kernel_authentication_factor_unavailable',
            'the requested factor is not available in the current state',
          );
        }
        const selected = await this.#selectFactor({
          machine, observation, factor: selectedFactor,
        });
        machine = selected.machine;
        observation = selected.observation;
        continue;
      }

      if (machine.state.stage === 'otp_challenge') {
        if (otpSlotId === null) {
          return Object.freeze({
            status: 'factor_required',
            factor: 'otp',
            availableFactors: Object.freeze(['otp']),
            browserAuthority: false,
          });
        }
        if (machine.state.factorAttemptState !== 'available'
          || machine.state.factorDispatches >= machine.state.maxFactorDispatches) {
          fail(
            'browser_kernel_authentication_factor_unavailable',
            'no bounded one-use OTP dispatch remains available',
          );
        }
        const dispatched = await this.#dispatchOtp({
          machine, observation, otpSlotId, factorCustodyBindingSha256,
        });
        machine = dispatched.machine;
        observation = dispatched.observation;
        latestFactorAttempt = Object.freeze({
          attemptId: dispatched.attemptId,
          factorSlotId: dispatched.factorSlotId,
          factorCustodyBindingSha256,
          verificationSha256: dispatched.verificationSha256,
        });
        continue;
      }

      if (machine.state.stage === 'push_wait') {
        this.#requireAuthenticationCapacity(machine, 2); // completion + resulting observation
        observation = await this.#observe({
          // Waiting on the current push_wait observation would return
          // immediately and spin the reducer without challenge progression.
          // Only a distinct semantic state closes this bounded wait.
          expectedStates: PUSH_PROGRESS_STATES,
          timeoutMs: Math.min(
            40_000,
            Math.max(1, this.#flowGrant.expiresAtMs - this.#clock()),
          ),
        });
        machine = this.#authenticationStateEvent(machine, 'push_completed');
        continue;
      }

      if (machine.state.stage === 'webauthn_required') {
        fail(
          'browser_kernel_authentication_authenticator_unavailable',
          'WebAuthn requires an APC-authorized authenticator capability',
        );
      }

      if (machine.state.stage === 'authenticated_candidate') {
        return this.#verifyAuthenticatedCandidate({
          machine, verificationPermitSha256, freshnessNonceSha256,
          expectedAccountBindingSha256, expectedApplicationOriginSha256,
          entryObservation: observation,
        });
      }

      fail(
        'browser_kernel_authentication_state_unsupported',
        `authentication reducer selected an unsupported action: ${machine.action.type}`,
      );
    }
    machine = this.#authenticationStateEvent(machine, 'refused', {
      reasonCode: 'transition_budget_exceeded',
    });
    this.#stopped(machine);
  }
}

export function browserKernelAuthenticationCoordinatorVersion() {
  return 'b3-browser-kernel-authentication-coordinator-v6';
}
