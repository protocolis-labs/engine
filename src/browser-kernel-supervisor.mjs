import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { AttemptJournal, isAttemptJournal } from './attempt-journal.mjs';
import {
  consumeBrowserKernelGuardianSupervisorAdmission,
} from './browser-kernel-installed-outer-infrastructure.mjs';
import {
  BROWSER_KERNEL_COUNTER_KEYS,
  BROWSER_KERNEL_EVENT_SCHEMA,
  BROWSER_KERNEL_PERFORMANCE_SCHEMA,
  browserKernelActionGrantDigest,
  browserKernelAttemptPreparationDigest,
  browserKernelDispatchPermitDigest,
  browserKernelFlowGrantDigest,
  classifyBrowserKernelAttemptRecovery,
  normalizeBrowserKernelObservation,
  validateNormalizedBrowserKernelObservation,
  validateBrowserKernelActionGrant,
  validateBrowserKernelAttemptPreparation,
  validateBrowserKernelTargetRevalidation,
  validateBrowserKernelAuthenticationVerification,
  validateBrowserKernelDispatchWitness,
  validateBrowserKernelZeroEgressWitness,
  validateBrowserKernelFlowGrant,
  validateBrowserKernelSterileAttestation,
  validateBrowserKernelTeardownAttestation,
} from './browser-kernel-contract.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

export const BROWSER_KERNEL_LIFECYCLE_STATES = Object.freeze([
  'allocating',
  'attesting',
  'sterile_ready',
  'bound',
  'context_ready',
  'active',
  'waiting_factor',
  'authenticated_verified',
  'session_sealing',
  'failed_safe',
  'uncertain_submission',
  'closing',
  'closed_attested',
  'quarantined',
]);

const TRANSITIONS = new Map([
  ['allocating', new Set(['attesting', 'failed_safe', 'closing'])],
  ['attesting', new Set(['sterile_ready', 'bound', 'failed_safe', 'closing'])],
  ['sterile_ready', new Set(['bound', 'failed_safe', 'closing'])],
  ['bound', new Set(['context_ready', 'failed_safe', 'closing'])],
  ['context_ready', new Set(['active', 'failed_safe', 'closing'])],
  ['active', new Set([
    'waiting_factor', 'authenticated_verified', 'failed_safe',
    'uncertain_submission', 'closing',
  ])],
  ['waiting_factor', new Set([
    'active', 'authenticated_verified', 'failed_safe',
    'uncertain_submission', 'closing',
  ])],
  ['authenticated_verified', new Set(['session_sealing', 'failed_safe', 'closing'])],
  ['session_sealing', new Set(['failed_safe', 'closing'])],
  ['failed_safe', new Set(['closing'])],
  ['uncertain_submission', new Set(['closing'])],
  ['closing', new Set(['closed_attested', 'quarantined'])],
  ['closed_attested', new Set()],
  ['quarantined', new Set()],
]);

const COMMAND_OPERATIONS = new Set([
  'lifecycle.transition',
  'sterile.attest',
  'flow.bind',
  'observation.record',
  'attempt.begin',
  'attempt.grant',
  'attempt.prepare',
  'attempt.intent',
  'attempt.witness',
  'attempt.zero_egress',
  'attempt.observe',
  'attempt.settle',
  'attempt.uncertain',
  'authentication.verify',
  'teardown.begin',
  'teardown.attest',
]);
const ACTION_CLASSES = new Set([
  'credential', 'factor_selection', 'factor', 'read', 'application',
]);
const PRE_DISPATCH_ATTEMPT_PHASES = new Set(['planned', 'granted', 'prepared']);
const POST_INTENT_ATTEMPT_PHASES = new Set(['dispatch_intent_durable', 'dispatch_witnessed']);
const ZERO_EGRESS_ATTEMPT_PHASES = new Set(['zero_egress_witnessed']);
const PROTECTED_DISPATCH_COUNTERS = new Set([
  'credentialDispatches', 'factorDispatches', 'applicationMutations',
]);
const STERILE_SLOT_MAX_AGE_MS = 5 * 60 * 1_000;
const UNBOUND_TEARDOWN_MAX_MS = 5_000;
const GUARDIAN_CONTEXT_BINDING_SCHEMA = 'apc-browser-kernel-guardian-context-binding.v1';
const GUARDIAN_CONTEXT_BINDING_KEYS = Object.freeze([
  'schema', 'slotId', 'leaseId', 'flowId', 'targetId',
  'flowGrantSha256', 'authoritySha256', 'contextBindingSha256', 'guardianPhaseSha256',
  'commandSequence', 'issuedAtMs', 'expiresAtMs',
]);
const GUARDIAN_CONTEXT_RECORD_KEYS = Object.freeze([
  ...GUARDIAN_CONTEXT_BINDING_KEYS,
  'recordSha256',
]);
const GUARDIAN_SUPERVISOR_BINDINGS = new WeakMap();
const GUARDIAN_SUPERVISOR_READERS = new WeakMap();
const NATIVE_RECORD_GUARDIAN_CONTEXT_BINDING =
  AttemptJournal.prototype.recordBrowserKernelGuardianContextBinding;
const NATIVE_READ_GUARDIAN_CONTEXT_BINDING =
  AttemptJournal.prototype.readBrowserKernelGuardianContextBinding;
const GUARDIAN_BINDING_LIVE_STATES = new Set([
  'bound', 'context_ready', 'active', 'waiting_factor',
  'authenticated_verified', 'session_sealing',
]);

const zeroCounters = () => Object.fromEntries(BROWSER_KERNEL_COUNTER_KEYS.map(key => [key, 0]));
const teardownOperationDigest = value => createHash('sha256')
  .update(`APC-BROWSER-KERNEL-TEARDOWN-OPERATION-V1\0${canonicalJson(value)}`)
  .digest('hex');

export class BrowserKernelSupervisorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSupervisorError';
    this.code = code;
  }
}

function checkedFunction(value, field) {
  if (typeof value !== 'function') {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_port_invalid',
      `${field} must be an APC-owned function port`,
    );
  }
  return value;
}

function checkedUuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_identity_invalid',
      `${field} must be a UUID`,
    );
  }
  return value;
}

function checkedSha256(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_commitment_invalid',
      `${field} must be a lowercase SHA-256 commitment`,
    );
  }
  return value;
}

function checkedReason(value, field = 'reasonCode') {
  if (typeof value !== 'string' || !SAFE_ID.test(value)) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_reason_invalid',
      `${field} must be a bounded reason code`,
    );
  }
  return value;
}

function exactCommand(command, operation) {
  const keys = [
    'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'authoritySha256',
    'sequence', 'deadlineMs', 'operation',
  ];
  if (!command || typeof command !== 'object' || Array.isArray(command)
    || JSON.stringify(Object.keys(command).sort()) !== JSON.stringify(keys.sort())
    || command.schema !== 'apc-browser-kernel-command.v1'
    || command.operation !== operation
    || !COMMAND_OPERATIONS.has(command.operation)
    || typeof command.slotId !== 'string' || !UUID.test(command.slotId)
    || command.leaseId !== null && (typeof command.leaseId !== 'string' || !UUID.test(command.leaseId))
    || command.flowGrantSha256 !== null && !SHA256_HEX.test(command.flowGrantSha256 ?? '')
    || command.authoritySha256 !== null && !SHA256_HEX.test(command.authoritySha256 ?? '')
    || !Number.isSafeInteger(command.sequence) || command.sequence < 0
    || !Number.isSafeInteger(command.deadlineMs) || command.deadlineMs < 0) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_command_invalid',
      'browser kernel command envelope is invalid or has the wrong operation',
    );
  }
  return command;
}

function verifyPortResult(result, field) {
  if (result !== true) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_verification_failed',
      `${field} did not verify through the APC-owned port`,
    );
  }
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, frozen(item)]),
  ));
}

function exactGuardianContextRecord(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_guardian_context_binding_invalid',
      `${field} has an invalid exact shape`,
    );
  }
  return value;
}

function checkedGuardianContextBinding(value, grant, command, { record = false } = {}) {
  const binding = exactGuardianContextRecord(
    value,
    record ? GUARDIAN_CONTEXT_RECORD_KEYS : GUARDIAN_CONTEXT_BINDING_KEYS,
    record ? 'durable guardian context binding' : 'guardian context binding',
  );
  if (binding.schema !== GUARDIAN_CONTEXT_BINDING_SCHEMA
    || binding.slotId !== command.slotId
    || binding.leaseId !== grant.leaseId
    || binding.flowId !== grant.flowId
    || binding.flowGrantSha256 !== browserKernelFlowGrantDigest(grant)
    || binding.authoritySha256 !== grant.authoritySha256
    || !UUID.test(binding.targetId ?? '')
    || !SHA256_HEX.test(binding.contextBindingSha256 ?? '')
    || !SHA256_HEX.test(binding.guardianPhaseSha256 ?? '')
    || binding.commandSequence !== command.sequence
    || !Number.isSafeInteger(binding.issuedAtMs) || binding.issuedAtMs < grant.issuedAtMs
    || !Number.isSafeInteger(binding.expiresAtMs) || binding.expiresAtMs <= binding.issuedAtMs
    || binding.expiresAtMs > grant.expiresAtMs
    || (record && !SHA256_HEX.test(binding.recordSha256 ?? ''))) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_guardian_context_binding_invalid',
      'guardian context binding is detached from the original flow authority',
    );
  }
  return frozen(Object.fromEntries(
    (record ? GUARDIAN_CONTEXT_RECORD_KEYS : GUARDIAN_CONTEXT_BINDING_KEYS)
      .map(key => [key, binding[key]]),
  ));
}

export class BrowserKernelSupervisor {
  #activeAttempt = null;
  #boundOnce = false;
  #clock;
  #counters = zeroCounters();
  #emergencyStop;
  #eventSink;
  #flowGrant = null;
  #flowGrantSha256 = null;
  #journal;
  #lastObservation = null;
  #lastDocumentGeneration = 0;
  #lastViewGeneration = 0;
  #lastSemanticSnapshotSha256 = null;
  #lastContextLineageSha256 = null;
  #nextSequence = 0;
  #outcome = 'open';
  #performanceNow;
  #performanceSink;
  #revoke;
  #sourceSequence = -1;
  #state = 'allocating';
  #semanticActions = 0;
  #sterileAttestation = null;
  #terminate;
  #teardownReady = false;
  #teardownDeadlineMs = null;
  #teardownOperationSha256 = null;
  #verifyDispatchWitness;
  #verifyZeroEgressWitness;
  #verifyFlowGrant;
  #verifyActionGrant;
  #verifyAuthentication;
  #verifyAttemptSettlement;
  #verifyObservation;
  #verifySterileAttestation;
  #verifyTeardownAttestation;
  #usedActionGrants = new Set();
  #lastProxySequence = -1;

  constructor({
    slotId,
    journal,
    verifyFlowGrant,
    verifyActionGrant,
    verifyAuthentication,
    verifyAttemptSettlement,
    verifySterileAttestation,
    verifyObservation,
    verifyDispatchWitness,
    verifyZeroEgressWitness,
    verifyTeardownAttestation,
    eventSink,
    performanceSink = () => {},
    emergencyStop,
    revoke,
    terminate,
    clock = Date.now,
    performanceNow = () => Number(process.hrtime.bigint()) / 1_000_000,
  } = {}) {
    this.slotId = checkedUuid(slotId, 'slotId');
    if (!isAttemptJournal(journal) || typeof journal.start !== 'function'
      || typeof journal.transition !== 'function' || typeof journal.read !== 'function') {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_journal_invalid',
        'supervisor requires the existing APC attempt journal port',
      );
    }
    this.#journal = journal;
    this.#verifyFlowGrant = checkedFunction(verifyFlowGrant, 'verifyFlowGrant');
    this.#verifyActionGrant = checkedFunction(verifyActionGrant, 'verifyActionGrant');
    this.#verifyAuthentication = checkedFunction(
      verifyAuthentication,
      'verifyAuthentication',
    );
    this.#verifyAttemptSettlement = checkedFunction(
      verifyAttemptSettlement,
      'verifyAttemptSettlement',
    );
    this.#verifySterileAttestation = checkedFunction(
      verifySterileAttestation,
      'verifySterileAttestation',
    );
    this.#verifyDispatchWitness = checkedFunction(
      verifyDispatchWitness,
      'verifyDispatchWitness',
    );
    this.#verifyZeroEgressWitness = checkedFunction(
      verifyZeroEgressWitness,
      'verifyZeroEgressWitness',
    );
    this.#verifyObservation = checkedFunction(verifyObservation, 'verifyObservation');
    this.#verifyTeardownAttestation = checkedFunction(
      verifyTeardownAttestation,
      'verifyTeardownAttestation',
    );
    this.#eventSink = checkedFunction(eventSink, 'eventSink');
    this.#performanceSink = checkedFunction(performanceSink, 'performanceSink');
    this.#emergencyStop = checkedFunction(emergencyStop, 'emergencyStop');
    this.#revoke = checkedFunction(revoke, 'revoke');
    this.#terminate = checkedFunction(terminate, 'terminate');
    this.#clock = checkedFunction(clock, 'clock');
    this.#performanceNow = checkedFunction(performanceNow, 'performanceNow');
  }

  get state() {
    return this.#state;
  }

  get nextSequence() {
    return this.#nextSequence;
  }

  #emit(event, command, {
    previousState = this.#state,
    reasonCode = null,
    attemptId = this.#activeAttempt?.attemptId ?? null,
    attemptPhase = this.#activeAttempt?.phase ?? null,
    observationSha256 = null,
  } = {}) {
    const record = frozen({
      schema: BROWSER_KERNEL_EVENT_SCHEMA,
      slotId: this.slotId,
      leaseId: this.#flowGrant?.leaseId ?? null,
      flowId: this.#flowGrant?.flowId ?? null,
      sequence: command.sequence,
      event,
      previousState,
      state: this.#state,
      outcome: this.#outcome,
      atMs: this.#clock(),
      reasonCode,
      attemptId,
      attemptPhase,
      observationSha256,
      automaticRedispatch: false,
      browserAuthority: false,
    });
    const result = this.#eventSink(record);
    if (result && typeof result.then === 'function') {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_event_sink_async',
        'browser kernel event sink must durably accept an event synchronously',
      );
    }
    if (result !== true) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_event_not_durable',
        'APC event sink did not acknowledge durable event acceptance',
      );
    }
  }

  #emitPerformance(command, startedAt, status) {
    const durationMs = Math.max(0, this.#performanceNow() - startedAt);
    const record = frozen({
      schema: BROWSER_KERNEL_PERFORMANCE_SCHEMA,
      slotId: this.slotId,
      leaseId: this.#flowGrant?.leaseId ?? null,
      sequence: command.sequence,
      operation: command.operation,
      status,
      durationMs: Number(durationMs.toFixed(3)),
      atMs: this.#clock(),
      browserAuthority: false,
    });
    // Performance telemetry is best-effort and non-authoritative. Unlike the
    // durable event sink, a synchronous undefined/false return is permitted.
    const result = this.#performanceSink(record);
    if (result && typeof result.then === 'function') {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_performance_sink_async',
        'browser kernel performance sink must accept a metric synchronously',
      );
    }
  }

  #accept(command, operation) {
    exactCommand(command, operation);
    const now = this.#clock();
    if (command.slotId !== this.slotId || command.sequence !== this.#nextSequence) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_command_sequence_invalid',
        'browser kernel command is detached from the slot or expected sequence',
      );
    }
    if (command.deadlineMs <= now) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_command_expired',
        'browser kernel command deadline has expired',
      );
    }
    if (this.#flowGrant) {
      const maximumWindowMs = operation.startsWith('attempt.')
        ? this.#flowGrant.budgets.actionDeadlineMs
        : operation.startsWith('teardown.')
          ? this.#flowGrant.budgets.teardownDeadlineMs
          : this.#flowGrant.budgets.commandDeadlineMs;
      if (command.leaseId !== this.#flowGrant.leaseId
        || command.flowGrantSha256 !== this.#flowGrantSha256
        || command.authoritySha256 !== this.#flowGrant.authoritySha256
        || command.deadlineMs > this.#flowGrant.expiresAtMs
        || command.deadlineMs - now > maximumWindowMs) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_command_binding_invalid',
          'browser kernel command differs from its lease, authority, grant, or deadline budget',
        );
      }
    } else if (operation === 'flow.bind') {
      if (command.leaseId === null || command.flowGrantSha256 === null
        || command.authoritySha256 === null) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_command_binding_invalid',
          'bind command must carry the APC flow-grant binding',
        );
      }
    } else if (operation === 'teardown.begin'
      && command.deadlineMs - now > UNBOUND_TEARDOWN_MAX_MS) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_command_binding_invalid',
        'unbound teardown deadline exceeds the fixed five-second containment budget',
      );
    } else if (command.leaseId !== null || command.flowGrantSha256 !== null
      || command.authoritySha256 !== null) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_command_binding_invalid',
        'pre-bind command must not claim flow authority',
      );
    }
    if (this.#flowGrant && this.#nextSequence >= this.#flowGrant.budgets.commands) {
      this.#failSafeInternal('browser_kernel_command_budget_exhausted', command);
      throw new BrowserKernelSupervisorError(
        'browser_kernel_budget_exhausted',
        'browser kernel command budget is exhausted',
      );
    }
    this.#nextSequence += 1;
    return this.#performanceNow();
  }

  #run(command, operation, work) {
    const startedAt = this.#accept(command, operation);
    try {
      const result = work();
      this.#emitPerformance(command, startedAt, 'complete');
      return result;
    } catch (error) {
      if (this.#activeAttempt && ZERO_EGRESS_ATTEMPT_PHASES.has(this.#activeAttempt.phase)
        && !['closing', 'closed_attested', 'quarantined'].includes(this.#state)) {
        const attempt = this.#activeAttempt;
        const durable = this.#journal.read(attempt.attemptId);
        if (durable?.phase === 'verifying') {
          this.#journal.transition(attempt.attemptId, 'failed', {
            browserKernelLeaseId: this.#flowGrant.leaseId,
            reasonCode: error.code ?? 'browser_kernel_operation_failed',
            automaticRedispatch: false,
          });
        }
        this.#activeAttempt = null;
        this.#failSafeInternal(error.code ?? 'browser_kernel_operation_failed', command);
      } else if (this.#activeAttempt && POST_INTENT_ATTEMPT_PHASES.has(this.#activeAttempt.phase)
        && !['closing', 'closed_attested', 'quarantined'].includes(this.#state)) {
        const attempt = this.#activeAttempt;
        const durable = this.#journal.read(attempt.attemptId);
        if (['dispatch_intent_durable', 'dispatching'].includes(durable?.phase)) {
          this.#journal.transition(attempt.attemptId, 'unknown_outcome', {
            browserKernelLeaseId: this.#flowGrant.leaseId,
            reasonCode: error.code ?? 'browser_kernel_operation_failed',
            automaticRedispatch: false,
          });
        }
        const previousState = this.#state;
        this.#state = 'uncertain_submission';
        this.#outcome = 'uncertain_submission';
        attempt.phase = 'unknown_outcome';
        this.#emit('attempt_uncertain', command, {
          previousState,
          reasonCode: error.code ?? 'browser_kernel_operation_failed',
        });
        this.#activeAttempt = null;
      } else if (!['failed_safe', 'uncertain_submission', 'closing', 'closed_attested', 'quarantined']
        .includes(this.#state)) {
        this.#failSafeInternal(error.code ?? 'browser_kernel_operation_failed', command);
      }
      try {
        this.#emitPerformance(command, startedAt, 'failed');
      } catch {}
      throw error;
    }
  }

  #assertGuardianBindContinuation(command, grant, state, boundOnce) {
    const expectedSequence = command.sequence + 1;
    const unchanged = () => this.#state === state
      && this.#boundOnce === boundOnce
      && this.#sterileAttestation === null
      && this.#nextSequence === expectedSequence;
    // Check before and after the source clock: a synchronous test/port clock
    // is still a reentry boundary and must not let a later write overwrite a
    // teardown or lifecycle transition it triggered.
    if (!unchanged()) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_guardian_context_binding_reentered',
        'guardian binding was interrupted by another supervisor transition',
      );
    }
    const now = this.#clock();
    if (!unchanged() || !Number.isSafeInteger(now)
      || now < grant.issuedAtMs || now >= grant.expiresAtMs || now >= command.deadlineMs) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_guardian_context_binding_reentered',
        'guardian binding is no longer current after a synchronous boundary',
      );
    }
    return now;
  }

  #failSafeInternal(reasonCode, command) {
    const checked = checkedReason(reasonCode);
    if (['closed_attested', 'quarantined'].includes(this.#state)) return;
    const previousState = this.#state;
    this.#state = 'failed_safe';
    this.#outcome = this.#outcome === 'uncertain_submission'
      ? 'uncertain_submission' : 'failed_safe';
    const result = this.#emergencyStop(frozen({
      schema: 'apc-browser-kernel-emergency-stop.v1',
      slotId: this.slotId,
      leaseId: this.#flowGrant?.leaseId ?? null,
      reasonCode: checked,
      egressRevocationRequired: true,
      terminationRequired: true,
    }));
    if (!result || result.egressRevoked !== true || result.terminationInitiated !== true) {
      this.#state = 'quarantined';
      this.#outcome = 'quarantined';
      throw new BrowserKernelSupervisorError(
        'browser_kernel_emergency_stop_failed',
        'APC emergency stop did not synchronously revoke egress and initiate termination',
      );
    }
    this.#emit('failed_safe', command, { previousState, reasonCode: checked });
  }

  transitionLifecycle(command, nextState) {
    if (typeof nextState !== 'string' || !BROWSER_KERNEL_LIFECYCLE_STATES.includes(nextState)
      || [
        'sterile_ready', 'bound', 'closed_attested', 'quarantined',
        'failed_safe', 'uncertain_submission', 'closing', 'authenticated_verified',
      ]
        .includes(nextState)) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_transition_target_invalid',
        'lifecycle transition target requires its dedicated supervisor operation',
      );
    }
    return this.#run(command, 'lifecycle.transition', () => {
      if (!TRANSITIONS.get(this.#state)?.has(nextState)) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_transition_invalid',
          `forbidden browser kernel transition: ${this.#state} -> ${nextState}`,
        );
      }
      const previousState = this.#state;
      this.#state = nextState;
      this.#emit('lifecycle_transition', command, { previousState });
      return this.snapshot();
    });
  }

  attestSterile(command, attestation) {
    return this.#run(command, 'sterile.attest', () => {
      if (this.#state !== 'attesting' || this.#boundOnce) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_sterile_transition_invalid',
          'only one never-bound attesting worker may become sterile-ready',
        );
      }
      const normalized = validateBrowserKernelSterileAttestation(attestation);
      if (normalized.observedAtMs > this.#clock()
        || this.#clock() - normalized.observedAtMs > STERILE_SLOT_MAX_AGE_MS) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_sterile_attestation_stale',
          'sterile attestation is future-dated or outside the bounded prewarm age',
        );
      }
      verifyPortResult(
        this.#verifySterileAttestation(normalized),
        'sterile attestation verifier',
      );
      const previousState = this.#state;
      this.#state = 'sterile_ready';
      this.#sterileAttestation = normalized;
      this.#emit('sterile_ready', command, { previousState });
      return normalized;
    });
  }

  bind(command, grant) {
    return this.#run(command, 'flow.bind', () => {
      if (this.#state !== 'sterile_ready' || this.#boundOnce) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_rebind_refused',
          'a sterile slot may bind exactly once and is never returned to a pool',
        );
      }
      const normalized = validateBrowserKernelFlowGrant(grant, { nowMs: this.#clock() });
      const grantSha256 = browserKernelFlowGrantDigest(normalized);
      if (command.leaseId !== normalized.leaseId
        || command.flowGrantSha256 !== grantSha256
        || command.authoritySha256 !== normalized.authoritySha256
        || command.deadlineMs > normalized.expiresAtMs
        || command.deadlineMs - this.#clock() > normalized.budgets.commandDeadlineMs
        || normalized.componentSetSha256 !== this.#sterileAttestation.componentSetSha256
        || normalized.imageSha256 !== this.#sterileAttestation.imageSha256
        || normalized.policySha256 !== this.#sterileAttestation.policySha256
        || normalized.capabilityProfileSha256
          !== this.#sterileAttestation.capabilityProfileSha256
        || this.#clock() - this.#sterileAttestation.observedAtMs > STERILE_SLOT_MAX_AGE_MS) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_flow_grant_binding_invalid',
          'bind command differs from the exact validated APC flow grant',
        );
      }
      verifyPortResult(this.#verifyFlowGrant(normalized), 'flow grant verifier');
      this.#flowGrant = normalized;
      this.#flowGrantSha256 = grantSha256;
      this.#boundOnce = true;
      const previousState = this.#state;
      this.#state = 'bound';
      this.#emit('flow_bound', command, { previousState });
      return this.snapshot();
    });
  }

  /**
   * Guardian workers never become a transferable sterile issuer. The exact
   * installed outer owner consumes an opaque admission synchronously; its
   * resulting binding is journaled before `flow_bound` is emitted or local
   * state is made available to the target-side reverse-channel fence.
   */
  bindGuardian(command, grant, admission) {
    if (arguments.length !== 3) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_guardian_context_binding_invalid',
        'guardian flow binding requires one command, grant, and opaque admission',
      );
    }
    let completedBinding = null;
    const result = this.#run(command, 'flow.bind', () => {
      if (this.#state !== 'attesting' || this.#boundOnce || this.#sterileAttestation !== null) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_guardian_context_binding_invalid',
          'only one never-sterile attesting Guardian worker may bind directly',
        );
      }
      // Reserve the outer opaque admission before any verifier or additional
      // source clock call. #accept already reserved this command sequence;
      // a malformed grant or reentrant verifier therefore cannot retry the
      // same Guardian admission.
      const issuedRaw = consumeBrowserKernelGuardianSupervisorAdmission(
        admission, this, command, grant,
      );
      const now = this.#assertGuardianBindContinuation(command, grant, 'attesting', false);
      const normalized = validateBrowserKernelFlowGrant(grant, { nowMs: now });
      const grantSha256 = browserKernelFlowGrantDigest(normalized);
      if (command.leaseId !== normalized.leaseId
        || command.flowGrantSha256 !== grantSha256
        || command.authoritySha256 !== normalized.authoritySha256
        || command.deadlineMs > normalized.expiresAtMs
        || command.deadlineMs - now > normalized.budgets.commandDeadlineMs) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_flow_grant_binding_invalid',
          'guardian bind command differs from the exact validated APC flow grant',
        );
      }
      const issued = checkedGuardianContextBinding(
        issuedRaw,
        normalized,
        command,
      );
      verifyPortResult(this.#verifyFlowGrant(normalized), 'flow grant verifier');
      this.#assertGuardianBindContinuation(command, normalized, 'attesting', false);
      const durable = checkedGuardianContextBinding(
        NATIVE_RECORD_GUARDIAN_CONTEXT_BINDING.call(this.#journal, issued),
        normalized,
        command,
        { record: true },
      );
      this.#assertGuardianBindContinuation(command, normalized, 'attesting', false);
      if (canonicalJson(Object.fromEntries(GUARDIAN_CONTEXT_BINDING_KEYS.map(
        key => [key, durable[key]],
      ))) !== canonicalJson(issued)) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_guardian_context_binding_invalid',
          'durable guardian context binding differs from the admitted binding',
        );
      }
      const previousState = this.#state;
      this.#flowGrant = normalized;
      this.#flowGrantSha256 = grantSha256;
      this.#boundOnce = true;
      this.#state = 'bound';
      this.#emit('flow_bound', command, { previousState });
      this.#assertGuardianBindContinuation(command, normalized, 'bound', true);
      completedBinding = frozen({ ...durable });
      return this.snapshot();
    });
    // Do not make the binding readable until #run has also emitted successful
    // performance telemetry. If that final synchronous step throws, #run
    // fails safe and no target-side context admission can observe a commit.
    try {
      this.#assertGuardianBindContinuation(command, this.#flowGrant, 'bound', true);
      GUARDIAN_SUPERVISOR_BINDINGS.set(this, { admission, binding: completedBinding });
      GUARDIAN_SUPERVISOR_READERS.set(this, requestedAdmission => {
        const entry = GUARDIAN_SUPERVISOR_BINDINGS.get(this);
        const current = this.#clock();
        let durable = null;
        try {
          durable = NATIVE_READ_GUARDIAN_CONTEXT_BINDING.call(
            this.#journal,
            entry?.binding.leaseId,
          );
        } catch {}
        if (!entry || entry.admission !== requestedAdmission
          || !GUARDIAN_BINDING_LIVE_STATES.has(this.#state)
          || this.#flowGrant === null || this.#flowGrantSha256 !== entry.binding.flowGrantSha256
          || !Number.isSafeInteger(current) || current < this.#flowGrant.issuedAtMs
          || current >= this.#flowGrant.expiresAtMs
          || canonicalJson(durable) !== canonicalJson(entry.binding)) {
          throw new BrowserKernelSupervisorError(
            'browser_kernel_guardian_context_binding_invalid',
            'guardian context binding is no longer current in its original supervisor',
          );
        }
        return entry.binding;
      });
    } catch (error) {
      GUARDIAN_SUPERVISOR_BINDINGS.delete(this);
      GUARDIAN_SUPERVISOR_READERS.delete(this);
      // This cut follows #run's performance telemetry, so its failure cannot
      // rely on #run's normal failure path. Preserve an in-progress teardown,
      // but otherwise synchronously contain the now-unpublishable binding.
      if (!['failed_safe', 'closing', 'closed_attested', 'quarantined'].includes(this.#state)) {
        try {
          this.#failSafeInternal('browser_kernel_guardian_context_binding_invalid', command);
        } catch {}
      }
      throw error;
    }
    return result;
  }

  #checkCounters(next, command) {
    for (const key of BROWSER_KERNEL_COUNTER_KEYS) {
      if (PROTECTED_DISPATCH_COUNTERS.has(key) && next[key] !== this.#counters[key]) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_protected_dispatch_counter_invalid',
          `APC-witnessed dispatch counter disagrees with the observation: ${key}`,
        );
      }
      const monotonic = !['rssBytes', 'pids', 'profileBytes', 'openSockets', 'pages', 'frames', 'workers']
        .includes(key);
      if (monotonic && next[key] < this.#counters[key]) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_counter_regressed',
          `browser kernel cumulative counter regressed: ${key}`,
        );
      }
      if (next[key] > this.#flowGrant.budgets[key]) {
        this.#failSafeInternal(`browser_kernel_budget_${key}_exhausted`, command);
        throw new BrowserKernelSupervisorError(
          'browser_kernel_budget_exhausted',
          `browser kernel budget exhausted: ${key}`,
        );
      }
    }
    this.#counters = { ...next };
  }

  recordObservation(command, observation) {
    return this.#run(command, 'observation.record', () => {
      if (!this.#flowGrant || !new Set([
        'context_ready', 'active', 'waiting_factor', 'authenticated_verified',
        'session_sealing',
      ]).has(this.#state)) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_observation_phase_invalid',
          'browser kernel observation is not valid in the current lifecycle phase',
        );
      }
      const normalized = Object.hasOwn(observation ?? {}, 'observationSha256')
        ? validateNormalizedBrowserKernelObservation(observation)
        : normalizeBrowserKernelObservation(observation);
      if (normalized.leaseId !== this.#flowGrant.leaseId
        || normalized.sourceSequence !== this.#sourceSequence + 1
        || normalized.observedAtMs < this.#flowGrant.issuedAtMs
        || normalized.observedAtMs > this.#clock()
        || normalized.observedAtMs >= this.#flowGrant.expiresAtMs
        || normalized.references.some(reference => (
          reference.expiresAtMs > this.#flowGrant.expiresAtMs
        ))
        || normalized.documentGeneration < this.#lastDocumentGeneration
        || normalized.viewGeneration < this.#lastViewGeneration
        || normalized.viewGeneration === this.#lastViewGeneration
          && this.#lastViewGeneration > 0 && (
            normalized.semanticSnapshotSha256 !== this.#lastSemanticSnapshotSha256
            || normalized.contextLineageSha256 !== this.#lastContextLineageSha256
          )
        || normalized.semanticState === 'factor_rejected'
          && normalized.counters.factorDispatches < 1) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_observation_binding_invalid',
          'observation differs from the lease, source sequence, or trusted time',
        );
      }
      verifyPortResult(this.#verifyObservation(normalized), 'observation verifier');
      if (this.#flowGrant.budgets.observations <= this.#sourceSequence + 1) {
        this.#failSafeInternal('browser_kernel_observation_budget_exhausted', command);
        throw new BrowserKernelSupervisorError(
          'browser_kernel_budget_exhausted',
          'browser kernel observation budget is exhausted',
        );
      }
      this.#checkCounters(normalized.counters, command);
      this.#sourceSequence = normalized.sourceSequence;
      this.#lastObservation = normalized;
      this.#lastDocumentGeneration = normalized.documentGeneration;
      this.#lastViewGeneration = normalized.viewGeneration;
      this.#lastSemanticSnapshotSha256 = normalized.semanticSnapshotSha256;
      this.#lastContextLineageSha256 = normalized.contextLineageSha256;
      this.#emit('observation_recorded', command, {
        observationSha256: normalized.observationSha256,
        reasonCode: normalized.reasonCode,
      });
      return normalized;
    });
  }

  beginAttempt(command, { inputSha256, actionClass, authoritySha256 } = {}) {
    checkedSha256(inputSha256, 'inputSha256');
    checkedSha256(authoritySha256, 'authoritySha256');
    if (!ACTION_CLASSES.has(actionClass)) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_action_class_invalid',
        'browser kernel action class is unsupported',
      );
    }
    return this.#run(command, 'attempt.begin', () => {
      if (!this.#flowGrant || !['active', 'waiting_factor'].includes(this.#state)
        || this.#activeAttempt !== null
        || authoritySha256 !== this.#flowGrant.authoritySha256
        || actionClass === 'application'
          && !['reversible', 'consequential'].includes(this.#flowGrant.effectClass)) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_attempt_not_authorized',
          'attempt requires the active lease, no outstanding attempt, and exact APC authority',
        );
      }
      if (this.#semanticActions >= this.#flowGrant.budgets.semanticActions) {
        this.#failSafeInternal('browser_kernel_budget_semanticActions_exhausted', command);
        throw new BrowserKernelSupervisorError(
          'browser_kernel_budget_exhausted',
          'browser kernel semantic-action budget is exhausted',
        );
      }
      const attemptId = this.#journal.start('interaction', 'planned', inputSha256, {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        actionClass,
        authoritySha256,
        automaticRedispatch: false,
      });
      this.#semanticActions += 1;
      this.#activeAttempt = {
        attemptId,
        actionClass,
        phase: 'planned',
        inputSha256,
        authoritySha256,
        observationSha256: null,
        actionGrantExpiresAtMs: null,
        preparationSha256: null,
        revalidationSha256: null,
        preparedObservationSha256: null,
        preparedOriginHmacSha256: null,
        preparedPathHmacSha256: null,
        preparedSourceSequence: null,
        witnessSourceSequence: null,
      };
      this.#emit('attempt_planned', command);
      return attemptId;
    });
  }

  #requireAttempt(attemptId, phases) {
    if (!this.#activeAttempt || this.#activeAttempt.attemptId !== attemptId
      || !phases.includes(this.#activeAttempt.phase)) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_attempt_phase_invalid',
        'browser kernel attempt is missing, detached, or in the wrong phase',
      );
    }
    return this.#activeAttempt;
  }

  grantAttempt(command, { attemptId, actionGrant } = {}) {
    checkedUuid(attemptId, 'attemptId');
    return this.#run(command, 'attempt.grant', () => {
      const attempt = this.#requireAttempt(attemptId, ['planned']);
      const normalizedGrant = validateBrowserKernelActionGrant(actionGrant, {
        nowMs: this.#clock(),
        flowGrant: this.#flowGrant,
      });
      const actionGrantSha256 = browserKernelActionGrantDigest(normalizedGrant);
      if (normalizedGrant.attemptId !== attemptId
        || normalizedGrant.actionClass !== attempt.actionClass
        || normalizedGrant.inputSha256 !== attempt.inputSha256
        || this.#usedActionGrants.has(actionGrantSha256)) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_action_grant_binding_invalid',
          'action grant is detached from the active attempt or was already consumed',
        );
      }
      verifyPortResult(this.#verifyActionGrant(normalizedGrant), 'action grant verifier');
      this.#journal.transition(attemptId, 'approval_durable', {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        inputSha256: attempt.inputSha256,
        authoritySha256: attempt.authoritySha256,
        actionGrantSha256,
      });
      this.#usedActionGrants.add(actionGrantSha256);
      attempt.actionGrantSha256 = actionGrantSha256;
      attempt.actionGrantExpiresAtMs = normalizedGrant.expiresAtMs;
      attempt.phase = 'granted';
      this.#emit('attempt_granted', command);
      return this.snapshot();
    });
  }

  prepareAttempt(command, { attemptId, preparation, revalidation } = {}) {
    checkedUuid(attemptId, 'attemptId');
    return this.#run(command, 'attempt.prepare', () => {
      const attempt = this.#requireAttempt(attemptId, ['granted']);
      if (!this.#lastObservation || attempt.actionGrantExpiresAtMs <= this.#clock()) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_attempt_preparation_observation_missing',
          'attempt preparation requires a current grant and latest APC-authenticated observation',
        );
      }
      const normalizedRevalidation = validateBrowserKernelTargetRevalidation(
        revalidation,
        { observation: this.#lastObservation },
      );
      const normalized = validateBrowserKernelAttemptPreparation(preparation, {
        attemptId,
        leaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        actionGrantSha256: attempt.actionGrantSha256,
        revalidationSha256: normalizedRevalidation.revalidationSha256,
        observation: this.#lastObservation,
        nowMs: this.#clock(),
      });
      attempt.preparationSha256 = browserKernelAttemptPreparationDigest(normalized);
      attempt.revalidationSha256 = normalized.revalidationSha256;
      attempt.preparedObservationSha256 = normalized.observationSha256;
      attempt.preparedOriginHmacSha256 = normalized.originHmacSha256;
      attempt.preparedPathHmacSha256 = normalized.pathHmacSha256;
      attempt.preparedSourceSequence = this.#lastObservation.sourceSequence;
      attempt.preparedBindings = normalized.bindings.map(binding => {
        const reference = this.#lastObservation.references.find(item => item.refId === binding.refId);
        return { ...binding, expiresAtMs: reference.expiresAtMs };
      });
      attempt.phase = 'prepared';
      this.#emit('attempt_prepared', command);
      return normalized;
    });
  }

  commitDispatchIntent(command, { attemptId } = {}) {
    checkedUuid(attemptId, 'attemptId');
    return this.#run(command, 'attempt.intent', () => {
      const attempt = this.#requireAttempt(attemptId, ['prepared']);
      if (this.#lastObservation?.observationSha256 !== attempt.preparedObservationSha256
        || this.#lastObservation.sourceSequence !== attempt.preparedSourceSequence
        || attempt.actionGrantExpiresAtMs <= this.#clock()
        || attempt.preparedBindings.some(binding => binding.expiresAtMs <= this.#clock())) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_attempt_preparation_stale',
          'latest observation changed after attempt preparation',
        );
      }
      const counterKey = attempt.actionClass === 'credential'
        ? 'credentialDispatches'
        : attempt.actionClass === 'factor'
          ? 'factorDispatches'
          : attempt.actionClass === 'application'
            ? 'applicationMutations' : null;
      if (counterKey && this.#counters[counterKey] >= this.#flowGrant.budgets[counterKey]) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_budget_exhausted',
          `browser kernel dispatch budget unavailable before intent: ${counterKey}`,
        );
      }
      this.#journal.transition(attemptId, 'dispatch_intent_durable', {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        authoritySha256: attempt.authoritySha256,
        actionGrantSha256: attempt.actionGrantSha256,
        preparationSha256: attempt.preparationSha256,
        revalidationSha256: attempt.revalidationSha256,
        expiresAtMs: attempt.actionGrantExpiresAtMs,
        observationSha256: attempt.preparedObservationSha256,
      });
      attempt.phase = 'dispatch_intent_durable';
      attempt.dispatchBudgetReserved = counterKey;
      this.#emit('dispatch_intent_durable', command);
      const permit = frozen({
        schema: 'apc-browser-kernel-dispatch-permit.v1',
        attemptId,
        leaseId: this.#flowGrant.leaseId,
        actionGrantSha256: attempt.actionGrantSha256,
        preparationSha256: attempt.preparationSha256,
        expiresAtMs: attempt.actionGrantExpiresAtMs,
        issuedAfterDurableIntent: true,
        oneUse: true,
        browserAuthority: false,
      });
      attempt.dispatchPermitSha256 = browserKernelDispatchPermitDigest(permit);
      return permit;
    });
  }

  witnessDispatch(command, { attemptId, witness } = {}) {
    checkedUuid(attemptId, 'attemptId');
    return this.#run(command, 'attempt.witness', () => {
      const attempt = this.#requireAttempt(attemptId, ['dispatch_intent_durable']);
      if (attempt.actionGrantExpiresAtMs <= this.#clock()) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_action_grant_not_current',
          'action grant expired before dispatch witness',
        );
      }
      const normalized = validateBrowserKernelDispatchWitness(witness, {
        attemptId,
        leaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        actionGrantSha256: attempt.actionGrantSha256,
        preparationSha256: attempt.preparationSha256,
        originHmacSha256: attempt.preparedOriginHmacSha256,
        pathHmacSha256: attempt.preparedPathHmacSha256,
      });
      if (normalized.proxySequence <= this.#lastProxySequence
        || normalized.observedAtMs < this.#flowGrant.issuedAtMs
        || normalized.observedAtMs > this.#clock()
        || normalized.observedAtMs >= this.#flowGrant.expiresAtMs) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_dispatch_witness_stale',
          'dispatch witness is stale, replayed, future-dated, or outside the flow lifetime',
        );
      }
      verifyPortResult(
        this.#verifyDispatchWitness(normalized),
        'dispatch witness verifier',
      );
      const counterKey = attempt.actionClass === 'credential'
        ? 'credentialDispatches'
        : attempt.actionClass === 'factor'
          ? 'factorDispatches'
          : attempt.actionClass === 'application'
            ? 'applicationMutations' : null;
      if (counterKey !== attempt.dispatchBudgetReserved
        || counterKey && this.#counters[counterKey] >= this.#flowGrant.budgets[counterKey]) {
        this.#failSafeInternal(`browser_kernel_budget_${counterKey}_exhausted`, command);
        throw new BrowserKernelSupervisorError(
          'browser_kernel_budget_exhausted',
          `browser kernel dispatch budget exhausted: ${counterKey}`,
        );
      }
      this.#journal.transition(attemptId, 'dispatching', {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        actionGrantSha256: attempt.actionGrantSha256,
        preparationSha256: attempt.preparationSha256,
        originHmacSha256: attempt.preparedOriginHmacSha256,
        pathHmacSha256: attempt.preparedPathHmacSha256,
        dispatchWitnessSha256: normalized.requestHmacSha256,
        proxySequence: normalized.proxySequence,
      });
      if (counterKey) this.#counters[counterKey] += 1;
      this.#lastProxySequence = normalized.proxySequence;
      attempt.witnessSourceSequence = this.#sourceSequence;
      attempt.phase = 'dispatch_witnessed';
      // A pre-dispatch document can never settle a dispatch. Only a later
      // proxy-authenticated observation with the new protected count may do so.
      this.#lastObservation = null;
      this.#emit('dispatch_witnessed', command);
      return normalized;
    });
  }

  witnessZeroEgress(command, {
    attemptId, witness, preActionRefusalCode = null,
  } = {}) {
    checkedUuid(attemptId, 'attemptId');
    return this.#run(command, 'attempt.zero_egress', () => {
      const attempt = this.#requireAttempt(attemptId, ['dispatch_intent_durable']);
      const preActionRefused = ['stale', 'not_actionable'].includes(preActionRefusalCode);
      if ((!preActionRefused && !['factor_selection', 'factor'].includes(attempt.actionClass))
        || preActionRefusalCode !== null && !preActionRefused
        || attempt.actionGrantExpiresAtMs <= this.#clock()) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_zero_egress_phase_invalid',
          'zero-egress completion is detached from a closed current pre-action outcome',
        );
      }
      const normalized = validateBrowserKernelZeroEgressWitness(witness, {
        attemptId,
        leaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        actionGrantSha256: attempt.actionGrantSha256,
        preparationSha256: attempt.preparationSha256,
        originHmacSha256: attempt.preparedOriginHmacSha256,
        pathHmacSha256: attempt.preparedPathHmacSha256,
      });
      if (normalized.proxySequence < this.#lastProxySequence
        || normalized.proxySequence === this.#lastProxySequence && !preActionRefused
        || normalized.observedAtMs < this.#flowGrant.issuedAtMs
        || normalized.observedAtMs > this.#clock()
        || normalized.observedAtMs >= this.#flowGrant.expiresAtMs) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_zero_egress_witness_stale',
          'zero-egress witness is stale, replayed, future-dated, or outside the flow lifetime',
        );
      }
      verifyPortResult(
        this.#verifyZeroEgressWitness(normalized),
        'zero-egress witness verifier',
      );
      this.#journal.transition(attemptId, 'verifying', {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        actionClass: attempt.actionClass,
        actionGrantSha256: attempt.actionGrantSha256,
        preparationSha256: attempt.preparationSha256,
        originHmacSha256: attempt.preparedOriginHmacSha256,
        pathHmacSha256: attempt.preparedPathHmacSha256,
        zeroEgressWitnessSha256: normalized.zeroEgressHmacSha256,
        preActionRefusalCode,
        proxySequence: normalized.proxySequence,
      });
      this.#lastProxySequence = normalized.proxySequence;
      attempt.witnessSourceSequence = this.#sourceSequence;
      attempt.preActionRefusalCode = preActionRefusalCode;
      attempt.phase = 'zero_egress_witnessed';
      this.#lastObservation = null;
      this.#emit('zero_egress_witnessed', command);
      return normalized;
    });
  }

  observeAttempt(command, { attemptId, observationSha256 } = {}) {
    checkedUuid(attemptId, 'attemptId');
    checkedSha256(observationSha256, 'observationSha256');
    return this.#run(command, 'attempt.observe', () => {
      const attempt = this.#requireAttempt(
        attemptId,
        ['dispatch_witnessed', 'zero_egress_witnessed'],
      );
      if (this.#lastObservation?.observationSha256 !== observationSha256
        || this.#lastObservation.sourceSequence <= attempt.witnessSourceSequence
        || this.#lastObservation.sourceSequence <= attempt.preparedSourceSequence) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_attempt_observation_invalid',
          'attempt observation must be the latest redacted observation',
        );
      }
      this.#journal.transition(attemptId, 'response_recorded', {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        observationSha256,
      });
      attempt.phase = 'observed';
      attempt.observationSha256 = observationSha256;
      this.#emit('attempt_observed', command, { observationSha256 });
      return this.snapshot();
    });
  }

  settleAttempt(command, { attemptId, outcome, verificationSha256 = null } = {}) {
    checkedUuid(attemptId, 'attemptId');
    if (!['verified', 'failed'].includes(outcome)
      || outcome === 'verified' && !SHA256_HEX.test(verificationSha256 ?? '')
      || outcome === 'failed' && verificationSha256 !== null) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_attempt_settlement_invalid',
        'attempt settlement must be verified with proof or failed without one',
      );
    }
    return this.#run(command, 'attempt.settle', () => {
      const attempt = this.#requireAttempt(
        attemptId,
        outcome === 'failed'
          ? ['observed', 'zero_egress_witnessed'] : ['observed'],
      );
      if (attempt.phase === 'zero_egress_witnessed'
        && !['stale', 'not_actionable'].includes(attempt.preActionRefusalCode)) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_attempt_settlement_invalid',
          'zero-egress settlement without reobservation requires a closed pre-action refusal',
        );
      }
      if (outcome === 'verified') {
        verifyPortResult(this.#verifyAttemptSettlement(frozen({
          schema: 'apc-browser-kernel-attempt-settlement-candidate.v1',
          leaseId: this.#flowGrant.leaseId,
          flowId: this.#flowGrant.flowId,
          attemptId,
          actionClass: attempt.actionClass,
          actionGrantSha256: attempt.actionGrantSha256,
          observationSha256: attempt.observationSha256,
          verificationSha256,
          candidateOnly: true,
          browserAuthority: false,
        })), 'attempt settlement verifier');
      }
      this.#journal.transition(attemptId, outcome, {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        observationSha256: attempt.observationSha256,
        preActionRefusalCode: attempt.preActionRefusalCode ?? null,
        verificationSha256,
      });
      attempt.phase = outcome;
      this.#emit(`attempt_${outcome}`, command);
      this.#activeAttempt = null;
      return this.snapshot();
    });
  }

  acceptAuthenticationVerification(command, verification) {
    return this.#run(command, 'authentication.verify', () => {
      if (!this.#flowGrant || !['active', 'waiting_factor'].includes(this.#state)
        || this.#activeAttempt !== null) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_authentication_verification_phase_invalid',
          'authentication may be verified only in an active bound flow with no unsettled attempt',
        );
      }
      const normalized = validateBrowserKernelAuthenticationVerification(verification, {
        flowGrant: this.#flowGrant,
      });
      if (this.#lastObservation?.observationSha256 !== normalized.observationSha256
        || this.#lastObservation?.semanticState !== 'authenticated_application'
        || this.#lastObservation.counters.credentialDispatches
          !== this.#counters.credentialDispatches
        || this.#lastObservation.counters.factorDispatches !== this.#counters.factorDispatches
        || this.#lastObservation.counters.applicationMutations
          !== this.#counters.applicationMutations
        || this.#flowGrant.effectClass === 'authentication'
          && this.#counters.credentialDispatches !== 1) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_authentication_observation_invalid',
          'authentication verification must bind the latest authenticated-application observation',
        );
      }
      verifyPortResult(
        this.#verifyAuthentication(normalized),
        'authentication verifier',
      );
      const previousState = this.#state;
      this.#state = 'authenticated_verified';
      this.#emit('authentication_verified', command, {
        previousState,
        observationSha256: normalized.observationSha256,
      });
      // The normalized record returned here is the exact record supplied to the
      // APC-owned one-use verifier above. In particular, the verifier binds the
      // credential-causal, carrier-effective session evidence and advancing
      // document generations;
      // the supervisor never reconstructs either claim from browser state.
      return normalized;
    });
  }

  markAttemptUncertain(command, { attemptId, reasonCode } = {}) {
    checkedUuid(attemptId, 'attemptId');
    checkedReason(reasonCode);
    return this.#run(command, 'attempt.uncertain', () => {
      const attempt = this.#requireAttempt(
        attemptId,
        ['dispatch_intent_durable', 'dispatch_witnessed'],
      );
      this.#journal.transition(attemptId, 'unknown_outcome', {
        browserKernelLeaseId: this.#flowGrant.leaseId,
        reasonCode,
        automaticRedispatch: false,
      });
      attempt.phase = 'unknown_outcome';
      const previousState = this.#state;
      this.#state = 'uncertain_submission';
      this.#outcome = 'uncertain_submission';
      this.#emit('attempt_uncertain', command, { previousState, reasonCode });
      this.#activeAttempt = null;
      return this.snapshot();
    });
  }

  async beginTeardown(command, { reasonCode } = {}) {
    checkedReason(reasonCode);
    const startedAt = this.#accept(command, 'teardown.begin');
    try {
      if (!TRANSITIONS.get(this.#state)?.has('closing')) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_teardown_phase_invalid',
          'browser kernel cannot begin teardown from the current phase',
        );
      }
      if (this.#activeAttempt) {
        const attempt = this.#activeAttempt;
        if (ZERO_EGRESS_ATTEMPT_PHASES.has(attempt.phase)) {
          const durable = this.#journal.read(attempt.attemptId);
          if (durable?.phase === 'verifying') {
            this.#journal.transition(attempt.attemptId, 'failed', {
              browserKernelLeaseId: this.#flowGrant.leaseId,
              reasonCode,
              automaticRedispatch: false,
            });
          }
          if (this.#outcome === 'open') this.#outcome = 'failed_safe';
        } else if (POST_INTENT_ATTEMPT_PHASES.has(attempt.phase)) {
          const journalPhase = attempt.phase === 'dispatch_witnessed'
            ? 'dispatching' : 'dispatch_intent_durable';
          const durable = this.#journal.read(attempt.attemptId);
          if (durable?.phase === journalPhase) {
            this.#journal.transition(attempt.attemptId, 'unknown_outcome', {
              browserKernelLeaseId: this.#flowGrant.leaseId,
              reasonCode,
              automaticRedispatch: false,
            });
          }
          this.#outcome = 'uncertain_submission';
        } else if (PRE_DISPATCH_ATTEMPT_PHASES.has(attempt.phase)) {
          const durable = this.#journal.read(attempt.attemptId);
          if (['planned', 'approval_durable'].includes(durable?.phase)) {
            this.#journal.transition(attempt.attemptId, 'failed', {
              browserKernelLeaseId: this.#flowGrant.leaseId,
              reasonCode,
              automaticRedispatch: false,
            });
          }
          if (this.#outcome === 'open') this.#outcome = 'failed_safe';
        } else if (attempt.phase === 'observed') {
          this.#outcome = 'uncertain_submission';
        }
        this.#activeAttempt = null;
      }
      const previousState = this.#state;
      this.#state = 'closing';
      this.#teardownReady = false;
      this.#teardownDeadlineMs = command.deadlineMs;
      this.#teardownOperationSha256 = teardownOperationDigest({
        slotId: this.slotId,
        leaseId: this.#flowGrant?.leaseId ?? null,
        commandSequence: command.sequence,
        deadlineMs: command.deadlineMs,
        reasonCode,
      });
      const deadlineMs = command.deadlineMs;
      const revokeRequest = frozen({
        schema: 'apc-browser-kernel-revoke.v1',
        slotId: this.slotId,
        leaseId: this.#flowGrant?.leaseId ?? null,
        reasonCode,
        deadlineMs,
      });
      const terminateRequest = frozen({
        schema: 'apc-browser-kernel-terminate.v1',
        slotId: this.slotId,
        leaseId: this.#flowGrant?.leaseId ?? null,
        reasonCode,
        deadlineMs,
      });
      let durableEventError = null;
      try {
        this.#emit('teardown_started', command, { previousState, reasonCode });
      } catch (error) {
        durableEventError = error;
        const stopped = this.#emergencyStop(frozen({
          schema: 'apc-browser-kernel-emergency-stop.v1',
          slotId: this.slotId,
          leaseId: this.#flowGrant?.leaseId ?? null,
          reasonCode: error.code ?? 'browser_kernel_event_not_durable',
          egressRevocationRequired: true,
          terminationRequired: true,
        }));
        if (!stopped || stopped.egressRevoked !== true
          || stopped.terminationInitiated !== true) throw error;
      }
      // Both containment ports start independently, so a hung revocation call
      // cannot prevent process termination from being initiated.
      const revokePending = Promise.resolve().then(() => this.#revoke(revokeRequest));
      const terminatePending = Promise.resolve().then(() => this.#terminate(terminateRequest));
      const remainingMs = Math.max(1, deadlineMs - this.#clock());
      let timeoutId;
      const deadline = new Promise((resolve, reject) => {
        timeoutId = setTimeout(() => reject(new BrowserKernelSupervisorError(
          'browser_kernel_teardown_deadline_exceeded',
          'browser kernel revocation and termination exceeded the trusted teardown deadline',
        )), remainingMs);
      });
      try {
        await Promise.race([Promise.all([revokePending, terminatePending]), deadline]);
      } finally {
        clearTimeout(timeoutId);
      }
      this.#teardownReady = true;
      if (durableEventError) throw durableEventError;
      this.#emitPerformance(command, startedAt, 'complete');
      return this.snapshot();
    } catch (error) {
      this.#teardownReady = false;
      this.#state = 'quarantined';
      this.#outcome = 'quarantined';
      try {
        this.#emit('teardown_failed', command, { reasonCode: error.code ?? reasonCode });
      } catch {}
      try {
        this.#emitPerformance(command, startedAt, 'failed');
      } catch {}
      throw error;
    }
  }

  attestTeardown(command, attestation) {
    return this.#run(command, 'teardown.attest', () => {
      if (this.#state !== 'closing' || !this.#teardownReady) {
        throw new BrowserKernelSupervisorError(
          'browser_kernel_teardown_phase_invalid',
          'teardown may be attested only after close begins',
        );
      }
      let normalized;
      try {
        normalized = validateBrowserKernelTeardownAttestation(attestation, {
          leaseId: this.#flowGrant?.leaseId ?? null,
          slotId: this.slotId,
          teardownOperationSha256: this.#teardownOperationSha256,
          nowMs: this.#clock(),
          deadlineMs: this.#teardownDeadlineMs,
        });
        verifyPortResult(
          this.#verifyTeardownAttestation(normalized),
          'teardown attestation verifier',
        );
      } catch (error) {
        this.#state = 'quarantined';
        this.#outcome = 'quarantined';
        throw error;
      }
      const previousState = this.#state;
      this.#state = normalized.complete ? 'closed_attested' : 'quarantined';
      if (!normalized.complete) this.#outcome = 'quarantined';
      else if (this.#outcome === 'open') this.#outcome = 'closed_clean';
      try {
        this.#emit(normalized.complete ? 'teardown_attested' : 'teardown_quarantined', command, {
          previousState,
          reasonCode: normalized.complete ? null : 'browser_kernel_teardown_incomplete',
        });
      } catch (error) {
        this.#state = 'quarantined';
        this.#outcome = 'quarantined';
        throw error;
      }
      return frozen({ ...normalized, outcome: this.#outcome });
    });
  }

  recovery(attemptId) {
    checkedUuid(attemptId, 'attemptId');
    const attempt = this.#journal.read(attemptId);
    if (!attempt) {
      throw new BrowserKernelSupervisorError(
        'browser_kernel_attempt_not_found',
        'browser kernel interaction attempt does not exist',
      );
    }
    return classifyBrowserKernelAttemptRecovery(attempt);
  }

  snapshot() {
    const budgets = this.#flowGrant?.budgets ?? null;
    const usage = budgets ? {
      ...this.#counters,
      commands: this.#nextSequence,
      observations: this.#sourceSequence + 1,
      semanticActions: this.#semanticActions,
    } : null;
    const remaining = budgets ? Object.fromEntries(Object.keys(budgets).map(key => [
      key,
      Math.max(0, budgets[key] - (usage[key] ?? 0)),
    ])) : null;
    return frozen({
      schema: 'apc-browser-kernel-supervisor-snapshot.v1',
      slotId: this.slotId,
      leaseId: this.#flowGrant?.leaseId ?? null,
      flowId: this.#flowGrant?.flowId ?? null,
      flowGrantSha256: this.#flowGrantSha256,
      state: this.#state,
      outcome: this.#outcome,
      boundOnce: this.#boundOnce,
      nextSequence: this.#nextSequence,
      nextSourceSequence: this.#sourceSequence + 1,
      activeAttempt: this.#activeAttempt ? {
        attemptId: this.#activeAttempt.attemptId,
        actionClass: this.#activeAttempt.actionClass,
        inputSha256: this.#activeAttempt.inputSha256,
        phase: this.#activeAttempt.phase,
        observationSha256: this.#activeAttempt.observationSha256,
        actionGrantSha256: this.#activeAttempt.actionGrantSha256 ?? null,
        preparationSha256: this.#activeAttempt.preparationSha256 ?? null,
        revalidationSha256: this.#activeAttempt.revalidationSha256 ?? null,
        dispatchPermitSha256: this.#activeAttempt.dispatchPermitSha256 ?? null,
      } : null,
      usage,
      remaining,
      latestObservationSha256: this.#lastObservation?.observationSha256 ?? null,
      teardownOperationSha256: this.#teardownOperationSha256,
      automaticRedispatch: false,
      browserAuthority: false,
    });
  }
}

export function browserKernelSupervisorVersion() {
  return 'b3-browser-kernel-supervisor-v2';
}

/**
 * This is deliberately a source-held currentness read, not a serialized
 * permission. The installed outer owner must still match its exact opaque
 * admission and independently join the returned durable record.
 */
export function readBrowserKernelGuardianSupervisorBinding(supervisor, admission) {
  if (arguments.length !== 2) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_guardian_context_binding_invalid',
      'guardian supervisor binding read requires its exact supervisor and admission',
    );
  }
  const read = GUARDIAN_SUPERVISOR_READERS.get(supervisor);
  if (!read) {
    throw new BrowserKernelSupervisorError(
      'browser_kernel_guardian_context_binding_invalid',
      'guardian supervisor has no committed context binding',
    );
  }
  return read(admission);
}
