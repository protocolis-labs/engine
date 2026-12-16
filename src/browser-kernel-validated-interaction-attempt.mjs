import { createHash } from 'node:crypto';
import { types } from 'node:util';

import {
  AttemptJournal,
  isAttemptJournal,
  validateTransition,
} from './attempt-journal.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_ATTEMPTS = 256;
const MAX_EVENTS = 16;
const MAX_CHRONOLOGY_EVENTS = 100_000;
const TERMINAL_PHASES = new Set(['verified', 'failed', 'unknown_outcome']);
const NONTERMINAL_PHASES = new Set([
  'planned',
  'approval_durable',
  'dispatch_intent_durable',
  'dispatching',
  'verifying',
  'response_recorded',
]);
const LIST_AUTHORIZED = AttemptJournal.prototype
  .listBrowserKernelAuthorizedInteractionAttempts;
const READ_CHRONOLOGY = AttemptJournal.prototype.readJournalChronology;

export class BrowserKernelValidatedInteractionAttemptError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelValidatedInteractionAttemptError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelValidatedInteractionAttemptError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      `${field} contains malformed inert data`,
    ),
    code: 'browser_kernel_validated_interaction_attempt_invalid',
    field,
  });
}

function exactShallow(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail: () => fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      `${field} contains malformed inert data`,
    ),
    code: 'browser_kernel_validated_interaction_attempt_invalid',
    field,
  });
}

function checkedInput(value) {
  const input = snapshotBrowserKernelExactShallowRecord(value, [
    'journal', 'leaseId', 'attemptId', 'expectedPhase',
  ], {
    fail: () => fail(
      'browser_kernel_validated_interaction_attempt_input_invalid',
      'validated interaction-attempt input contains malformed inert data',
    ),
    code: 'browser_kernel_validated_interaction_attempt_input_invalid',
    field: 'validated interaction-attempt input',
  });
  if (!isAttemptJournal(input.journal)
    || types.isProxy(input.journal)
    || Object.getPrototypeOf(input.journal) !== AttemptJournal.prototype
    || !UUID.test(input.leaseId ?? '')
    || !UUID.test(input.attemptId ?? '')
    || !NONTERMINAL_PHASES.has(input.expectedPhase)) {
    fail(
      'browser_kernel_validated_interaction_attempt_input_invalid',
      'validated interaction-attempt input is invalid',
    );
  }
  return input;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function checkedAttempt(raw, { leaseId, attemptId, expectedPhase }) {
  const attempt = exactShallow(raw, [
    'attemptId', 'kind', 'phase', 'inputSha256', 'events',
  ], 'durable interaction attempt');
  if (attempt.attemptId !== attemptId
    || attempt.kind !== 'interaction'
    || attempt.phase !== expectedPhase
    || !SHA256.test(attempt.inputSha256 ?? '')
    || !Array.isArray(raw.events)
    || raw.events.length < 1
    || raw.events.length > MAX_EVENTS) {
    fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      'durable interaction attempt is malformed or detached',
    );
  }

  let previous = null;
  let previousCreatedMs = null;
  let durableIntent = null;
  let durableIntentDetailSha256 = null;
  const events = raw.events.map((rawEvent, index) => {
    let detailJson;
    try {
      detailJson = JSON.stringify(rawEvent?.detail);
    } catch {
      fail(
        'browser_kernel_validated_interaction_attempt_invalid',
        'interaction attempt detail is not serializable',
      );
    }
    const event = exact(rawEvent, [
      'ordinal', 'phase', 'detail', 'createdMs',
    ], 'durable interaction event');
    if (event.ordinal !== index
      || !Number.isSafeInteger(event.createdMs)
      || event.createdMs < 0
      || previousCreatedMs !== null && event.createdMs < previousCreatedMs) {
      fail(
        'browser_kernel_validated_interaction_attempt_invalid',
        'interaction attempt events are missing, reordered, or time-regressed',
      );
    }
    if (index === 0) {
      if (event.phase !== 'planned'
        || event.detail?.browserKernelLeaseId !== leaseId) {
        fail(
          'browser_kernel_validated_interaction_attempt_invalid',
          'interaction attempt lacks its ordinal-zero lease binding',
        );
      }
    } else {
      try {
        validateTransition('interaction', previous.phase, event.phase);
      } catch {
        fail(
          'browser_kernel_validated_interaction_attempt_invalid',
          'interaction attempt contains an invalid phase transition',
        );
      }
    }
    if (event.phase === 'dispatch_intent_durable') {
      if (durableIntent !== null || typeof detailJson !== 'string') {
        fail(
          'browser_kernel_validated_interaction_attempt_invalid',
          'interaction attempt contains an ambiguous durable intent',
        );
      }
      durableIntent = event;
      durableIntentDetailSha256 = sha256(detailJson);
    }
    previous = event;
    previousCreatedMs = event.createdMs;
    return event;
  });

  if (events.at(-1).phase !== attempt.phase
    || ['dispatch_intent_durable', 'dispatching', 'verifying', 'response_recorded']
      .includes(attempt.phase) !== (durableIntent !== null)) {
    fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      'interaction attempt head differs from its durable event history',
    );
  }
  return Object.freeze({
    attemptId: attempt.attemptId,
    phase: attempt.phase,
    inputSha256: attempt.inputSha256,
    events: Object.freeze(events),
    durableIntent,
    durableIntentDetailSha256,
  });
}

function checkedChronology(rawChronology, attempt) {
  if (!Array.isArray(rawChronology)
    || rawChronology.length > MAX_CHRONOLOGY_EVENTS) {
    fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      'journal chronology exceeds its public reader bound',
    );
  }
  let previousCreatedMs = null;
  const matches = [];
  for (const rawEvent of rawChronology) {
    const event = exact(rawEvent, [
      'ordinal', 'eventKind', 'referenceType', 'referenceId',
      'detailSha256', 'previousEventSha256', 'eventSha256', 'createdMs',
    ], 'journal chronology event');
    if (!Number.isSafeInteger(event.ordinal)
      || event.ordinal < 1
      || !Number.isSafeInteger(event.createdMs)
      || event.createdMs < 0
      || previousCreatedMs !== null && event.createdMs < previousCreatedMs) {
      fail(
        'browser_kernel_validated_interaction_attempt_invalid',
        'journal chronology time or identity regressed',
      );
    }
    previousCreatedMs = event.createdMs;
    if (event.eventKind === 'mutation_intent_durable'
      && event.referenceType === 'attempt'
      && event.referenceId === attempt.attemptId) {
      matches.push(event);
    }
  }

  if (attempt.durableIntent === null) {
    if (matches.length !== 0) {
      fail(
        'browser_kernel_validated_interaction_attempt_invalid',
        'pre-intent attempt has an unexpected mutation chronology record',
      );
    }
    return null;
  }
  if (matches.length !== 1
    || matches[0].detailSha256 !== attempt.durableIntentDetailSha256
    || matches[0].createdMs !== attempt.durableIntent.createdMs
    || !SHA256.test(matches[0].eventSha256 ?? '')) {
    fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      'durable intent differs from its unique journal chronology record',
    );
  }
  return Object.freeze({
    ordinal: matches[0].ordinal,
    eventSha256: matches[0].eventSha256,
    createdMs: matches[0].createdMs,
  });
}

/**
 * Validate public durable evidence for one nonterminal Browser Kernel
 * interaction attempt. The frozen result is data, never execution authority.
 */
export function readValidatedBrowserKernelInteractionAttempt(value) {
  const input = checkedInput(value);
  const attempts = Reflect.apply(LIST_AUTHORIZED, input.journal, [input.leaseId]);
  if (!Array.isArray(attempts) || attempts.length > MAX_ATTEMPTS) {
    fail(
      'browser_kernel_validated_interaction_attempt_invalid',
      'authorized interaction-attempt lookup is malformed or oversized',
    );
  }
  const nonterminal = attempts.filter(attempt => !TERMINAL_PHASES.has(attempt?.phase));
  if (nonterminal.length !== 1) {
    fail(
      'browser_kernel_validated_interaction_attempt_not_unique',
      'lease does not have one unique nonterminal interaction attempt',
    );
  }
  const attempt = checkedAttempt(nonterminal[0], input);
  const chronology = Reflect.apply(READ_CHRONOLOGY, input.journal, []);
  const durableIntentChronology = checkedChronology(chronology, attempt);
  return Object.freeze({
    schema: 'apc-browser-kernel-validated-interaction-attempt.v1',
    attemptId: attempt.attemptId,
    leaseId: input.leaseId,
    inputSha256: attempt.inputSha256,
    phase: attempt.phase,
    events: attempt.events,
    durableIntentChronology,
  });
}

export function browserKernelValidatedInteractionAttemptVersion() {
  return 'b4-browser-kernel-validated-interaction-attempt-v1';
}
