import { classifyBrowserKernelAttemptRecovery } from './browser-kernel-contract.mjs';
import { AttemptJournal, isAttemptJournal } from './attempt-journal.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const REASON = /^[a-z][a-z0-9_]{0,95}$/u;
const JOURNAL_LIST_FOR_RECOVERY =
  AttemptJournal.prototype.listBrowserKernelInteractionAttemptsForRecovery;
const JOURNAL_TRANSITION = AttemptJournal.prototype.transition;

export class BrowserKernelRecoveryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelRecoveryError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelRecoveryError(code, message);
}

function lease(value) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_recovery_lease_invalid', 'recovery requires an exact lease UUID');
  }
  return value;
}

function reason(value) {
  if (typeof value !== 'string' || !REASON.test(value)) {
    fail('browser_kernel_recovery_reason_invalid', 'recovery reason is invalid');
  }
  return value;
}

function checkedJournal(value) {
  if (!isAttemptJournal(value)) {
    fail('browser_kernel_recovery_configuration_invalid', 'recovery journal is invalid');
  }
  return Object.freeze({
    listForRecovery: leaseId => Reflect.apply(JOURNAL_LIST_FOR_RECOVERY, value, [leaseId]),
    transition: (...arguments_) => Reflect.apply(JOURNAL_TRANSITION, value, arguments_),
  });
}

function checkedInspectionInput(value) {
  return snapshotBrowserKernelExactShallowRecord(value, ['journal', 'leaseId'], {
    fail,
    code: 'browser_kernel_recovery_configuration_invalid',
    field: 'recovery inspection input',
  });
}

function checkedReconciliationInput(value) {
  const input = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_recovery_configuration_invalid',
    field: 'recovery reconciliation input',
  });
  const keys = Object.keys(input).sort();
  if (keys.length < 2 || keys.length > 3
    || keys[0] !== 'journal' || keys[1] !== 'leaseId'
    || keys.length === 3 && keys[2] !== 'reasonCode') {
    fail(
      'browser_kernel_recovery_configuration_invalid',
      'recovery reconciliation input has an invalid fixed shape',
    );
  }
  return input;
}

function overall(recoveries) {
  if (recoveries.some(item => [
    'uncertain_no_redispatch', 'terminal_uncertain',
  ].includes(item.classification))) {
    return ['quarantined_uncertain', 'independent_readback_only'];
  }
  if (recoveries.some(item => item.classification === 'verify_only')) {
    return ['verification_required', 'independent_verification_only'];
  }
  if (recoveries.some(item => item.classification === 'safe_to_abandon')) {
    return ['pre_dispatch_abandonment_required', 'fresh_authority_required'];
  }
  if (recoveries.length === 0) return ['no_durable_attempts', 'fresh_authority_required'];
  return ['terminal_attempts_only', 'none'];
}

export function inspectBrowserKernelLeaseRecovery(value = {}) {
  const input = checkedInspectionInput(value);
  const durable = checkedJournal(input.journal).listForRecovery(lease(input.leaseId));
  const attempts = durable.map(classifyBrowserKernelAttemptRecovery);
  const [classification, recovery] = overall(attempts);
  return Object.freeze({
    schema: 'apc-browser-kernel-lease-recovery.v1',
    leaseId: input.leaseId,
    classification,
    recovery,
    automaticRedispatch: false,
    attempts: Object.freeze(attempts),
    browserAuthority: false,
  });
}

export function reconcileBrowserKernelLeaseAfterOwnerLoss(value = {}) {
  const input = checkedReconciliationInput(value);
  const leaseId = lease(input.leaseId);
  const reasonCode = reason(input.reasonCode ?? 'browser_kernel_owner_lost');
  const checked = checkedJournal(input.journal);
  const before = checked.listForRecovery(leaseId);
  for (const attempt of before) {
    let phase = null;
    if (['planned', 'approval_durable', 'verifying'].includes(attempt.phase)) phase = 'failed';
    else if (['dispatch_intent_durable', 'dispatching'].includes(attempt.phase)) {
      phase = 'unknown_outcome';
    }
    if (phase !== null) {
      checked.transition(attempt.attemptId, phase, {
        browserKernelLeaseId: leaseId,
        reasonCode,
        automaticRedispatch: false,
        ownerLossRecovery: true,
      });
    }
  }
  return inspectBrowserKernelLeaseRecovery({ journal: input.journal, leaseId });
}

export function browserKernelRecoveryVersion() {
  return 'b3-browser-kernel-recovery-v1';
}
