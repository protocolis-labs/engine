import { createHash } from 'node:crypto';

import { isAttemptJournal } from './attempt-journal.mjs';
import {
  browserKernelFlowGrantDigest,
  validateBrowserKernelFlowGrant,
} from './browser-kernel-contract.mjs';
import {
  browserKernelCarrierEffectOperationMethods,
  createBrowserKernelCarrierEffectVerifier,
  isBrowserKernelCarrierEffectOperation,
} from './browser-kernel-carrier-effect-verifier.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import {
  createBrowserKernelSessionVerificationTransaction,
  isBrowserKernelSessionVerificationTransactionPort,
} from './browser-kernel-session-verification-transaction.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const PROOFS = new WeakMap();
const VERIFIERS = new WeakMap();
const EVIDENCE_CLASS = 'credential_causal_effective_fresh_session';
const BASE_EVIDENCE_CLASS = 'credential_causal_fresh_session';

const sha256 = value => createHash('sha256').update(value).digest('hex');

const CHALLENGE_KEYS = ['schema', 'leaseId', 'targetOriginSha256', 'entryObservationSha256',
  'entryDocumentGeneration', 'entryProxySequence', 'verificationPermitSha256', 'freshnessNonceSha256',
  'issuedAtMs', 'expiresAtMs', 'oneUse', 'browserAuthority', 'challengeSha256'];
const BASE_RECEIPT_KEYS = ['schema', 'leaseId', 'evidenceClass', 'targetOriginSha256',
  'verificationPermitSha256', 'freshnessNonceSha256', 'entryObservationSha256', 'entryDocumentGeneration',
  'entryProxySequence', 'freshObservationSha256', 'freshDocumentGeneration', 'freshEgressProxySequence',
  'freshDocumentProxySequence', 'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'protectedResourceHmacSha256', 'carrierEvidenceSha256', 'lineageEvidenceSha256', 'observedAtMs',
  'expiresAtMs', 'browserAuthority', 'evidenceSha256'];
const EFFECT_RECEIPT_KEYS = ['schema', 'status', 'transactionId', 'leaseId', 'flowId',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence', 'verificationPermitSha256',
  'freshnessNonceSha256', 'protectedResourceHmacSha256', 'carrierEffectEvidenceSha256',
  'freshObservationSha256', 'freshDocumentGeneration', 'freshEgressProxySequence', 'freshDocumentProxySequence',
  'freshRequestHeadersHmacSha256', 'freshResponseEvidenceSha256', 'journalAttemptIds', 'observedAtMs',
  'expiresAtMs', 'automaticRedispatch', 'browserAuthority', 'evidenceSha256'];

function evidenceVersion(value, prefix) {
  if (value?.schema === `${prefix}.v1` && !Object.hasOwn(value, 'transportBindingHmacSha256')) return 1;
  if (value?.schema === `${prefix}.v2` && typeof value.transportBindingHmacSha256 === 'string'
    && SHA256.test(value.transportBindingHmacSha256)) return 2;
  fail('browser_kernel_session_effectiveness_shape_invalid', 'session evidence version or transport binding is invalid');
}

function evidenceSnapshot(value, prefix, keys) {
  const snapshot = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_session_effectiveness_shape_invalid', field: 'session evidence',
  });
  const version = evidenceVersion(snapshot, prefix);
  exact(snapshot, [...keys, ...(version === 2 ? ['transportBindingHmacSha256'] : [])], 'session evidence');
  return snapshot;
}

export class BrowserKernelSessionEffectivenessVerifierError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSessionEffectivenessVerifierError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSessionEffectivenessVerifierError(code, message);
}

function exact(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).length !== keys.length
    || keys.some(key => !Object.hasOwn(value, key))) {
    fail('browser_kernel_session_effectiveness_shape_invalid', `${label} has an invalid fixed shape`);
  }
  return value;
}

function callable(value, label) {
  if (typeof value !== 'function') {
    fail('browser_kernel_session_effectiveness_configuration_invalid', `${label} must be callable`);
  }
  return value;
}

function digest(value, label) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_session_effectiveness_shape_invalid', `${label} must be SHA-256`);
  }
  return value;
}

function identity(value, label) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_session_effectiveness_shape_invalid', `${label} must be a UUID`);
  }
  return value;
}

function integer(value, label, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    fail('browser_kernel_session_effectiveness_shape_invalid', `${label} must be a safe integer`);
  }
  return value;
}

function freeze(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(freeze));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, freeze(item)]),
  ));
}

function checkedConfiguration(value) {
  const keys = [
    'flowGrant', 'credentialOriginSha256', 'journal', 'flow', 'supervisor',
    'witnessLedger',
  ];
  if (Object.hasOwn(value ?? {}, 'clock')) keys.push('clock');
  exact(value, keys, 'session-effectiveness configuration');
  const clock = value.clock ?? Date.now;
  callable(clock, 'clock');
  const flowGrant = validateBrowserKernelFlowGrant(value.flowGrant, { nowMs: clock() });
  digest(value.credentialOriginSha256, 'credentialOriginSha256');
  for (const [field, method] of [
    ['journal.listBrowserKernelAuthorizedInteractionAttempts', value.journal?.listBrowserKernelAuthorizedInteractionAttempts],
    ['journal.read', value.journal?.read],
    ['flow.probeSession', value.flow?.probeSession],
    ['supervisor.snapshot', value.supervisor?.snapshot],
    ['witnessLedger.beginSessionEvidenceChallenge', value.witnessLedger?.beginSessionEvidenceChallenge],
    ['witnessLedger.completeSessionEvidenceChallenge', value.witnessLedger?.completeSessionEvidenceChallenge],
    ['witnessLedger.carrierEffectPort', value.witnessLedger?.carrierEffectPort],
  ]) callable(method, field);
  if (!isAttemptJournal(value.journal)) {
    fail('browser_kernel_session_effectiveness_shape_invalid', 'journal must be source-owned');
  }
  return Object.freeze({ ...value, flowGrant, clock });
}

function checkedCandidate(value, state) {
  exact(value, [
    'schema', 'entryObservation', 'targetOriginSha256',
    'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
    'verificationPermitSha256', 'freshnessNonceSha256', 'expiresAtMs',
    'browserAuthority',
  ], 'session-effectiveness candidate');
  const nowMs = state.clock();
  const observation = value.entryObservation;
  if (value.schema !== 'apc-browser-kernel-session-effectiveness-candidate.v1'
    || !observation || typeof observation !== 'object' || Array.isArray(observation)
    || observation.semanticState !== 'authenticated_application'
    || !SHA256.test(observation.observationSha256 ?? '')
    || value.targetOriginSha256 !== state.flowGrant.targetOriginSha256
    || !SHA256.test(value.verificationPermitSha256 ?? '')
    || !SHA256.test(value.freshnessNonceSha256 ?? '')
    || !UUID.test(value.credentialDispatchAttemptId ?? '')
    || !Number.isSafeInteger(value.credentialDispatchProxySequence)
    || value.credentialDispatchProxySequence < 0
    || !Number.isSafeInteger(value.expiresAtMs)
    || value.expiresAtMs <= nowMs
    || value.expiresAtMs > state.flowGrant.expiresAtMs
    || value.browserAuthority !== false) {
    fail('browser_kernel_session_effectiveness_candidate_invalid', 'session-effectiveness candidate is detached or stale');
  }
  const snapshot = state.supervisor.snapshot();
  if (snapshot.leaseId !== state.flowGrant.leaseId
    || snapshot.flowId !== state.flowGrant.flowId
    || snapshot.latestObservationSha256 !== observation.observationSha256
    || !['active', 'waiting_factor', 'authenticated_verified'].includes(snapshot.state)
    || snapshot.activeAttempt !== null) {
    fail('browser_kernel_session_effectiveness_candidate_invalid', 'entry observation is not the current settled APC observation');
  }
  const attempts = state.journal
    .listBrowserKernelAuthorizedInteractionAttempts(state.flowGrant.leaseId);
  const credentials = attempts.filter(attempt => (
    attempt.phase === 'verified'
    && attempt.events.find(event => event.phase === 'planned')
      ?.detail?.actionClass === 'credential'
  ));
  const dispatches = credentials.length === 1
    ? credentials[0].events.filter(event => event.phase === 'dispatching') : [];
  if (credentials.length !== 1
    || credentials[0].attemptId !== value.credentialDispatchAttemptId
    || dispatches.length !== 1
    || dispatches[0].detail?.proxySequence !== value.credentialDispatchProxySequence
    || attempts.some(attempt => !['verified', 'failed', 'unknown_outcome'].includes(attempt.phase))) {
    fail('browser_kernel_session_effectiveness_credential_invalid', 'credential dispatch differs from the unique durable verified attempt');
  }
  return Object.freeze({ ...value, entryObservation: observation });
}

function command(state, operation, expiresAtMs) {
  const snapshot = state.supervisor.snapshot();
  const nowMs = state.clock();
  return Object.freeze({
    schema: 'apc-browser-kernel-command.v1',
    slotId: snapshot.slotId,
    leaseId: state.flowGrant.leaseId,
    flowGrantSha256: browserKernelFlowGrantDigest(state.flowGrant),
    authoritySha256: state.flowGrant.authoritySha256,
    sequence: state.supervisor.nextSequence,
    deadlineMs: Math.min(
      expiresAtMs,
      nowMs + state.flowGrant.budgets.commandDeadlineMs,
    ),
    operation,
  });
}

function authorizeOuter(transaction, binding, arm) {
  return transaction.authorizeOuterArm(Object.freeze({
    schema: 'apc-browser-kernel-session-verification-authorize-arm-request.v1',
    leaseId: binding.leaseId,
    flowId: binding.flowId,
    arm,
  }));
}

function beginOuter(transaction, binding, authorization) {
  return transaction.beginOuterArmDispatch(Object.freeze({
    schema: 'apc-browser-kernel-session-verification-begin-arm-dispatch-request.v1',
    leaseId: binding.leaseId,
    flowId: binding.flowId,
    authorization,
  }));
}

async function closeTransaction(run, reasonCode) {
  const transaction = run?.transaction;
  if (!transaction) return true;
  try {
    if (run.recoveryHandle) {
      await transaction.recover(Object.freeze({
        schema: 'apc-browser-kernel-session-verification-recover-request.v1',
        recoveryHandle: run.recoveryHandle,
      }));
      run.recoveryHandle = null;
      return true;
    }
    const receipt = await transaction.close({ reasonCode });
    if (receipt?.status === 'closed') return true;
    if (receipt?.status === 'recovery_required' && receipt.recoveryHandle) {
      run.recoveryHandle = receipt.recoveryHandle;
      try {
        await transaction.recover(Object.freeze({
          schema: 'apc-browser-kernel-session-verification-recover-request.v1',
          recoveryHandle: run.recoveryHandle,
        }));
        run.recoveryHandle = null;
        return true;
      } catch {
        return false;
      }
    }
  } catch {}
  return false;
}

function closeCarrier(verifier) {
  if (!verifier) return true;
  try {
    const receipt = verifier.close();
    return receipt?.teardownRequired === false;
  } catch {
    return false;
  }
}

async function cleanupRun(run, reasonCode) {
  if (!run.transaction && run.preTransactionCarrier) {
    try {
      const { methods, leaseId, flowId } = run.preTransactionCarrier;
      const receipt = methods.recoverBeforeTransaction(Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-recover-before-transaction-request.v1',
        leaseId, flowId, reasonCode, browserAuthority: false,
      }));
      if (receipt?.status !== 'recovered_prebyte' || receipt.teardownRequired !== false) return false;
      run.preTransactionCarrier = null;
    } catch { return false; }
  }
  const transactionClosed = await closeTransaction(run, reasonCode);
  if (!transactionClosed) return false;
  const carrierClosed = closeCarrier(run.carrierVerifier);
  return transactionClosed && carrierClosed;
}

function checkedBaseReceipt(value, candidate, challenge, probe) {
  const original = value;
  value = evidenceSnapshot(value, 'apc-browser-kernel-session-evidence-receipt', BASE_RECEIPT_KEYS);
  const version = evidenceVersion(challenge, 'apc-browser-kernel-session-evidence-challenge');
  if (value.schema !== `apc-browser-kernel-session-evidence-receipt.v${version}`
    || version === 2 && value.transportBindingHmacSha256 !== challenge.transportBindingHmacSha256
    || value.leaseId !== challenge.leaseId
    || value.evidenceClass !== BASE_EVIDENCE_CLASS
    || value.targetOriginSha256 !== candidate.targetOriginSha256
    || value.entryObservationSha256 !== candidate.entryObservation.observationSha256
    || value.entryDocumentGeneration !== challenge.entryDocumentGeneration
    || value.entryDocumentGeneration !== probe.sourceDocumentGeneration
    || value.freshObservationSha256 !== probe.observation?.observationSha256
    || value.freshDocumentGeneration !== probe.finalDocumentGeneration
    || value.credentialDispatchAttemptId !== candidate.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence
      !== candidate.credentialDispatchProxySequence
    || value.verificationPermitSha256 !== candidate.verificationPermitSha256
    || value.freshnessNonceSha256 !== candidate.freshnessNonceSha256
    || !SHA256.test(value.protectedResourceHmacSha256 ?? '')
    || !SHA256.test(value.evidenceSha256 ?? '')
    || value.browserAuthority !== false) {
    fail('browser_kernel_session_effectiveness_base_unproved', 'base session evidence is detached or contradictory');
  }
  // Keep the exact source-issued object/order for the legacy ledger's one-use
  // fingerprint. The inert copy above is validation, not a replacement issuer.
  return original;
}

function proofFrom({ state, candidate, challenge, probe, baseReceipt,
  effectReceipt, transaction, carrierVerifier }) {
  evidenceSnapshot(effectReceipt, 'apc-browser-kernel-session-verification-transaction-receipt', EFFECT_RECEIPT_KEYS);
  const version = evidenceVersion(baseReceipt, 'apc-browser-kernel-session-evidence-receipt');
  if (!effectReceipt
    || effectReceipt.schema
      !== `apc-browser-kernel-session-verification-transaction-receipt.v${version}`
    || version === 2 && effectReceipt.transportBindingHmacSha256 !== baseReceipt.transportBindingHmacSha256
    || effectReceipt.status !== 'session_verification_reads_verified'
    || effectReceipt.leaseId !== state.flowGrant.leaseId
    || effectReceipt.flowId !== state.flowGrant.flowId
    || effectReceipt.credentialDispatchAttemptId
      !== candidate.credentialDispatchAttemptId
    || effectReceipt.credentialDispatchProxySequence
      !== candidate.credentialDispatchProxySequence
    || effectReceipt.verificationPermitSha256 !== candidate.verificationPermitSha256
    || effectReceipt.freshnessNonceSha256 !== candidate.freshnessNonceSha256
    || effectReceipt.protectedResourceHmacSha256
      !== baseReceipt.protectedResourceHmacSha256
    || effectReceipt.freshObservationSha256 !== probe.observation.observationSha256
    || effectReceipt.freshDocumentGeneration !== probe.finalDocumentGeneration
    || !Array.isArray(effectReceipt.journalAttemptIds)
    || effectReceipt.journalAttemptIds.length !== 3
    || new Set(effectReceipt.journalAttemptIds).size !== 3
    || effectReceipt.journalAttemptIds.some(item => !UUID.test(item ?? ''))
    || !SHA256.test(effectReceipt.carrierEffectEvidenceSha256 ?? '')
    || !SHA256.test(effectReceipt.evidenceSha256 ?? '')
    || effectReceipt.automaticRedispatch !== false
    || effectReceipt.browserAuthority !== false) {
    fail('browser_kernel_session_effectiveness_effect_unproved', 'carrier-effect transaction receipt is detached');
  }
  const evidenceCore = Object.freeze({
    schema: `apc-browser-kernel-session-effectiveness-evidence.v${version}`,
    ...(version === 2 ? { transportBindingHmacSha256: baseReceipt.transportBindingHmacSha256 } : {}),
    evidenceClass: EVIDENCE_CLASS,
    leaseId: state.flowGrant.leaseId,
    flowId: state.flowGrant.flowId,
    transactionId: effectReceipt.transactionId,
    targetOriginSha256: candidate.targetOriginSha256,
    credentialDispatchAttemptId: candidate.credentialDispatchAttemptId,
    credentialDispatchProxySequence: candidate.credentialDispatchProxySequence,
    entryObservationSha256: candidate.entryObservation.observationSha256,
    freshObservationSha256: probe.observation.observationSha256,
    sourceDocumentGeneration: probe.sourceDocumentGeneration,
    finalDocumentGeneration: probe.finalDocumentGeneration,
    sessionEvidenceSha256: baseReceipt.evidenceSha256,
    carrierEffectEvidenceSha256: effectReceipt.carrierEffectEvidenceSha256,
    protectedResourceHmacSha256: effectReceipt.protectedResourceHmacSha256,
    journalAttemptIds: Object.freeze([...effectReceipt.journalAttemptIds]),
    automaticRedispatch: false,
    browserAuthority: false,
  });
  const effectivenessEvidenceSha256 = sha256(canonicalJson(evidenceCore));
  const { schema: ignoredEvidenceSchema, ...evidenceFields } = evidenceCore;
  void ignoredEvidenceSchema;
  const proof = freeze({
    schema: `apc-browser-kernel-session-effectiveness-proof.v${version}`,
    status: 'effectiveness_verified_pending_consumption',
    ...evidenceFields,
    effectivenessEvidenceSha256,
    probe,
    baseSessionEvidenceReceipt: baseReceipt,
    effectTransactionReceipt: effectReceipt,
  });
  PROOFS.set(proof, {
    owner: state,
    transaction,
    carrierVerifier,
    effectReceipt,
    // The candidate bounds the complete verification. The source-owned final
    // receipt can only shorten that lifetime, never extend it.
    effectiveExpiresAtMs: Math.min(candidate.expiresAtMs, effectReceipt.expiresAtMs),
    consumed: false,
  });
  return proof;
}

async function performVerification(state, candidate) {
  const run = { carrierVerifier: null, transaction: null, recoveryHandle: null, preTransactionCarrier: null };
  try {
    run.carrierVerifier = createBrowserKernelCarrierEffectVerifier({
      leaseId: state.flowGrant.leaseId,
      flowId: state.flowGrant.flowId,
      outerCarrierEffectPort: state.witnessLedger.carrierEffectPort(),
      clock: state.clock,
    });
    while (!run.carrierVerifier.ready()) {
      const remainingMs = candidate.expiresAtMs - state.clock();
      if (remainingMs <= 0) {
        fail(
          'browser_kernel_session_effectiveness_source_unproved',
          'outer carrier-effect source did not become quiescent before expiry',
        );
      }
      await new Promise(resolve => setTimeout(resolve, Math.min(25, remainingMs)));
    }
    // The observation binding is one-use. Do not consume it until ordinary
    // traffic has settled; the challenge then rejects any navigation that
    // raced the wait instead of burning otherwise-current authority.
    const challenge = evidenceSnapshot(await state.witnessLedger.beginSessionEvidenceChallenge(
      Object.freeze({
        leaseId: state.flowGrant.leaseId,
        targetOriginSha256: candidate.targetOriginSha256,
        entryObservationSha256: candidate.entryObservation.observationSha256,
        verificationPermitSha256: candidate.verificationPermitSha256,
        freshnessNonceSha256: candidate.freshnessNonceSha256,
        expiresAtMs: candidate.expiresAtMs,
      }),
    ), 'apc-browser-kernel-session-evidence-challenge', CHALLENGE_KEYS);
    const version = evidenceVersion(challenge, 'apc-browser-kernel-session-evidence-challenge');
    if (!challenge || challenge.schema
        !== `apc-browser-kernel-session-evidence-challenge.v${version}`
      || challenge.leaseId !== state.flowGrant.leaseId
      || challenge.targetOriginSha256 !== candidate.targetOriginSha256
      || challenge.entryObservationSha256
        !== candidate.entryObservation.observationSha256
      || challenge.verificationPermitSha256 !== candidate.verificationPermitSha256
      || challenge.freshnessNonceSha256 !== candidate.freshnessNonceSha256
      || !SHA256.test(challenge.challengeSha256)
      || !Number.isSafeInteger(challenge.entryDocumentGeneration) || challenge.entryDocumentGeneration < 1
      || !Number.isSafeInteger(challenge.entryProxySequence) || challenge.entryProxySequence < 0
      || !Number.isSafeInteger(challenge.issuedAtMs) || challenge.issuedAtMs > state.clock()
      || !Number.isSafeInteger(challenge.expiresAtMs) || challenge.expiresAtMs <= state.clock()
      || challenge.expiresAtMs > candidate.expiresAtMs
      || challenge.oneUse !== true
      || challenge.browserAuthority !== false) {
      fail('browser_kernel_session_effectiveness_challenge_unproved', 'session evidence challenge is detached');
    }
    const operation = run.carrierVerifier.prepare(Object.freeze({
      schema: 'apc-browser-kernel-carrier-effect-prepare-request.v1',
      leaseId: state.flowGrant.leaseId,
      flowId: state.flowGrant.flowId,
      credentialOriginSha256: state.credentialOriginSha256,
      credentialDispatchAttemptId: candidate.credentialDispatchAttemptId,
      credentialDispatchProxySequence: candidate.credentialDispatchProxySequence,
      entryObservationSha256: candidate.entryObservation.observationSha256,
      entryDocumentGeneration: challenge.entryDocumentGeneration,
      entryProxySequence: challenge.entryProxySequence,
      sessionChallengeSha256: challenge.challengeSha256,
      verificationPermitSha256: candidate.verificationPermitSha256,
      freshnessNonceSha256: candidate.freshnessNonceSha256,
      expiresAtMs: challenge.expiresAtMs,
      browserAuthority: false,
    }));
    if (!isBrowserKernelCarrierEffectOperation(operation)) {
      fail('browser_kernel_session_effectiveness_source_unproved', 'carrier-effect operation is not source-owned');
    }
    const carrier = browserKernelCarrierEffectOperationMethods(operation);
    run.preTransactionCarrier = { methods: carrier, leaseId: state.flowGrant.leaseId, flowId: state.flowGrant.flowId };
    // A valid base challenge cannot upgrade/downgrade an independently
    // source-owned carrier operation or borrow another transport commitment.
    if (evidenceVersion(operation.flowBinding, 'apc-browser-kernel-session-verification-flow-binding') !== version
      || version === 2 && operation.flowBinding.transportBindingHmacSha256 !== challenge.transportBindingHmacSha256) {
      fail('browser_kernel_session_effectiveness_source_unproved', 'session challenge and carrier transport are detached');
    }
    run.transaction = createBrowserKernelSessionVerificationTransaction({
      journal: state.journal,
      flowBinding: operation.flowBinding,
      carrierEffectReceiptSource: operation.receiptSource,
      clock: state.clock,
    });
    if (!isBrowserKernelSessionVerificationTransactionPort(run.transaction)) {
      fail('browser_kernel_session_effectiveness_source_unproved', 'verification transaction is not source-owned');
    }
    run.preTransactionCarrier = null;
    for (const arm of ['candidate_stripped', 'candidate_present']) {
      const authorization = authorizeOuter(run.transaction, operation.flowBinding, arm);
      const dispatch = beginOuter(run.transaction, operation.flowBinding, authorization);
      const record = await carrier.runOuterArm(Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-run-outer-arm-request.v1',
        leaseId: state.flowGrant.leaseId,
        flowId: state.flowGrant.flowId,
        arm,
        browserAuthority: false,
      }));
      await run.transaction.settleOuterArm(Object.freeze({
        schema: 'apc-browser-kernel-session-verification-settle-arm-request.v1',
        leaseId: state.flowGrant.leaseId,
        flowId: state.flowGrant.flowId,
        dispatch,
        receipt: record,
      }));
    }
    const freshDispatch = run.transaction.beginFreshBrowserRead(Object.freeze({
      schema: 'apc-browser-kernel-session-verification-begin-fresh-read-request.v1',
      leaseId: state.flowGrant.leaseId,
      flowId: state.flowGrant.flowId,
    }));
    const freshOuterPending = carrier.runFreshBrowserRead(Object.freeze({
      schema: 'apc-browser-kernel-carrier-effect-run-fresh-read-request.v1',
      leaseId: state.flowGrant.leaseId,
      flowId: state.flowGrant.flowId,
      browserAuthority: false,
    }));
    let probe;
    try {
      probe = await state.flow.probeSession({
        command: command(state, 'observation.record', challenge.expiresAtMs),
        sourceSequence: state.supervisor.snapshot().nextSourceSequence,
        verificationClass: 'fresh_same_context_read',
        verificationPermitSha256: candidate.verificationPermitSha256,
        freshnessNonceSha256: candidate.freshnessNonceSha256,
        expectedApplicationOriginSha256: candidate.targetOriginSha256,
        timeoutMs: Math.max(1, Math.min(
          15_000,
          challenge.expiresAtMs - state.clock(),
        )),
      });
    } catch (error) {
      try {
        run.transaction.failFreshBrowserRead(Object.freeze({
          schema: 'apc-browser-kernel-session-verification-fail-fresh-read-request.v1',
          leaseId: state.flowGrant.leaseId,
          flowId: state.flowGrant.flowId,
          dispatch: freshDispatch,
          reasonCode: 'browser_probe_failed',
        }));
      } catch {}
      void Promise.resolve(freshOuterPending).catch(() => undefined);
      throw error;
    }
    const freshOuterRecord = await freshOuterPending;
    if (probe?.sameContext !== true || probe.freshRead !== true
      || probe.candidateOnly !== true
      || !SHA256.test(probe?.observation?.observationSha256 ?? '')
      || !Number.isSafeInteger(probe.sourceDocumentGeneration)
      || !Number.isSafeInteger(probe.finalDocumentGeneration)
      || probe.finalDocumentGeneration <= probe.sourceDocumentGeneration) {
      fail('browser_kernel_session_effectiveness_probe_unproved', 'fresh same-context browser probe is unproved');
    }
    const baseReceipt = checkedBaseReceipt(
      await state.witnessLedger.completeSessionEvidenceChallenge(Object.freeze({
        leaseId: state.flowGrant.leaseId,
        challengeSha256: challenge.challengeSha256,
        freshObservationSha256: probe.observation.observationSha256,
        freshDocumentGeneration: probe.finalDocumentGeneration,
      })),
      candidate,
      challenge,
      probe,
    );
    const freshReceipt = carrier.joinFreshReadEvidence(Object.freeze({
      schema: 'apc-browser-kernel-carrier-effect-join-fresh-read-request.v1',
      leaseId: state.flowGrant.leaseId,
      flowId: state.flowGrant.flowId,
      outerRecord: freshOuterRecord,
      sessionEvidenceReceipt: baseReceipt,
      browserAuthority: false,
    }));
    const effectReceipt = await run.transaction.settleFreshBrowserRead(
      Object.freeze({
        schema: 'apc-browser-kernel-session-verification-settle-fresh-read-request.v1',
        leaseId: state.flowGrant.leaseId,
        flowId: state.flowGrant.flowId,
        dispatch: freshDispatch,
        receipt: freshReceipt,
      }),
    );
    return proofFrom({
      state,
      candidate,
      challenge,
      probe,
      baseReceipt,
      effectReceipt,
      transaction: run.transaction,
      carrierVerifier: run.carrierVerifier,
    });
  } catch (error) {
    const causeCode = typeof error?.code === 'string'
      && /^browser_kernel_[a-z0-9_]+$/u.test(error.code)
      ? error.code : 'source_operation_failed';
    const nestedCause = typeof error?.message === 'string'
      ? error.message.match(/\((browser_kernel_[a-z0-9_]+)\)$/u)?.[1] ?? null
      : null;
    const cleaned = await cleanupRun(run, 'effectiveness_verification_failed');
    if (!cleaned) {
      state.quarantineRun = run;
      fail(
        'browser_kernel_session_effectiveness_teardown_required',
        `failed post-byte verification requires outer teardown (${nestedCause ?? causeCode})`,
      );
    }
    if (error instanceof BrowserKernelSessionEffectivenessVerifierError) throw error;
    fail(
      'browser_kernel_session_effectiveness_unproved',
      `session effectiveness could not be proved (${nestedCause ?? causeCode})`,
    );
  }
}

export function createBrowserKernelSessionEffectivenessVerifier(input = {}) {
  const configuration = checkedConfiguration(input);
  const state = {
    ...configuration,
    activeProof: null,
    quarantineRun: null,
    runPromise: null,
    closed: false,
    closing: false,
  };
  const verifier = Object.freeze({
    verifyCandidate(value) {
      if (state.closed || state.closing || state.runPromise !== null
        || state.activeProof !== null || state.quarantineRun !== null) {
        fail('browser_kernel_session_effectiveness_phase_invalid', 'another verification is active or awaiting consumption');
      }
      const candidate = checkedCandidate(value, state);
      const promise = performVerification(state, candidate);
      state.runPromise = promise;
      promise.then(proof => { state.activeProof = proof; }, () => undefined)
        .finally(() => {
          if (state.runPromise === promise) state.runPromise = null;
        });
      return promise;
    },

    async close() {
      if (state.closed) {
        return Object.freeze({
          schema: 'apc-browser-kernel-session-effectiveness-close-receipt.v1',
          status: 'closed',
          browserAuthority: false,
        });
      }
      state.closing = true;
      if (state.runPromise) await state.runPromise.catch(() => undefined);
      let cleaned = true;
      if (state.quarantineRun) {
        cleaned = await cleanupRun(
          state.quarantineRun,
          'effectiveness_quarantine_close',
        );
        if (cleaned) state.quarantineRun = null;
      }
      if (state.activeProof) {
        const proofState = PROOFS.get(state.activeProof);
        if (proofState) {
          PROOFS.delete(state.activeProof);
          proofState.consumed = true;
          try {
            proofState.transaction.verifyReceipt(proofState.effectReceipt);
          } catch {}
          const recoveryCleaned = await cleanupRun(
            proofState,
            'effectiveness_owner_close',
          );
          const proofCleaned = recoveryCleaned;
          if (!proofCleaned) state.quarantineRun = proofState;
          cleaned = proofCleaned && cleaned;
        }
        state.activeProof = null;
      }
      if (!cleaned) {
        state.closing = false;
        fail('browser_kernel_session_effectiveness_cleanup_unproved', 'effectiveness owner cleanup is unproved');
      }
      state.closed = true;
      state.closing = false;
      VERIFIERS.delete(verifier);
      return Object.freeze({
        schema: 'apc-browser-kernel-session-effectiveness-close-receipt.v1',
        status: 'closed',
        browserAuthority: false,
      });
    },

    snapshot() {
      return Object.freeze({
        schema: 'apc-browser-kernel-session-effectiveness-snapshot.v1',
        leaseId: state.flowGrant.leaseId,
        flowId: state.flowGrant.flowId,
        phase: state.closed ? 'closed'
          : state.quarantineRun ? 'teardown_required'
          : state.runPromise ? 'verifying'
            : state.activeProof ? 'awaiting_consumption' : 'ready',
        browserAuthority: false,
      });
    },
  });
  VERIFIERS.set(verifier, state);
  return verifier;
}

export function isBrowserKernelSessionEffectivenessVerifier(value) {
  return VERIFIERS.has(value);
}

export function isBrowserKernelSessionEffectivenessProof(value) {
  return PROOFS.has(value);
}

export async function consumeBrowserKernelSessionEffectivenessProof(proof) {
  const proofState = PROOFS.get(proof);
  if (!proofState || proofState.consumed) {
    fail('browser_kernel_session_effectiveness_proof_invalid', 'effectiveness proof is forged, consumed, or detached');
  }
  proofState.consumed = true;
  PROOFS.delete(proof);
  const owner = proofState.owner;
  let cleanupComplete = false;
  try {
    if (proofState.transaction.verifyReceipt(proofState.effectReceipt) !== true) {
      fail('browser_kernel_session_effectiveness_proof_unproved', 'source-owned effectiveness receipt was not consumed');
    }
    const transactionClosed = await closeTransaction(
      proofState,
      'effectiveness_consumed',
    );
    const carrierClosed = closeCarrier(proofState.carrierVerifier);
    if (!transactionClosed || !carrierClosed) {
      fail('browser_kernel_session_effectiveness_cleanup_unproved', 'consumed proof cleanup is unproved');
    }
    cleanupComplete = true;
    const settledNowMs = owner.clock();
    if (!Number.isSafeInteger(settledNowMs)
      || settledNowMs >= proofState.effectiveExpiresAtMs) {
      fail(
        'browser_kernel_session_effectiveness_expired',
        'effectiveness proof expired during asynchronous consumption',
      );
    }
    if (owner.activeProof === proof) owner.activeProof = null;
    return freeze({
      schema: `apc-browser-kernel-session-effectiveness-consumption-receipt.v${evidenceVersion(proof,
        'apc-browser-kernel-session-effectiveness-proof')}`,
      ...(proof.schema.endsWith('.v2') ? { transportBindingHmacSha256: proof.transportBindingHmacSha256 } : {}),
      status: 'effectiveness_consumed',
      evidenceClass: proof.evidenceClass,
      leaseId: proof.leaseId,
      flowId: proof.flowId,
      transactionId: proof.transactionId,
      targetOriginSha256: proof.targetOriginSha256,
      credentialDispatchAttemptId: proof.credentialDispatchAttemptId,
      credentialDispatchProxySequence: proof.credentialDispatchProxySequence,
      entryObservationSha256: proof.entryObservationSha256,
      freshObservationSha256: proof.freshObservationSha256,
      sourceDocumentGeneration: proof.sourceDocumentGeneration,
      finalDocumentGeneration: proof.finalDocumentGeneration,
      sessionEvidenceSha256: proof.sessionEvidenceSha256,
      carrierEffectEvidenceSha256: proof.carrierEffectEvidenceSha256,
      effectivenessEvidenceSha256: proof.effectivenessEvidenceSha256,
      protectedResourceHmacSha256: proof.protectedResourceHmacSha256,
      journalAttemptIds: proof.journalAttemptIds,
      automaticRedispatch: false,
      browserAuthority: false,
    });
  } catch (error) {
    if (owner.activeProof === proof) owner.activeProof = null;
    // Once both owners are closed, expiry is a terminal refusal. Do not
    // reopen cleanup or manufacture a quarantine from an already-burned
    // proof merely because the clock crossed during that async close.
    if (cleanupComplete) {
      if (error instanceof BrowserKernelSessionEffectivenessVerifierError) throw error;
      fail('browser_kernel_session_effectiveness_proof_unproved', 'effectiveness proof consumption failed closed');
    }
    const cleaned = await cleanupRun(
      proofState,
      'effectiveness_consumption_failed',
    );
    if (!cleaned) owner.quarantineRun = proofState;
    if (!cleaned) {
      fail(
        'browser_kernel_session_effectiveness_teardown_required',
        'failed proof consumption requires outer teardown',
      );
    }
    if (error instanceof BrowserKernelSessionEffectivenessVerifierError) throw error;
    fail('browser_kernel_session_effectiveness_proof_unproved', 'effectiveness proof consumption failed closed');
  }
}

export function browserKernelSessionEffectivenessVerifierVersion() {
  return Object.freeze({
    schema: 'apc-browser-kernel-session-effectiveness-verifier-version.v1',
    evidenceClass: EVIDENCE_CLASS,
    baseEvidenceTerminal: false,
    counterfactualArmOrder: Object.freeze([
      'candidate_stripped', 'candidate_present', 'fresh_browser_read',
    ]),
    sourceOwnedReceiptConsumption: true,
    automaticRedispatch: false,
    browserAuthority: false,
  });
}
