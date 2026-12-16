import { createHash, randomBytes, randomUUID } from 'node:crypto';

import {
  browserKernelCarrierEffectReceiptSourceMethods,
  isBrowserKernelCarrierEffectReceiptSource,
} from './browser-kernel-carrier-effect-verifier.mjs';
import { AttemptJournal, isAttemptJournal } from './attempt-journal.mjs';
import { canonicalJson } from './canonical-json.mjs';

const PRODUCTION_PORTS = new WeakSet();
const TEST_PORTS = new WeakSet();
const TEST_RECEIPT_VALIDATOR_PORTS = new WeakMap();
const RECOVERY_HANDLES = new WeakSet();
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const REASON_CODE = /^[a-z][a-z0-9_]{0,63}$/u;
const MAX_TRANSACTION_MS = 60_000;
const MAX_RECOVERY_CALLBACK_MS = 5_000;
const ARM_ORDER = Object.freeze(['candidate_stripped', 'candidate_present']);
const RESPONSE_CONTRACT = Object.freeze({
  candidate_stripped: Object.freeze({
    responseClass: 'authentication_challenge_401_403',
    statusCodes: Object.freeze([401, 403]),
  }),
  candidate_present: Object.freeze({
    responseClass: 'renderable_application_200',
    statusCodes: Object.freeze([200]),
  }),
});
const ATTEMPT_JOURNAL_METHODS = Object.freeze({
  start: AttemptJournal.prototype.start,
  bindRead: AttemptJournal.prototype.bindRead,
  reserveOneShotReadAuthorization:
    AttemptJournal.prototype.reserveOneShotReadAuthorization,
  transition: AttemptJournal.prototype.transition,
  read: AttemptJournal.prototype.read,
});

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class BrowserKernelSessionVerificationTransactionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSessionVerificationTransactionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSessionVerificationTransactionError(code, message);
}

function exact(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).length !== keys.length
    || keys.some(key => !Object.hasOwn(value, key))) {
    fail('browser_kernel_session_verification_shape_invalid', `${label} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (!SHA256.test(value ?? '')) {
    fail('browser_kernel_session_verification_binding_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function identity(value, field) {
  if (!UUID.test(value ?? '')) {
    fail('browser_kernel_session_verification_binding_invalid', `${field} must be a UUID`);
  }
  return value;
}

function integer(value, field, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    fail('browser_kernel_session_verification_binding_invalid', `${field} must be a bounded integer`);
  }
  return value;
}

function nowFrom(clock) {
  const value = clock();
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_session_verification_clock_invalid', 'session-verification clock is invalid');
  }
  return value;
}

function checkedRecoveryCallbackTimeout(value) {
  if (!Number.isSafeInteger(value) || value < 1
    || value > MAX_RECOVERY_CALLBACK_MS) {
    fail(
      'browser_kernel_session_verification_recovery_timeout_invalid',
      'recovery callback timeout exceeds its fixed production bound',
    );
  }
  return value;
}

async function boundedRecoveryCallback({
  callback, request, deadlineAtMs, clock,
}) {
  const remaining = deadlineAtMs - nowFrom(clock);
  if (!Number.isSafeInteger(remaining) || remaining < 1
    || remaining > MAX_RECOVERY_CALLBACK_MS) {
    fail(
      'browser_kernel_session_verification_recovery_timeout',
      'source-owned recovery callback deadline expired',
    );
  }
  let timer;
  try {
    const result = await Promise.race([
      Promise.resolve().then(() => callback(request)),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(
          new BrowserKernelSessionVerificationTransactionError(
            'browser_kernel_session_verification_recovery_timeout',
            'source-owned recovery callback deadline expired',
          ),
        ), remaining);
      }),
    ]);
    if (nowFrom(clock) >= deadlineAtMs) {
      fail(
        'browser_kernel_session_verification_recovery_timeout',
        'source-owned recovery callback completed after its deadline',
      );
    }
    return result;
  } finally {
    clearTimeout(timer);
  }
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

function frozenClone(value) {
  return deepFreeze(JSON.parse(canonicalJson(value)));
}

function sameJson(left, right) {
  try { return canonicalJson(left) === canonicalJson(right); } catch { return false; }
}

function bindingVersion(value) {
  if (value?.schema === 'apc-browser-kernel-session-verification-flow-binding.v1') return 1;
  if (value?.schema === 'apc-browser-kernel-session-verification-flow-binding.v2') return 2;
  fail('browser_kernel_session_verification_binding_invalid', 'flow binding schema is invalid');
}

function versionedSchema(stem, version) {
  return `${stem}.v${version}`;
}

function checkedFlowBinding(value, nowMs) {
  const version = bindingVersion(value);
  const keys = [
    'schema', 'leaseId', 'flowId', 'targetOriginSha256', 'targetUrlSha256',
    'credentialOriginSha256', 'credentialDispatchAttemptId',
    'credentialDispatchProxySequence', 'entryObservationSha256',
    'entryDocumentGeneration', 'entryProxySequence',
    'verificationStartProxySequence', 'sessionChallengeSha256',
    'verificationPermitSha256', 'freshnessNonceSha256',
    'protectedResourceHmacSha256', 'dnsDecisionSha256',
    'candidateCarrierSetSha256', 'ambientCarrierSetSha256',
    'noncandidateRequestHeadersSha256', 'strippedRequestHeadersSha256',
    'presentRequestHeadersSha256', 'issuedAtMs', 'expiresAtMs',
    'browserAuthority',
  ];
  if (version === 2) keys.splice(keys.length - 1, 0, 'transportBindingHmacSha256');
  exact(value, keys, 'flow binding');
  if (value.schema !== versionedSchema('apc-browser-kernel-session-verification-flow-binding', version)
    || value.browserAuthority !== false) {
    fail('browser_kernel_session_verification_binding_invalid', 'flow binding is not an APC-only binding');
  }
  identity(value.leaseId, 'leaseId');
  identity(value.flowId, 'flowId');
  identity(value.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
  for (const field of [
    'targetOriginSha256', 'targetUrlSha256', 'credentialOriginSha256',
    'entryObservationSha256', 'sessionChallengeSha256',
    'verificationPermitSha256', 'freshnessNonceSha256',
    'protectedResourceHmacSha256', 'dnsDecisionSha256',
    'candidateCarrierSetSha256', 'ambientCarrierSetSha256',
    'noncandidateRequestHeadersSha256', 'strippedRequestHeadersSha256',
    'presentRequestHeadersSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(value[field], field);
  integer(value.credentialDispatchProxySequence, 'credentialDispatchProxySequence');
  integer(value.entryDocumentGeneration, 'entryDocumentGeneration', 1);
  integer(value.entryProxySequence, 'entryProxySequence');
  integer(value.verificationStartProxySequence, 'verificationStartProxySequence');
  integer(value.issuedAtMs, 'issuedAtMs');
  integer(value.expiresAtMs, 'expiresAtMs', 1);
  if (value.credentialDispatchProxySequence >= value.entryProxySequence
    || value.verificationStartProxySequence < value.entryProxySequence
    || value.issuedAtMs > nowMs || value.expiresAtMs <= nowMs
    || value.expiresAtMs - value.issuedAtMs > MAX_TRANSACTION_MS
    || value.strippedRequestHeadersSha256 === value.presentRequestHeadersSha256
    || value.candidateCarrierSetSha256 === value.ambientCarrierSetSha256) {
    fail('browser_kernel_session_verification_binding_invalid', 'flow chronology, deadline, or counterfactual commitments are invalid');
  }
  return frozenClone(value);
}

function checkedJournal(journal, production) {
  if (!isAttemptJournal(journal)) {
    fail('browser_kernel_session_verification_journal_invalid', 'a source-owned AttemptJournal is required');
  }
  if (!production) return journal;
  return Object.freeze({
    start: (...args) => ATTEMPT_JOURNAL_METHODS.start.call(journal, ...args),
    bindRead: (...args) => ATTEMPT_JOURNAL_METHODS.bindRead.call(journal, ...args),
    reserveOneShotReadAuthorization: (...args) => ATTEMPT_JOURNAL_METHODS
      .reserveOneShotReadAuthorization.call(journal, ...args),
    transition: (...args) => ATTEMPT_JOURNAL_METHODS.transition.call(journal, ...args),
    read: (...args) => ATTEMPT_JOURNAL_METHODS.read.call(journal, ...args),
  });
}

export function createBrowserKernelSessionVerificationReceiptValidatorPortForTest({
  validateOuterArm,
  validateFreshRead,
  claimVerificationBinding,
  registerOuterArmDispatch,
  registerFreshReadDispatch,
  verifyTransactionReceipt,
  releaseOrRetainRecovery,
} = {}) {
  for (const [field, value] of Object.entries({
    validateOuterArm,
    validateFreshRead,
    claimVerificationBinding,
    registerOuterArmDispatch,
    registerFreshReadDispatch,
    verifyTransactionReceipt,
    releaseOrRetainRecovery,
  })) {
    if (typeof value !== 'function') {
      fail('browser_kernel_session_verification_validator_invalid', `${field} must be callable`);
    }
  }
  const port = Object.freeze({
    schema: 'apc-browser-kernel-session-verification-test-receipt-validator-port.v1',
    testOnly: true,
  });
  TEST_RECEIPT_VALIDATOR_PORTS.set(port, Object.freeze({
    validateOuterArm,
    validateFreshRead,
    claimVerificationBinding,
    registerOuterArmDispatch,
    registerFreshReadDispatch,
    verifyTransactionReceipt,
    releaseOrRetainRecovery,
  }));
  return port;
}

export function isBrowserKernelSessionVerificationReceiptValidatorPortForTest(value) {
  return TEST_RECEIPT_VALIDATOR_PORTS.has(value);
}

function checkedTestValidatorPort(value) {
  const validators = TEST_RECEIPT_VALIDATOR_PORTS.get(value);
  if (!validators
    || value.schema
      !== 'apc-browser-kernel-session-verification-test-receipt-validator-port.v1'
    || value.testOnly !== true) {
    fail(
      'browser_kernel_session_verification_validator_invalid',
      'receiptValidatorPortForTest must be an explicitly test-only module-branded validator',
    );
  }
  return validators;
}

function checkedCarrierEffectReceiptSource(value) {
  if (!isBrowserKernelCarrierEffectReceiptSource(value)
    || value.schema !== 'apc-browser-kernel-carrier-effect-receipt-source.v1') {
    fail(
      'browser_kernel_session_verification_validator_invalid',
      'carrierEffectReceiptSource must be owned by the carrier-effect verifier',
    );
  }
  const methods = browserKernelCarrierEffectReceiptSourceMethods(value);
  if (typeof methods.registerOuterArmDispatch !== 'function'
    || typeof methods.registerFreshReadDispatch !== 'function'
    || typeof methods.verifyTransactionReceipt !== 'function') {
    fail(
      'browser_kernel_session_verification_validator_invalid',
      'carrier-effect receipt source cannot register outer-arm dispatch authority',
    );
  }
  return methods;
}

function checkedFlowCall(input, schema, label, extraKeys = []) {
  exact(input, ['schema', 'leaseId', 'flowId', ...extraKeys], label);
  if (input.schema !== schema) {
    fail('browser_kernel_session_verification_shape_invalid', `${label} schema is invalid`);
  }
  identity(input.leaseId, 'leaseId');
  identity(input.flowId, 'flowId');
  return input;
}

function assertSameFlow(input, binding) {
  if (input.leaseId !== binding.leaseId || input.flowId !== binding.flowId) {
    fail('browser_kernel_session_verification_cross_flow', 'session-verification authority crossed its flow');
  }
}

function assertRedactedReceipt(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).length === 0 || Object.keys(value).length > 96) {
    fail('browser_kernel_session_verification_receipt_unredacted', `${label} is not a bounded flat redacted receipt`);
  }
  for (const [key, item] of Object.entries(value)) {
    if (!/^[A-Za-z][A-Za-z0-9]{0,63}$/u.test(key)
      || /(?:raw|cookie|password|authorization|requestBody|responseBody)/iu.test(key)
      || /url/iu.test(key) && !/(?:Sha256|HmacSha256)$/u.test(key)
      || /header/iu.test(key) && !/(?:Sha256|HmacSha256)$/u.test(key)) {
      fail('browser_kernel_session_verification_receipt_unredacted', `${label} contains a forbidden field`);
    }
    if (item === null || typeof item === 'boolean'
      || Number.isSafeInteger(item) && item >= 0) continue;
    if (typeof item !== 'string' || Buffer.byteLength(item, 'utf8') > 256
      || !(SHA256.test(item) || UUID.test(item)
        || /^apc-[a-z0-9.-]{1,127}$/u.test(item)
        || new Set([
          'candidate_stripped', 'candidate_present',
          'fresh_browser_read',
          'authentication_challenge_401_403', 'renderable_application_200',
          'fresh_same_context_authenticated_read',
        ]).has(item))) {
      fail('browser_kernel_session_verification_receipt_unredacted', `${label} contains non-commitment material`);
    }
  }
  const clone = frozenClone(value);
  if (Buffer.byteLength(canonicalJson(clone), 'utf8') > 32 * 1024) {
    fail('browser_kernel_session_verification_receipt_unredacted', `${label} exceeds its byte budget`);
  }
  return clone;
}

function operationBinding(binding, transactionId, operation, preByteProxySequence) {
  const version = bindingVersion(binding);
  const requestHeadersSha256 = operation === 'candidate_stripped'
    ? binding.strippedRequestHeadersSha256
    : operation === 'candidate_present'
      ? binding.presentRequestHeadersSha256
      : null;
  return Object.freeze({
    schema: versionedSchema('apc-browser-kernel-session-verification-operation-binding', version),
    transactionId,
    operation,
    leaseId: binding.leaseId,
    flowId: binding.flowId,
    targetOriginSha256: binding.targetOriginSha256,
    targetUrlSha256: binding.targetUrlSha256,
    credentialOriginSha256: binding.credentialOriginSha256,
    credentialDispatchAttemptId: binding.credentialDispatchAttemptId,
    credentialDispatchProxySequence: binding.credentialDispatchProxySequence,
    entryObservationSha256: binding.entryObservationSha256,
    entryDocumentGeneration: binding.entryDocumentGeneration,
    entryProxySequence: binding.entryProxySequence,
    verificationStartProxySequence: binding.verificationStartProxySequence,
    sessionChallengeSha256: binding.sessionChallengeSha256,
    verificationPermitSha256: binding.verificationPermitSha256,
    freshnessNonceSha256: binding.freshnessNonceSha256,
    protectedResourceHmacSha256: binding.protectedResourceHmacSha256,
    dnsDecisionSha256: binding.dnsDecisionSha256,
    ...(version === 2 ? { transportBindingHmacSha256: binding.transportBindingHmacSha256 } : {}),
    candidateCarrierSetSha256: binding.candidateCarrierSetSha256,
    ambientCarrierSetSha256: binding.ambientCarrierSetSha256,
    noncandidateRequestHeadersSha256: binding.noncandidateRequestHeadersSha256,
    requestHeadersSha256,
    preByteProxySequence,
    issuedAtMs: binding.issuedAtMs,
    expiresAtMs: binding.expiresAtMs,
    browserAuthority: false,
  });
}

function createDurableRead({
  journal, binding, transactionId, operation, preByteProxySequence,
}) {
  integer(preByteProxySequence, 'preByteProxySequence');
  const operationValue = operationBinding(
    binding,
    transactionId,
    operation,
    preByteProxySequence,
  );
  const resolvedRequestSha256 = sha256(canonicalJson(operationValue));
  const capabilityId = `cap_sha256:${sha256(canonicalJson({
    domain: 'APC-BROWSER-KERNEL-SESSION-VERIFICATION-READ-V1',
    transactionId,
    operation,
    resolvedRequestSha256,
  }))}`;
  const operationId = `browser_kernel_session_verification_${operation}`;
  const effectKey = `session_verification_sha256:${sha256(canonicalJson({
    transactionId, operation, resolvedRequestSha256,
  }))}`;
  const permitBytes = randomBytes(32);
  const permitSha256 = sha256(permitBytes);
  permitBytes.fill(0);
  const attemptId = journal.start('read', 'planned', resolvedRequestSha256, {
    operationId,
    bindingSha256: resolvedRequestSha256,
    automaticRedispatch: false,
    browserAuthority: false,
  });
  try {
    journal.bindRead(attemptId, {
      capabilityId,
      operationId,
      effectKey,
      resolvedRequestSha256,
      permitSha256,
      sessionScopeId: `browser_kernel_session_verification:${binding.leaseId}:${binding.flowId}`,
    });
    journal.reserveOneShotReadAuthorization(attemptId);
    journal.transition(attemptId, 'permit_durable', {
      capabilityId,
      operationId,
      effectKey,
      requestDigest: resolvedRequestSha256,
      permitSha256,
      automaticRedispatch: false,
      browserAuthority: false,
    });
  } catch (error) {
    if (journal.read(attemptId)?.phase === 'planned') {
      journal.transition(attemptId, 'failed', {
        operationId,
        bindingSha256: resolvedRequestSha256,
        reasonCode: 'durable_read_authorization_failed',
        automaticRedispatch: false,
      });
    }
    throw error;
  }
  return Object.freeze({
    operationValue,
    attemptId,
    capabilityId,
    operationId,
    effectKey,
    resolvedRequestSha256,
    permitSha256,
  });
}

function outerRegistration(record) {
  return Object.freeze({
    ...record.operationValue,
    schema: versionedSchema('apc-browser-kernel-session-verification-outer-arm-registration',
      record.operationValue.schema.endsWith('.v2') ? 2 : 1),
    arm: record.operationValue.operation,
  });
}

function outerAuthorization(record) {
  const registration = outerRegistration(record);
  return Object.freeze({
    schema: 'apc-browser-kernel-session-verification-outer-arm-authorization.v1',
    registration,
    registrationSha256: sha256(canonicalJson(registration)),
    journalAttemptId: record.attemptId,
    journalIntentSha256: record.resolvedRequestSha256,
    capabilityId: record.capabilityId,
    operationId: record.operationId,
    effectKey: record.effectKey,
    permitSha256: record.permitSha256,
    issuedAtMs: registration.issuedAtMs,
    expiresAtMs: registration.expiresAtMs,
    oneUse: true,
    browserAuthority: false,
  });
}

function dispatchAuthorization(record, authorization, dispatchedAtMs) {
  return Object.freeze({
    schema: 'apc-browser-kernel-session-verification-dispatch.v1',
    transactionId: record.operationValue.transactionId,
    leaseId: record.operationValue.leaseId,
    flowId: record.operationValue.flowId,
    operation: record.operationValue.operation,
    authorizationSha256: sha256(canonicalJson(authorization)),
    journalAttemptId: record.attemptId,
    journalIntentSha256: record.resolvedRequestSha256,
    permitSha256: record.permitSha256,
    dispatchedAtMs,
    expiresAtMs: record.operationValue.expiresAtMs,
    oneUse: true,
    browserAuthority: false,
  });
}

function checkedAuthorization(input, active, binding) {
  assertSameFlow(input, binding);
  if (!active || !sameJson(input.authorization, active.authorization)) {
    fail('browser_kernel_session_verification_permit_invalid', 'outer-arm permit is absent, foreign, or replayed');
  }
}

function checkedDispatch(input, active, binding) {
  assertSameFlow(input, binding);
  if (!active || !sameJson(input.dispatch, active.dispatch)) {
    fail('browser_kernel_session_verification_dispatch_invalid', 'dispatch authority is absent, foreign, or replayed');
  }
}

function outerValidation(value, expected, arm, receiptSha256, previousProxySequence, nowMs) {
  const version = expected.schema.endsWith('.v2') ? 2 : 1;
  const keys = [
    'schema', 'transactionId', 'leaseId', 'flowId', 'arm',
    'journalAttemptId', 'credentialDispatchAttemptId',
    'credentialDispatchProxySequence', 'protectedResourceHmacSha256',
    'requestHeadersSha256', 'receiptSha256', 'responseEvidenceSha256',
    'responseClass', 'statusCode', 'proxySequence', 'observedAtMs',
    'expiresAtMs', 'oneUseConsumed', 'browserAuthority',
  ];
  if (version === 2) keys.splice(keys.length - 1, 0, 'transportBindingHmacSha256');
  exact(value, keys, `${arm} receipt validation`);
  const contract = RESPONSE_CONTRACT[arm];
  if (value.schema !== versionedSchema('apc-browser-kernel-session-verification-outer-arm-validation', version)
    || value.transactionId !== expected.transactionId
    || value.leaseId !== expected.leaseId || value.flowId !== expected.flowId
    || value.arm !== arm || value.journalAttemptId !== expected.journalAttemptId
    || value.credentialDispatchAttemptId !== expected.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence !== expected.credentialDispatchProxySequence
    || value.protectedResourceHmacSha256 !== expected.protectedResourceHmacSha256
    || value.requestHeadersSha256 !== expected.requestHeadersSha256
    || version === 2 && value.transportBindingHmacSha256 !== expected.transportBindingHmacSha256
    || value.receiptSha256 !== receiptSha256
    || value.responseClass !== contract.responseClass
    || !contract.statusCodes.includes(value.statusCode)
    || value.oneUseConsumed !== true || value.browserAuthority !== false) {
    fail('browser_kernel_session_verification_receipt_unproved', `${arm} receipt failed its exact binding`);
  }
  identity(value.journalAttemptId, 'journalAttemptId');
  identity(value.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
  for (const field of [
    'protectedResourceHmacSha256', 'requestHeadersSha256',
    'receiptSha256', 'responseEvidenceSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(value[field], field);
  integer(value.credentialDispatchProxySequence, 'credentialDispatchProxySequence');
  integer(value.statusCode, 'statusCode', 100);
  integer(value.proxySequence, 'proxySequence');
  integer(value.observedAtMs, 'observedAtMs');
  integer(value.expiresAtMs, 'expiresAtMs', 1);
  if (previousProxySequence !== expected.preByteProxySequence
    || value.proxySequence !== expected.preByteProxySequence + 1
    || value.observedAtMs < expected.issuedAtMs
    || value.observedAtMs > value.expiresAtMs
    || value.expiresAtMs > expected.expiresAtMs
    || value.expiresAtMs <= nowMs) {
    fail('browser_kernel_session_verification_receipt_unproved', `${arm} receipt chronology is invalid`);
  }
  return frozenClone(value);
}

function freshValidation(value, expected, receiptSha256, previousProxySequence, nowMs) {
  const version = expected.schema.endsWith('.v2') ? 2 : 1;
  const keys = [
    'schema', 'transactionId', 'leaseId', 'flowId', 'journalAttemptId',
    'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
    'protectedResourceHmacSha256', 'sourceObservationSha256',
    'sourceDocumentGeneration', 'freshObservationSha256',
    'freshDocumentGeneration', 'freshEgressProxySequence',
    'freshDocumentProxySequence', 'freshRequestHeadersHmacSha256',
    'responseEvidenceSha256',
    'receiptSha256', 'observedAtMs', 'expiresAtMs', 'sameContext',
    'freshRead', 'candidateOnly', 'oneUseConsumed', 'browserAuthority',
  ];
  if (version === 2) keys.splice(keys.length - 1, 0, 'transportBindingHmacSha256');
  exact(value, keys, 'fresh browser-read validation');
  if (value.schema !== versionedSchema('apc-browser-kernel-session-verification-fresh-read-validation', version)
    || value.transactionId !== expected.transactionId
    || value.leaseId !== expected.leaseId || value.flowId !== expected.flowId
    || value.journalAttemptId !== expected.journalAttemptId
    || value.credentialDispatchAttemptId !== expected.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence !== expected.credentialDispatchProxySequence
    || value.protectedResourceHmacSha256 !== expected.protectedResourceHmacSha256
    || version === 2 && value.transportBindingHmacSha256 !== expected.transportBindingHmacSha256
    || value.sourceObservationSha256 !== expected.entryObservationSha256
    || value.sourceDocumentGeneration !== expected.entryDocumentGeneration
    || value.receiptSha256 !== receiptSha256
    || value.sameContext !== true || value.freshRead !== true
    || value.candidateOnly !== true || value.oneUseConsumed !== true
    || value.browserAuthority !== false) {
    fail('browser_kernel_session_verification_receipt_unproved', 'fresh browser read failed its exact binding');
  }
  identity(value.journalAttemptId, 'journalAttemptId');
  identity(value.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
  for (const field of [
    'protectedResourceHmacSha256', 'sourceObservationSha256',
    'freshObservationSha256', 'freshRequestHeadersHmacSha256',
    'responseEvidenceSha256', 'receiptSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(value[field], field);
  integer(value.credentialDispatchProxySequence, 'credentialDispatchProxySequence');
  integer(value.sourceDocumentGeneration, 'sourceDocumentGeneration', 1);
  integer(value.freshDocumentGeneration, 'freshDocumentGeneration', 1);
  integer(value.freshEgressProxySequence, 'freshEgressProxySequence');
  integer(value.freshDocumentProxySequence, 'freshDocumentProxySequence');
  integer(value.observedAtMs, 'observedAtMs');
  integer(value.expiresAtMs, 'expiresAtMs', 1);
  if (value.freshDocumentGeneration <= value.sourceDocumentGeneration
    || previousProxySequence !== expected.preByteProxySequence
    || value.freshEgressProxySequence !== expected.preByteProxySequence + 1
    || value.freshDocumentProxySequence !== value.freshEgressProxySequence + 1
    || value.observedAtMs < expected.issuedAtMs
    || value.observedAtMs > value.expiresAtMs
    || value.expiresAtMs > expected.expiresAtMs
    || value.expiresAtMs <= nowMs) {
    fail('browser_kernel_session_verification_receipt_unproved', 'fresh browser-read chronology is invalid');
  }
  return frozenClone(value);
}

function createSessionVerificationTransaction({
  journal,
  flowBinding,
  validators,
  production,
  clock = Date.now,
  recoveryCallbackTimeoutMs = MAX_RECOVERY_CALLBACK_MS,
} = {}) {
  if (typeof production !== 'boolean') {
    fail(
      'browser_kernel_session_verification_validator_invalid',
      'transaction provenance is unavailable',
    );
  }
  const durableJournal = checkedJournal(journal, production);
  if (typeof clock !== 'function') {
    fail('browser_kernel_session_verification_clock_invalid', 'session-verification clock must be callable');
  }
  const binding = checkedFlowBinding(flowBinding, nowFrom(clock));
  const version = bindingVersion(binding);
  const recoveryTimeoutMs = checkedRecoveryCallbackTimeout(
    recoveryCallbackTimeoutMs,
  );
  const verificationBindingCore = Object.freeze({
    schema: versionedSchema('apc-browser-kernel-session-verification-binding-claim', version),
    leaseId: binding.leaseId,
    flowId: binding.flowId,
    credentialDispatchAttemptId: binding.credentialDispatchAttemptId,
    credentialDispatchProxySequence: binding.credentialDispatchProxySequence,
    entryObservationSha256: binding.entryObservationSha256,
    entryDocumentGeneration: binding.entryDocumentGeneration,
    entryProxySequence: binding.entryProxySequence,
    verificationStartProxySequence: binding.verificationStartProxySequence,
    sessionChallengeSha256: binding.sessionChallengeSha256,
    verificationPermitSha256: binding.verificationPermitSha256,
    freshnessNonceSha256: binding.freshnessNonceSha256,
    protectedResourceHmacSha256: binding.protectedResourceHmacSha256,
    ...(version === 2 ? { transportBindingHmacSha256: binding.transportBindingHmacSha256 } : {}),
    flowBindingSha256: sha256(canonicalJson(binding)),
    expiresAtMs: binding.expiresAtMs,
    oneUse: true,
    browserAuthority: false,
  });
  const verificationBindingClaim = Object.freeze({
    ...verificationBindingCore,
    verificationBindingSha256: sha256(canonicalJson(verificationBindingCore)),
  });
  let claimed;
  try { claimed = validators.claimVerificationBinding(verificationBindingClaim); }
  catch {
    fail(
      'browser_kernel_session_verification_binding_reused',
      'source-owned verification binding is already claimed or unavailable',
    );
  }
  if (claimed !== true) {
    fail(
      'browser_kernel_session_verification_binding_reused',
      'source-owned verification binding claim must succeed synchronously exactly once',
    );
  }
  const transactionId = randomUUID();
  let phase = 'awaiting_candidate_stripped';
  let active = null;
  let stripped = null;
  let present = null;
  let finalReceipt = null;
  let finalReceiptConsumed = false;
  let recovery = null;

  const terminalUnknown = (record, reasonCode) => {
    if (durableJournal.read(record.attemptId)?.phase === 'dispatching') {
      durableJournal.transition(record.attemptId, 'unknown_outcome', {
        operationId: record.operationId,
        bindingSha256: record.resolvedRequestSha256,
        reasonCode,
        automaticRedispatch: false,
      });
    }
    if (!['closing', 'recovery_required', 'closed'].includes(phase)) {
      phase = 'unknown_outcome';
    }
    if (active?.record === record) active = null;
  };

  const recoveryRequest = (action, retained, deadlineAtMs) => Object.freeze({
    schema: 'apc-browser-kernel-session-verification-recovery-request.v1',
    action,
    transactionId,
    leaseId: binding.leaseId,
    flowId: binding.flowId,
    verificationBindingSha256:
      verificationBindingClaim.verificationBindingSha256,
    recoveryId: retained.handle.recoveryId,
    terminalPhase: retained.handle.terminalPhase,
    journalAttemptId: retained.handle.journalAttemptId,
    reasonCode: retained.handle.reasonCode,
    deadlineAtMs,
    browserAuthority: false,
  });

  const invokeRecovery = async (action, retained) => {
    const nowMs = nowFrom(clock);
    const deadlineAtMs = nowMs + recoveryTimeoutMs;
    if (!Number.isSafeInteger(deadlineAtMs)) {
      fail(
        'browser_kernel_session_verification_recovery_timeout',
        'source-owned recovery callback deadline overflowed',
      );
    }
    const request = recoveryRequest(action, retained, deadlineAtMs);
    return boundedRecoveryCallback({
      callback: validators.releaseOrRetainRecovery,
      request,
      deadlineAtMs,
      clock,
    });
  };

  const transitionVerified = (record, detail) => {
    try {
      durableJournal.transition(record.attemptId, 'verified', detail);
    } catch (error) {
      // A journal implementation may report an error after committing. The
      // durable row, not the thrown transport error, decides whether proof is
      // complete. Only an actually verified row may continue.
      if (durableJournal.read(record.attemptId)?.phase === 'verified') return;
      throw error;
    }
  };

  const terminalSettlementFailure = (record, reasonCode) => {
    if (durableJournal.read(record.attemptId)?.phase === 'response_recorded') {
      try {
        durableJournal.transition(record.attemptId, 'failed', {
          operationId: record.operationId,
          bindingSha256: record.resolvedRequestSha256,
          reasonCode,
          automaticRedispatch: false,
        });
      } catch {}
      if (durableJournal.read(record.attemptId)?.phase === 'failed') {
        phase = 'failed';
        if (active?.record === record) active = null;
        return;
      }
      // Keep the owner and exact row reachable. close() will mint a retained
      // recovery handle and recover() will retry only the legal
      // response_recorded -> failed terminalization before releasing source
      // state.
      phase = 'journal_recovery_pending';
      if (active?.record === record) active.settling = false;
      return;
    }
    terminalUnknown(record, reasonCode);
  };

  const terminalizeActiveForClose = (record, reasonCode) => {
    const before = durableJournal.read(record.attemptId)?.phase;
    const next = before === 'permit_durable' || before === 'response_recorded'
      ? 'failed' : before === 'dispatching' ? 'unknown_outcome' : null;
    if (next !== null) {
      try {
        durableJournal.transition(record.attemptId, next, {
          operationId: record.operationId,
          bindingSha256: record.resolvedRequestSha256,
          reasonCode,
          automaticRedispatch: false,
        });
      } catch {}
    }
    return ['verified', 'failed', 'unknown_outcome'].includes(
      durableJournal.read(record.attemptId)?.phase,
    );
  };

  const port = Object.freeze({
    authorizeOuterArm(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-authorize-arm-request.v1',
        'outer-arm authorization request', ['arm']);
      assertSameFlow(input, binding);
      if (!ARM_ORDER.includes(input.arm)
        || phase !== `awaiting_${input.arm}` || active !== null) {
        fail('browser_kernel_session_verification_order_invalid', 'outer arms must be authorized stripped then present exactly once');
      }
      if (binding.expiresAtMs <= nowFrom(clock)) {
        phase = 'expired';
        fail('browser_kernel_session_verification_expired', 'session-verification flow expired before authorization');
      }
      const record = createDurableRead({
        journal: durableJournal,
        binding,
        transactionId,
        operation: input.arm,
        preByteProxySequence: input.arm === 'candidate_stripped'
          ? binding.verificationStartProxySequence : stripped.proxySequence,
      });
      const authorization = outerAuthorization(record);
      active = { record, authorization, dispatch: null, settling: false };
      phase = `${input.arm}_authorized`;
      return authorization;
    },

    beginOuterArmDispatch(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-begin-arm-dispatch-request.v1',
        'outer-arm dispatch request', ['authorization']);
      checkedAuthorization(input, active, binding);
      const arm = active.record.operationValue.operation;
      if (phase !== `${arm}_authorized` || active.dispatch !== null) {
        fail('browser_kernel_session_verification_dispatch_replay', 'outer-arm dispatch is out of order or replayed');
      }
      const nowMs = nowFrom(clock);
      if (active.authorization.expiresAtMs <= nowMs) {
        durableJournal.transition(active.record.attemptId, 'failed', {
          operationId: active.record.operationId,
          bindingSha256: active.record.resolvedRequestSha256,
          reasonCode: 'verification_permit_expired_before_dispatch',
          automaticRedispatch: false,
        });
        phase = 'expired';
        active = null;
        fail('browser_kernel_session_verification_expired', 'outer-arm permit expired before dispatch');
      }
      durableJournal.transition(active.record.attemptId, 'dispatching', {
        operationId: active.record.operationId,
        effectKey: active.record.effectKey,
        requestDigest: active.record.resolvedRequestSha256,
        automaticRedispatch: false,
      });
      active.dispatch = dispatchAuthorization(
        active.record,
        active.authorization,
        nowMs,
      );
      let registered = false;
      try {
        registered = validators.registerOuterArmDispatch(Object.freeze({
          authorization: active.authorization,
          dispatch: active.dispatch,
        }));
      } catch {}
      if (registered !== true) {
        terminalUnknown(
          active.record,
          'carrier_effect_dispatch_registration_failed',
        );
        fail(
          'browser_kernel_session_verification_dispatch_registration_unproved',
          'carrier-effect source did not synchronously register exact dispatch authority',
        );
      }
      phase = `${arm}_dispatching`;
      return active.dispatch;
    },

    async settleOuterArm(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-settle-arm-request.v1',
        'outer-arm settlement request', ['dispatch', 'receipt']);
      checkedDispatch(input, active, binding);
      const current = active;
      const arm = current.record.operationValue.operation;
      if (phase !== `${arm}_dispatching` || current.settling) {
        fail('browser_kernel_session_verification_settlement_replay', 'outer-arm settlement is out of order or replayed');
      }
      current.settling = true;
      try {
        const receipt = assertRedactedReceipt(input.receipt, `${arm} receipt`);
        const receiptSha256 = sha256(canonicalJson(receipt));
        const expected = Object.freeze({
          ...current.record.operationValue,
          journalAttemptId: current.record.attemptId,
          journalIntentSha256: current.record.resolvedRequestSha256,
          permitSha256: current.record.permitSha256,
        });
        const validation = outerValidation(
          await validators.validateOuterArm(Object.freeze({ receipt, expected })),
          expected,
          arm,
          receiptSha256,
          arm === 'candidate_stripped'
            ? binding.verificationStartProxySequence : stripped.proxySequence,
          nowFrom(clock),
        );
        durableJournal.transition(current.record.attemptId, 'response_recorded', {
          operationId: current.record.operationId,
          effectKey: current.record.effectKey,
          status: validation.statusCode,
          receiptSha256: validation.receiptSha256,
          responseEvidenceSha256: validation.responseEvidenceSha256,
          proxySequence: validation.proxySequence,
        });
        transitionVerified(current.record, {
          operationId: current.record.operationId,
          effectKey: current.record.effectKey,
          receiptSha256: validation.receiptSha256,
          responseEvidenceSha256: validation.responseEvidenceSha256,
          automaticRedispatch: false,
        });
        if (arm === 'candidate_stripped') {
          stripped = validation;
          phase = 'awaiting_candidate_present';
        } else {
          present = validation;
          phase = 'awaiting_fresh_browser_read';
        }
        active = null;
        return Object.freeze({
          schema: 'apc-browser-kernel-session-verification-arm-settlement.v1',
          status: 'verified',
          transactionId,
          leaseId: binding.leaseId,
          flowId: binding.flowId,
          arm,
          journalAttemptId: current.record.attemptId,
          receiptSha256: validation.receiptSha256,
          responseEvidenceSha256: validation.responseEvidenceSha256,
          proxySequence: validation.proxySequence,
          automaticRedispatch: false,
          browserAuthority: false,
        });
      } catch (error) {
        terminalSettlementFailure(current.record, 'outer_arm_receipt_unproved');
        if (error instanceof BrowserKernelSessionVerificationTransactionError) throw error;
        fail('browser_kernel_session_verification_receipt_unproved', 'outer-arm receipt validator failed closed');
      }
    },

    failOuterArm(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-fail-arm-request.v1',
        'outer-arm failure request', ['dispatch', 'reasonCode']);
      checkedDispatch(input, active, binding);
      if (!REASON_CODE.test(input.reasonCode ?? '') || !phase.endsWith('_dispatching')) {
        fail('browser_kernel_session_verification_failure_invalid', 'outer-arm failure is invalid');
      }
      terminalUnknown(active.record, input.reasonCode);
      return Object.freeze({ status: 'unknown_outcome', automaticRedispatch: false });
    },

    beginFreshBrowserRead(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-begin-fresh-read-request.v1',
        'fresh browser-read request');
      assertSameFlow(input, binding);
      if (phase !== 'awaiting_fresh_browser_read' || active !== null) {
        fail('browser_kernel_session_verification_order_invalid', 'fresh browser read requires both verified counterfactual arms');
      }
      if (binding.expiresAtMs <= nowFrom(clock)) {
        phase = 'expired';
        fail('browser_kernel_session_verification_expired', 'session-verification flow expired before fresh read');
      }
      const record = createDurableRead({
        journal: durableJournal,
        binding,
        transactionId,
        operation: 'fresh_browser_read',
        preByteProxySequence: present.proxySequence,
      });
      const authorization = Object.freeze({
        ...record.operationValue,
        schema: versionedSchema('apc-browser-kernel-session-verification-fresh-read-authorization',
          record.operationValue.schema.endsWith('.v2') ? 2 : 1),
        journalAttemptId: record.attemptId,
        journalIntentSha256: record.resolvedRequestSha256,
        capabilityId: record.capabilityId,
        operationId: record.operationId,
        effectKey: record.effectKey,
        permitSha256: record.permitSha256,
        oneUse: true,
      });
      const nowMs = nowFrom(clock);
      durableJournal.transition(record.attemptId, 'dispatching', {
        operationId: record.operationId,
        effectKey: record.effectKey,
        requestDigest: record.resolvedRequestSha256,
        automaticRedispatch: false,
      });
      const dispatch = dispatchAuthorization(record, authorization, nowMs);
      active = { record, authorization, dispatch, settling: false };
      let registered = false;
      try {
        registered = validators.registerFreshReadDispatch(Object.freeze({
          authorization,
          dispatch,
        }));
      } catch {}
      if (registered !== true) {
        terminalUnknown(
          record,
          'fresh_read_dispatch_registration_failed',
        );
        fail(
          'browser_kernel_session_verification_dispatch_registration_unproved',
          'carrier-effect source did not synchronously register the fresh read',
        );
      }
      phase = 'fresh_browser_read_dispatching';
      return dispatch;
    },

    async settleFreshBrowserRead(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-settle-fresh-read-request.v1',
        'fresh browser-read settlement request', ['dispatch', 'receipt']);
      checkedDispatch(input, active, binding);
      const current = active;
      if (phase !== 'fresh_browser_read_dispatching' || current.settling) {
        fail('browser_kernel_session_verification_settlement_replay', 'fresh browser-read settlement is out of order or replayed');
      }
      current.settling = true;
      try {
        const receipt = assertRedactedReceipt(input.receipt, 'fresh browser-read receipt');
        const receiptSha256 = sha256(canonicalJson(receipt));
        const expected = Object.freeze({
          ...current.record.operationValue,
          journalAttemptId: current.record.attemptId,
          journalIntentSha256: current.record.resolvedRequestSha256,
          permitSha256: current.record.permitSha256,
        });
        const validation = freshValidation(
          await validators.validateFreshRead(Object.freeze({ receipt, expected })),
          expected,
          receiptSha256,
          present.proxySequence,
          nowFrom(clock),
        );
        durableJournal.transition(current.record.attemptId, 'response_recorded', {
          operationId: current.record.operationId,
          effectKey: current.record.effectKey,
          status: 200,
          receiptSha256: validation.receiptSha256,
          freshRequestHeadersHmacSha256:
            validation.freshRequestHeadersHmacSha256,
          responseEvidenceSha256: validation.responseEvidenceSha256,
          proxySequence: validation.freshEgressProxySequence,
          documentProxySequence: validation.freshDocumentProxySequence,
        });
        transitionVerified(current.record, {
          operationId: current.record.operationId,
          effectKey: current.record.effectKey,
          receiptSha256: validation.receiptSha256,
          responseEvidenceSha256: validation.responseEvidenceSha256,
          automaticRedispatch: false,
        });
        const carrierEffectEvidenceSha256 = sha256(canonicalJson({
          schema: versionedSchema('apc-browser-kernel-session-verification-carrier-effect', version),
          transactionId,
          protectedResourceHmacSha256: binding.protectedResourceHmacSha256,
          ...(version === 2 ? { transportBindingHmacSha256: binding.transportBindingHmacSha256 } : {}),
          strippedReceiptSha256: stripped.receiptSha256,
          strippedResponseEvidenceSha256: stripped.responseEvidenceSha256,
          strippedProxySequence: stripped.proxySequence,
          presentReceiptSha256: present.receiptSha256,
          presentResponseEvidenceSha256: present.responseEvidenceSha256,
          presentProxySequence: present.proxySequence,
        }));
        const core = Object.freeze({
          schema: production
            ? versionedSchema('apc-browser-kernel-session-verification-transaction-receipt', version)
            : versionedSchema('apc-browser-kernel-session-verification-test-transaction-receipt', version),
          status: 'session_verification_reads_verified',
          transactionId,
          leaseId: binding.leaseId,
          flowId: binding.flowId,
          credentialDispatchAttemptId: binding.credentialDispatchAttemptId,
          credentialDispatchProxySequence: binding.credentialDispatchProxySequence,
          verificationPermitSha256: binding.verificationPermitSha256,
          freshnessNonceSha256: binding.freshnessNonceSha256,
          protectedResourceHmacSha256: binding.protectedResourceHmacSha256,
          ...(version === 2 ? { transportBindingHmacSha256: binding.transportBindingHmacSha256 } : {}),
          carrierEffectEvidenceSha256,
          freshObservationSha256: validation.freshObservationSha256,
          freshDocumentGeneration: validation.freshDocumentGeneration,
          freshEgressProxySequence: validation.freshEgressProxySequence,
          freshDocumentProxySequence: validation.freshDocumentProxySequence,
          freshRequestHeadersHmacSha256:
            validation.freshRequestHeadersHmacSha256,
          freshResponseEvidenceSha256: validation.responseEvidenceSha256,
          journalAttemptIds: Object.freeze([
            stripped.journalAttemptId,
            present.journalAttemptId,
            current.record.attemptId,
          ]),
          observedAtMs: validation.observedAtMs,
          expiresAtMs: validation.expiresAtMs,
          automaticRedispatch: false,
          browserAuthority: false,
        });
        finalReceipt = Object.freeze({
          ...core,
          evidenceSha256: sha256(canonicalJson(core)),
        });
        phase = 'verified';
        active = null;
        return finalReceipt;
      } catch (error) {
        terminalSettlementFailure(
          current.record,
          'fresh_browser_read_receipt_unproved',
        );
        if (error instanceof BrowserKernelSessionVerificationTransactionError) throw error;
        fail('browser_kernel_session_verification_receipt_unproved', 'fresh browser-read validator failed closed');
      }
    },

    verifyReceipt(receipt) {
      if (finalReceiptConsumed || receipt !== finalReceipt || phase !== 'verified') {
        return false;
      }
      finalReceiptConsumed = true;
      if (!production) return false;
      const { evidenceSha256, ...core } = finalReceipt;
      if (finalReceipt.expiresAtMs <= nowFrom(clock)
        || evidenceSha256 !== sha256(canonicalJson(core))) {
        return false;
      }
      try {
        return validators.verifyTransactionReceipt(Object.freeze({
          receipt: finalReceipt,
          verificationBindingSha256:
            verificationBindingClaim.verificationBindingSha256,
        })) === true;
      } catch {
        return false;
      }
    },

    failFreshBrowserRead(input) {
      checkedFlowCall(input,
        'apc-browser-kernel-session-verification-fail-fresh-read-request.v1',
        'fresh browser-read failure request', ['dispatch', 'reasonCode']);
      checkedDispatch(input, active, binding);
      if (!REASON_CODE.test(input.reasonCode ?? '')
        || phase !== 'fresh_browser_read_dispatching') {
        fail('browser_kernel_session_verification_failure_invalid', 'fresh browser-read failure is invalid');
      }
      terminalUnknown(active.record, input.reasonCode);
      return Object.freeze({ status: 'unknown_outcome', automaticRedispatch: false });
    },

    async close(input) {
      exact(input, ['reasonCode'], 'session-verification close request');
      if (!REASON_CODE.test(input.reasonCode ?? '')) {
        fail('browser_kernel_session_verification_failure_invalid', 'close reason is invalid');
      }
      if (['closing', 'recovery_required', 'closed'].includes(phase)) {
        fail('browser_kernel_session_verification_close_replay', 'session-verification transaction is already closing or closed');
      }
      const terminalPhase = phase;
      const closing = active;
      const journalTerminal = !closing
        || terminalizeActiveForClose(closing.record, input.reasonCode);
      phase = 'closing';
      active = null;
      const handle = Object.freeze({
        schema: 'apc-browser-kernel-session-verification-recovery.v1',
        recoveryId: randomUUID(),
        transactionId,
        verificationBindingSha256:
          verificationBindingClaim.verificationBindingSha256,
        terminalPhase,
        journalAttemptId: closing?.record.attemptId ?? null,
        reasonCode: input.reasonCode,
        ownerLifetime: true,
        oneUse: true,
        browserAuthority: false,
      });
      RECOVERY_HANDLES.add(handle);
      recovery = {
        handle,
        inFlight: journalTerminal,
        journalRecord: closing?.record ?? null,
      };
      let released = false;
      if (journalTerminal) {
        try {
          released = await invokeRecovery('release_or_retain', recovery)
            === true;
        } catch {}
      }
      recovery.inFlight = false;
      if (released) {
        RECOVERY_HANDLES.delete(handle);
        recovery = { handle: null, inFlight: false, released: true };
        phase = 'closed';
        return Object.freeze({
          schema: 'apc-browser-kernel-session-verification-close-receipt.v1',
          status: 'closed',
          transactionId,
          terminalPhase,
          journalAttemptId: closing?.record.attemptId ?? null,
          recoveryRequired: false,
          browserAuthority: false,
        });
      }
      phase = 'recovery_required';
      return Object.freeze({
        schema: 'apc-browser-kernel-session-verification-close-receipt.v1',
        status: 'recovery_required',
        transactionId,
        terminalPhase,
        journalAttemptId: closing?.record.attemptId ?? null,
        recoveryRequired: true,
        recoveryHandle: handle,
        browserAuthority: false,
      });
    },

    async recover(input) {
      exact(input, ['schema', 'recoveryHandle'], 'session-verification recovery request');
      const handle = input.recoveryHandle;
      if (input.schema !== 'apc-browser-kernel-session-verification-recover-request.v1'
        || !RECOVERY_HANDLES.has(handle)
        || phase !== 'recovery_required' || !recovery
        || recovery.handle !== handle || recovery.inFlight) {
        fail('browser_kernel_session_verification_recovery_invalid', 'recovery is foreign, absent, or already in flight');
      }
      recovery.inFlight = true;
      if (recovery.journalRecord
        && !terminalizeActiveForClose(
          recovery.journalRecord,
          recovery.handle.reasonCode,
        )) {
        recovery.inFlight = false;
        fail(
          'browser_kernel_session_verification_recovery_unproved',
          'journal terminalization failed and remains retryable',
        );
      }
      let released;
      try {
        released = await invokeRecovery('recover', recovery);
      } catch {
        recovery.inFlight = false;
        fail('browser_kernel_session_verification_recovery_unproved', 'source-owned recovery failed and remains retryable');
      }
      recovery.inFlight = false;
      if (released !== true) {
        fail('browser_kernel_session_verification_recovery_unproved', 'source-owned recovery is unproved and remains retryable');
      }
      RECOVERY_HANDLES.delete(handle);
      recovery = { handle: null, inFlight: false, released: true };
      phase = 'closed';
      return Object.freeze({
        schema: 'apc-browser-kernel-session-verification-recovery-receipt.v1',
        status: 'recovered',
        transactionId,
        verificationBindingSha256:
          verificationBindingClaim.verificationBindingSha256,
        browserAuthority: false,
      });
    },

    snapshot() {
      const journalAttemptId = active?.record.attemptId
        ?? recovery?.handle?.journalAttemptId ?? null;
      return Object.freeze({
        schema: 'apc-browser-kernel-session-verification-snapshot.v1',
        transactionId,
        leaseId: binding.leaseId,
        flowId: binding.flowId,
        verificationBindingSha256:
          verificationBindingClaim.verificationBindingSha256,
        phase,
        journalAttemptId,
        journalPhase: journalAttemptId === null
          ? null : durableJournal.read(journalAttemptId)?.phase ?? null,
        recoveryState: recovery?.handle
          ? recovery.inFlight ? 'in_flight' : 'retained'
          : recovery?.released ? 'released' : 'none',
        finalEvidenceSha256: finalReceipt?.evidenceSha256 ?? null,
        finalReceiptState: finalReceipt === null
          ? 'absent' : finalReceiptConsumed ? 'consumed' : 'issued',
        automaticRedispatch: false,
        browserAuthority: false,
      });
    },
  });
  (production ? PRODUCTION_PORTS : TEST_PORTS).add(port);
  return port;
}

/**
 * Creates one production per-flow APC transaction. The only receipt seam is a
 * capability branded by the carrier-effect verifier that issued and consumes
 * the exact one-use receipts. An object with the same public shape, including
 * a test validator port, cannot enter this factory.
 */
export function createBrowserKernelSessionVerificationTransaction({
  journal,
  flowBinding,
  carrierEffectReceiptSource,
  clock = Date.now,
  recoveryCallbackTimeoutMs = MAX_RECOVERY_CALLBACK_MS,
} = {}) {
  return createSessionVerificationTransaction({
    journal,
    flowBinding,
    validators: checkedCarrierEffectReceiptSource(carrierEffectReceiptSource),
    production: true,
    clock,
    recoveryCallbackTimeoutMs,
  });
}

/**
 * Test-only constructor for deterministic fault injection. Production callers
 * cannot pass this port to createBrowserKernelSessionVerificationTransaction.
 */
export function createBrowserKernelSessionVerificationTransactionForTest({
  journal,
  flowBinding,
  receiptValidatorPortForTest,
  clock = Date.now,
  recoveryCallbackTimeoutMs = MAX_RECOVERY_CALLBACK_MS,
} = {}) {
  return createSessionVerificationTransaction({
    journal,
    flowBinding,
    validators: checkedTestValidatorPort(receiptValidatorPortForTest),
    production: false,
    clock,
    recoveryCallbackTimeoutMs,
  });
}

export function isBrowserKernelSessionVerificationTransactionPort(value) {
  return PRODUCTION_PORTS.has(value);
}

export function isBrowserKernelSessionVerificationTransactionPortForTest(value) {
  return TEST_PORTS.has(value);
}

export function browserKernelSessionVerificationTransactionVersion() {
  return Object.freeze({
    schema: 'apc-browser-kernel-session-verification-transaction-version.v1',
    armOrder: ARM_ORDER,
    freshReadAfterArms: true,
    exactProtectedResourceRequiredOnFreshRead: true,
    distinctFreshEgressAndDocumentSequences: true,
    receiptValidatorSeam: 'carrier_effect_receipt_source',
    sourceRegisteredDispatchAuthority: true,
    sourceVerifiedTransactionReceipt: true,
    oneUseTransactionReceipt: true,
    productionCallbackInjection: false,
    testTransactionsShareProductionBrand: false,
    automaticRedispatch: false,
    browserAuthority: false,
  });
}
