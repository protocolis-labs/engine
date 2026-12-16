import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  browserKernelOuterCarrierEffectPortMethods,
  isBrowserKernelOuterCarrierEffectPort,
} from './browser-kernel-outer-host-witness-join.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const REASON_CODE = /^[a-z][a-z0-9_]{0,63}$/u;
const MAX_DEADLINE_MS = 60_000;
const VERIFIERS = new WeakMap();
const OPERATIONS = new WeakMap();
const RECEIPT_SOURCES = new WeakMap();
const ARMS = Object.freeze(['candidate_stripped', 'candidate_present']);
const ALL_OPERATIONS = Object.freeze([...ARMS, 'fresh_browser_read']);

const PREPARE_KEYS = Object.freeze([
  'schema', 'leaseId', 'flowId', 'credentialOriginSha256',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
  'sessionChallengeSha256', 'verificationPermitSha256',
  'freshnessNonceSha256', 'expiresAtMs', 'browserAuthority',
]);
const SOURCE_BINDING_KEYS = Object.freeze([
  'schema', 'leaseId', 'flowId', 'effectTransactionId',
  'targetOriginSha256', 'targetUrlSha256', 'credentialOriginSha256',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
  'verificationStartProxySequence',
  'sessionChallengeSha256', 'verificationPermitSha256',
  'freshnessNonceSha256', 'protectedResourceHmacSha256',
  'dnsDecisionSha256', 'upstreamStackHmacSha256',
  'candidateCarrierSetSha256', 'ambientCarrierSetSha256',
  'noncandidateRequestHeadersSha256', 'strippedRequestHeadersSha256',
  'presentRequestHeadersSha256', 'issuedAtMs', 'expiresAtMs',
  'browserAuthority',
]);
const RESERVATION_KEYS = Object.freeze([
  'schema', 'leaseId', 'flowId', 'effectTransactionId',
  'afterProxySequence', 'firstProxySequence', 'secondProxySequence',
  'freshEgressProxySequence', 'freshDocumentProxySequence', 'count',
  'expiresAtMs', 'oneUse', 'browserAuthority', 'reservationHmacSha256',
]);
const FLOW_BINDING_KEYS = Object.freeze([
  'schema', 'leaseId', 'flowId', 'targetOriginSha256', 'targetUrlSha256',
  'credentialOriginSha256', 'credentialDispatchAttemptId',
  'credentialDispatchProxySequence', 'entryObservationSha256',
  'entryDocumentGeneration', 'entryProxySequence', 'sessionChallengeSha256',
  'verificationStartProxySequence',
  'verificationPermitSha256', 'freshnessNonceSha256',
  'protectedResourceHmacSha256', 'dnsDecisionSha256',
  'candidateCarrierSetSha256', 'ambientCarrierSetSha256',
  'noncandidateRequestHeadersSha256', 'strippedRequestHeadersSha256',
  'presentRequestHeadersSha256', 'issuedAtMs', 'expiresAtMs',
  'browserAuthority',
]);
const CLAIM_KEYS = Object.freeze([
  'schema', 'leaseId', 'flowId', 'credentialDispatchAttemptId',
  'credentialDispatchProxySequence', 'entryObservationSha256',
  'entryDocumentGeneration', 'entryProxySequence', 'sessionChallengeSha256',
  'verificationStartProxySequence',
  'verificationPermitSha256', 'freshnessNonceSha256',
  'protectedResourceHmacSha256', 'flowBindingSha256', 'expiresAtMs',
  'oneUse', 'browserAuthority', 'verificationBindingSha256',
]);
const OPERATION_BINDING_KEYS = Object.freeze([
  'schema', 'transactionId', 'operation', 'leaseId', 'flowId',
  'targetOriginSha256', 'targetUrlSha256', 'credentialOriginSha256',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
  'verificationStartProxySequence',
  'sessionChallengeSha256', 'verificationPermitSha256',
  'freshnessNonceSha256', 'protectedResourceHmacSha256',
  'dnsDecisionSha256', 'candidateCarrierSetSha256',
  'ambientCarrierSetSha256', 'noncandidateRequestHeadersSha256',
  'requestHeadersSha256', 'preByteProxySequence', 'issuedAtMs',
  'expiresAtMs', 'browserAuthority',
]);
const EXPECTED_KEYS = Object.freeze([
  ...OPERATION_BINDING_KEYS, 'journalAttemptId', 'journalIntentSha256',
  'permitSha256',
]);
const OUTER_RECORD_KEYS = Object.freeze([
  'schema', 'leaseId', 'flowId', 'effectTransactionId', 'arm',
  'journalAttemptId', 'proxySequence', 'documentProxySequence',
  'responseClass', 'statusCode', 'responseEvidenceHmacSha256',
  'freshRequestHeadersHmacSha256', 'receiptHmacSha256', 'evidenceSha256',
  'observedAtMs', 'expiresAtMs',
  'oneUse', 'browserAuthority',
]);
const SESSION_EVIDENCE_KEYS = Object.freeze([
  'schema', 'leaseId', 'evidenceClass', 'targetOriginSha256',
  'verificationPermitSha256', 'freshnessNonceSha256',
  'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
  'freshObservationSha256', 'freshDocumentGeneration',
  'freshEgressProxySequence', 'freshDocumentProxySequence',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'protectedResourceHmacSha256', 'carrierEvidenceSha256',
  'lineageEvidenceSha256', 'observedAtMs', 'expiresAtMs',
  'browserAuthority', 'evidenceSha256',
]);
const FINAL_RECEIPT_KEYS = Object.freeze([
  'schema', 'status', 'transactionId', 'leaseId', 'flowId',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'verificationPermitSha256', 'freshnessNonceSha256',
  'protectedResourceHmacSha256', 'carrierEffectEvidenceSha256',
  'freshObservationSha256', 'freshDocumentGeneration',
  'freshEgressProxySequence', 'freshDocumentProxySequence',
  'freshRequestHeadersHmacSha256', 'freshResponseEvidenceSha256',
  'journalAttemptIds', 'observedAtMs',
  'expiresAtMs', 'automaticRedispatch', 'browserAuthority', 'evidenceSha256',
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');

function schemaVersion(value, stem, label) {
  if (value?.schema === `${stem}.v1`) return 1;
  if (value?.schema === `${stem}.v2`) return 2;
  fail('browser_kernel_carrier_effect_binding_invalid', `${label} schema is invalid`);
}

function versionedSchema(stem, version) {
  return `${stem}.v${version}`;
}

function keysForVersion(keys, version) {
  if (version === 1) return keys;
  const output = [...keys];
  output.splice(output.indexOf('browserAuthority'), 0, 'transportBindingHmacSha256');
  return output;
}

export class BrowserKernelCarrierEffectVerifierError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelCarrierEffectVerifierError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelCarrierEffectVerifierError(code, message);
}

function exact(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
    || Object.keys(value).length !== keys.length
    || keys.some(key => !Object.hasOwn(value, key))) {
    fail('browser_kernel_carrier_effect_shape_invalid', `${label} has an invalid fixed shape`);
  }
  return value;
}

function exactFactory(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('browser_kernel_carrier_effect_configuration_invalid', 'carrier-effect factory input is invalid');
  }
  const keys = Object.keys(value);
  if (!['leaseId', 'flowId', 'outerCarrierEffectPort'].every(key => keys.includes(key))
    || keys.some(key => ![
      'leaseId', 'flowId', 'outerCarrierEffectPort', 'clock',
    ].includes(key))) {
    fail('browser_kernel_carrier_effect_configuration_invalid', 'carrier-effect factory input has an invalid fixed shape');
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_carrier_effect_binding_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_carrier_effect_binding_invalid', `${field} must be a UUID`);
  }
  return value;
}

function integer(value, field, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    fail('browser_kernel_carrier_effect_binding_invalid', `${field} must be a bounded integer`);
  }
  return value;
}

function nowFrom(clock) {
  const value = clock();
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_carrier_effect_clock_invalid', 'carrier-effect clock is invalid');
  }
  return value;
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

function literalTrue(value, label) {
  if (value && typeof value.then === 'function' || value !== true) {
    fail('browser_kernel_carrier_effect_source_unproved', `${label} was not synchronously authenticated`);
  }
  return true;
}

function checkedOuterMethods(port) {
  if (!isBrowserKernelOuterCarrierEffectPort(port)
    || port.schema !== 'apc-browser-kernel-outer-carrier-effect-port.v1'
    || port.browserAuthority !== false) {
    fail(
      'browser_kernel_carrier_effect_source_invalid',
      'carrier-effect verification requires a live outer-host join port',
    );
  }
  const methods = browserKernelOuterCarrierEffectPortMethods(port);
  for (const field of [
    'ready', 'prepare', 'registerOuterArmDispatch', 'registerFreshReadDispatch',
    'run', 'verifyOuterRecord', 'verifySessionEvidenceReceipt',
    'release', 'recover', 'snapshot',
  ]) {
    if (typeof methods[field] !== 'function') {
      fail('browser_kernel_carrier_effect_source_invalid', 'outer carrier-effect port is incomplete');
    }
  }
  return methods;
}

function liveOuter(state) {
  if (state.closed || !isBrowserKernelOuterCarrierEffectPort(state.outerPort)) {
    fail('browser_kernel_carrier_effect_source_unavailable', 'outer carrier-effect source is unavailable');
  }
  return state.outerMethods;
}

function checkedPrepareRequest(value, state) {
  exact(value, PREPARE_KEYS, 'carrier-effect prepare request');
  if (value.schema !== 'apc-browser-kernel-carrier-effect-prepare-request.v1'
    || value.leaseId !== state.leaseId || value.flowId !== state.flowId
    || value.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_binding_invalid', 'carrier-effect prepare request is detached');
  }
  identity(value.leaseId, 'leaseId');
  identity(value.flowId, 'flowId');
  identity(value.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
  for (const field of [
    'credentialOriginSha256', 'entryObservationSha256',
    'sessionChallengeSha256', 'verificationPermitSha256',
    'freshnessNonceSha256',
  ]) digest(value[field], field);
  integer(value.credentialDispatchProxySequence, 'credentialDispatchProxySequence');
  integer(value.entryDocumentGeneration, 'entryDocumentGeneration', 1);
  integer(value.entryProxySequence, 'entryProxySequence');
  integer(value.expiresAtMs, 'expiresAtMs', 1);
  const nowMs = nowFrom(state.clock);
  if (value.credentialDispatchProxySequence >= value.entryProxySequence
    || value.expiresAtMs <= nowMs || value.expiresAtMs > nowMs + MAX_DEADLINE_MS) {
    fail('browser_kernel_carrier_effect_binding_invalid', 'carrier-effect prepare chronology is invalid');
  }
  return frozenClone(value);
}

function checkedPreparation(value, request, effectTransactionId, state) {
  exact(value, [
    'schema', 'binding', 'reservation', 'fenceToken', 'oneUse',
    'browserAuthority',
  ], 'outer carrier preparation');
  if (value.schema !== 'apc-browser-kernel-mockttp-carrier-preparation.v1'
    || value.oneUse !== true || value.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_source_unproved', 'outer carrier preparation is invalid');
  }
  const version = schemaVersion(
    value.binding, 'apc-browser-kernel-outer-carrier-source-binding', 'outer carrier source binding',
  );
  const binding = exact(value.binding, keysForVersion(SOURCE_BINDING_KEYS, version), 'outer carrier source binding');
  if (binding.schema !== versionedSchema('apc-browser-kernel-outer-carrier-source-binding', version)
    || binding.leaseId !== request.leaseId || binding.flowId !== request.flowId
    || binding.effectTransactionId !== effectTransactionId
    || binding.credentialOriginSha256 !== request.credentialOriginSha256
    || binding.credentialDispatchAttemptId !== request.credentialDispatchAttemptId
    || binding.credentialDispatchProxySequence
      !== request.credentialDispatchProxySequence
    || binding.entryObservationSha256 !== request.entryObservationSha256
    || binding.entryDocumentGeneration !== request.entryDocumentGeneration
    || binding.entryProxySequence !== request.entryProxySequence
    || binding.sessionChallengeSha256 !== request.sessionChallengeSha256
    || binding.verificationPermitSha256 !== request.verificationPermitSha256
    || binding.freshnessNonceSha256 !== request.freshnessNonceSha256
    || binding.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_source_unproved', 'outer carrier binding is detached');
  }
  identity(binding.effectTransactionId, 'effectTransactionId');
  for (const field of [
    'targetOriginSha256', 'targetUrlSha256', 'credentialOriginSha256',
    'entryObservationSha256', 'sessionChallengeSha256',
    'verificationPermitSha256', 'freshnessNonceSha256',
    'protectedResourceHmacSha256', 'dnsDecisionSha256',
    'upstreamStackHmacSha256', 'candidateCarrierSetSha256',
    'ambientCarrierSetSha256', 'noncandidateRequestHeadersSha256',
    'strippedRequestHeadersSha256', 'presentRequestHeadersSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(binding[field], field);
  for (const field of [
    'credentialDispatchProxySequence', 'entryProxySequence',
    'verificationStartProxySequence', 'issuedAtMs',
    'expiresAtMs',
  ]) integer(binding[field], field);
  integer(binding.entryDocumentGeneration, 'entryDocumentGeneration', 1);
  const nowMs = nowFrom(state.clock);
  if (binding.issuedAtMs > nowMs || binding.expiresAtMs <= nowMs
    || binding.expiresAtMs > request.expiresAtMs
    || binding.expiresAtMs - binding.issuedAtMs > MAX_DEADLINE_MS
    || binding.verificationStartProxySequence < binding.entryProxySequence
    || binding.candidateCarrierSetSha256 === binding.ambientCarrierSetSha256
    || binding.strippedRequestHeadersSha256 === binding.presentRequestHeadersSha256) {
    fail('browser_kernel_carrier_effect_source_unproved', 'outer carrier binding is stale or contradictory');
  }
  const reservation = exact(
    value.reservation, keysForVersion(RESERVATION_KEYS, version), 'outer carrier sequence reservation',
  );
  if (reservation.schema !== versionedSchema('apc-browser-kernel-outer-carrier-sequence-reservation', version)
    || reservation.leaseId !== binding.leaseId
    || reservation.flowId !== binding.flowId
    || reservation.effectTransactionId !== effectTransactionId
    || reservation.afterProxySequence !== binding.verificationStartProxySequence
    || reservation.firstProxySequence !== binding.verificationStartProxySequence + 1
    || reservation.secondProxySequence !== binding.verificationStartProxySequence + 2
    || reservation.freshEgressProxySequence
      !== binding.verificationStartProxySequence + 3
    || reservation.freshDocumentProxySequence
      !== binding.verificationStartProxySequence + 4
    || reservation.count !== 4 || reservation.expiresAtMs !== binding.expiresAtMs
    || version === 2 && reservation.transportBindingHmacSha256 !== binding.transportBindingHmacSha256
    || reservation.oneUse !== true || reservation.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_source_unproved', 'outer carrier reservation is detached');
  }
  digest(reservation.reservationHmacSha256, 'reservationHmacSha256');
  if (version === 2) digest(reservation.transportBindingHmacSha256, 'transportBindingHmacSha256');
  if (!value.fenceToken || typeof value.fenceToken !== 'object'
    || value.fenceToken.schema !== 'apc-browser-kernel-mockttp-carrier-fence-token.v1'
    || value.fenceToken.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_source_unproved', 'outer carrier fence token is unavailable');
  }
  return {
    binding: frozenClone(binding),
    reservation: frozenClone(reservation),
    fenceToken: value.fenceToken,
  };
}

function flowBindingFrom(binding) {
  const version = schemaVersion(
    binding, 'apc-browser-kernel-outer-carrier-source-binding', 'outer carrier source binding',
  );
  const flowBinding = {
    schema: versionedSchema('apc-browser-kernel-session-verification-flow-binding', version),
  };
  for (const key of FLOW_BINDING_KEYS.slice(1)) flowBinding[key] = binding[key];
  if (version === 2) flowBinding.transportBindingHmacSha256 = binding.transportBindingHmacSha256;
  return frozenClone(flowBinding);
}

function expectedRequestHeaders(binding, operation) {
  return operation === 'candidate_stripped'
    ? binding.strippedRequestHeadersSha256
    : operation === 'candidate_present' ? binding.presentRequestHeadersSha256 : null;
}

function expectedPreByte(operationState, operation) {
  return operation === 'candidate_stripped'
    ? operationState.binding.verificationStartProxySequence
    : operation === 'candidate_present'
      ? operationState.reservation.firstProxySequence
      : operationState.reservation.secondProxySequence;
}

function expectedProxySequence(operationState, operation) {
  return operation === 'candidate_stripped'
    ? operationState.reservation.firstProxySequence
    : operation === 'candidate_present'
      ? operationState.reservation.secondProxySequence
      : operationState.reservation.freshEgressProxySequence;
}

function checkedClaim(value, operationState) {
  const binding = operationState.flowBinding;
  const version = schemaVersion(
    binding, 'apc-browser-kernel-session-verification-flow-binding', 'flow binding',
  );
  exact(value, keysForVersion(CLAIM_KEYS, version), 'session-verification binding claim');
  const { verificationBindingSha256, ...core } = value;
  if (value.schema !== versionedSchema('apc-browser-kernel-session-verification-binding-claim', version)
    || value.leaseId !== binding.leaseId || value.flowId !== binding.flowId
    || value.credentialDispatchAttemptId !== binding.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence
      !== binding.credentialDispatchProxySequence
    || value.entryObservationSha256 !== binding.entryObservationSha256
    || value.entryDocumentGeneration !== binding.entryDocumentGeneration
    || value.entryProxySequence !== binding.entryProxySequence
    || value.verificationStartProxySequence
      !== binding.verificationStartProxySequence
    || value.sessionChallengeSha256 !== binding.sessionChallengeSha256
    || value.verificationPermitSha256 !== binding.verificationPermitSha256
    || value.freshnessNonceSha256 !== binding.freshnessNonceSha256
    || value.protectedResourceHmacSha256 !== binding.protectedResourceHmacSha256
    || version === 2 && value.transportBindingHmacSha256 !== binding.transportBindingHmacSha256
    || value.flowBindingSha256 !== sha256(canonicalJson(binding))
    || value.expiresAtMs !== binding.expiresAtMs
    || value.oneUse !== true || value.browserAuthority !== false
    || verificationBindingSha256 !== sha256(canonicalJson(core))
    || value.expiresAtMs <= nowFrom(operationState.owner.clock)) {
    fail('browser_kernel_carrier_effect_binding_invalid', 'session-verification claim is detached');
  }
  return frozenClone(value);
}

function checkedExpected(value, operationState, operation) {
  const binding = operationState.flowBinding;
  const version = schemaVersion(
    binding, 'apc-browser-kernel-session-verification-flow-binding', 'flow binding',
  );
  exact(value, keysForVersion(EXPECTED_KEYS, version), `${operation} expected settlement`);
  const registration = operationState.registrations.get(operation);
  if (!registration
    || value.schema !== versionedSchema('apc-browser-kernel-session-verification-operation-binding', version)
    || value.transactionId !== operationState.sessionTransactionId
    || value.operation !== operation || value.leaseId !== binding.leaseId
    || value.flowId !== binding.flowId
    || value.targetOriginSha256 !== binding.targetOriginSha256
    || value.targetUrlSha256 !== binding.targetUrlSha256
    || value.credentialOriginSha256 !== binding.credentialOriginSha256
    || value.credentialDispatchAttemptId !== binding.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence
      !== binding.credentialDispatchProxySequence
    || value.entryObservationSha256 !== binding.entryObservationSha256
    || value.entryDocumentGeneration !== binding.entryDocumentGeneration
    || value.entryProxySequence !== binding.entryProxySequence
    || value.verificationStartProxySequence
      !== binding.verificationStartProxySequence
    || value.sessionChallengeSha256 !== binding.sessionChallengeSha256
    || value.verificationPermitSha256 !== binding.verificationPermitSha256
    || value.freshnessNonceSha256 !== binding.freshnessNonceSha256
    || value.protectedResourceHmacSha256 !== binding.protectedResourceHmacSha256
    || value.dnsDecisionSha256 !== binding.dnsDecisionSha256
    || version === 2 && value.transportBindingHmacSha256 !== binding.transportBindingHmacSha256
    || value.candidateCarrierSetSha256 !== binding.candidateCarrierSetSha256
    || value.ambientCarrierSetSha256 !== binding.ambientCarrierSetSha256
    || value.noncandidateRequestHeadersSha256
      !== binding.noncandidateRequestHeadersSha256
    || value.requestHeadersSha256 !== expectedRequestHeaders(binding, operation)
    || value.preByteProxySequence !== expectedPreByte(operationState, operation)
    || value.issuedAtMs !== binding.issuedAtMs
    || value.expiresAtMs !== binding.expiresAtMs
    || value.browserAuthority !== false
    || value.journalAttemptId !== registration.journalAttemptId
    || value.journalIntentSha256 !== registration.journalIntentSha256
    || value.permitSha256 !== registration.permitSha256) {
    fail('browser_kernel_carrier_effect_receipt_invalid', `${operation} expected settlement is detached`);
  }
  return value;
}

function checkedOuterRecord(value, operationState, operation) {
  const version = schemaVersion(
    operationState.flowBinding, 'apc-browser-kernel-session-verification-flow-binding', 'flow binding',
  );
  exact(value, keysForVersion(OUTER_RECORD_KEYS, version), `${operation} outer record`);
  const registration = operationState.registrations.get(operation);
  const stripped = operation === 'candidate_stripped';
  const fresh = operation === 'fresh_browser_read';
  if (!registration
    || value.schema !== versionedSchema('apc-browser-kernel-outer-carrier-arm-record', version)
    || value.leaseId !== operationState.binding.leaseId
    || value.flowId !== operationState.binding.flowId
    || value.effectTransactionId !== operationState.effectTransactionId
    || version === 2 && value.transportBindingHmacSha256
      !== operationState.flowBinding.transportBindingHmacSha256
    || value.arm !== operation
    || value.journalAttemptId !== registration.journalAttemptId
    || value.proxySequence !== expectedProxySequence(operationState, operation)
    || value.documentProxySequence !== (fresh
      ? operationState.reservation.freshDocumentProxySequence : null)
    || value.responseClass !== (stripped
      ? 'authentication_challenge_401_403'
      : fresh ? 'fresh_same_context_authenticated_read' : 'renderable_application_200')
    || fresh !== (value.freshRequestHeadersHmacSha256 !== null)
    || stripped && ![401, 403].includes(value.statusCode)
    || !stripped && value.statusCode !== 200
    || value.oneUse !== true || value.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_receipt_invalid', `${operation} outer record is detached`);
  }
  for (const field of [
    'responseEvidenceHmacSha256', 'receiptHmacSha256', 'evidenceSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(value[field], field);
  if (fresh) {
    digest(value.freshRequestHeadersHmacSha256, 'freshRequestHeadersHmacSha256');
  }
  for (const field of [
    'proxySequence', 'statusCode', 'observedAtMs', 'expiresAtMs',
  ]) integer(value[field], field);
  if (value.documentProxySequence !== null) {
    integer(value.documentProxySequence, 'documentProxySequence');
  }
  const nowMs = nowFrom(operationState.owner.clock);
  if (value.observedAtMs < operationState.binding.issuedAtMs
    || value.observedAtMs > nowMs || value.expiresAtMs <= nowMs
    || value.expiresAtMs > operationState.binding.expiresAtMs) {
    fail('browser_kernel_carrier_effect_receipt_invalid', `${operation} outer record is stale`);
  }
  return frozenClone(value);
}

function checkedSessionEvidence(value, operationState) {
  const binding = operationState.flowBinding;
  const version = schemaVersion(
    binding, 'apc-browser-kernel-session-verification-flow-binding', 'flow binding',
  );
  exact(value, keysForVersion(SESSION_EVIDENCE_KEYS, version), 'fresh session evidence receipt');
  const outer = operationState.records.get('fresh_browser_read');
  if (!outer || value.schema !== versionedSchema('apc-browser-kernel-session-evidence-receipt', version)
    || value.leaseId !== binding.leaseId
    || value.evidenceClass !== 'credential_causal_fresh_session'
    || value.targetOriginSha256 !== binding.targetOriginSha256
    || value.verificationPermitSha256 !== binding.verificationPermitSha256
    || value.freshnessNonceSha256 !== binding.freshnessNonceSha256
    || value.entryObservationSha256 !== binding.entryObservationSha256
    || value.entryDocumentGeneration !== binding.entryDocumentGeneration
    || value.entryProxySequence !== binding.entryProxySequence
    || value.freshObservationSha256 === binding.entryObservationSha256
    || value.freshDocumentGeneration !== binding.entryDocumentGeneration + 1
    || value.freshEgressProxySequence !== outer.proxySequence
    || value.freshDocumentProxySequence !== outer.documentProxySequence
    || value.credentialDispatchAttemptId !== binding.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence
      !== binding.credentialDispatchProxySequence
    || value.protectedResourceHmacSha256 !== binding.protectedResourceHmacSha256
    || version === 2 && value.transportBindingHmacSha256 !== binding.transportBindingHmacSha256
    || value.browserAuthority !== false) {
    fail('browser_kernel_carrier_effect_fresh_read_unproved', 'fresh session evidence is detached');
  }
  for (const field of [
    'targetOriginSha256', 'verificationPermitSha256', 'freshnessNonceSha256',
    'entryObservationSha256', 'freshObservationSha256',
    'protectedResourceHmacSha256', 'carrierEvidenceSha256',
    'lineageEvidenceSha256', 'evidenceSha256',
    ...(version === 2 ? ['transportBindingHmacSha256'] : []),
  ]) digest(value[field], field);
  identity(value.credentialDispatchAttemptId, 'credentialDispatchAttemptId');
  for (const field of [
    'entryDocumentGeneration', 'entryProxySequence', 'freshDocumentGeneration',
    'freshEgressProxySequence', 'freshDocumentProxySequence',
    'credentialDispatchProxySequence', 'observedAtMs', 'expiresAtMs',
  ]) integer(value[field], field, field.includes('DocumentGeneration') ? 1 : 0);
  const nowMs = nowFrom(operationState.owner.clock);
  if (value.observedAtMs > nowMs || value.expiresAtMs <= nowMs
    || value.expiresAtMs > binding.expiresAtMs) {
    fail('browser_kernel_carrier_effect_fresh_read_unproved', 'fresh session evidence is stale');
  }
  // The witness ledger's one-use fingerprint deliberately authenticates its
  // exact issued serialization. Preserve that source-owned field order while
  // taking a frozen shallow copy; canonical reordering would detach the
  // otherwise identical receipt from the ledger's issuance set.
  return deepFreeze({ ...value });
}

function outerValidation(record, expected, operation) {
  const version = expected.schema.endsWith('.v2') ? 2 : 1;
  return Object.freeze({
    schema: versionedSchema('apc-browser-kernel-session-verification-outer-arm-validation', version),
    transactionId: expected.transactionId,
    leaseId: expected.leaseId,
    flowId: expected.flowId,
    arm: operation,
    journalAttemptId: expected.journalAttemptId,
    credentialDispatchAttemptId: expected.credentialDispatchAttemptId,
    credentialDispatchProxySequence: expected.credentialDispatchProxySequence,
    protectedResourceHmacSha256: expected.protectedResourceHmacSha256,
    ...(version === 2 ? { transportBindingHmacSha256: expected.transportBindingHmacSha256 } : {}),
    requestHeadersSha256: expected.requestHeadersSha256,
    receiptSha256: sha256(canonicalJson(record)),
    responseEvidenceSha256: record.responseEvidenceHmacSha256,
    responseClass: record.responseClass,
    statusCode: record.statusCode,
    proxySequence: record.proxySequence,
    observedAtMs: record.observedAtMs,
    expiresAtMs: record.expiresAtMs,
    oneUseConsumed: true,
    browserAuthority: false,
  });
}

function checkedFinalReceipt(value, operationState, verificationBindingSha256) {
  const binding = operationState.flowBinding;
  const version = schemaVersion(
    binding, 'apc-browser-kernel-session-verification-flow-binding', 'flow binding',
  );
  exact(value, keysForVersion(FINAL_RECEIPT_KEYS, version), 'session-verification transaction receipt');
  const stripped = operationState.validations.get('candidate_stripped');
  const present = operationState.validations.get('candidate_present');
  const fresh = operationState.validations.get('fresh_browser_read');
  if (!stripped || !present || !fresh
    || value.schema !== versionedSchema('apc-browser-kernel-session-verification-transaction-receipt', version)
    || value.status !== 'session_verification_reads_verified'
    || value.transactionId !== operationState.sessionTransactionId
    || value.leaseId !== binding.leaseId || value.flowId !== binding.flowId
    || value.credentialDispatchAttemptId !== binding.credentialDispatchAttemptId
    || value.credentialDispatchProxySequence
      !== binding.credentialDispatchProxySequence
    || value.verificationPermitSha256 !== binding.verificationPermitSha256
    || value.freshnessNonceSha256 !== binding.freshnessNonceSha256
    || value.protectedResourceHmacSha256 !== binding.protectedResourceHmacSha256
    || version === 2 && value.transportBindingHmacSha256 !== binding.transportBindingHmacSha256
    || value.freshObservationSha256 !== fresh.freshObservationSha256
    || value.freshDocumentGeneration !== fresh.freshDocumentGeneration
    || value.freshEgressProxySequence !== fresh.freshEgressProxySequence
    || value.freshDocumentProxySequence !== fresh.freshDocumentProxySequence
    || value.freshRequestHeadersHmacSha256
      !== fresh.freshRequestHeadersHmacSha256
    || value.freshResponseEvidenceSha256 !== fresh.responseEvidenceSha256
    || value.observedAtMs !== fresh.observedAtMs
    || value.expiresAtMs !== fresh.expiresAtMs
    || value.automaticRedispatch !== false || value.browserAuthority !== false
    || verificationBindingSha256 !== operationState.verificationBindingSha256) {
    fail('browser_kernel_carrier_effect_transaction_unproved', 'session-verification transaction receipt is detached');
  }
  const journalAttemptIds = ALL_OPERATIONS.map(operation => (
    operationState.registrations.get(operation)?.journalAttemptId
  ));
  if (!Array.isArray(value.journalAttemptIds)
    || value.journalAttemptIds.length !== journalAttemptIds.length
    || value.journalAttemptIds.some((item, index) => item !== journalAttemptIds[index])) {
    fail('browser_kernel_carrier_effect_transaction_unproved', 'transaction journal lineage is detached');
  }
  const expectedCarrierEffectEvidenceSha256 = sha256(canonicalJson({
    schema: versionedSchema('apc-browser-kernel-session-verification-carrier-effect', version),
    transactionId: operationState.sessionTransactionId,
    protectedResourceHmacSha256: binding.protectedResourceHmacSha256,
    ...(version === 2 ? { transportBindingHmacSha256: binding.transportBindingHmacSha256 } : {}),
    strippedReceiptSha256: stripped.receiptSha256,
    strippedResponseEvidenceSha256: stripped.responseEvidenceSha256,
    strippedProxySequence: stripped.proxySequence,
    presentReceiptSha256: present.receiptSha256,
    presentResponseEvidenceSha256: present.responseEvidenceSha256,
    presentProxySequence: present.proxySequence,
  }));
  const { evidenceSha256, ...core } = value;
  if (value.carrierEffectEvidenceSha256 !== expectedCarrierEffectEvidenceSha256
    || evidenceSha256 !== sha256(canonicalJson(core))
    || value.expiresAtMs <= nowFrom(operationState.owner.clock)) {
    fail('browser_kernel_carrier_effect_transaction_unproved', 'transaction evidence digest is invalid');
  }
  return true;
}

function clearOperationEvidence(operationState) {
  operationState.records.clear();
  operationState.registrations.clear();
  operationState.validations.clear();
  operationState.freshReceipts.clear();
  operationState.sessionEvidenceReceipt = null;
}

function recoverOuter(operationState) {
  const result = liveOuter(operationState.owner).recover(Object.freeze({
    schema: 'apc-browser-kernel-outer-carrier-recovery-request.v1',
    fenceToken: operationState.fenceToken,
    status: 'unknown_outcome',
    browserAuthority: false,
  }));
  if (!result || typeof result !== 'object' || Array.isArray(result)
    || Object.keys(result).length !== 2
    || !Object.hasOwn(result, 'status')
    || !Object.hasOwn(result, 'teardownRequired')) {
    operationState.phase = 'recovery_required';
    return false;
  }
  if (result.status === 'recovered_prebyte' && result.teardownRequired === false) {
    operationState.phase = 'recovered_prebyte';
    clearOperationEvidence(operationState);
    return true;
  }
  operationState.phase = 'poisoned_teardown_required';
  return false;
}

function createReceiptSource(operationState) {
  const source = Object.freeze({
    schema: 'apc-browser-kernel-carrier-effect-receipt-source.v1',
  });
  RECEIPT_SOURCES.set(source, Object.freeze({
    claimVerificationBinding(value) {
      liveOuter(operationState.owner);
      if (operationState.phase !== 'awaiting_verification_claim') return false;
      const claim = checkedClaim(value, operationState);
      operationState.verificationBindingSha256 = claim.verificationBindingSha256;
      operationState.phase = 'awaiting_candidate_stripped_registration';
      return true;
    },

    registerOuterArmDispatch(input) {
      try {
        exact(input, ['authorization', 'dispatch'], 'outer-arm dispatch registration');
        const operation = input.authorization?.registration?.arm;
        if (!ARMS.includes(operation)
          || operationState.phase !== `awaiting_${operation}_registration`) return false;
        const registered = liveOuter(operationState.owner)
          .registerOuterArmDispatch(input);
        literalTrue(registered, 'outer-arm dispatch registration');
        const registration = input.authorization.registration;
        operationState.sessionTransactionId ??= registration.transactionId;
        operationState.registrations.set(operation, Object.freeze({
          transactionId: registration.transactionId,
          journalAttemptId: input.authorization.journalAttemptId,
          journalIntentSha256: input.authorization.journalIntentSha256,
          permitSha256: input.authorization.permitSha256,
          authorizationSha256: sha256(canonicalJson(input.authorization)),
          dispatchSha256: sha256(canonicalJson(input.dispatch)),
        }));
        operationState.phase = `${operation}_registered`;
        return true;
      } catch {
        operationState.phase = 'recovery_required';
        return false;
      }
    },

    registerFreshReadDispatch(input) {
      try {
        exact(input, ['authorization', 'dispatch'], 'fresh-read dispatch registration');
        if (operationState.phase !== 'awaiting_fresh_browser_read_registration') return false;
        const registered = liveOuter(operationState.owner)
          .registerFreshReadDispatch(input);
        literalTrue(registered, 'fresh-read dispatch registration');
        const registration = input.authorization;
        operationState.sessionTransactionId ??= registration.transactionId;
        operationState.registrations.set('fresh_browser_read', Object.freeze({
          transactionId: registration.transactionId,
          journalAttemptId: registration.journalAttemptId,
          journalIntentSha256: registration.journalIntentSha256,
          permitSha256: registration.permitSha256,
          authorizationSha256: sha256(canonicalJson(registration)),
          dispatchSha256: sha256(canonicalJson(input.dispatch)),
        }));
        operationState.phase = 'fresh_browser_read_registered';
        return true;
      } catch {
        operationState.phase = 'recovery_required';
        return false;
      }
    },

    validateOuterArm(input) {
      try {
        exact(input, ['receipt', 'expected'], 'outer-arm validation request');
        const operation = input.expected?.operation;
        if (!ARMS.includes(operation)
          || operationState.phase !== `${operation}_record_issued`) {
          fail('browser_kernel_carrier_effect_phase_invalid', 'outer-arm validation is out of order');
        }
        const expected = checkedExpected(input.expected, operationState, operation);
        const record = operationState.records.get(operation);
        if (!record || !sameJson(input.receipt, record)) {
          fail('browser_kernel_carrier_effect_receipt_invalid', 'outer-arm receipt is forged or replayed');
        }
        literalTrue(liveOuter(operationState.owner).verifyOuterRecord(Object.freeze({
          record,
          consume: true,
        })), 'outer carrier record');
        const validation = outerValidation(record, expected, operation);
        operationState.validations.set(operation, validation);
        operationState.records.delete(operation);
        operationState.phase = operation === 'candidate_stripped'
          ? 'awaiting_candidate_present_registration'
          : 'awaiting_fresh_browser_read_registration';
        return validation;
      } catch (error) {
        operationState.phase = 'recovery_required';
        if (error instanceof BrowserKernelCarrierEffectVerifierError) throw error;
        fail('browser_kernel_carrier_effect_receipt_invalid', 'outer-arm validation failed closed');
      }
    },

    validateFreshRead(input) {
      try {
        exact(input, ['receipt', 'expected'], 'fresh-read validation request');
        if (operationState.phase !== 'fresh_browser_read_receipt_issued') {
          fail('browser_kernel_carrier_effect_phase_invalid', 'fresh-read validation is out of order');
        }
        const expected = checkedExpected(
          input.expected, operationState, 'fresh_browser_read',
        );
        const fingerprint = sha256(canonicalJson(input.receipt));
        const issued = operationState.freshReceipts.get(fingerprint);
        if (!issued || !sameJson(issued.receipt, input.receipt)) {
          fail('browser_kernel_carrier_effect_fresh_read_unproved', 'fresh-read receipt is forged or replayed');
        }
        literalTrue(liveOuter(operationState.owner).verifyOuterRecord(Object.freeze({
          record: issued.outerRecord,
          consume: true,
        })), 'fresh outer carrier record');
        literalTrue(liveOuter(operationState.owner).verifySessionEvidenceReceipt(
          issued.sessionEvidenceReceipt,
        ), 'fresh session evidence receipt');
        operationState.freshReceipts.delete(fingerprint);
        operationState.records.delete('fresh_browser_read');
        operationState.sessionEvidenceReceipt = null;
        const version = schemaVersion(
          operationState.flowBinding, 'apc-browser-kernel-session-verification-flow-binding', 'flow binding',
        );
        const validation = Object.freeze({
          schema: versionedSchema('apc-browser-kernel-session-verification-fresh-read-validation', version),
          transactionId: expected.transactionId,
          leaseId: expected.leaseId,
          flowId: expected.flowId,
          journalAttemptId: expected.journalAttemptId,
          credentialDispatchAttemptId: expected.credentialDispatchAttemptId,
          credentialDispatchProxySequence: expected.credentialDispatchProxySequence,
          protectedResourceHmacSha256: expected.protectedResourceHmacSha256,
          ...(version === 2 ? { transportBindingHmacSha256: expected.transportBindingHmacSha256 } : {}),
          sourceObservationSha256: expected.entryObservationSha256,
          sourceDocumentGeneration: expected.entryDocumentGeneration,
          freshObservationSha256: issued.sessionEvidenceReceipt.freshObservationSha256,
          freshDocumentGeneration: issued.sessionEvidenceReceipt.freshDocumentGeneration,
          freshEgressProxySequence: issued.outerRecord.proxySequence,
          freshDocumentProxySequence: issued.outerRecord.documentProxySequence,
          freshRequestHeadersHmacSha256:
            issued.outerRecord.freshRequestHeadersHmacSha256,
          responseEvidenceSha256: issued.outerRecord.responseEvidenceHmacSha256,
          receiptSha256: fingerprint,
          observedAtMs: issued.sessionEvidenceReceipt.observedAtMs,
          expiresAtMs: Math.min(
            issued.outerRecord.expiresAtMs,
            issued.sessionEvidenceReceipt.expiresAtMs,
          ),
          sameContext: true,
          freshRead: true,
          candidateOnly: true,
          oneUseConsumed: true,
          browserAuthority: false,
        });
        operationState.validations.set('fresh_browser_read', validation);
        operationState.phase = 'awaiting_final_transaction_receipt';
        return validation;
      } catch (error) {
        operationState.phase = 'recovery_required';
        if (error instanceof BrowserKernelCarrierEffectVerifierError) throw error;
        fail('browser_kernel_carrier_effect_fresh_read_unproved', 'fresh-read validation failed closed');
      }
    },

    verifyTransactionReceipt(input) {
      if (operationState.finalReceiptConsumed
        || operationState.phase !== 'awaiting_final_transaction_receipt') return false;
      operationState.finalReceiptConsumed = true;
      try {
        exact(input, [
          'receipt', 'verificationBindingSha256',
        ], 'transaction receipt verification request');
        checkedFinalReceipt(
          input.receipt, operationState, input.verificationBindingSha256,
        );
        literalTrue(liveOuter(operationState.owner).release(Object.freeze({
          schema: 'apc-browser-kernel-outer-carrier-release-request.v1',
          fenceToken: operationState.fenceToken,
          status: 'verified',
          browserAuthority: false,
        })), 'outer carrier fence release');
        operationState.phase = 'released_verified';
        clearOperationEvidence(operationState);
        return true;
      } catch {
        operationState.phase = 'recovery_required';
        return false;
      }
    },

    async releaseOrRetainRecovery(input) {
      try {
        exact(input, [
          'schema', 'action', 'transactionId', 'leaseId', 'flowId',
          'verificationBindingSha256', 'recoveryId', 'terminalPhase',
          'journalAttemptId', 'reasonCode', 'deadlineAtMs', 'browserAuthority',
        ], 'carrier-effect recovery request');
        const nowMs = nowFrom(operationState.owner.clock);
        if (input.schema !== 'apc-browser-kernel-session-verification-recovery-request.v1'
          || !['release_or_retain', 'recover'].includes(input.action)
          || input.leaseId !== operationState.binding.leaseId
          || input.flowId !== operationState.binding.flowId
          || input.verificationBindingSha256
            !== operationState.verificationBindingSha256
          || input.deadlineAtMs <= nowMs
          || input.deadlineAtMs > nowMs + 5_000
          || !REASON_CODE.test(input.reasonCode ?? '')
          || input.browserAuthority !== false) return false;
        identity(input.transactionId, 'transactionId');
        identity(input.recoveryId, 'recoveryId');
        if (input.journalAttemptId !== null) {
          identity(input.journalAttemptId, 'journalAttemptId');
        }
        operationState.sessionTransactionId ??= input.transactionId;
        if (operationState.sessionTransactionId !== input.transactionId) return false;
        if (operationState.phase === 'released_verified'
          || operationState.phase === 'recovered_prebyte') return true;
        if (!isBrowserKernelOuterCarrierEffectPort(
          operationState.owner.outerPort,
        )) {
          operationState.phase = 'quarantined_outer_revoked';
          clearOperationEvidence(operationState);
          return true;
        }
        if (operationState.phase === 'poisoned_teardown_required') return false;
        return recoverOuter(operationState);
      } catch {
        return false;
      }
    },
  }));
  return source;
}

function createOperation(owner, preparation) {
  const operationState = {
    owner,
    effectTransactionId: preparation.binding.effectTransactionId,
    binding: preparation.binding,
    reservation: preparation.reservation,
    fenceToken: preparation.fenceToken,
    flowBinding: flowBindingFrom(preparation.binding),
    phase: 'awaiting_verification_claim',
    verificationBindingSha256: null,
    sessionTransactionId: null,
    registrations: new Map(),
    records: new Map(),
    validations: new Map(),
    freshReceipts: new Map(),
    sessionEvidenceReceipt: null,
    finalReceiptConsumed: false,
  };
  const receiptSource = createReceiptSource(operationState);
  const operation = Object.freeze({
    schema: 'apc-browser-kernel-carrier-effect-operation.v1',
    flowBinding: operationState.flowBinding,
    receiptSource,
    browserAuthority: false,
  });
  OPERATIONS.set(operation, Object.freeze({
    async runOuterArm(input) {
      exact(input, [
        'schema', 'leaseId', 'flowId', 'arm', 'browserAuthority',
      ], 'run outer-arm request');
      const arm = input.arm;
      if (input.schema !== 'apc-browser-kernel-carrier-effect-run-outer-arm-request.v1'
        || input.leaseId !== operationState.binding.leaseId
        || input.flowId !== operationState.binding.flowId
        || !ARMS.includes(arm) || input.browserAuthority !== false
        || operationState.phase !== `${arm}_registered`) {
        fail('browser_kernel_carrier_effect_phase_invalid', 'outer arm is unregistered, out of order, or replayed');
      }
      operationState.phase = `${arm}_dispatching`;
      try {
        const record = checkedOuterRecord(await liveOuter(owner).run(Object.freeze({
          schema: 'apc-browser-kernel-outer-carrier-run-request.v1',
          fenceToken: operationState.fenceToken,
          operation: arm,
          browserAuthority: false,
        })), operationState, arm);
        operationState.records.set(arm, record);
        operationState.phase = `${arm}_record_issued`;
        return record;
      } catch (error) {
        operationState.phase = 'recovery_required';
        if (error instanceof BrowserKernelCarrierEffectVerifierError) throw error;
        const causeCode = typeof error?.code === 'string'
          && /^browser_kernel_[a-z0-9_]+$/u.test(error.code)
          ? error.code : 'source_operation_failed';
        fail(
          'browser_kernel_carrier_effect_dispatch_unknown',
          `outer-arm dispatch has an unknown outcome (${causeCode})`,
        );
      }
    },

    async runFreshBrowserRead(input) {
      exact(input, [
        'schema', 'leaseId', 'flowId', 'browserAuthority',
      ], 'run fresh browser-read request');
      if (input.schema !== 'apc-browser-kernel-carrier-effect-run-fresh-read-request.v1'
        || input.leaseId !== operationState.binding.leaseId
        || input.flowId !== operationState.binding.flowId
        || input.browserAuthority !== false
        || operationState.phase !== 'fresh_browser_read_registered') {
        fail('browser_kernel_carrier_effect_phase_invalid', 'fresh browser read is unregistered, out of order, or replayed');
      }
      operationState.phase = 'fresh_browser_read_dispatching';
      try {
        const record = checkedOuterRecord(await liveOuter(owner).run(Object.freeze({
          schema: 'apc-browser-kernel-outer-carrier-run-request.v1',
          fenceToken: operationState.fenceToken,
          operation: 'fresh_browser_read',
          browserAuthority: false,
        })), operationState, 'fresh_browser_read');
        operationState.records.set('fresh_browser_read', record);
        operationState.phase = 'fresh_browser_read_record_issued';
        return record;
      } catch (error) {
        operationState.phase = 'recovery_required';
        if (error instanceof BrowserKernelCarrierEffectVerifierError) throw error;
        fail('browser_kernel_carrier_effect_dispatch_unknown', 'fresh browser read has an unknown outcome');
      }
    },

    joinFreshReadEvidence(input) {
      exact(input, [
        'schema', 'leaseId', 'flowId', 'outerRecord',
        'sessionEvidenceReceipt', 'browserAuthority',
      ], 'fresh-read evidence join request');
      if (input.schema !== 'apc-browser-kernel-carrier-effect-join-fresh-read-request.v1'
        || input.leaseId !== operationState.binding.leaseId
        || input.flowId !== operationState.binding.flowId
        || input.browserAuthority !== false
        || operationState.phase !== 'fresh_browser_read_record_issued') {
        fail('browser_kernel_carrier_effect_phase_invalid', 'fresh-read evidence join is out of order');
      }
      const outerRecord = operationState.records.get('fresh_browser_read');
      if (!outerRecord || !sameJson(input.outerRecord, outerRecord)) {
        operationState.phase = 'recovery_required';
        fail('browser_kernel_carrier_effect_fresh_read_unproved', 'fresh outer record is detached');
      }
      const sessionEvidenceReceipt = checkedSessionEvidence(
        input.sessionEvidenceReceipt, operationState,
      );
      const receipt = Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-fresh-receipt.v1',
        receiptId: randomUUID(),
        leaseId: operationState.binding.leaseId,
        flowId: operationState.binding.flowId,
        effectTransactionId: operationState.effectTransactionId,
        arm: 'fresh_browser_read',
        journalAttemptId: outerRecord.journalAttemptId,
        credentialDispatchAttemptId:
          operationState.binding.credentialDispatchAttemptId,
        credentialDispatchProxySequence:
          operationState.binding.credentialDispatchProxySequence,
        protectedResourceHmacSha256:
          operationState.binding.protectedResourceHmacSha256,
        sourceObservationSha256: operationState.binding.entryObservationSha256,
        sourceDocumentGeneration: operationState.binding.entryDocumentGeneration,
        freshObservationSha256: sessionEvidenceReceipt.freshObservationSha256,
        freshDocumentGeneration: sessionEvidenceReceipt.freshDocumentGeneration,
        freshEgressProxySequence: outerRecord.proxySequence,
        freshDocumentProxySequence: outerRecord.documentProxySequence,
        freshRequestHeadersHmacSha256:
          outerRecord.freshRequestHeadersHmacSha256,
        responseEvidenceSha256: outerRecord.responseEvidenceHmacSha256,
        outerRecordSha256: sha256(canonicalJson(outerRecord)),
        sessionEvidenceSha256: sha256(canonicalJson(sessionEvidenceReceipt)),
        observedAtMs: sessionEvidenceReceipt.observedAtMs,
        expiresAtMs: Math.min(
          outerRecord.expiresAtMs, sessionEvidenceReceipt.expiresAtMs,
        ),
        sameContext: true,
        freshRead: true,
        candidateOnly: true,
        oneUse: true,
        browserAuthority: false,
      });
      const fingerprint = sha256(canonicalJson(receipt));
      operationState.freshReceipts.set(fingerprint, Object.freeze({
        receipt,
        outerRecord,
        sessionEvidenceReceipt,
      }));
      operationState.sessionEvidenceReceipt = sessionEvidenceReceipt;
      operationState.phase = 'fresh_browser_read_receipt_issued';
      return receipt;
    },

    recoverBeforeTransaction(input) {
      exact(input, [
        'schema', 'leaseId', 'flowId', 'reasonCode', 'browserAuthority',
      ], 'pre-transaction carrier recovery request');
      if (input.schema
          !== 'apc-browser-kernel-carrier-effect-recover-before-transaction-request.v1'
        || input.leaseId !== operationState.binding.leaseId
        || input.flowId !== operationState.binding.flowId
        || !REASON_CODE.test(input.reasonCode ?? '')
        || input.browserAuthority !== false
        || operationState.phase !== 'awaiting_verification_claim') {
        fail('browser_kernel_carrier_effect_recovery_invalid', 'pre-transaction recovery is unavailable');
      }
      const recovered = recoverOuter(operationState);
      return Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-recovery-receipt.v1',
        status: recovered ? 'recovered_prebyte' : 'recovery_required',
        teardownRequired: !recovered,
        browserAuthority: false,
      });
    },

    snapshot() {
      return Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-operation-snapshot.v1',
        effectTransactionId: operationState.effectTransactionId,
        leaseId: operationState.binding.leaseId,
        flowId: operationState.binding.flowId,
        phase: operationState.phase,
        registeredOperationCount: operationState.registrations.size,
        validatedOperationCount: operationState.validations.size,
        recoveryRequired: [
          'recovery_required', 'poisoned_teardown_required',
        ].includes(operationState.phase),
        teardownRequired: operationState.phase === 'poisoned_teardown_required',
        browserAuthority: false,
      });
    },
  }));
  operationState.operation = operation;
  operationState.receiptSource = receiptSource;
  return { operation, operationState };
}

export function createBrowserKernelCarrierEffectVerifier(input = {}) {
  exactFactory(input);
  const { leaseId, flowId, outerCarrierEffectPort } = input;
  const clock = input.clock ?? Date.now;
  identity(leaseId, 'leaseId');
  identity(flowId, 'flowId');
  if (typeof clock !== 'function') {
    fail('browser_kernel_carrier_effect_configuration_invalid', 'clock must be callable');
  }
  const state = {
    leaseId,
    flowId,
    outerPort: outerCarrierEffectPort,
    outerMethods: checkedOuterMethods(outerCarrierEffectPort),
    clock,
    operationState: null,
    closed: false,
  };
  const verifier = Object.freeze({
    ready() {
      return liveOuter(state).ready() === true;
    },

    prepare(value) {
      if (state.closed || state.operationState !== null) {
        fail('browser_kernel_carrier_effect_phase_invalid', 'carrier-effect verifier is closed or already prepared');
      }
      const request = checkedPrepareRequest(value, state);
      const effectTransactionId = randomUUID();
      let returned;
      try {
        returned = liveOuter(state).prepare(Object.freeze({
          schema: 'apc-browser-kernel-outer-carrier-prepare-request.v1',
          leaseId,
          flowId,
          effectTransactionId,
          credentialOriginSha256: request.credentialOriginSha256,
          credentialDispatchAttemptId: request.credentialDispatchAttemptId,
          credentialDispatchProxySequence: request.credentialDispatchProxySequence,
          entryObservationSha256: request.entryObservationSha256,
          entryDocumentGeneration: request.entryDocumentGeneration,
          entryProxySequence: request.entryProxySequence,
          sessionChallengeSha256: request.sessionChallengeSha256,
          verificationPermitSha256: request.verificationPermitSha256,
          freshnessNonceSha256: request.freshnessNonceSha256,
          expiresAtMs: request.expiresAtMs,
          browserAuthority: false,
        }));
        const preparation = checkedPreparation(
          returned, request, effectTransactionId, state,
        );
        const created = createOperation(state, preparation);
        state.operationState = created.operationState;
        return created.operation;
      } catch (error) {
        if (returned?.fenceToken) {
          try {
            liveOuter(state).recover(Object.freeze({
              schema: 'apc-browser-kernel-outer-carrier-recovery-request.v1',
              fenceToken: returned.fenceToken,
              status: 'unknown_outcome',
              browserAuthority: false,
            }));
          } catch {}
        }
        if (error instanceof BrowserKernelCarrierEffectVerifierError) throw error;
        const causeCode = typeof error?.code === 'string'
          && /^browser_kernel_[a-z0-9_]+$/u.test(error.code)
          ? error.code : 'source_operation_failed';
        fail(
          'browser_kernel_carrier_effect_source_unproved',
          `outer carrier-effect preparation failed closed (${causeCode})`,
        );
      }
    },

    close() {
      if (state.closed) {
        fail('browser_kernel_carrier_effect_close_replay', 'carrier-effect verifier is already closed');
      }
      const operationState = state.operationState;
      const operationUnsettled = operationState !== null && ![
        'released_verified', 'recovered_prebyte', 'quarantined_outer_revoked',
      ].includes(operationState.phase);
      const outerRevoked = !isBrowserKernelOuterCarrierEffectPort(state.outerPort);
      if (operationUnsettled && !outerRevoked) {
        fail('browser_kernel_carrier_effect_close_unproved', 'carrier-effect operation remains active or unsettled');
      }
      if (operationState) {
        if (operationUnsettled) {
          operationState.phase = 'quarantined_outer_revoked';
        }
        clearOperationEvidence(operationState);
        RECEIPT_SOURCES.delete(operationState.receiptSource);
        OPERATIONS.delete(operationState.operation);
      }
      state.closed = true;
      VERIFIERS.delete(verifier);
      return Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-close-receipt.v1',
        status: operationUnsettled || operationState?.phase === 'quarantined_outer_revoked'
          ? 'quarantined_outer_revoked' : 'closed',
        teardownRequired: operationUnsettled,
        browserAuthority: false,
      });
    },

    snapshot() {
      return Object.freeze({
        schema: 'apc-browser-kernel-carrier-effect-verifier-snapshot.v1',
        leaseId,
        flowId,
        prepared: state.operationState !== null,
        phase: state.operationState?.phase ?? 'idle',
        closed: state.closed,
        browserAuthority: false,
      });
    },
  });
  VERIFIERS.set(verifier, state);
  return verifier;
}

export function isBrowserKernelCarrierEffectVerifier(value) {
  return VERIFIERS.has(value);
}

export function isBrowserKernelCarrierEffectTransaction(value) {
  return OPERATIONS.has(value);
}

export function isBrowserKernelCarrierEffectOperation(value) {
  return OPERATIONS.has(value);
}

export function browserKernelCarrierEffectOperationMethods(value) {
  const methods = OPERATIONS.get(value);
  if (!methods) {
    fail('browser_kernel_carrier_effect_operation_invalid', 'carrier-effect operation is not source-owned');
  }
  return methods;
}

export function isBrowserKernelCarrierEffectReceiptSource(value) {
  return RECEIPT_SOURCES.has(value);
}

export function browserKernelCarrierEffectReceiptSourceMethods(value) {
  const methods = RECEIPT_SOURCES.get(value);
  if (!methods) {
    fail('browser_kernel_carrier_effect_source_invalid', 'receipt source is not source-owned');
  }
  return methods;
}

export function browserKernelCarrierEffectVerifierVersion() {
  return Object.freeze({
    schema: 'apc-browser-kernel-carrier-effect-verifier-version.v2',
    source: 'module_branded_outer_carrier_effect_port',
    armOrder: ARMS,
    fourEventFence: true,
    sourceRegisteredDispatchAuthority: true,
    sourceVerifiedTransactionReceipt: true,
    callbackInjection: false,
    secretKeyInjection: false,
    automaticRedispatch: false,
    browserAuthority: false,
  });
}
