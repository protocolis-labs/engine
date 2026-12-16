import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateBrowserKernelStorageState } from './browser-kernel-session-capsule.mjs';

export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_PROTOCOL =
  'apc.browser-kernel-session-custody.v1';
export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ADMISSION_SCHEMA =
  'apc-browser-kernel-session-custody-admission.v1';
export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_REQUEST_SCHEMA =
  'apc-browser-kernel-session-custody-broker-request.v1';
export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_RESPONSE_SCHEMA =
  'apc-browser-kernel-session-custody-broker-response.v1';
export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES = 192 * 1024;

export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_OPERATIONS = Object.freeze([
  'session.seal',
  'session.claim',
]);

export const BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ERROR_CODES = Object.freeze([
  'custody_refused',
  'custody_state_unknown',
  'custody_unavailable',
]);

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const PROVIDER_CLASSES = new Set(['ephemeral_test', 'provider_off_test', 'device_only']);
const OPERATIONS = new Set(BROWSER_KERNEL_SESSION_CUSTODY_BROKER_OPERATIONS);
const ERROR_CODES = new Set(BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ERROR_CODES);
const ERROR_STATE_CLASSES = new Set(['unchanged', 'unknown']);
const ERROR_RETRY_CLASSES = new Set(['never', 'same_request_after_reconnect']);
const ADMISSION_KEYS = Object.freeze([
  'schema', 'protocol', 'contractSha256', 'providerIdSha256', 'custodyClass',
  'custodySecurityEpoch', 'realOriginAllowed', 'productionReady',
  'sessionBindingSha256',
]);
const REQUEST_KEYS = Object.freeze([
  'schema', 'protocol', 'requestId', 'counter', 'operation', 'providerIdSha256',
  'custodySecurityEpoch', 'sessionBindingSha256', 'inputSha256', 'payload',
]);
const RESPONSE_KEYS = Object.freeze([
  'schema', 'protocol', 'requestId', 'counter', 'operation', 'providerIdSha256',
  'custodySecurityEpoch', 'sessionBindingSha256', 'inputSha256', 'status',
  'result', 'error',
]);
const ERROR_KEYS = Object.freeze(['code', 'stateClass', 'retryClass']);
const CONTRACT_DOMAIN = Buffer.from(
  'APC-BROWSER-KERNEL-SESSION-CUSTODY-BROKER-CONTRACT-SHA256-V1\0',
  'utf8',
);
const INPUT_DOMAIN = Buffer.from(
  'APC-BROWSER-KERNEL-SESSION-CUSTODY-BROKER-INPUT-SHA256-V1\0',
  'utf8',
);

export class BrowserKernelSessionCustodyBrokerProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSessionCustodyBrokerProtocolError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSessionCustodyBrokerProtocolError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('browser_kernel_session_custody_broker_shape_invalid', `${field} is invalid`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])) {
    fail('browser_kernel_session_custody_broker_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function frozenClone(value) {
  const clone = JSON.parse(canonicalJson(value, {
    maxDepth: 16,
    maxNodes: 16_384,
    maxBytes: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES,
  }));
  const freeze = item => {
    if (!item || typeof item !== 'object' || Object.isFrozen(item)) return item;
    for (const child of Object.values(item)) freeze(child);
    return Object.freeze(item);
  };
  return freeze(clone);
}

function sha256(...parts) {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest('hex');
}

function counter(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_session_custody_broker_value_invalid', 'broker request counter is invalid');
  }
  return value;
}

function checkedState(value, allowedOrigins) {
  if (!Array.isArray(allowedOrigins) || allowedOrigins.length < 1) {
    fail('browser_kernel_session_custody_broker_value_invalid', 'broker origin policy is invalid');
  }
  try {
    return validateBrowserKernelStorageState(value, { allowedOrigins });
  } catch {
    fail('browser_kernel_session_custody_broker_state_invalid', 'broker session state is invalid');
  }
}

function validError(code, stateClass, retryClass) {
  return ERROR_CODES.has(code)
    && ERROR_STATE_CLASSES.has(stateClass)
    && ERROR_RETRY_CLASSES.has(retryClass)
    && (stateClass !== 'unknown' || retryClass === 'same_request_after_reconnect')
    && (code !== 'custody_refused' || stateClass === 'unchanged')
    && (code !== 'custody_state_unknown' || stateClass === 'unknown');
}

const contract = Object.freeze({
  protocol: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_PROTOCOL,
  admissionSchema: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ADMISSION_SCHEMA,
  requestSchema: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_REQUEST_SCHEMA,
  responseSchema: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_RESPONSE_SCHEMA,
  maxFrameBytes: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES,
  operations: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_OPERATIONS,
  errorCodes: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ERROR_CODES,
  admissionKeys: ADMISSION_KEYS,
  requestKeys: REQUEST_KEYS,
  responseKeys: RESPONSE_KEYS,
  sealPayloadKeys: Object.freeze(['checkpointPermitSha256', 'state']),
  claimPayloadKeys: Object.freeze(['capsuleRefSha256', 'restorePermitSha256']),
  sealResultKeys: Object.freeze(['capsuleRefSha256']),
  claimResultKeys: Object.freeze([
    'schema', 'capsuleSha256', 'sessionGeneration', 'checkpointEpoch', 'state',
    'automaticRedispatch', 'browserAuthority',
  ]),
  errorKeys: ERROR_KEYS,
});

export function browserKernelSessionCustodyBrokerContractSha256() {
  return sha256(CONTRACT_DOMAIN, canonicalJson(contract));
}

export function createBrowserKernelSessionCustodyBrokerAdmission({
  providerIdSha256,
  custodyClass,
  custodySecurityEpoch,
  realOriginAllowed,
  productionReady,
  sessionBindingSha256,
} = {}) {
  return validateBrowserKernelSessionCustodyBrokerAdmission({
    schema: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ADMISSION_SCHEMA,
    protocol: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_PROTOCOL,
    contractSha256: browserKernelSessionCustodyBrokerContractSha256(),
    providerIdSha256,
    custodyClass,
    custodySecurityEpoch,
    realOriginAllowed,
    productionReady,
    sessionBindingSha256,
  });
}

export function validateBrowserKernelSessionCustodyBrokerAdmission(value) {
  exact(value, ADMISSION_KEYS, 'broker custody admission');
  if (value.schema !== BROWSER_KERNEL_SESSION_CUSTODY_BROKER_ADMISSION_SCHEMA
    || value.protocol !== BROWSER_KERNEL_SESSION_CUSTODY_BROKER_PROTOCOL
    || value.contractSha256 !== browserKernelSessionCustodyBrokerContractSha256()
    || !SHA256.test(value.providerIdSha256 ?? '')
    || !PROVIDER_CLASSES.has(value.custodyClass)
    || !Number.isSafeInteger(value.custodySecurityEpoch)
    || value.custodySecurityEpoch < 1
    || typeof value.realOriginAllowed !== 'boolean'
    || typeof value.productionReady !== 'boolean'
    || !SHA256.test(value.sessionBindingSha256 ?? '')
    || (value.custodyClass === 'device_only') !== value.productionReady
    || value.realOriginAllowed !== value.productionReady) {
    fail('browser_kernel_session_custody_broker_admission_invalid', 'broker custody admission is invalid');
  }
  return frozenClone(value);
}

function inputSha256(value) {
  return sha256(INPUT_DOMAIN, canonicalJson({
    protocol: value.protocol,
    requestId: value.requestId,
    counter: value.counter,
    operation: value.operation,
    providerIdSha256: value.providerIdSha256,
    custodySecurityEpoch: value.custodySecurityEpoch,
    sessionBindingSha256: value.sessionBindingSha256,
    payload: value.payload,
  }));
}

function payload(value, operation, allowedOrigins) {
  if (operation === 'session.seal') {
    exact(value, ['checkpointPermitSha256', 'state'], 'session seal payload');
    if (!SHA256.test(value.checkpointPermitSha256 ?? '')) {
      fail('browser_kernel_session_custody_broker_value_invalid', 'checkpoint permit is invalid');
    }
    return frozenClone({
      checkpointPermitSha256: value.checkpointPermitSha256,
      state: checkedState(value.state, allowedOrigins),
    });
  }
  exact(value, ['capsuleRefSha256', 'restorePermitSha256'], 'session claim payload');
  if (!SHA256.test(value.capsuleRefSha256 ?? '')
    || !SHA256.test(value.restorePermitSha256 ?? '')) {
    fail('browser_kernel_session_custody_broker_value_invalid', 'session claim binding is invalid');
  }
  return frozenClone(value);
}

export function createBrowserKernelSessionCustodyBrokerRequest({
  admission,
  operation,
  payload: input,
  allowedOrigins,
  requestId = randomUUID(),
  counter: requestCounter = 0,
} = {}) {
  const checkedAdmission = validateBrowserKernelSessionCustodyBrokerAdmission(admission);
  if (!OPERATIONS.has(operation) || !UUID.test(requestId ?? '')) {
    fail('browser_kernel_session_custody_broker_value_invalid', 'broker request identity is invalid');
  }
  const body = {
    schema: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_REQUEST_SCHEMA,
    protocol: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_PROTOCOL,
    requestId,
    counter: counter(requestCounter),
    operation,
    providerIdSha256: checkedAdmission.providerIdSha256,
    custodySecurityEpoch: checkedAdmission.custodySecurityEpoch,
    sessionBindingSha256: checkedAdmission.sessionBindingSha256,
    inputSha256: null,
    payload: payload(input, operation, allowedOrigins),
  };
  body.inputSha256 = inputSha256(body);
  return frozenClone(body);
}

export function validateBrowserKernelSessionCustodyBrokerRequest(value, {
  admission,
  allowedOrigins,
} = {}) {
  const checkedAdmission = validateBrowserKernelSessionCustodyBrokerAdmission(admission);
  exact(value, REQUEST_KEYS, 'broker custody request');
  if (value.schema !== BROWSER_KERNEL_SESSION_CUSTODY_BROKER_REQUEST_SCHEMA
    || value.protocol !== BROWSER_KERNEL_SESSION_CUSTODY_BROKER_PROTOCOL
    || !UUID.test(value.requestId ?? '')
    || !OPERATIONS.has(value.operation)
    || counter(value.counter) !== value.counter
    || value.providerIdSha256 !== checkedAdmission.providerIdSha256
    || value.custodySecurityEpoch !== checkedAdmission.custodySecurityEpoch
    || value.sessionBindingSha256 !== checkedAdmission.sessionBindingSha256
    || !SHA256.test(value.inputSha256 ?? '')) {
    fail('browser_kernel_session_custody_broker_request_invalid', 'broker custody request is invalid');
  }
  const checkedPayload = payload(value.payload, value.operation, allowedOrigins);
  const checked = { ...value, payload: checkedPayload };
  if (inputSha256(checked) !== value.inputSha256) {
    fail('browser_kernel_session_custody_broker_request_invalid', 'broker custody request binding is invalid');
  }
  return frozenClone(checked);
}

function result(value, operation, allowedOrigins) {
  if (operation === 'session.seal') {
    exact(value, ['capsuleRefSha256'], 'session seal result');
    if (!SHA256.test(value.capsuleRefSha256 ?? '')) {
      fail('browser_kernel_session_custody_broker_result_invalid', 'session seal result is invalid');
    }
    return frozenClone(value);
  }
  exact(value, [
    'schema', 'capsuleSha256', 'sessionGeneration', 'checkpointEpoch', 'state',
    'automaticRedispatch', 'browserAuthority',
  ], 'session claim result');
  if (value.schema !== 'apc-browser-kernel-session-claim.v1'
    || !SHA256.test(value.capsuleSha256 ?? '')
    || !Number.isSafeInteger(value.sessionGeneration) || value.sessionGeneration < 2
    || !Number.isSafeInteger(value.checkpointEpoch) || value.checkpointEpoch < 2
    || value.automaticRedispatch !== false || value.browserAuthority !== false) {
    fail('browser_kernel_session_custody_broker_result_invalid', 'session claim result is invalid');
  }
  return frozenClone({
    ...value,
    state: checkedState(value.state, allowedOrigins),
  });
}

function responseIdentity(request) {
  return {
    schema: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_RESPONSE_SCHEMA,
    protocol: request.protocol,
    requestId: request.requestId,
    counter: request.counter,
    operation: request.operation,
    providerIdSha256: request.providerIdSha256,
    custodySecurityEpoch: request.custodySecurityEpoch,
    sessionBindingSha256: request.sessionBindingSha256,
    inputSha256: request.inputSha256,
  };
}

export function createBrowserKernelSessionCustodyBrokerSuccess({
  request,
  result: input,
  admission,
  allowedOrigins,
} = {}) {
  const checkedRequest = validateBrowserKernelSessionCustodyBrokerRequest(request, {
    admission, allowedOrigins,
  });
  const checkedResult = result(input, checkedRequest.operation, allowedOrigins);
  if (checkedRequest.operation === 'session.claim'
    && checkedResult.capsuleSha256 !== checkedRequest.payload.capsuleRefSha256) {
    fail('browser_kernel_session_custody_broker_response_invalid', 'session claim result is detached');
  }
  return frozenClone({
    ...responseIdentity(checkedRequest),
    status: 'ok',
    result: checkedResult,
    error: null,
  });
}

export function createBrowserKernelSessionCustodyBrokerFailure({
  request,
  admission,
  allowedOrigins,
  code,
  stateClass,
  retryClass,
} = {}) {
  const checkedRequest = validateBrowserKernelSessionCustodyBrokerRequest(request, {
    admission, allowedOrigins,
  });
  if (!validError(code, stateClass, retryClass)) {
    fail('browser_kernel_session_custody_broker_result_invalid', 'broker custody failure is invalid');
  }
  return frozenClone({
    ...responseIdentity(checkedRequest),
    status: 'error',
    result: null,
    error: { code, stateClass, retryClass },
  });
}

export function validateBrowserKernelSessionCustodyBrokerResponse(value, {
  request,
  admission,
  allowedOrigins,
} = {}) {
  const checkedRequest = validateBrowserKernelSessionCustodyBrokerRequest(request, {
    admission, allowedOrigins,
  });
  exact(value, RESPONSE_KEYS, 'broker custody response');
  const identity = responseIdentity(checkedRequest);
  for (const [key, expected] of Object.entries(identity)) {
    if (value[key] !== expected) {
      fail('browser_kernel_session_custody_broker_response_invalid', 'broker custody response is detached');
    }
  }
  if (value.status === 'ok') {
    if (value.error !== null) {
      fail('browser_kernel_session_custody_broker_response_invalid', 'broker custody success is invalid');
    }
    const checkedResult = result(value.result, checkedRequest.operation, allowedOrigins);
    if (checkedRequest.operation === 'session.claim'
      && checkedResult.capsuleSha256 !== checkedRequest.payload.capsuleRefSha256) {
      fail('browser_kernel_session_custody_broker_response_invalid', 'session claim result is detached');
    }
    return frozenClone({ ...value, result: checkedResult });
  }
  if (value.status !== 'error' || value.result !== null) {
    fail('browser_kernel_session_custody_broker_response_invalid', 'broker custody response status is invalid');
  }
  exact(value.error, ERROR_KEYS, 'broker custody error');
  if (!validError(value.error.code, value.error.stateClass, value.error.retryClass)) {
    fail('browser_kernel_session_custody_broker_response_invalid', 'broker custody error is invalid');
  }
  return frozenClone(value);
}

export function encodeBrowserKernelSessionCustodyBrokerFrame(value) {
  let text;
  try {
    text = canonicalJson(value, {
      maxDepth: 16,
      maxNodes: 16_384,
      maxBytes: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES,
    });
  } catch {
    fail('browser_kernel_session_custody_broker_frame_invalid', 'broker custody frame is invalid');
  }
  const body = Buffer.from(text, 'utf8');
  if (body.length < 1 || body.length > BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES) {
    body.fill(0);
    fail('browser_kernel_session_custody_broker_frame_invalid', 'broker custody frame exceeds its bound');
  }
  const frame = Buffer.allocUnsafe(4 + body.length);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  body.fill(0);
  return frame;
}

export function decodeBrowserKernelSessionCustodyBrokerFrame(frame) {
  const bytes = Buffer.isBuffer(frame) ? frame : Buffer.from(frame ?? []);
  if (bytes.length < 5
    || bytes.readUInt32BE(0) !== bytes.length - 4
    || bytes.length - 4 > BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES) {
    fail('browser_kernel_session_custody_broker_frame_invalid', 'broker custody frame is invalid');
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
    const value = JSON.parse(text);
    if (canonicalJson(value, {
      maxDepth: 16,
      maxNodes: 16_384,
      maxBytes: BROWSER_KERNEL_SESSION_CUSTODY_BROKER_MAX_FRAME_BYTES,
    }) !== text) {
      throw new Error('noncanonical');
    }
    return value;
  } catch {
    fail('browser_kernel_session_custody_broker_frame_invalid', 'broker custody frame is not canonical JSON');
  }
}

export function browserKernelSessionCustodyBrokerProtocolVersion() {
  return 'b3-browser-kernel-session-custody-broker-protocol-v1';
}
