// Private binary factor transport only.  This codec neither obtains a factor
// nor opens a socket, and its successful acknowledgement is deliberately
// value-free.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';

const MAGIC = Buffer.from('APCBFW02', 'ascii');
const REQUEST = 1;
const ACK = 2;
const REQUEST_FIXED = 191;
const ACK_FIXED = 191;
const MAC_BYTES = 32;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const FACTOR_REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const FACTOR_BYTE = byte => byte === 45 || byte >= 48 && byte <= 57 || byte >= 65 && byte <= 90 || byte >= 97 && byte <= 122;
const BINDING_FIELDS = ['requestId', 'flowId', 'challengeSha256', 'ownerGenerationSha256', 'factorRef', 'slotId', 'expiresAtMs'];
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const SUBARRAY = Buffer.prototype.subarray;
const TO_STRING = Buffer.prototype.toString;
const READ_BIG_UINT64_BE = Buffer.prototype.readBigUInt64BE;
const COPY = Buffer.prototype.copy;
const FILL = Buffer.prototype.fill;

const CONTRACT = Object.freeze({
  schema: 'apc-browser-kernel-private-broker-factor-wire.v2',
  request: Object.freeze({ magic: 'APCBFW02', type: REQUEST, fixedBytes: REQUEST_FIXED, mac: 'HMAC-SHA-256', fields: Object.freeze([
    'requestId', 'flowId', 'challengeSha256', 'ownerGenerationSha256', 'slotId', 'expiresAtMs', 'factorRef', 'factorBytes',
  ]) }),
  acknowledgement: Object.freeze({ magic: 'APCBFW02', type: ACK, fixedBytes: ACK_FIXED, mac: 'HMAC-SHA-256', fields: Object.freeze([
    'requestId', 'flowId', 'challengeSha256', 'ownerGenerationSha256', 'slotId', 'expiresAtMs', 'factorRef',
    'status=installed', 'privateValuesIncluded=false', 'browserAuthority=false',
  ]) }),
});

// This is a new private wire contract.  It is intentionally not the hash of
// the historical public candidate-requirements module, whose executable wire
// was not present in source history.
export const BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256 = createHash('sha256')
  .update(`APC-BROWSER-KERNEL-PRIVATE-BROKER-FACTOR-WIRE-CONTRACT-V2\u0000${canonicalJson(CONTRACT)}`, 'utf8')
  .digest('hex');
export const BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_RESULT_SCHEMA = 'apc-browser-kernel-factor-broker-result.v1';

export class BrowserKernelPrivateBrokerFactorWireError extends Error {
  constructor(code = 'browser_kernel_private_broker_factor_wire_invalid') {
    super('private broker factor wire is invalid');
    this.name = 'BrowserKernelPrivateBrokerFactorWireError';
    this.code = code;
  }
}

function fail(code) { throw new BrowserKernelPrivateBrokerFactorWireError(code); }
function exact(value, keys) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
  const output = {};
  for (const name of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
    output[name] = descriptor.value;
  }
  return output;
}
function ordinaryBuffer(value, minimum, maximum, code) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) fail(code);
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  if (length < minimum || length > maximum) fail(code);
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some((name, index) => name !== String(index))) fail(code);
  return length;
}
function key(value) { ordinaryBuffer(value, 32, 32, 'browser_kernel_private_broker_factor_wire_key_invalid'); return value; }
function id(value) { if (typeof value !== 'string' || !UUID.test(value)) fail('browser_kernel_private_broker_factor_wire_binding_invalid'); return value; }
function sha(value) { if (typeof value !== 'string' || !SHA256.test(value)) fail('browser_kernel_private_broker_factor_wire_binding_invalid'); return value; }
function expiry(value) { if (!Number.isSafeInteger(value) || value < 1) fail('browser_kernel_private_broker_factor_wire_binding_invalid'); return value; }
function ref(value) { if (typeof value !== 'string' || !FACTOR_REF.test(value)) fail('browser_kernel_private_broker_factor_wire_binding_invalid'); return value; }
function factor(value) {
  const length = ordinaryBuffer(value, 4, 16, 'browser_kernel_private_broker_factor_wire_factor_invalid');
  for (let index = 0; index < length; index += 1) if (!FACTOR_BYTE(value[index])) fail('browser_kernel_private_broker_factor_wire_factor_invalid');
  return value;
}
function binding(input) {
  return { requestId: id(input.requestId), flowId: id(input.flowId), challengeSha256: sha(input.challengeSha256),
    ownerGenerationSha256: sha(input.ownerGenerationSha256), factorRef: ref(input.factorRef),
    slotId: id(input.slotId), expiresAtMs: expiry(input.expiresAtMs) };
}
const slice = (value, start, end) => Reflect.apply(SUBARRAY, value, [start, end]);
const wipe = value => { if (value !== null) Reflect.apply(FILL, value, [0]); };
const copy = (value, target, start = 0) => Reflect.apply(COPY, value, [target, start]);
const text = (value, encoding, start, end) => Reflect.apply(TO_STRING, value, [encoding, start, end]);
function authenticate(keyBytes, unsigned) { return createHmac('sha256', keyBytes).update(unsigned).digest(); }
function checkMac(keyBytes, frame, unsignedLength) {
  const supplied = slice(frame, unsignedLength);
  let calculated = null;
  try {
    if (supplied.length !== MAC_BYTES) fail('browser_kernel_private_broker_factor_wire_frame_invalid');
    calculated = authenticate(keyBytes, slice(frame, 0, unsignedLength));
    if (!timingSafeEqual(calculated, supplied)) fail('browser_kernel_private_broker_factor_wire_auth_invalid');
  } finally { wipe(calculated); }
}
function fixed(frame, type, fixedLength) {
  ordinaryBuffer(frame, fixedLength + MAC_BYTES, fixedLength + 139 + 16 + MAC_BYTES,
    'browser_kernel_private_broker_factor_wire_frame_invalid');
  if (!timingSafeEqual(slice(frame, 0, 8), MAGIC) || frame[8] !== type) fail('browser_kernel_private_broker_factor_wire_frame_invalid');
}
function readAscii(frame, offset, length) { return text(frame, 'latin1', offset, offset + length); }
function readBinding(frame, factorRefLength) {
  const expiresAtMsRaw = Reflect.apply(READ_BIG_UINT64_BE, frame, [181]);
  if (expiresAtMsRaw > BigInt(Number.MAX_SAFE_INTEGER)) fail('browser_kernel_private_broker_factor_wire_binding_invalid');
  return binding({ requestId: readAscii(frame, 9, 36), flowId: readAscii(frame, 45, 36),
    challengeSha256: text(frame, 'hex', 81, 113), ownerGenerationSha256: text(frame, 'hex', 113, 145),
    slotId: readAscii(frame, 145, 36), expiresAtMs: Number(expiresAtMsRaw),
    factorRef: readAscii(frame, REQUEST_FIXED, factorRefLength) });
}
function writeBinding(frame, metadata, factorRefBytes) {
  copy(MAGIC, frame);
  frame.write(metadata.requestId, 9, 36, 'ascii'); frame.write(metadata.flowId, 45, 36, 'ascii');
  frame.write(metadata.challengeSha256, 81, 32, 'hex'); frame.write(metadata.ownerGenerationSha256, 113, 32, 'hex');
  frame.write(metadata.slotId, 145, 36, 'ascii'); frame.writeBigUInt64BE(BigInt(metadata.expiresAtMs), 181);
  frame[189] = factorRefBytes.length; copy(factorRefBytes, frame, REQUEST_FIXED);
}
function result(requestId, flowId, expiresAtMs) {
  return Object.freeze({ schema: BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_RESULT_SCHEMA, requestId, flowId,
    status: 'installed', expiresAtMs, privateValuesIncluded: false, browserAuthority: false });
}

/** Encodes the only value-bearing message. The caller retains input custody. */
export function createBrowserKernelPrivateBrokerFactorRequest(value) {
  if (arguments.length !== 1) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
  const input = exact(value, ['key', ...BINDING_FIELDS, 'factorBytes']);
  const keyBytes = key(input.key), metadata = binding(input), factorBytes = factor(input.factorBytes);
  let frame = null, mac = null, factorRefBytes = null;
  try {
    factorRefBytes = Buffer.from(metadata.factorRef, 'ascii');
    frame = Buffer.alloc(REQUEST_FIXED + factorRefBytes.length + factorBytes.length + MAC_BYTES);
    writeBinding(frame, metadata, factorRefBytes); frame[8] = REQUEST; frame[190] = factorBytes.length;
    copy(factorBytes, frame, REQUEST_FIXED + factorRefBytes.length);
    mac = authenticate(keyBytes, slice(frame, 0, frame.length - MAC_BYTES)); copy(mac, frame, frame.length - MAC_BYTES);
    return frame;
  } catch (error) { wipe(frame); if (error instanceof BrowserKernelPrivateBrokerFactorWireError) throw error; fail('browser_kernel_private_broker_factor_wire_encoding_invalid'); }
  finally { wipe(mac); wipe(factorRefBytes); }
}

/** Reads a request after authenticating every binding and returns a fresh factor copy. */
export function readBrowserKernelPrivateBrokerFactorRequest(frame, value) {
  if (arguments.length !== 2) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
  const input = exact(value, ['key']);
  const keyBytes = key(input.key);
  let factorBytes = null;
  try {
    fixed(frame, REQUEST, REQUEST_FIXED);
    const factorRefLength = frame[189], factorLength = frame[190], unsignedLength = REQUEST_FIXED + factorRefLength + factorLength;
    if (factorRefLength < 19 || factorRefLength > 139 || factorLength < 4 || factorLength > 16 || frame.length !== unsignedLength + MAC_BYTES) fail('browser_kernel_private_broker_factor_wire_frame_invalid');
    checkMac(keyBytes, frame, unsignedLength);
    const metadata = readBinding(frame, factorRefLength);
    factorBytes = Buffer.from(slice(frame, REQUEST_FIXED + factorRefLength, unsignedLength)); factor(factorBytes);
    return Object.freeze({ ...metadata, factorBytes });
  } catch (error) { wipe(factorBytes); if (error instanceof BrowserKernelPrivateBrokerFactorWireError) throw error; fail('browser_kernel_private_broker_factor_wire_frame_invalid'); }
}

/** Encodes the authenticated, redacted installed acknowledgement. */
export function createBrowserKernelPrivateBrokerFactorAcknowledgement(value) {
  if (arguments.length !== 1) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
  const input = exact(value, ['key', ...BINDING_FIELDS]);
  const keyBytes = key(input.key), metadata = binding(input);
  let frame = null, mac = null, factorRefBytes = null;
  try {
    factorRefBytes = Buffer.from(metadata.factorRef, 'ascii');
    const unsignedLength = ACK_FIXED + factorRefBytes.length;
    frame = Buffer.alloc(unsignedLength + MAC_BYTES);
    writeBinding(frame, metadata, factorRefBytes); frame[8] = ACK; frame[190] = 1;
    mac = authenticate(keyBytes, slice(frame, 0, unsignedLength)); copy(mac, frame, unsignedLength);
    return frame;
  } catch (error) { wipe(frame); if (error instanceof BrowserKernelPrivateBrokerFactorWireError) throw error; fail('browser_kernel_private_broker_factor_wire_encoding_invalid'); }
  finally { wipe(mac); wipe(factorRefBytes); }
}

/** Reads only an installed, value-free acknowledgement for this exact request. */
export function readBrowserKernelPrivateBrokerFactorAcknowledgement(frame, value) {
  if (arguments.length !== 2) fail('browser_kernel_private_broker_factor_wire_shape_invalid');
  const input = exact(value, ['key', ...BINDING_FIELDS]);
  const keyBytes = key(input.key), expected = binding(input);
  try {
    fixed(frame, ACK, ACK_FIXED);
    const factorRefLength = frame[189], unsignedLength = ACK_FIXED + factorRefLength;
    if (factorRefLength < 19 || factorRefLength > 139 || frame.length !== unsignedLength + MAC_BYTES
      || frame[190] !== 1) fail('browser_kernel_private_broker_factor_wire_frame_invalid');
    checkMac(keyBytes, frame, unsignedLength);
    const actual = readBinding(frame, factorRefLength);
    if (BINDING_FIELDS.some(name => actual[name] !== expected[name])) fail('browser_kernel_private_broker_factor_wire_binding_invalid');
    return result(actual.requestId, actual.flowId, actual.expiresAtMs);
  } catch (error) { if (error instanceof BrowserKernelPrivateBrokerFactorWireError) throw error; fail('browser_kernel_private_broker_factor_wire_frame_invalid'); }
}
