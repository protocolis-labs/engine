// One-use private custody handoff. No broker issuance or human authority claim.
import { types } from 'node:util';
import { BrowserKernelOneTimeFactorCustody, consumeBrowserKernelPrivateOneTimeFactorBytes } from './browser-kernel-custody.mjs';
import { browserKernelPrivateOwnerRequestDigest } from './browser-kernel-private-owner-form-transfer.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
const TRANSFERS = new WeakMap(), CLAIMED = new WeakSet();
const PROTOTYPE = BrowserKernelOneTimeFactorCustody.prototype;
const SLOT = PROTOTYPE.slotId, ZEROED = PROTOTYPE.isZeroed, DESTROY = PROTOTYPE.destroy;
const SHA = /^[a-f0-9]{64}$/u, UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const MAGIC = Buffer.from('APCOTP01'), HEADER = 127;
const fail = () => { throw Object.assign(new Error('private owner factor transfer invalid'), { code: 'browser_kernel_private_owner_factor_invalid' }); };
const options = { fail, code: 'browser_kernel_private_owner_factor_invalid', field: 'private factor transfer' };
const now = () => { const value = Date.now(); if (!Number.isSafeInteger(value) || value < 0) fail(); return value; };
function identity(value) {
  const input = snapshotBrowserKernelExactRecord(value, ['controlSha256', 'sequence'], options);
  if (!SHA.test(input.controlSha256) || typeof input.controlSha256 !== 'string'
    || !Number.isSafeInteger(input.sequence) || input.sequence < 1) fail();
  return input;
}
export function createBrowserKernelPrivateOwnerFactorTransfer(value) {
  if (arguments.length !== 1) fail();
  const input = snapshotBrowserKernelExactShallowRecord(value, ['request', 'challengeSha256', 'factorRef', 'factorCustody'], options);
  const requestSha256 = browserKernelPrivateOwnerRequestDigest(input.request);
  if (typeof input.challengeSha256 !== 'string' || !SHA.test(input.challengeSha256)
    || typeof input.factorRef !== 'string' || !REF.test(input.factorRef)) fail();
  const custody = input.factorCustody;
  if (!custody || types.isProxy(custody) || Object.getPrototypeOf(custody) !== PROTOTYPE
    || Reflect.ownKeys(custody).length !== 0 || CLAIMED.has(custody)) fail();
  try { Reflect.apply(SLOT, custody, []); if (Reflect.apply(ZEROED, custody, [])) fail(); } catch { fail(); }
  const handle = Object.freeze({}), expiresAtMs = now() + 5000;
  CLAIMED.add(custody);
  const timer = setTimeout(() => { Reflect.apply(DESTROY, custody, []); TRANSFERS.delete(handle); }, 5000); timer.unref();
  TRANSFERS.set(handle, { custody, timer, expiresAtMs, requestSha256, challengeSha256: input.challengeSha256, factorRef: input.factorRef });
  return handle;
}
// Only the trusted launcher consumes this, AFTER durable command dispatch.
export function consumeBrowserKernelPrivateOwnerFactorTransfer(handle, request, binding) {
  if (arguments.length !== 3 || types.isProxy(handle)) fail();
  const item = TRANSFERS.get(handle); if (!item) fail();
  TRANSFERS.delete(handle); clearTimeout(item.timer);
  let factor = null, frame = null;
  try {
    const { controlSha256, sequence } = identity(binding);
    if (now() >= item.expiresAtMs || browserKernelPrivateOwnerRequestDigest(request) !== item.requestSha256) fail();
    factor = consumeBrowserKernelPrivateOneTimeFactorBytes(item.custody);
    const expiresAtMs = Math.min(item.expiresAtMs, factor.expiresAtMs);
    if (now() >= expiresAtMs) fail();
    const ref = Buffer.from(item.factorRef, 'ascii');
    frame = Buffer.alloc(HEADER + ref.length + factor.factorBytes.length);
    MAGIC.copy(frame); frame.write(controlSha256, 8, 32, 'hex'); frame.writeBigUInt64BE(BigInt(sequence), 40);
    frame.write(item.challengeSha256, 48, 32, 'hex'); frame.write(factor.slot.grantSlotId, 80, 36, 'ascii');
    frame.writeBigUInt64BE(BigInt(expiresAtMs), 116); frame.writeUInt16BE(ref.length, 124); frame[126] = factor.factorBytes.length;
    ref.copy(frame, HEADER); factor.factorBytes.copy(frame, HEADER + ref.length);
    return frame;
  } catch { frame?.fill(0); fail(); }
  finally { factor?.factorBytes.fill(0); Reflect.apply(DESTROY, item.custody, []); }
}
// Parse metadata only. The caller owns/wipes frame; OTP never becomes JSON/text.
export function readBrowserKernelPrivateOwnerFactorEnvelope(frame, binding) {
  if (arguments.length !== 2 || types.isProxy(frame) || !Buffer.isBuffer(frame)
    || frame.length < HEADER + 4 || frame.length > 512 || !frame.subarray(0, 8).equals(MAGIC)) fail();
  const expected = identity(binding), sequence = frame.readBigUInt64BE(40), expiry = frame.readBigUInt64BE(116);
  const length = frame.readUInt16BE(124), factorLength = frame[126];
  if (frame.subarray(8, 40).toString('hex') !== expected.controlSha256 || sequence !== BigInt(expected.sequence)
    || expiry > BigInt(Number.MAX_SAFE_INTEGER) || length < 19 || length > 139
    || factorLength < 4 || factorLength > 16 || frame.length !== HEADER + length + factorLength) fail();
  const expiresAtMs = Number(expiry), current = now();
  if (expiresAtMs <= current || expiresAtMs > current + 5000) fail();
  // latin1 preserves high bits so invalid metadata cannot be ASCII-normalized.
  const slotId = frame.subarray(80, 116).toString('latin1'), factorRef = frame.subarray(HEADER, HEADER + length).toString('latin1');
  if (!UUID.test(slotId) || !REF.test(factorRef)) fail();
  const factorBytes = frame.subarray(HEADER + length);
  if (!factorBytes.every(byte => byte === 45 || byte >= 48 && byte <= 57 || byte >= 65 && byte <= 90 || byte >= 97 && byte <= 122)) fail();
  return Object.freeze({ challengeSha256: frame.subarray(48, 80).toString('hex'), factorRef,
    slotId, expiresAtMs, factorOffset: HEADER + length });
}
