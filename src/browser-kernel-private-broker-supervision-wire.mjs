// Pure fixed-size FD7 supervision codec. It carries no authority or resources.
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

export const BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_FRAME_BYTES = 512;
export const BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_TYPES = Object.freeze({
  hello: 1, helloAck: 2, recover: 3, pending: 4, settled: 5,
});
const MAGIC = Buffer.from('APCSUP01'), HEADER_BYTES = 16;
const MAX_BODY_BYTES = BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_FRAME_BYTES - HEADER_BYTES;
const SHA = /^[a-f0-9]{64}$/u;
const TYPES = new Set(Object.values(BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_TYPES));
const invalid = () => { throw new Error('private broker supervision wire is invalid'); };
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, { fail: invalid, code: 'invalid', field });
const pid = value => { if (!Number.isSafeInteger(value) || value < 1 || value > 0x7fffffff) invalid(); return value; };
const digest = value => { if (typeof value !== 'string' || !SHA.test(value)) invalid(); return value; };
const sequence = value => { if (!Number.isSafeInteger(value) || value < 0 || value > 16) invalid(); return value; };

export function encodeBrowserKernelPrivateBrokerSupervisionFrame(type, frameSequence, value) {
  if (!TYPES.has(type)) invalid(); sequence(frameSequence);
  const text = canonicalJson(value), body = Buffer.from(text, 'utf8');
  try {
    if (body.length < 1 || body.length > MAX_BODY_BYTES || !Buffer.from(body.toString('utf8'), 'utf8').equals(body)) invalid();
    const frame = Buffer.alloc(BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_FRAME_BYTES);
    MAGIC.copy(frame); frame[8] = type; frame[9] = 0; frame.writeUInt32BE(frameSequence, 10); frame.writeUInt16BE(body.length, 14);
    body.copy(frame, HEADER_BYTES); return frame;
  } finally { body.fill(0); }
}

export function decodeBrowserKernelPrivateBrokerSupervisionFrame(frame) {
  if (!Buffer.isBuffer(frame) || frame.length !== BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_FRAME_BYTES
    || !frame.subarray(0, 8).equals(MAGIC) || frame[9] !== 0 || !TYPES.has(frame[8])) invalid();
  const frameSequence = sequence(frame.readUInt32BE(10)), size = frame.readUInt16BE(14);
  if (size < 1 || size > MAX_BODY_BYTES || !frame.subarray(HEADER_BYTES + size).every(byte => byte === 0)) invalid();
  const body = Buffer.from(frame.subarray(HEADER_BYTES, HEADER_BYTES + size));
  try {
    const text = body.toString('utf8');
    if (!Buffer.from(text, 'utf8').equals(body)) invalid();
    const value = JSON.parse(text);
    if (canonicalJson(value) !== text) invalid();
    return Object.freeze({ type: frame[8], sequence: frameSequence, value });
  } catch { invalid(); }
  finally { body.fill(0); }
}

export function snapshotBrowserKernelPrivateBrokerSupervisionHello(value) {
  const input = exact(value, ['schema', 'parentNonce'], 'supervision hello');
  if (input.schema !== 'apc-private-supervised-broker-hello.v1') invalid();
  return Object.freeze({ parentNonce: digest(input.parentNonce) });
}

export function snapshotBrowserKernelPrivateBrokerSupervisionHelloAck(value) {
  const input = exact(value, ['schema', 'nonceSha256', 'childPid', 'descriptorGenerationSha256'], 'supervision hello acknowledgement');
  if (input.schema !== 'apc-private-supervised-broker-hello-ack.v1') invalid();
  return Object.freeze({ nonceSha256: digest(input.nonceSha256), childPid: pid(input.childPid),
    descriptorGenerationSha256: digest(input.descriptorGenerationSha256) });
}

export function snapshotBrowserKernelPrivateBrokerSupervisionRecover(value) {
  const input = exact(value, ['schema', 'nonceSha256'], 'supervision recover command');
  if (input.schema !== 'apc-private-supervised-broker-recover.v1') invalid();
  return Object.freeze({ nonceSha256: digest(input.nonceSha256) });
}

export function snapshotBrowserKernelPrivateBrokerSupervisionPending(value) {
  const input = exact(value, ['schema', 'nonceSha256', 'childPid', 'ownerSettled', 'exitCode', 'recoveryInFlight'], 'supervision pending status');
  if (input.schema !== 'apc-private-supervised-broker-cleanup-pending.v1' || input.ownerSettled !== false
    || input.exitCode !== 71 || typeof input.recoveryInFlight !== 'boolean') invalid();
  return Object.freeze({ nonceSha256: digest(input.nonceSha256), childPid: pid(input.childPid),
    ownerSettled: false, exitCode: 71, recoveryInFlight: input.recoveryInFlight });
}

export function snapshotBrowserKernelPrivateBrokerSupervisionSettled(value) {
  const input = exact(value, ['schema', 'nonceSha256', 'childPid', 'ownerSettled', 'exitCode'], 'supervision settled status');
  if (input.schema !== 'apc-private-supervised-broker-cleanup-settled.v1' || input.ownerSettled !== true
    || ![0, 70].includes(input.exitCode)) invalid();
  return Object.freeze({ nonceSha256: digest(input.nonceSha256), childPid: pid(input.childPid),
    ownerSettled: true, exitCode: input.exitCode });
}
