// One-attempt credential-free preparation before the private carrier stream.
import { Socket } from 'node:net';
import { types } from 'node:util';

import { browserKernelPrivateBrokerBridgeBindingDigest as digest,
  decodeBrowserKernelPrivateBrokerBridgeBinding as decode,
  encodeBrowserKernelPrivateBrokerBridgeBinding as encode,
  snapshotBrowserKernelPrivateBrokerBridgeBinding as bindingSnapshot } from './browser-kernel-private-broker-bridge-binding.mjs';
import { BrowserKernelPrivateBrokerStream } from './browser-kernel-private-broker-stream.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-recovery.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';

const REQUEST_MAGIC = Buffer.from('APCPRP01'), ACK_MAGIC = Buffer.from('APCPAK01');
const REQUEST_HEADER = 12, ACK_BYTES = 40, MAX_BINDING = 200704, MAX_TAIL = (1024 * 1024) + 50, DEADLINE = 5000;
const SHA = /^[a-f0-9]{64}$/u, UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const fail = suffix => Object.assign(new Error('private broker preparation failed'), {
  code: `browser_kernel_private_broker_preparation_${suffix}`, state: 'unknown', automaticRedispatch: false,
});
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, {
  fail: () => { throw fail('invalid'); }, code: 'browser_kernel_private_broker_preparation_invalid', field,
});
const shallow = (value, keys, field) => snapshotBrowserKernelExactShallowRecord(value, keys, {
  fail: () => { throw fail('invalid'); }, code: 'browser_kernel_private_broker_preparation_invalid', field,
});

function ordinarySocket(value) {
  if (types.isProxy(value) || !(value instanceof Socket) || Object.getPrototypeOf(value) !== Socket.prototype
    || value.destroyed || value.connecting || value.pending || value.readyState !== 'open'
    || value.readableFlowing === true || value.listenerCount('data') !== 0 || value.listenerCount('readable') !== 0) throw fail('invalid');
  return value;
}

function localSnapshot(value) {
  const input = exact(value, ['vmGeneration', 'serviceGeneration', 'deploymentSha256',
    'coordinatorSocketPath', 'journalPath', 'keyPath', 'factorSocketPath'], 'trusted guest preparation local');
  if (![input.vmGeneration, input.serviceGeneration].every(item => typeof item === 'string' && UUID.test(item))
    || input.vmGeneration === input.serviceGeneration || typeof input.deploymentSha256 !== 'string' || !SHA.test(input.deploymentSha256)
    || ![input.coordinatorSocketPath, input.journalPath, input.keyPath, input.factorSocketPath]
      .every(item => typeof item === 'string' && item.startsWith('/') && !item.includes('\0'))) throw fail('invalid');
  return Object.freeze({ ...input });
}

function compareLocal(binding, local) {
  const guest = binding.guestBootstrap, coordinator = guest.coordinatorOptions;
  if (binding.vmGeneration !== local.vmGeneration || binding.serviceGeneration !== local.serviceGeneration
    || binding.deploymentSha256 !== local.deploymentSha256
    || coordinator.socketPath !== local.coordinatorSocketPath || coordinator.journalPath !== local.journalPath
    || coordinator.keyPath !== local.keyPath || guest.factorSocketPath !== local.factorSocketPath
    || coordinator.ownerGeneration !== local.serviceGeneration
    || binding.hostBootstrap.coordinatorOptions.ownerGeneration !== local.serviceGeneration) throw fail('binding');
}

function adopt(stream, onData, onFail) {
  const error = () => onFail('transport'), end = () => onFail('transport'), close = () => onFail('transport');
  stream.on('data', onData); stream.once('error', error); stream.once('end', end); stream.once('close', close); stream.resume();
  return () => { stream.pause(); stream.off('data', onData); stream.off('error', error); stream.off('end', end); stream.off('close', close); };
}

function begin(stream, role, binding, local, handler) {
  let preparedBinding = binding;
  let detach = null, timer = null, complete = false, rejected = false, pending = new Set(), tail = [], tailBytes = 0;
  let cleanupFlight = null, clearReceive = () => {};
  let resolveResult, rejectResult;
  const result = new Promise((resolve, reject) => { resolveResult = resolve; rejectResult = reject; });
  let resolveClosed;
  const closed = new Promise(resolve => { resolveClosed = resolve; });
  stream.once('close', resolveClosed);
  const destroy = () => {
    if (cleanupFlight !== null) return cleanupFlight;
    cleanupFlight = (async () => {
      clearTimeout(timer); detach?.(); detach = null;
      clearReceive();
      for (const bytes of tail) bytes.fill(0); tail = []; tailBytes = 0;
      try { stream.destroy(); } catch {}
      // A submitted write still owns its buffer until its actual callback.
      // The close receipt is independent: a callback alone does not prove the
      // native Socket has released the preparation endpoint.
      await Promise.allSettled([...pending]);
      await closed;
    })();
    return cleanupFlight;
  };
  const reject = suffix => {
    if (complete || rejected) return;
    rejected = true; const retained = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(
      fail(suffix), Object.freeze({ destroy }));
    rejectResult(retained); void destroy();
  };
  const write = bytes => {
    let submitted;
    submitted = new Promise((resolve, rejectWrite) => {
      try {
        stream.write(bytes, error => {
          bytes.fill(0);
          if (error) rejectWrite(error); else resolve();
        });
      } catch (error) { bytes.fill(0); rejectWrite(error); }
    });
    pending.add(submitted);
    void submitted.then(() => pending.delete(submitted), () => pending.delete(submitted));
    return submitted;
  };
  const takeTail = () => {
    if (tailBytes === 0) return null;
    const bytes = Buffer.concat(tail, tailBytes); for (const item of tail) item.fill(0); tail = []; tailBytes = 0;
    return bytes;
  };
  const handoff = () => {
    if (complete || rejected) return;
    let buffered = null;
    // `unshift` transfers the bytes to Node's readable queue.  Once attempted
    // we must not wipe this buffer: a throwing implementation cannot prove it
    // did not retain the bytes.  Destruction remains with the retained owner.
    let transferred = false;
    try {
      buffered = takeTail(); detach?.(); detach = null;
      if (stream.readableFlowing === true || stream.listenerCount('data') !== 0 || stream.listenerCount('readable') !== 0) {
        buffered?.fill(0); reject('handoff'); return;
      }
      transferred = buffered !== null;
      if (buffered) stream.unshift(buffered);
      const carrier = new BrowserKernelPrivateBrokerStream(role === 'client'
        ? { stream, role: 'client', bindingSha256: digest(preparedBinding), handler: null }
        : { stream, role: 'server', bindingSha256: digest(preparedBinding), handler: (kind, bytes, signal) => handler(preparedBinding, kind, bytes, signal) });
      complete = true; clearTimeout(timer); resolveResult(Object.freeze({ carrier, binding: preparedBinding }));
    } catch { if (!transferred) buffered?.fill(0); reject('handoff'); }
  };
  timer = setTimeout(() => reject('deadline'), DEADLINE);
  return Object.freeze({ result, reject, write, handoff, setBinding(value) { preparedBinding = value; }, setReceiveCleanup(value) {
    clearReceive = value;
  }, appendTail(bytes) {
    if (tailBytes + bytes.length > MAX_TAIL) throw fail('tail');
    const copied = Buffer.from(bytes); tail.push(copied); tailBytes += copied.length;
  }, setDetach(value) { detach = value; } });
}

export function prepareBrowserKernelPrivateBrokerClient(value) {
  const input = shallow(value, ['stream', 'binding'], 'private broker client preparation');
  const stream = ordinarySocket(input.stream); let binding;
  try { binding = bindingSnapshot(input.binding); } catch { throw fail('invalid'); }
  const state = begin(stream, 'client', binding, null, null);
  const body = encode(binding), frame = Buffer.alloc(REQUEST_HEADER + body.length);
  REQUEST_MAGIC.copy(frame); frame.writeUInt32BE(body.length, 8); body.copy(frame, REQUEST_HEADER); body.fill(0);
  let used = 0, received = Buffer.alloc(ACK_BYTES), requestWritten = false, acknowledged = false;
  state.setReceiveCleanup(() => { received.fill(0); received = Buffer.alloc(0); });
  const maybeHandoff = () => { if (requestWritten && acknowledged) state.handoff(); };
  const data = chunk => {
    try {
      if (!Buffer.isBuffer(chunk)) throw fail('transport');
      if (acknowledged) { state.appendTail(chunk); return; }
      let offset = 0;
      while (offset < chunk.length && used < ACK_BYTES) { const count = Math.min(ACK_BYTES - used, chunk.length - offset); chunk.copy(received, used, offset, offset + count); used += count; offset += count; }
      if (used === ACK_BYTES) {
        if (!received.subarray(0, 8).equals(ACK_MAGIC) || !received.subarray(8).equals(Buffer.from(digest(binding), 'hex'))) throw fail('binding');
        if (offset < chunk.length) state.appendTail(chunk.subarray(offset));
        acknowledged = true; received.fill(0); received = Buffer.alloc(0); maybeHandoff();
      }
    } catch (error) { received.fill(0); state.reject(error.code?.endsWith('binding') ? 'binding' : 'protocol'); }
    finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
  };
  state.setDetach(adopt(stream, data, state.reject));
  void state.write(frame).then(() => { requestWritten = true; maybeHandoff(); }, () => state.reject('write'));
  return state.result;
}

export function prepareBrowserKernelPrivateBrokerServer(value) {
  const input = shallow(value, ['stream', 'local', 'handler'], 'private broker server preparation');
  const stream = ordinarySocket(input.stream), local = localSnapshot(input.local);
  if (typeof input.handler !== 'function' || types.isProxy(input.handler)) throw fail('invalid');
  const state = begin(stream, 'server', null, local, input.handler);
  let header = Buffer.alloc(REQUEST_HEADER), headerUsed = 0, body = null, bodyUsed = 0, binding = null, acknowledged = false;
  state.setReceiveCleanup(() => {
    header.fill(0); header = Buffer.alloc(0); headerUsed = 0;
    body?.fill(0); body = null; bodyUsed = 0; binding = null;
  });
  const data = chunk => {
    try {
      if (!Buffer.isBuffer(chunk) || acknowledged) { if (acknowledged) state.appendTail(chunk); else throw fail('protocol'); return; }
      let offset = 0;
      while (offset < chunk.length && !acknowledged) {
        if (headerUsed < REQUEST_HEADER) { const count = Math.min(REQUEST_HEADER - headerUsed, chunk.length - offset); chunk.copy(header, headerUsed, offset, offset + count); headerUsed += count; offset += count; if (headerUsed !== REQUEST_HEADER) continue;
          const length = header.readUInt32BE(8); if (!header.subarray(0, 8).equals(REQUEST_MAGIC) || length < 1 || length > MAX_BINDING) throw fail('protocol'); body = Buffer.alloc(length); }
        const count = Math.min(body.length - bodyUsed, chunk.length - offset); chunk.copy(body, bodyUsed, offset, offset + count); bodyUsed += count; offset += count;
        if (bodyUsed === body.length) {
          binding = decode(body); compareLocal(binding, local); state.setBinding(binding); body.fill(0); body = null; header.fill(0); header = Buffer.alloc(0);
          acknowledged = true; const ack = Buffer.concat([ACK_MAGIC, Buffer.from(digest(binding), 'hex')]);
          void state.write(ack).then(() => state.handoff(), () => state.reject('write'));
        }
      }
      if (acknowledged && offset < chunk.length) state.appendTail(chunk.subarray(offset));
    } catch (error) { header.fill(0); body?.fill(0); state.reject(error.code?.endsWith('binding') ? 'binding' : 'protocol'); }
    finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
  };
  state.setDetach(adopt(stream, data, state.reject));
  return state.result;
}
