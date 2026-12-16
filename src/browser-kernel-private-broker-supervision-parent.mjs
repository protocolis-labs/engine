// Private parent-side owner for an already-spawned broker child. The service
// launcher owns process creation and FD3-6; this component owns only FD7 and
// observes the original ChildProcess. It neither launches nor retries ingress.
import { ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { Socket } from 'node:net';
import { types } from 'node:util';
import { BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_FRAME_BYTES as FRAME_BYTES,
  BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_TYPES as TYPE,
  decodeBrowserKernelPrivateBrokerSupervisionFrame as decode,
  encodeBrowserKernelPrivateBrokerSupervisionFrame as encode,
  snapshotBrowserKernelPrivateBrokerSupervisionHelloAck as ack,
  snapshotBrowserKernelPrivateBrokerSupervisionPending as pending,
  snapshotBrowserKernelPrivateBrokerSupervisionSettled as settled,
} from './browser-kernel-private-broker-supervision-wire.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const CLAIMED = new WeakSet(), DEADLINE_MS = 5_000;
const error = suffix => Object.assign(new Error('private broker child supervision failed'), {
  code: `browser_kernel_private_broker_supervision_parent_${suffix}`,
  state: 'unknown', automaticRedispatch: false,
});
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  void promise.catch(() => {});
  return { promise, resolve, reject };
};

/** Claim an exclusive native child handle; a returned ACK is not readiness or authority. */
export function superviseBrowserKernelPrivateBrokerChild(child) {
  if (arguments.length !== 1 || types.isProxy(child) || !(child instanceof ChildProcess)
    || Object.getPrototypeOf(child) !== ChildProcess.prototype || CLAIMED.has(child)
    || !Number.isSafeInteger(child.pid) || child.pid < 1 || child.exitCode !== null || child.signalCode !== null) throw error('invalid');
  const socket = child.stdio?.[7];
  if (types.isProxy(socket) || !(socket instanceof Socket) || Object.getPrototypeOf(socket) !== Socket.prototype
    || socket.destroyed || socket.readableFlowing === true || socket.listenerCount('data') !== 0) throw error('invalid');
  CLAIMED.add(child);
  const childPid = child.pid, nonce = randomBytes(32);
  const nonceSha256 = createHash('sha256').update(nonce).digest('hex');
  const helloValue = Object.freeze({ schema: 'apc-private-supervised-broker-hello.v1', parentNonce: nonce.toString('hex') });
  nonce.fill(0); // This is a nonsecret channel-generation challenge, not a credential.
  const ready = deferred(), closed = deferred(), changes = new Set(), writes = new Set();
  const assembly = Buffer.alloc(FRAME_BYTES);
  let used = 0, frameTimer = null, acknowledged = false, cleanup = null, receipt = null;
  let channelClosed = false, reaped = false, exitCode = null, exitSignal = null;
  let sentSequence = 0, cancelled = false, fatal = null, complete = false, destroyFlight = null;
  let helloTimer;
  const changed = () => { for (const wake of changes) wake(); changes.clear(); };
  const retained = suffix => retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error(suffix), Object.freeze({ destroy }));
  const cancel = () => {
    if (cancelled || reaped || complete) return;
    cancelled = true;
    // ChildProcess owns the live native handle; no naked PID retry or SIGKILL.
    try { child.kill('SIGTERM'); } catch { /* No signal result establishes settlement. */ }
  };
  const fail = suffix => {
    if (fatal || complete) return;
    fatal = retained(suffix); clearTimeout(helloTimer); clearTimeout(frameTimer); assembly.fill(0);
    ready.reject(fatal); closed.reject(fatal); cancel();
    try { socket.destroy(); } catch {}
    changed();
  };
  const finish = () => {
    if (fatal || complete || !channelClosed || !reaped || writes.size !== 0) return;
    if (!receipt || used !== 0 || exitSignal !== null || exitCode !== receipt.exitCode) { fail('unsettled'); return; }
    complete = true; clearTimeout(helloTimer); clearTimeout(frameTimer); assembly.fill(0);
    closed.resolve(Object.freeze({ schema: 'apc-private-supervised-broker-child-settlement.v1',
      childPid, nonceSha256, exitCode, ownerSettled: true, childReaped: true,
      supervisionClosed: true, automaticRedispatch: false }));
    changed();
  };
  const sameChild = value => {
    if (value.childPid !== childPid || value.nonceSha256 !== nonceSha256) throw error('binding');
    return value;
  };
  const acceptFrame = frame => {
    const value = decode(frame);
    if (!acknowledged) {
      if (value.type !== TYPE.helloAck || value.sequence !== 0) throw error('sequence');
      const observation = sameChild(ack(value.value)); acknowledged = true; clearTimeout(helloTimer);
      ready.resolve(Object.freeze({ schema: 'apc-private-supervised-broker-child-ack.v1', childPid,
        nonceSha256, descriptorGenerationSha256: observation.descriptorGenerationSha256,
        browserAuthority: false, ownerSettled: false })); changed(); return;
    }
    if (receipt || value.sequence !== sentSequence) throw error('sequence');
    if (value.type === TYPE.pending) {
      const next = sameChild(pending(value.value));
      // A timed-out recovery may finish later on the same sequence. Only its
      // explicit in-flight -> failed transition permits another recovery.
      if (cleanup && cleanup.sequence === value.sequence
        && (!cleanup.recoveryInFlight || next.recoveryInFlight)) throw error('sequence');
      cleanup = Object.freeze({ ...next, sequence: value.sequence });
    } else if (value.type === TYPE.settled) {
      receipt = sameChild(settled(value.value));
    } else throw error('sequence');
    changed(); finish();
  };
  const accept = chunk => {
    try {
      if (!Buffer.isBuffer(chunk) || fatal || complete) throw error('transport');
      let offset = 0;
      while (offset < chunk.length) {
        if (used === 0) frameTimer = setTimeout(() => fail('frame_deadline'), DEADLINE_MS);
        const count = Math.min(FRAME_BYTES - used, chunk.length - offset);
        chunk.copy(assembly, used, offset, offset + count); used += count; offset += count;
        if (used !== FRAME_BYTES) continue;
        clearTimeout(frameTimer); frameTimer = null;
        try { acceptFrame(assembly); } finally { assembly.fill(0); used = 0; }
      }
    } catch { fail('protocol'); }
    finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
  };
  const send = (type, sequence, value) => {
    if (fatal || complete || channelClosed || writes.size !== 0) throw error('transport');
    const frame = encode(type, sequence, value), write = deferred(); writes.add(write);
    const timer = setTimeout(() => fail('write_deadline'), DEADLINE_MS);
    const released = cause => {
      clearTimeout(timer); frame.fill(0); writes.delete(write);
      if (cause) { write.reject(error('transport')); fail('transport'); } else write.resolve();
      finish(); changed();
    };
    try { socket.write(frame, released); } catch (cause) { released(cause); }
    // The actual callback owns frame erasure even after any caller deadline.
    return write.promise;
  };
  const waitChange = milliseconds => new Promise(resolve => {
    let timer;
    const wake = () => { clearTimeout(timer); changes.delete(wake); resolve(); };
    changes.add(wake); timer = setTimeout(wake, Math.max(1, milliseconds));
  });
  async function destroy() {
    if (arguments.length !== 0) throw error('invalid');
    if (complete) return;
    if (fatal) throw fatal;
    if (destroyFlight) return destroyFlight;
    destroyFlight = (async () => {
      const until = performance.now() + DEADLINE_MS;
      let issuedRecovery = false;
      cancel();
      while (!complete && !fatal && performance.now() < until) {
        if (acknowledged && cleanup && !cleanup.recoveryInFlight && !receipt && writes.size === 0) {
          if (issuedRecovery) throw retained('cleanup_pending');
          if (sentSequence === 16) throw retained('recovery_limit');
          issuedRecovery = true; sentSequence += 1;
          // Local pending state prevents concurrent cleanup callers from
          // resending while the actual child's retained cleanup runs.
          cleanup = null;
          void send(TYPE.recover, sentSequence, Object.freeze({
            schema: 'apc-private-supervised-broker-recover.v1', nonceSha256,
          })).catch(() => {});
        }
        await waitChange(until - performance.now());
      }
      if (fatal) throw fatal;
      if (!complete) throw retained('cleanup_pending');
    })().finally(() => { destroyFlight = null; });
    return destroyFlight;
  }
  socket.on('data', accept);
  socket.once('error', () => fail('transport'));
  socket.once('end', () => { if (!receipt) fail('unsettled'); else socket.destroy(); });
  socket.once('close', () => { channelClosed = true; if (!receipt) fail('unsettled'); finish(); changed(); });
  child.once('error', () => fail('child'));
  child.once('exit', (code, signal) => {
    reaped = true; exitCode = code; exitSignal = signal;
    if (signal !== null || ![0, 70].includes(code)) fail('child_exit');
    finish(); changed();
  });
  helloTimer = setTimeout(() => fail('hello_deadline'), DEADLINE_MS);
  socket.resume();
  void send(TYPE.hello, 0, helloValue).catch(() => {});
  return Object.freeze({ ready: ready.promise, closed: closed.promise, cancel, destroy });
}
