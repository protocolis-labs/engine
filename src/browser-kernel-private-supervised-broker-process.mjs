// Fixed-FD child supervision for the private broker lifecycle. FD7 is a
// same-UID descriptor generation only; it is not broker/user authentication.
import { createHash } from 'node:crypto';
import { fstatSync } from 'node:fs';
import { Socket } from 'node:net';
import process from 'node:process';
import { clearInterval as clearIntervalTimer, clearTimeout as clearTimeoutTimer,
  setInterval as setIntervalTimer, setTimeout as setTimeoutTimer } from 'node:timers';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_FRAME_BYTES as FRAME_BYTES,
  BROWSER_KERNEL_PRIVATE_BROKER_SUPERVISION_TYPES as TYPES,
  decodeBrowserKernelPrivateBrokerSupervisionFrame as decode,
  encodeBrowserKernelPrivateBrokerSupervisionFrame as encode,
  snapshotBrowserKernelPrivateBrokerSupervisionHello as hello,
  snapshotBrowserKernelPrivateBrokerSupervisionRecover as recoverCommand,
} from './browser-kernel-private-broker-supervision-wire.mjs';
import { runBrowserKernelPrivateBrokerOwnerLifecycle } from './browser-kernel-private-broker-owner-process.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const FD = 7, HELLO = TYPES.hello, HELLO_ACK = TYPES.helloAck, RECOVER = TYPES.recover,
  PENDING = TYPES.pending, SETTLED = TYPES.settled;
const MAX_RECOVERS = 16, FRAME_MS = 5_000, RECOVER_MS = 5_000;
const NEVER = new Promise(() => {});
// A never-resolving async frame is not by itself a GC root. Keep the actual
// unreleased generation strongly reachable for this quarantined process.
const QUARANTINED_RECOVERY = new Set();
let claimed = false;
const failure = suffix => Object.assign(new Error('private supervised broker process failed'), {
  code: `browser_kernel_private_supervised_broker_process_${suffix}`,
  state: 'unknown', automaticRedispatch: false,
});
const invalid = () => { throw failure('invalid'); };
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, {
  fail: invalid, code: 'browser_kernel_private_supervised_broker_process_invalid', field,
});
const shallow = (value, keys, field) => snapshotBrowserKernelExactShallowRecord(value, keys, {
  fail: invalid, code: 'browser_kernel_private_supervised_broker_process_invalid', field,
});
const sha = value => createHash('sha256').update(value).digest('hex');

function descriptor() {
  let item;
  try {
    const stat = fstatSync(FD, { bigint: true });
    if (!stat.isSocket() || Number(stat.uid) !== process.getuid()) invalid();
    for (const fd of [3, 4, 5, 6]) {
      const other = fstatSync(fd, { bigint: true });
      if (other.dev === stat.dev && other.ino === stat.ino) invalid();
    }
    item = Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), uid: Number(stat.uid) });
  } catch { invalid(); }
  return item;
}

function sameDescriptor(item) {
  try {
    const stat = fstatSync(FD, { bigint: true });
    return stat.isSocket() && String(stat.dev) === item.dev && String(stat.ino) === item.ino
      && Number(stat.uid) === item.uid;
  } catch { return false; }
}

function descriptorGeneration(item) {
  return sha(canonicalJson({ schema: 'apc-private-supervised-broker-fd7-generation.v1',
    childPid: process.pid, fd: FD, dev: item.dev, ino: item.ino, uid: item.uid }));
}

class SupervisionChannel {
  #socket; #frame = Buffer.alloc(FRAME_BYTES); #used = 0; #waiting = null; #lost = false; #closing = false; #onLoss; #loss; #resolveLoss;
  constructor(socket, onLoss) {
    this.#socket = socket;
    this.#onLoss = onLoss;
    this.#loss = new Promise(resolve => { this.#resolveLoss = resolve; });
    socket.on('data', chunk => this.#accept(chunk));
    for (const event of ['error', 'end', 'close']) socket.once(event, () => this.#lose());
    socket.resume();
  }
  get lost() { return this.#lost; }
  get loss() { return this.#loss; }
  #lose(error = failure('transport')) {
    if (this.#lost) return;
    this.#lost = true; this.#frame.fill(0);
    const waiting = this.#waiting; waiting?.reject(error); this.#waiting = null; this.#resolveLoss();
    try { this.#onLoss(); } catch {}
    if (!this.#closing) { try { this.#socket.destroy(); } catch {} }
  }
  #accept(chunk) {
    try {
      if (!Buffer.isBuffer(chunk) || this.#lost || !this.#waiting) invalid();
      let offset = 0;
      while (offset < chunk.length) {
        if (!this.#waiting) invalid();
        const size = Math.min(FRAME_BYTES - this.#used, chunk.length - offset);
        chunk.copy(this.#frame, this.#used, offset, offset + size); this.#used += size; offset += size;
        if (this.#used !== FRAME_BYTES) continue;
        const frame = Buffer.from(this.#frame); this.#frame.fill(0); this.#used = 0;
        const waiting = this.#waiting;
        try { waiting.resolve(decode(frame)); } catch (error) { waiting.reject(error); this.#lose(error); }
        finally { frame.fill(0); }
      }
    } catch { this.#lose(); }
    finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
  }
  quarantine() { this.#lose(failure('transport')); }
  receive() {
    if (this.#lost || this.#waiting) return Promise.reject(failure('transport'));
    return new Promise((resolve, reject) => {
      let timer, entry;
      entry = Object.freeze({
        resolve: value => { if (this.#waiting !== entry) return; this.#waiting = null; clearTimeoutTimer(timer); resolve(value); },
        reject: error => { if (this.#waiting !== entry) return; this.#waiting = null; clearTimeoutTimer(timer); reject(error); },
      });
      timer = setTimeoutTimer(() => this.#lose(failure('deadline')), FRAME_MS);
      this.#waiting = entry;
    });
  }
  send(type, sequence, value) {
    if (this.#lost || this.#closing) return Promise.reject(failure('transport'));
    const frame = encode(type, sequence, value);
    let timer, resolveWrite, rejectWrite;
    const written = new Promise((resolve, reject) => { resolveWrite = resolve; rejectWrite = reject; });
    const deadline = new Promise((_resolve, reject) => {
      timer = setTimeoutTimer(() => { this.#lose(failure('deadline')); reject(failure('deadline')); }, FRAME_MS);
    });
    const finish = error => {
      clearTimeoutTimer(timer); frame.fill(0);
      if (error) rejectWrite(failure('transport')); else resolveWrite();
    };
    try { this.#socket.write(frame, finish); }
    catch { clearTimeoutTimer(timer); frame.fill(0); rejectWrite(failure('transport')); }
    void written.catch(() => {});
    return Promise.race([written, deadline]);
  }
  async closeAfterWrite() {
    this.#closing = true;
    const closed = new Promise(resolve => this.#socket.once('close', resolve));
    try { this.#socket.destroy(); } catch {}
    let timer;
    let observed;
    try { observed = await Promise.race([closed.then(() => true), new Promise(resolve => { timer = setTimeoutTimer(() => resolve(false), FRAME_MS); })]); }
    finally { clearTimeoutTimer(timer); }
    if (!observed) { this.#lose(failure('deadline')); throw failure('transport'); }
    this.#lose();
  }
}

function lifecycle(value) {
  try {
    const result = shallow(value, ['exitCode', 'settled', 'recovery'], 'broker lifecycle result');
    if ([0, 70].includes(result.exitCode) && result.settled === true && result.recovery === null) return Object.freeze({ exitCode: result.exitCode, recovery: null });
    if (result.exitCode === 71 && result.settled === false) {
      const recovery = shallow(result.recovery, ['destroy'], 'broker lifecycle recovery');
      if (typeof recovery.destroy === 'function' && !types.isProxy(recovery.destroy)) return Object.freeze({ exitCode: 71, recovery });
    }
  } catch { /* No malformed lifecycle value grants a parent cleanup receipt. */ }
  return null;
}

function recoveredOwner(error) {
  const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
  return owner && typeof owner.destroy === 'function' && !types.isProxy(owner.destroy) ? owner : null;
}

async function within(promise, milliseconds, loss) {
  let timer;
  try {
    return await Promise.race([promise.then(value => Object.freeze({ done: true, value })), loss.then(() => Object.freeze({ lost: true })),
      new Promise(resolve => { timer = setTimeoutTimer(() => resolve(Object.freeze({ done: false, value: false })), milliseconds); })]);
  } finally { clearTimeoutTimer(timer); }
}

/** Runs only the fixed FD7 child protocol; no caller callbacks or routing. */
export async function runBrowserKernelPrivateSupervisedBrokerProcess() {
  if (arguments.length !== 0 || claimed) invalid();
  claimed = true;
  let channel = null, heldRecovery = null, quarantine = null, hold = null, ownSignal = false;
  let lifecycleActive = false, lifecycleAbort = false;
  const signal = () => { ownSignal = true; };
  const abortLifecycle = () => {
    if (!lifecycleActive || lifecycleAbort) return;
    lifecycleAbort = true; process.emit('SIGTERM');
  };
  const retain = owner => {
    if (!owner || typeof owner.destroy !== 'function') return;
    const error = failure('cleanup_quarantined');
    quarantine = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error,
      Object.freeze({ destroy: owner.destroy.bind(owner) }));
  };
  const quarantineForever = async owner => {
    retain(owner); heldRecovery = owner ?? heldRecovery;
    channel?.quarantine();
    QUARANTINED_RECOVERY.add(Object.freeze({ recovery: heldRecovery, error: quarantine, channel }));
    if (hold === null) hold = setIntervalTimer(() => {}, 60_000);
    await NEVER;
  };
  const pending = (nonceSha256, sequence, recoveryInFlight) => channel.send(PENDING, sequence, Object.freeze({
    schema: 'apc-private-supervised-broker-cleanup-pending.v1', nonceSha256, childPid: process.pid,
    ownerSettled: false, exitCode: 71, recoveryInFlight,
  }));
  const settled = async (nonceSha256, sequence, exitCode) => {
    await channel.send(SETTLED, sequence, Object.freeze({ schema: 'apc-private-supervised-broker-cleanup-settled.v1',
      nonceSha256, childPid: process.pid, ownerSettled: true, exitCode }));
    await channel.closeAfterWrite();
    process.off('SIGTERM', signal); process.off('SIGINT', signal); clearIntervalTimer(hold);
    return Object.freeze({ schema: 'apc-private-supervised-broker-process-result.v1', exitCode, ownerSettled: true });
  };
  process.on('SIGTERM', signal); process.on('SIGINT', signal);
  try {
    const item = descriptor();
    const socket = new Socket({ fd: FD, readable: true, writable: true });
    if (!sameDescriptor(item)) throw failure('descriptor');
    channel = new SupervisionChannel(socket, abortLifecycle);
    const first = await channel.receive();
    if (first.type !== HELLO || first.sequence !== 0) invalid();
    const parentNonce = hello(first.value).parentNonce, nonceSha256 = sha(Buffer.from(parentNonce, 'hex'));
    await channel.send(HELLO_ACK, 0, Object.freeze({ schema: 'apc-private-supervised-broker-hello-ack.v1',
      nonceSha256, childPid: process.pid, descriptorGenerationSha256: descriptorGeneration(item) }));
    if (channel.lost) return await quarantineForever(null);
    let outcome;
    lifecycleActive = true;
    try {
      const running = runBrowserKernelPrivateBrokerOwnerLifecycle();
      if (ownSignal || channel.lost) abortLifecycle();
      outcome = lifecycle(await running);
    }
    catch (error) { heldRecovery = recoveredOwner(error); return await quarantineForever(heldRecovery); }
    finally { lifecycleActive = false; }
    if (!outcome) return await quarantineForever(null);
    if (outcome.recovery === null) {
      if (channel.lost) return await quarantineForever(null);
      return await settled(nonceSha256, 0, outcome.exitCode);
    }
    heldRecovery = outcome.recovery;
    let sequence = 0, recoveryFlight = null;
    const recover = () => {
      if (recoveryFlight !== null) return recoveryFlight;
      recoveryFlight = Promise.resolve().then(() => heldRecovery.destroy()).then(() => true, () => false)
        .then(value => { if (!value) recoveryFlight = null; return value; });
      return recoveryFlight;
    };
    while (!channel.lost && sequence < MAX_RECOVERS) {
      // The peer can receive PENDING and answer before our write callback.
      // Reserve exactly one bounded command before publishing availability,
      // but never invoke cleanup until that actual write has completed.
      const receiving = channel.receive();
      void receiving.catch(() => {});
      await pending(nonceSha256, sequence, false);
      const command = await receiving;
      if (command.type !== RECOVER || command.sequence !== sequence + 1) invalid();
      const input = recoverCommand(command.value);
      if (input.nonceSha256 !== nonceSha256) invalid();
      sequence = command.sequence;
      const flight = recover();
      const result = await within(flight, RECOVER_MS, channel.loss);
      if (result.lost) return await quarantineForever(heldRecovery);
      if (!result.done) {
        await pending(nonceSha256, sequence, true);
        const eventual = await Promise.race([flight, channel.loss.then(() => null)]);
        if (channel.lost) return await quarantineForever(heldRecovery);
        if (eventual) return await settled(nonceSha256, sequence, 70);
        continue;
      }
      if (result.value) return await settled(nonceSha256, sequence, 70);
    }
  } catch (error) {
    if (!heldRecovery) heldRecovery = recoveredOwner(error);
  }
  return await quarantineForever(heldRecovery);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 2) process.exitCode = 71;
  else runBrowserKernelPrivateSupervisedBrokerProcess().then(result => { process.exitCode = result.exitCode; }, () => { process.exitCode = 71; });
}
