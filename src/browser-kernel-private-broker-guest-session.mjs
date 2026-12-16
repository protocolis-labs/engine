// Guest-side composition of the existing broker ABI. Called only after the
// fixed installed service has checked its deployment and preparation binding.
// No site routes, credential lookup, alternate coordinator, or child retry.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelPrivateBrokerBridgeBinding,
  browserKernelPrivateBrokerBridgeBindingDigest } from './browser-kernel-private-broker-bridge-binding.mjs';
import { decodeBrowserKernelPrivateBrokerActivation } from './browser-kernel-private-broker-activation.mjs';
import { superviseBrowserKernelPrivateBrokerChild } from './browser-kernel-private-broker-supervision-parent.mjs';
import { prepareBrowserKernelPrivateBrokerLocalForward } from './browser-kernel-private-broker-local-forward.mjs';
import { BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256 } from './browser-kernel-private-broker-factor-wire.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
  browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const NODE = '/usr/local/bin/node';
const ENTRY = '/opt/apc/runtime/src/browser-kernel-private-supervised-broker-process.mjs';
const ENV = Object.freeze({ PATH: '/usr/local/bin:/usr/bin:/bin' });
const sha = value => createHash('sha256').update(value).digest('hex');
const fail = suffix => Object.assign(new Error('private broker guest session failed'), {
  code: `browser_kernel_private_broker_guest_session_${suffix}`, state: 'unknown', automaticRedispatch: false,
});

function bounded(promise, signal, milliseconds) {
  let timer, abort;
  const stopped = new Promise((_resolve, reject) => {
    abort = () => reject(fail('aborted'));
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) abort();
    timer = setTimeout(() => reject(fail('deadline')), milliseconds);
  });
  return Promise.race([promise, stopped]).finally(() => {
    clearTimeout(timer); signal.removeEventListener('abort', abort);
  });
}

function readyValue(bytes, bootstrap) {
  // An exact expected canonical record, not a path-rewritten old readiness.
  const expected = Object.freeze({ schema: 'apc-browser-kernel-product-owner-ready.v1', status: 'listening',
    readyNonceSha256: bootstrap.readyNonceSha256,
    ownerGenerationSha256: sha(bootstrap.coordinatorOptions.ownerGeneration),
    coordinatorSocketSha256: sha(bootstrap.coordinatorOptions.socketPath),
    factorSocketSha256: sha(bootstrap.factorSocketPath),
    factorChannelContractSha256: BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256,
    privateValuesIncluded: false, browserAuthority: false });
  if (!bytes.equals(Buffer.from(canonicalJson(expected)))) throw fail('readiness');
  return expected;
}

/** One binding, one activation attempt, one original supervised broker child. */
export function createBrowserKernelPrivateBrokerGuestSession(value) {
  if (arguments.length !== 1) throw fail('invalid');
  const binding = snapshotBrowserKernelPrivateBrokerBridgeBinding(value);
  const bindingSha256 = browserKernelPrivateBrokerBridgeBindingDigest(binding), bootstrap = binding.guestBootstrap;
  let child = null, supervision = null, control = null, factor = null, state = 'prepared';
  let activation = null, closing = null, destroyed = false, receipt = null, unownedChild = false;
  let childClose = null, spawnFailed = false, unsupervisedCancelled = false;
  const writes = new Set(), ioClosed = [], streams = [], nested = new Set(), ownErrors = new WeakSet();
  const retain = error => {
    if (ownErrors.has(error)) return;
    const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    if (owner) nested.add(owner);
  };
  const recoveryError = suffix => {
    const error = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(fail(suffix), Object.freeze({ destroy }));
    ownErrors.add(error); return error;
  };
  const stopIO = () => { for (const socket of streams) { try { socket.destroy(); } catch {} } };
  const cancel = () => {
    supervision?.cancel();
    if (!supervision && child && Number.isSafeInteger(child.pid) && !unsupervisedCancelled) {
      // No credential write can precede successful supervision admission.
      unsupervisedCancelled = true;
      try { child.kill('SIGTERM'); } catch {}
    }
    stopIO();
  };

  // Takes ownership of bytes. Erasure is tied to Node's actual callback, never
  // to a deadline race. `writes` keeps the native-owned generation reachable.
  const send = (socket, bytes) => {
    let resolve, reject;
    const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
    writes.add(promise);
    const done = error => { bytes.fill(0); writes.delete(promise); if (error) reject(fail('write')); else resolve(); };
    try { socket.end(bytes, done); } catch (error) { done(error); }
    void promise.catch(() => {});
    return promise;
  };

  const receiveReady = socket => {
    let parts = [], size = 0, ended = false, failed = false;
    const wipe = () => { for (const part of parts) part.fill(0); parts = []; size = 0; };
    const promise = new Promise((resolve, reject) => {
      const failure = () => { failed = true; wipe(); reject(fail('readiness')); cancel(); };
      socket.on('data', bytes => {
        try {
          if (failed || ended || !Buffer.isBuffer(bytes) || size + bytes.length > 4096) { failure(); return; }
          parts.push(Buffer.from(bytes)); size += bytes.length;
        } catch { failure(); }
        finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
      });
      socket.once('error', failure);
      socket.once('end', () => { ended = true; });
      socket.once('close', () => {
        if (failed) return;
        if (!ended || size === 0) { failure(); return; }
        let bytes;
        try { bytes = Buffer.concat(parts, size); wipe(); resolve(readyValue(bytes, bootstrap)); }
        catch { failure(); }
        finally { bytes?.fill(0); }
      });
      socket.resume();
    });
    void promise.catch(() => {});
    return promise;
  };

  const activate = async (bytes, signal) => {
    let capsule = null, key = null, form = null, boot = null;
    const aborted = () => cancel();
    try {
      capsule = decodeBrowserKernelPrivateBrokerActivation(bytes, { bindingSha256: Buffer.from(bindingSha256, 'hex') });
      key = capsule.key; form = capsule.formBytes;
      if (signal.aborted || destroyed) throw fail('aborted');
      child = spawn(NODE, ['--no-warnings', ENTRY], {
        stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe', 'pipe', 'pipe', 'pipe'],
        env: ENV, cwd: '/opt/apc/runtime', detached: false,
      });
      // Before any await, keep all pipe closures and the native child reachable.
      unownedChild = true;
      childClose = new Promise(resolve => child.once('close', resolve));
      child.on('error', () => { spawnFailed = !Number.isSafeInteger(child.pid); });
      for (const index of [3, 4, 5, 6]) {
        const socket = child.stdio[index];
        if (!socket) throw fail('child');
        streams.push(socket);
        ioClosed.push(new Promise(resolve => socket.once('close', resolve)));
        socket.on('error', () => {});
      }
      supervision = superviseBrowserKernelPrivateBrokerChild(child); unownedChild = false;
      signal.addEventListener('abort', aborted, { once: true });
      if (signal.aborted) aborted();
      const ready = receiveReady(child.stdio[6]);
      await bounded(supervision.ready, signal, 5000);
      if (destroyed || signal.aborted) throw fail('aborted');
      boot = Buffer.from(canonicalJson(bootstrap));
      // FD3 is the original KVUWC001 form, FD4 the raw factor key, and FD5
      // the exact guest bootstrap. No secret is converted to JSON or argv.
      const formWrite = send(child.stdio[3], form); form = null;
      const keyWrite = send(child.stdio[4], key); key = null;
      const bootWrite = send(child.stdio[5], boot); boot = null;
      const [, guestReady] = await bounded(Promise.all([Promise.all([formWrite, keyWrite, bootWrite]), ready]), signal, 8000);
      if (destroyed || signal.aborted) throw fail('aborted');
      control = await prepareBrowserKernelPrivateBrokerLocalForward({ socketPath: bootstrap.coordinatorOptions.socketPath, role: 'control' });
      if (destroyed || signal.aborted) throw fail('aborted');
      factor = await prepareBrowserKernelPrivateBrokerLocalForward({ socketPath: bootstrap.factorSocketPath, role: 'factor' });
      if (destroyed || signal.aborted) throw fail('aborted');
      state = 'ready';
      return Buffer.from(canonicalJson({ schema: 'apc-private-broker-bridge-ready.v1', bindingSha256, guestReady }));
    } catch (error) {
      retain(error); state = 'failed'; cancel(); throw recoveryError('activation');
    } finally {
      signal.removeEventListener('abort', aborted);
      key?.fill(0); form?.fill(0); boot?.fill(0);
    }
  };

  async function destroy() {
    if (closing) return closing;
    destroyed = true; state = 'closing'; cancel();
    closing = (async () => {
      // Cancellation does not discard activation's late-created resources.
      if (activation) await Promise.allSettled([activation]);
      await control?.destroy(); await factor?.destroy();
      for (const owner of [...nested]) { await owner.destroy(); nested.delete(owner); }
      if (unownedChild) {
        if (!spawnFailed) throw fail('child_settlement_unproved');
        // A native spawn failure has no child PID or owner lifecycle. Still
        // observe the original handle's close before retiring its pipes.
        await childClose;
      }
      if (supervision) { await supervision.destroy(); receipt = await supervision.closed; }
      stopIO();
      await Promise.allSettled([...writes]); await Promise.all(ioClosed); if (childClose) await childClose;
      state = 'closed';
    })().catch(error => { retain(error); throw recoveryError('cleanup_unproved'); })
      .finally(() => { closing = null; });
    return closing;
  }

  async function handle(kind, bytes, signal) {
    if (destroyed) throw fail('closed');
    if (kind === 'activate') {
      if (state !== 'prepared') throw fail('activation_repeated');
      state = 'activating'; activation = activate(bytes, signal);
      return activation;
    }
    if (state !== 'ready') throw fail('not_ready');
    try {
      if (kind === 'control') return await control.request(bytes, signal);
      if (kind === 'factor') return await factor.request(bytes, signal);
      if (kind !== 'close' || !bytes.equals(Buffer.from(canonicalJson({
        schema: 'apc-private-broker-bridge-close.v1', bindingSha256,
      })))) throw fail('close_invalid');
      await destroy();
      if (!receipt?.ownerSettled || !receipt.childReaped) throw fail('child_settlement_unproved');
      // This proves only the broker child; the relay and service parent still
      // exist while the caller receives this response.
      return Buffer.from(canonicalJson({ schema: 'apc-private-broker-bridge-child-closed.v1',
        bindingSha256, brokerChild: receipt, serviceParentSettled: false }));
    } catch (error) { retain(error); throw recoveryError('operation'); }
  }
  return Object.freeze({ handle, destroy });
}
