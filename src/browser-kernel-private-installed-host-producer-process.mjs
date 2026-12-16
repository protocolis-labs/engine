// Fixed private Mac producer IPC. Inherited FD3 is generation custody, not
// independent broker/user authentication. The trusted producer owns this child;
// this process never attaches to a peer, imports a browser or looks up secrets.
import { closeSync, fstatSync } from 'node:fs';
import { Socket } from 'node:net';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from './canonical-json.mjs';
import { beginBrowserKernelPrivateInstalledHostOwner } from './browser-kernel-private-installed-host-owner.mjs';
import { prepareBrowserKernelPrivateBrokerServer } from './browser-kernel-private-broker-preparation.mjs';
import { browserKernelPrivateBrokerBridgeBindingDigest } from './browser-kernel-private-broker-bridge-binding.mjs';
import { decodeBrowserKernelPrivateBrokerActivation } from './browser-kernel-private-broker-activation.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const CLAIMED = new Set(), QUARANTINED = new Set();
const ACTIVATE_WITHIN_MS = 30000, CLEANUP_WAIT_MS = 20000, PUBLICATION_WAIT_MS = 5000;
const failure = suffix => Object.assign(new Error('private installed host producer failed'), {
  code: `browser_kernel_private_installed_host_producer_${suffix}`, state: 'unknown', automaticRedispatch: false,
});
const sameDescriptor = (a, b) => a.isSocket() && b.isSocket()
  && a.dev === b.dev && a.ino === b.ino && a.uid === b.uid;

function claim() {
  if (process.platform !== 'darwin' || process.arch !== 'arm64' || typeof process.getuid !== 'function'
    || CLAIMED.has(process.pid)) throw failure('descriptor');
  const before = fstatSync(3, { bigint: true });
  if (!before.isSocket() || before.uid !== BigInt(process.getuid())) throw failure('descriptor');
  CLAIMED.add(process.pid);
  try { return new Socket({ fd: 3, readable: true, writable: true, allowHalfOpen: true }); }
  catch (error) {
    // Only an unadopted, still identical descriptor can be closed directly.
    try { if (sameDescriptor(before, fstatSync(3, { bigint: true }))) closeSync(3); } catch {}
    throw failure('descriptor');
  }
}

async function bounded(promise, milliseconds) {
  let timer;
  try { return await Promise.race([promise, new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(failure('observation_pending')), milliseconds);
  })]); } finally { clearTimeout(timer); }
}

/** Lifecycle entry for source composition tests and the fixed wrapper below.
 * No injected process, endpoint, factory, FD, credential or signal argument. */
export async function runBrowserKernelPrivateInstalledHostProducerLifecycle() {
  if (arguments.length !== 0) throw failure('invalid');
  let stream = null, streamClosed = null, startup = null, launchFlight = null, host = null;
  let preparation = null, carrier = null, prepared = null, bindingSha256 = null;
  let stopping = false, phase = 'booting', normalClose = false, cleaned = false;
  let cleanup = null, hostCleanup = null, activationTimer = null, publishedBytes = 0;
  const pendingWrites = new Set(), nested = new Set(), ownErrors = new WeakSet();
  const remember = error => {
    if (ownErrors.has(error)) return;
    const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    if (owner) nested.add(owner);
  };
  const retained = () => {
    const error = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(failure('cleanup_pending'), Object.freeze({ destroy }));
    ownErrors.add(error); return error;
  };
  function cancel() {
    stopping = true; clearTimeout(activationTimer);
    if (carrier) carrier.stop(); else stream?.destroy();
    // Eager startup custody reaches the real child even before boot/listening.
    if (startup && !hostCleanup) {
      try { hostCleanup = startup.destroy(); }
      catch (error) { hostCleanup = Promise.reject(error); }
      void hostCleanup.catch(() => {});
    }
  }
  function stop() { cancel(); void destroy().catch(() => {}); }
  function destroy() {
    if (cleaned) return Promise.resolve();
    if (cleanup) return cleanup;
    cancel();
    cleanup = (async () => {
      const failures = [];
      if (launchFlight) await Promise.allSettled([launchFlight]);
      if (preparation) await Promise.allSettled([preparation]);
      // Host cancellation precedes drain: carrier handlers can be awaiting
      // activation/close, whose actual native work belongs to that host owner.
      if (hostCleanup) {
        try { await hostCleanup; } catch (error) { failures.push(error); remember(error); }
        hostCleanup = null;
      }
      if (carrier) { carrier.stop(); try { await carrier.drain(); } catch (error) { failures.push(error); remember(error); } }
      for (const owner of [...nested]) {
        try { await owner.destroy(); nested.delete(owner); } catch (error) { failures.push(error); }
      }
      stream?.destroy();
      if (streamClosed) await streamClosed;
      await Promise.allSettled([...pendingWrites]);
      if (failures.length) throw retained();
      cleaned = true;
    })().finally(() => { cleanup = null; });
    return cleanup;
  }

  function publish(record) {
    const bytes = Buffer.from(`${canonicalJson(record, { maxBytes: 4095 })}\n`);
    publishedBytes += bytes.length;
    if (publishedBytes > 8192) { bytes.fill(0); throw failure('publication'); }
    const write = new Promise((resolve, reject) => {
      const done = error => { bytes.fill(0); if (error) reject(failure('publication')); else resolve(); };
      try { process.stdout.write(bytes, done); } catch (error) { done(error); }
    });
    pendingWrites.add(write);
    void write.then(() => pendingWrites.delete(write), () => { pendingWrites.delete(write); stop(); });
    return bounded(write, PUBLICATION_WAIT_MS);
  }
  const bootBytes = bytes => { if (Buffer.isBuffer(bytes)) bytes.fill(0); stop(); };
  const assertOpen = () => { if (stopping) throw failure('closed'); };
  process.on('SIGTERM', stop); process.on('SIGINT', stop); process.stdout.on('error', stop);

  try {
    stream = claim();
    streamClosed = new Promise(resolve => stream.once('close', resolve));
    stream.on('error', stop); stream.once('end', stop);
    // No parent bytes are valid before listening. This also observes parent
    // EOF during the potentially long boot without buffering an early secret.
    stream.on('data', bootBytes); stream.resume();
    assertOpen();
    startup = beginBrowserKernelPrivateInstalledHostOwner();
    launchFlight = startup.ready.then(value => { host = value; return value; }, error => { remember(error); throw error; });
    void launchFlight.catch(() => {});
    await launchFlight; assertOpen();
    stream.pause(); stream.off('data', bootBytes); stream.off('error', stop); stream.off('end', stop);
    const listening = host.listening;
    const local = Object.freeze({ vmGeneration: listening.vmGeneration, serviceGeneration: listening.serviceGeneration,
      deploymentSha256: listening.deploymentSha256, coordinatorSocketPath: listening.coordinatorSocketPath,
      journalPath: listening.journalPath, keyPath: listening.keyPath, factorSocketPath: listening.factorSocketPath });
    phase = 'awaiting_owner_prepare';
    // Install the receiver before publishing listening: a prompt parent may
    // send its binding before the stdout publication callback is delivered.
    preparation = prepareBrowserKernelPrivateBrokerServer({ stream, local, handler: async (_binding, kind, bytes) => {
      assertOpen();
      try {
        if (kind === 'activate') {
          // The outer APCPAK01 ACK is only a binding acknowledgement. An early
          // activation is terminal, never queued while owner.prepare finishes.
          if (phase !== 'prepared' || !prepared) throw failure('phase');
          phase = 'activating'; clearTimeout(activationTimer);
          const decoded = decodeBrowserKernelPrivateBrokerActivation(bytes, { bindingSha256: Buffer.from(bindingSha256, 'hex') });
          try {
            const ready = await prepared.activate(decoded); assertOpen();
            if (phase !== 'activating' || ready.bindingSha256 !== bindingSha256) throw failure('readiness');
            phase = 'ready';
            // Parent already selected its host paths in the explicit binding.
            // Return only bounded metadata, never paths or credential material.
            return Buffer.from(canonicalJson({ schema: ready.schema, bindingSha256,
              hostReady: ready.hostReady, guestBridgeReady: ready.guestBridgeReady,
              browserAuthority: false }, { maxBytes: 4096 }));
          } finally { decoded.key.fill(0); decoded.formBytes.fill(0); }
        }
        if (kind === 'close') {
          if (phase !== 'ready' || !bytes.equals(Buffer.from(canonicalJson({
            schema: 'apc-private-installed-host-producer-close.v1', bindingSha256,
          })))) throw failure('phase');
          phase = 'closing';
          const closed = await prepared.close(); assertOpen();
          if (phase !== 'closing' || closed.bindingSha256 !== bindingSha256) throw failure('settlement');
          normalClose = true; phase = 'closed';
          return Buffer.from(canonicalJson(closed, { maxBytes: 4096 }));
        }
        // Coordinator and factor requests belong to their original private
        // host endpoints, not to this activation/owner-lifetime channel.
        throw failure('kind');
      } catch (error) { remember(error); throw error; }
    } }).then(value => {
      carrier = value.carrier;
      void carrier.closed.then(() => { if (phase !== 'closed') stop(); });
      if (stopping) carrier.stop();
      return value;
    }, error => { remember(error); throw error; });
    void preparation.catch(() => {});
    await publish({ schema: 'apc-private-installed-host-producer-listening.v1', listening, browserAuthority: false });
    const bound = await preparation; assertOpen();
    bindingSha256 = browserKernelPrivateBrokerBridgeBindingDigest(bound.binding);
    prepared = await host.prepare(bound.binding); assertOpen();
    if (prepared.prepared.bindingSha256 !== bindingSha256
      || prepared.prepared.vmGeneration !== listening.vmGeneration
      || prepared.prepared.serviceGeneration !== listening.serviceGeneration
      || prepared.prepared.deploymentSha256 !== listening.deploymentSha256) throw failure('binding');
    phase = 'prepared';
    activationTimer = setTimeout(stop, ACTIVATE_WITHIN_MS);
    await publish({ schema: 'apc-private-installed-host-producer-prepared.v1', prepared: prepared.prepared,
      activationWithinMs: ACTIVATE_WITHIN_MS, browserAuthority: false });
    assertOpen();
    const closure = await carrier.closed;
    await bounded(destroy(), CLEANUP_WAIT_MS);
    return normalClose && closure.code === 'browser_kernel_private_broker_stream_close_response' ? 0 : 70;
  } catch (error) {
    remember(error);
    try { await bounded(destroy(), CLEANUP_WAIT_MS); } catch { throw retained(); }
    return 70;
  } finally {
    clearTimeout(activationTimer);
    process.off('SIGTERM', stop); process.off('SIGINT', stop); process.stdout.off('error', stop);
  }
}

/** Fixed CLI wrapper: an unknown resource-owning failure must not escape into
 * apc.mjs's generic print-and-exit catch and abandon this cleanup graph. */
export async function runBrowserKernelPrivateInstalledHostProducerProcess() {
  if (arguments.length !== 0) throw failure('invalid');
  // The lifecycle's stop listener is removed when it transfers an unknown
  // cleanup owner. Keep stdout errors observed across that handoff: a late
  // native write error must not trigger EventEmitter's process-fatal default
  // and abandon quarantine. This listener never retries or publishes work.
  const observeOutputError = () => {};
  process.stdout.on('error', observeOutputError);
  try {
    try { return await runBrowserKernelPrivateInstalledHostProducerLifecycle(); }
    catch (error) {
      const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
      if (!owner) return 70;
      const held = Object.freeze({ error, owner }); QUARANTINED.add(held);
      return await new Promise(resolve => {
        const keepAlive = setInterval(() => {}, 60000);
        let recovering = false;
        const recover = () => {
          if (recovering) return;
          recovering = true;
          void owner.destroy().then(() => {
            QUARANTINED.delete(held); clearInterval(keepAlive);
            process.off('SIGTERM', recover); process.off('SIGINT', recover); resolve(70);
          }, () => { recovering = false; });
        };
        // Explicit signals only retry retained cleanup, never startup/activation.
        process.on('SIGTERM', recover); process.on('SIGINT', recover);
      });
    }
  } finally { process.stdout.off('error', observeOutputError); }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 2) process.exitCode = 70;
  else runBrowserKernelPrivateInstalledHostProducerProcess().then(code => { process.exitCode = code; });
}
