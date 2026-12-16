// Final, fixed installed ExecStart for the Mac/guest carrier. The service
// manager and owned VM transport remain the trust roots; CID, markers and
// hashes below are generation joins, never peer authentication or authority.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync } from 'node:fs';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from './canonical-json.mjs';
import { prepareBrowserKernelPrivateInstalledServiceCgroup } from './browser-kernel-private-installed-service-cgroup.mjs';
import { readBrowserKernelPrivateInstalledDeploymentRecord } from './browser-kernel-private-installed-deployment-record.mjs';
import { readBrowserKernelPrivateInstalledBrokerBridgeNativeRelease } from './browser-kernel-private-installed-native-release.mjs';
import { prepareBrowserKernelPrivateBrokerServer } from './browser-kernel-private-broker-preparation.mjs';
import { createBrowserKernelPrivateBrokerGuestSession } from './browser-kernel-private-broker-guest-session.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
  browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const BASE = '/var/lib/apc/browser-kernel/bridge';
const LISTENER = '/opt/apc/runtime/native/browser-kernel-broker-vsock-listener';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const QUARANTINED = new Set();
const fail = suffix => Object.assign(new Error('private installed bridge service failed'), {
  code: `browser_kernel_private_installed_bridge_service_${suffix}`, state: 'unknown', automaticRedispatch: false,
});

function directory(stat, privateMode = false) {
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0 || stat.gid !== 0
    || (stat.mode & 0o7022) !== 0 || privateMode && (stat.mode & 0o7777) !== 0o700) throw fail('state_directory');
  return stat;
}

function listenerMarker(socket) {
  return new Promise((resolve, reject) => {
    let timer;
    const detach = () => {
      clearTimeout(timer); socket.pause(); socket.off('readable', readable);
      socket.off('error', lost); socket.off('end', lost); socket.off('close', lost);
    };
    const lost = () => { detach(); reject(fail('listener_marker')); };
    const readable = () => {
      try {
        const bytes = socket.read(8);
        if (bytes === null) return;
        const valid = bytes.equals(Buffer.from('APCVSL01')); bytes.fill(0);
        if (!valid) { lost(); return; }
        // read(8), not a flowing data listener: later preparation bytes stay
        // in the native Socket queue for exactly one subsequent owner.
        detach(); resolve();
      } catch { lost(); }
    };
    timer = setTimeout(lost, 8000);
    socket.on('readable', readable); socket.once('error', lost); socket.once('end', lost); socket.once('close', lost);
    readable();
  });
}

async function bounded(promise, milliseconds) {
  let timer;
  try { return await Promise.race([promise, new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(fail('cleanup_pending')), milliseconds);
  })]); } finally { clearTimeout(timer); }
}

/** No callbacks, endpoints, runtime paths or credential material in argv. */
export async function runBrowserKernelPrivateInstalledBridgeServiceProcess() {
  if (arguments.length !== 0) throw fail('invalid');
  let parent = null, listener = null, stream = null, carrier = null, session = null, preparation = null;
  let stateFd = null, stateCloseUncertain = false, cleanup = null, stopping = false, closed = false;
  let listenerClosed = null, listenerReaped = false, listenerFailed = false, listenerTerminated = false;
  let listenerExitCode = null, listenerExitSignal = null;
  let listenerErrored = false;
  const pending = new Set(), nested = new Set(), ownErrors = new WeakSet();
  const retain = error => {
    if (ownErrors.has(error)) return;
    const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    if (owner) nested.add(owner);
  };
  const retained = () => {
    const error = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(fail('cleanup_unproved'), Object.freeze({ destroy }));
    ownErrors.add(error); return error;
  };
  const stop = () => {
    stopping = true;
    carrier?.stop();
    if (!carrier) { try { stream?.destroy(); } catch {} }
  };
  async function destroy() {
    if (closed) return;
    if (cleanup) return cleanup;
    stop();
    cleanup = (async () => {
      // Carrier drain owns late handler work and submitted response buffers.
      // Stop the broker first so a live handler cannot keep drain waiting on
      // an endpoint whose lifecycle nobody is cancelling.
      if (session) await session.destroy();
      if (preparation) await Promise.allSettled([preparation]);
      if (carrier) { carrier.stop(); await carrier.drain(); }
      for (const owner of [...nested]) { await owner.destroy(); nested.delete(owner); }
      try { stream?.destroy(); } catch {}
      if (listenerClosed && !listenerReaped && !listenerFailed) {
        // Give the byte relay its bounded EOF drain before signalling its
        // captured handle. A signal-terminated relay cannot yield exit 0.
        try { await bounded(listenerClosed, 2000); } catch {}
      }
      if (listener && !listenerReaped && !listenerFailed && !listenerTerminated) {
        listenerTerminated = true;
        // Only this captured native handle, once. No relay exit status is an
        // owner receipt, and there is no escalation against the broker child.
        try { listener.kill('SIGTERM'); } catch {}
      }
      if (listenerClosed) await listenerClosed;
      if (listener && !listenerReaped && !listenerFailed) throw fail('listener_reap_unproved');
      await Promise.allSettled([...pending]);
      if (stateCloseUncertain) throw fail('state_close_unproved');
      if (stateFd !== null) {
        const fd = stateFd; stateFd = null;
        try { closeSync(fd); } catch { stateCloseUncertain = true; throw fail('state_close_unproved'); }
      }
      // Keep journals/keys under the private generation directory for the
      // existing recovery policy. No recursive deletion or evidence cleanup.
      await parent?.destroy(); closed = true; process.stdout.off('error', stop);
    })().catch(error => { retain(error); throw retained(); }).finally(() => { cleanup = null; });
    return cleanup;
  }
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
  // A failed native stdout write can emit both its callback and an error
  // event. Keep the event owned through any late publication callback too.
  process.stdout.on('error', stop);
  try {
    // This synchronous self-only cgroup setup MUST precede every child.
    parent = prepareBrowserKernelPrivateInstalledServiceCgroup();
    const deployment = readBrowserKernelPrivateInstalledDeploymentRecord();
    const native = readBrowserKernelPrivateInstalledBrokerBridgeNativeRelease();
    if (native.sourceReleaseSha256 !== deployment.deployment.apcSourceReleaseSha256) throw fail('release_join');
    const vmGeneration = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    const serviceGeneration = randomUUID();
    if (!UUID.test(vmGeneration) || !UUID.test(serviceGeneration) || vmGeneration === serviceGeneration) throw fail('generation');
    for (const path of ['/', '/var', '/var/lib', '/var/lib/apc', '/var/lib/apc/browser-kernel', BASE]) {
      directory(lstatSync(path), path === BASE);
    }
    const root = `${BASE}/${serviceGeneration}`;
    mkdirSync(root, { mode: 0o700 }); // Exclusive generation; never adopt one.
    const before = directory(lstatSync(root), true);
    stateFd = openSync(root, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | 0o2000000);
    const current = directory(fstatSync(stateFd), true);
    if (before.dev !== current.dev || before.ino !== current.ino) throw fail('state_directory');
    const local = Object.freeze({ vmGeneration, serviceGeneration, deploymentSha256: deployment.deploymentRecordSha256,
      coordinatorSocketPath: `${root}/c.sock`, journalPath: `${root}/journal.sqlite`, keyPath: `${root}/key.json`, factorSocketPath: `${root}/f.sock` });
    if (stopping) throw fail('aborted');
    listener = spawn(LISTENER, [], { stdio: ['ignore', 'ignore', 'ignore', 'pipe'],
      cwd: '/opt/apc/runtime', env: {}, detached: false });
    listenerClosed = new Promise(resolve => listener.once('close', resolve));
    listener.once('exit', (code, signal) => { listenerReaped = true; listenerExitCode = code; listenerExitSignal = signal; });
    listener.once('error', () => { listenerErrored = true; listenerFailed = !Number.isSafeInteger(listener.pid); stop(); });
    stream = listener.stdio[3];
    if (!stream) throw fail('listener');
    stream.on('error', () => {});
    await listenerMarker(stream);
    if (stopping) throw fail('aborted');
    // Nonsecret metadata on the VM-owner's console. Publication alone is not
    // proof that a particular host connected to this service generation.
    const line = Buffer.from(`${canonicalJson({ schema: 'apc-private-broker-bridge-listening.v1',
      ...local, port: 49171, browserAuthority: false })}\n`);
    const published = new Promise((resolve, reject) => {
      const done = error => { line.fill(0); if (error) reject(fail('publication')); else resolve(); };
      try { process.stdout.write(line, done); } catch (error) { done(error); }
    });
    pending.add(published); void published.then(() => pending.delete(published), () => pending.delete(published));
    await bounded(published, 5000);
    if (stopping) throw fail('aborted');
    preparation = prepareBrowserKernelPrivateBrokerServer({ stream, local, handler(binding, kind, bytes, signal) {
      if (stopping) throw fail('aborted');
      if (!session) session = createBrowserKernelPrivateBrokerGuestSession(binding);
      return session.handle(kind, bytes, signal);
    } });
    const prepared = await preparation; carrier = prepared.carrier;
    if (stopping) carrier.stop();
    const closure = await carrier.closed;
    await bounded(destroy(), 20000);
    return closure.code === 'browser_kernel_private_broker_stream_close_response'
      && !listenerErrored && listenerReaped && listenerExitCode === 0 && listenerExitSignal === null ? 0 : 70;
  } catch (error) {
    retain(error);
    try { await bounded(destroy(), 20000); } catch { throw retained(); }
    return 70;
  } finally {
    process.off('SIGTERM', stop); process.off('SIGINT', stop);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 2) process.exitCode = 70;
  else runBrowserKernelPrivateInstalledBridgeServiceProcess().then(code => { process.exitCode = code; }, error => {
    // A failed cleanup is a retained resource graph, not just integer 71.
    const held = Object.freeze({ error, owner: browserKernelProductRuntimeBundleSourceRecoveryOwner(error) });
    QUARANTINED.add(held);
    const hold = setInterval(() => {}, 60000);
    let recovering = false;
    const recover = () => {
      // An explicit service-manager signal may retry cleanup, never ingress.
      // No periodic retries and no default signal exit losing the owner.
      if (recovering || !held.owner) return;
      recovering = true;
      void held.owner.destroy().then(() => {
        QUARANTINED.delete(held); clearInterval(hold);
        process.off('SIGTERM', recover); process.off('SIGINT', recover); process.exitCode = 70;
      }, () => { recovering = false; });
    };
    process.on('SIGTERM', recover); process.on('SIGINT', recover);
  });
}
