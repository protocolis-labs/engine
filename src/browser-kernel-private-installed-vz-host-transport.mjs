// Trusted in-process Mac producer composition only. This owns the actual fixed
// launcher and FD3; callers cannot supply a process, peer, socket, executable,
// VM, credential supplier or readiness transcript. Preparation is credential-
// free. The original host-session remains the only binary activation path.
import { spawn } from 'node:child_process';
import { Socket } from 'node:net';
import { readBrowserKernelPrivateInstalledVZLaunchRelease } from './browser-kernel-private-installed-vz-launch-release.mjs';
import { createBrowserKernelPrivateVZLauncherEventObserver } from './browser-kernel-private-vz-launcher-events.mjs';
import { snapshotBrowserKernelPrivateBrokerBridgeBinding } from './browser-kernel-private-broker-bridge-binding.mjs';
import { prepareBrowserKernelPrivateBrokerHostSession } from './browser-kernel-private-broker-host-session.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const ENTRY = '/opt/apc/host/bin/apc-vz-host-launcher';
const BOOT_DEADLINE_MS = 180000, CLEANUP_OBSERVATION_MS = 20000;
const failure = suffix => Object.assign(new Error('private installed VZ host transport failed'), {
  code: `browser_kernel_private_installed_vz_host_transport_${suffix}`,
  state: 'unknown', automaticRedispatch: false,
});
const sameRelease = (left, right) => ['deploymentSha256', 'hostCodeUniqueBase64', 'launcherPath',
  'launcherSha256', 'manifestSha256'].every(key => left[key] === right[key]);

function sameListening(binding, listening) {
  const guest = binding.guestBootstrap, coordinator = guest.coordinatorOptions;
  return binding.vmGeneration === listening.vmGeneration
    && binding.serviceGeneration === listening.serviceGeneration
    && binding.deploymentSha256 === listening.deploymentSha256
    && coordinator.ownerGeneration === listening.serviceGeneration
    && binding.hostBootstrap.coordinatorOptions.ownerGeneration === listening.serviceGeneration
    && coordinator.socketPath === listening.coordinatorSocketPath
    && coordinator.journalPath === listening.journalPath && coordinator.keyPath === listening.keyPath
    && guest.factorSocketPath === listening.factorSocketPath;
}

/** Eagerly owns one installed launcher and FD3 before returning a cancellable
 * handle. There are no credentials in this phase and no public application
 * launch authority. */
export function beginBrowserKernelPrivateInstalledVZHostTransport() {
  if (arguments.length !== 0) throw failure('invalid');
  // Before spawn: fixed installed manifest, native file and ancestor checks.
  // Installation identity is not inferred from the later stdout assertion.
  const release = readBrowserKernelPrivateInstalledVZLaunchRelease();
  if (release.launcherPath !== ENTRY) throw failure('release');
  const observer = createBrowserKernelPrivateVZLauncherEventObserver();
  let child = null, stream = null, exited = false, exitResult = null, failed = false;
  let launcherStarted = false, spawnFailureObserved = false;
  let session = null, preparationFlight = null, nestedCleanup = null, prepareIssued = false;
  let shutdown = null, cleanupFlight = null;
  let preparationObserved = false, sessionCleaned = false, cleanedNestedOwner = null;
  let carrierCloseIssued = false;
  let readyResolved = false, closing = false, guestClosing = false, bootTimer = null;
  let resolveReady, rejectReady, resolveExit;
  const ready = new Promise((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
  void ready.catch(() => {});
  const exit = new Promise(resolve => { resolveExit = resolve; });

  const retained = (suffix, cause = null) => {
    const error = failure(suffix);
    // Carry the actual nested cleanup owner, not serialized lifecycle claims.
    if (cause) nestedCleanup ??= browserKernelProductRuntimeBundleSourceRecoveryOwner(cause);
    return retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error, Object.freeze({ destroy }));
  };

  function fail(suffix, cause = null) {
    if (failed) return;
    failed = true; clearTimeout(bootTimer);
    const error = retained(suffix, cause);
    rejectReady(error);
    // EOF is the source-owned close request. Never kill a numeric PID or the
    // active VM owner from JS; the native launcher retains its own exact child.
    void destroy().catch(() => {});
  }

  function destroy() {
    if (arguments.length !== 0) return Promise.reject(failure('invalid'));
    if (cleanupFlight) return cleanupFlight;
    closing = true; clearTimeout(bootTimer);
    // Logical cancellation must not await the native child's eventual exit.
    // Keep physical teardown separately owned below; rejecting ready neither
    // proves reaping nor shortens that retained observation.
    if (!readyResolved) rejectReady(retained('closed'));
    if (!shutdown) {
      const attempt = (async () => {
        if (!session && !carrierCloseIssued) { stream?.destroy(); carrierCloseIssued = true; }
        // A preparation write may still own its bytes when stdout/FD3 fails.
        // Await that exact attempt and its native cleanup owner before claiming
        // this parent's transport closure, even if its child already exited.
        if (preparationFlight && !preparationObserved) {
          try { session = await preparationFlight; }
          catch (error) { nestedCleanup ??= browserKernelProductRuntimeBundleSourceRecoveryOwner(error); }
          preparationObserved = true;
        }
        if (session && !sessionCleaned) { await session.destroy(); sessionCleaned = true; }
        if (nestedCleanup && cleanedNestedOwner !== nestedCleanup) {
          await nestedCleanup.destroy(); cleanedNestedOwner = nestedCleanup;
        }
        if (child) await exit;
        const observation = observer.snapshot();
        // Parent exit alone cannot prove its native host was reaped. A crash
        // without the owned-child receipt remains unknown, even after EOF.
        if (child && (exitResult?.signal !== null
          || (launcherStarted ? !observation.childReaped : !spawnFailureObserved))) throw failure('cleanup_unknown');
        return Object.freeze({ schema: 'apc-private-installed-vz-host-transport-closed.v1',
          launcherExited: launcherStarted, launcherExitCode: exitResult?.code ?? null,
          nativeHostChildReaped: observation.childReaped, nativeHostWaitStatus: observation.waitStatus,
          serviceParentSettled: false, ownerSettled: false, automaticRedispatch: false });
      })();
      // An observation timeout keeps this exact attempt alive. A rejected
      // cleanup stage, however, must remain retryable through its actual owner;
      // never turn a transient nested failure into a permanently rejected latch.
      // Completed stages are retained above and are not replayed on recovery.
      shutdown = attempt.catch(error => {
        shutdown = null;
        throw retained('cleanup_unknown', error);
      });
      void shutdown.catch(() => {});
    }
    let timer;
    cleanupFlight = Promise.race([shutdown, new Promise((_resolve, reject) => {
      timer = setTimeout(() => reject(retained('cleanup_pending')), CLEANUP_OBSERVATION_MS);
    })]).finally(() => { clearTimeout(timer); cleanupFlight = null; });
    return cleanupFlight;
  }

  try {
    child = spawn(ENTRY, [], { cwd: '/', shell: false, detached: false, windowsHide: true,
      env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' },
      stdio: ['ignore', 'pipe', 'ignore', 'pipe'] });
    launcherStarted = Number.isSafeInteger(child.pid) && child.pid > 0;
    child.once('error', () => {
      // A real exec failure produces a ChildProcess object but allocates no
      // launcher PID. Require both that failure event and actual close below;
      // never demand a native-host reap for a launcher which did not execute.
      if (!launcherStarted && child.pid === undefined) spawnFailureObserved = true;
      fail('spawn');
    });
    child.once('close', (code, signal) => {
      exited = true; exitResult = Object.freeze({ code, signal }); resolveExit(exitResult);
      if ((!closing && !guestClosing) || !readyResolved) fail('exit');
    });
    stream = child.stdio[3];
    if (!Number.isSafeInteger(child.pid) || child.pid < 1 || !(stream instanceof Socket)
      || Object.getPrototypeOf(stream) !== Socket.prototype || !child.stdout) throw failure('spawn');
    stream.once('error', () => fail('carrier'));
    stream.once('close', () => { if (!closing && !guestClosing) fail('carrier'); });
    child.stdout.on('data', chunk => {
      try {
        observer.push(chunk);
        const observation = observer.snapshot();
        if (observation.deploymentSha256 !== null
          && (observation.deploymentSha256 !== release.deploymentSha256
            || observation.hostCodeIdentity !== release.hostCodeUniqueBase64)) throw failure('identity');
        if (observation.hostFailure && !closing && !guestClosing) throw failure('host');
        if (observation.ready && !readyResolved && !failed && !closing && !exited) {
          if (!sameRelease(release, readBrowserKernelPrivateInstalledVZLaunchRelease())) throw failure('release_changed');
          readyResolved = true; clearTimeout(bootTimer); resolveReady(observation.listening);
        }
      } catch (error) { fail('metadata', error); }
      // These are fixed credential-free metadata lines, not the FD3 carrier.
    });
    child.stdout.once('end', () => {
      try { observer.end(); } catch (error) { fail('metadata', error); }
      if (!readyResolved) fail('readiness');
    });
    child.stdout.once('error', () => fail('stdout'));
    bootTimer = setTimeout(() => fail('boot_deadline'), BOOT_DEADLINE_MS);
    const transportReady = ready.then(listening => {
      if (failed || exited || closing) throw retained('readiness');

      function assertCurrent() {
        if (arguments.length !== 0 || failed || exited || closing || guestClosing
          || !readyResolved || stream.destroyed || !observer.snapshot().ready) throw retained('closed');
      }

      async function prepare(value) {
        // Even an invalid first binding consumes this handle's one attempt. It
        // cannot be reused to probe a second account/target or peer generation.
        if (arguments.length !== 1 || prepareIssued || failed || exited || closing) throw failure('prepare');
        prepareIssued = true;
        try {
          const binding = snapshotBrowserKernelPrivateBrokerBridgeBinding(value);
          if (!sameListening(binding, listening)
            || !sameRelease(release, readBrowserKernelPrivateInstalledVZLaunchRelease())) throw failure('binding');
          preparationFlight = prepareBrowserKernelPrivateBrokerHostSession({ stream, binding });
          session = await preparationFlight;
          if (failed || exited || closing) throw failure('prepare');
          // No raw child or carrier is exposed. Activation still uses the
          // original host-session encoder and fresh caller-provided packets.
          const invoke = async (method, args) => {
            if (failed || exited || closing) throw retained('closed');
            try {
              if (method === 'close') guestClosing = true;
              const result = await session[method](...args);
              // This is the validated guest-supervisor receipt only. Physical
              // launcher/VM reaping is an independent retained operation via
              // destroy(); folding it into close would discard a real guest
              // receipt when the later host observation is slow or unknown.
              return result;
            }
            catch (error) { fail(method, error); throw retained(method, error); }
          };
          return Object.freeze({ bindingSha256: session.bindingSha256,
            activate: (...args) => invoke('activate', args), request: (...args) => invoke('request', args),
            close: (...args) => invoke('close', args), destroy });
        } catch (error) { fail('prepare', error); throw retained('prepare', error); }
      }
      return Object.freeze({ listening, prepare, assertCurrent, destroy });
    });
    // An early caller may destroy its handle without awaiting readiness. Keep
    // that cancellation rejection observed while still delivering it through
    // the explicit `ready` promise to a caller which does await it.
    void transportReady.catch(() => {});
    return Object.freeze({ ready: transportReady, destroy });
  } catch (error) {
    fail('launch', error);
    const rejected = Promise.reject(retained('launch', error));
    void rejected.catch(() => {});
    return Object.freeze({ ready: rejected, destroy });
  }
}

/** Compatibility wrapper for existing callers which await readiness before
 * receiving the transport object. */
export async function launchBrowserKernelPrivateInstalledVZHostTransport() {
  if (arguments.length !== 0) throw failure('invalid');
  const begun = beginBrowserKernelPrivateInstalledVZHostTransport();
  try { return await begun.ready; }
  catch (error) {
    const cause = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(failure('launch'),
      Object.freeze({ destroy: cause?.destroy ?? begun.destroy }));
  }
}
