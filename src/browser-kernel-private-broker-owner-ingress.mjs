// Same-host private composition for the external broker's fixed FD3-6 ABI.
// It is NOT a macOS-to-Linux descriptor bridge, broker identity verifier, or
// public CLI activation. The installed launcher still checks its Linux host.
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { claimBrowserKernelPrivateBrokerDescriptors } from './browser-kernel-private-broker-descriptors.mjs';
import { decodeBrowserKernelPrivateBrokerBootstrap } from './browser-kernel-private-broker-bootstrap.mjs';
import { prepareBrowserKernelPrivateInstalledCoordinator, waitBrowserKernelPrivateInstalledCoordinatorStop,
  closeBrowserKernelPrivateInstalledCoordinatorAfterResponses } from './browser-kernel-private-installed-coordinator.mjs';
import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { createBrowserKernelPrivateOwnerFormTransfer, destroyBrowserKernelPrivateOwnerFormTransfer,
  snapshotBrowserKernelPrivateOwnerRequest } from './browser-kernel-private-owner-form-transfer.mjs';
import { EphemeralFormCredential } from './credential-packet.mjs';
import { startBrowserKernelPrivateBrokerFactorChannel } from './browser-kernel-private-broker-factor-channel.mjs';
import { BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256 } from './browser-kernel-private-broker-factor-wire.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
  browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const MONOTONIC_NOW = performance.now.bind(performance);
const WALL_NOW = Date.now.bind(Date);
const sha = value => createHash('sha256').update(value).digest('hex');
const DESTROY_CREDENTIAL = EphemeralFormCredential.prototype.destroy;
const ABORTED = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
const ADD_EVENT = EventTarget.prototype.addEventListener, REMOVE_EVENT = EventTarget.prototype.removeEventListener;
const failure = suffix => Object.assign(new Error('private broker owner ingress failed'), {
  code: `browser_kernel_private_broker_ingress_${suffix}`, state: 'unknown', automaticRedispatch: false,
});

export async function runBrowserKernelPrivateBrokerOwnerIngress(value) {
  if (arguments.length > 1) throw failure('invalid');
  let outerSignal = null;
  if (arguments.length === 1) {
    const input = snapshotBrowserKernelExactShallowRecord(value, ['signal'], {
      fail: () => { throw failure('invalid'); }, code: 'browser_kernel_private_broker_ingress_invalid', field: 'private ingress cancellation',
    });
    if (types.isProxy(input.signal)) throw failure('invalid');
    let aborted;
    try { aborted = Reflect.apply(ABORTED, input.signal, []); }
    catch { throw failure('invalid'); }
    if (aborted) throw failure('aborted');
    outerSignal = input.signal;
  }
  // Every descriptor generation is captured and reserved before the first
  // await. Raw descriptor integers are never passed to the installed child.
  const inherited = claimBrowserKernelPrivateBrokerDescriptors();
  // The broker kills unready children at 30s. Reserve up to 17s for the
  // launcher's process reap AND pending-write release, plus 5s overhead.
  // This same-host budget still requires installed timing qualification;
  // module loading precedes this clock and is not a measured cold gate.
  const began = MONOTONIC_NOW(), readyDeadline = began + 8000;
  const cancellation = new AbortController();
  const startupTimer = setTimeout(() => cancellation.abort(), 8000);
  let stopping = false, closed = false, closing = null, cleanupWork = null, lifetime = null, drainResponses = false;
  let resolveClosed, rejectClosed;
  const closedObservation = new Promise((resolve, reject) => { resolveClosed = resolve; rejectClosed = reject; });
  void closedObservation.catch(() => {});
  let abortPending;
  const abortObserved = new Promise((_resolve, reject) => { abortPending = () => reject(failure('aborted')); });
  void abortObserved.catch(() => {});
  Reflect.apply(ADD_EVENT, cancellation.signal, ['abort', abortPending, { once: true }]);
  let prepared = null, coordinator = null, factorChannel = null;
  let key = null, bootstrapBytes = null, credential = null, transfer = null;
  const pending = new Set(), nestedRecovery = new Set();
  const retainNested = error => {
    const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    if (owner) nestedRecovery.add(owner);
  };
  const track = promise => {
    pending.add(promise);
    void promise.then(() => pending.delete(promise), error => { pending.delete(promise); retainNested(error); });
    return promise;
  };
  const current = deadline => {
    if (stopping || cancellation.signal.aborted || MONOTONIC_NOW() >= deadline) throw failure('deadline');
  };
  const bounded = async (promise, deadline = readyDeadline) => {
    let timer;
    const observed = track(promise);
    try {
      current(deadline);
      const result = await Promise.race([observed, abortObserved, new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(failure('deadline')), Math.max(1, deadline - MONOTONIC_NOW()));
      })]);
      current(deadline);
      return result;
    } finally { clearTimeout(timer); }
  };
  const erase = () => {
    key?.fill(0); key = null;
    bootstrapBytes?.fill(0); bootstrapBytes = null;
    if (credential) { Reflect.apply(DESTROY_CREDENTIAL, credential, []); credential = null; }
    if (transfer) { destroyBrowserKernelPrivateOwnerFormTransfer(transfer); transfer = null; }
  };
  const close = () => {
    stopping = true; cancellation.abort(); clearTimeout(startupTimer); clearTimeout(lifetime); erase();
    if (closed) return Promise.resolve();
    if (closing) return closing;
    // Cancel owned work immediately. Keep FD6 open until owner cleanup settles:
    // premature EOF asks the broker to SIGKILL this resource-owning process.
    if (!cleanupWork) cleanupWork = (async () => {
      const failures = [];
      const capturedPrepared = prepared;
      const preparedClosed = capturedPrepared ? (drainResponses && coordinator
        ? closeBrowserKernelPrivateInstalledCoordinatorAfterResponses(coordinator) : capturedPrepared.close()) : null;
      void preparedClosed?.catch(() => {});
      if (pending.size) await Promise.allSettled([...pending]);
      erase(); // A late read may have returned private bytes during shutdown.
      if (factorChannel) { try { await factorChannel.close(); } catch (error) { failures.push(error); retainNested(error); } }
      if (prepared) { try { await (capturedPrepared === prepared ? preparedClosed : prepared.close()); } catch (error) { failures.push(error); retainNested(error); } }
      for (const owner of [...nestedRecovery]) {
        try { await owner.destroy(); nestedRecovery.delete(owner); } catch (error) { failures.push(error); }
      }
      if (failures.length) throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(
        failure('cleanup_pending'), Object.freeze({ destroy: close }));
      // Only observed owned cleanup permits broker-visible EOF. This also
      // closes/wipes any unconsumed inherited credential/key generations.
      try { await inherited.close(); }
      catch { throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(
        failure('cleanup_pending'), Object.freeze({ destroy: close })); }
      closed = true;
      if (outerSignal) Reflect.apply(REMOVE_EVENT, outerSignal, ['abort', outerAbort]);
      resolveClosed();
    })().catch(error => { rejectClosed(error); throw error; })
      .finally(() => { cleanupWork = null; });
    let deadline;
    // Bound the caller's wait without cancelling or forgetting the actual
    // cleanup. The exact late child/stream remains owned by cleanupWork, and
    // an explicit retry observes the same work rather than starting it twice.
    closing = Promise.race([cleanupWork, new Promise((_resolve, reject) => {
      deadline = setTimeout(() => reject(retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(
        failure('cleanup_pending'), Object.freeze({ destroy: close }))), 5000);
    })]).finally(() => { clearTimeout(deadline); closing = null; });
    return closing;
  };
  const outerAbort = () => { void close().catch(() => {}); };
  if (outerSignal) Reflect.apply(ADD_EVENT, outerSignal, ['abort', outerAbort, { once: true }]);

  try {
    // Read both bounded one-way descriptors in parallel. Neither grants
    // browser authority, and the factor key never becomes JSON or argv.
    await bounded(Promise.all([
      track(inherited.readBootstrap().then(value => { bootstrapBytes = value; })),
      track(inherited.readKey().then(value => { key = value; })),
    ]));
    const bootstrap = decodeBrowserKernelPrivateBrokerBootstrap(bootstrapBytes);
    bootstrapBytes.fill(0); bootstrapBytes = null;
    const request = snapshotBrowserKernelPrivateOwnerRequest({
      schema: 'apc-private-owner-committed-start.v1',
      // A stable flow reservation prevents a process restart from assigning a
      // fresh request identity to the same already-dispatched external flow.
      requestId: bootstrap.expectedStart.flowId, expectedStart: bootstrap.expectedStart,
    });
    await bounded(prepareBrowserKernelPrivateInstalledCoordinator({ request,
      coordinatorOptions: bootstrap.coordinatorOptions, signal: cancellation.signal }).then(value => { prepared = value; }));
    current(readyDeadline);
    // The kernel may buffer FD3 while initialization occurs. Start the short
    // credential read/transfer lifetime only after preparation is complete.
    await bounded(inherited.readForm({ credentialRef: bootstrap.credentialRef,
      expiresAtMs: WALL_NOW() + Math.min(4500, Math.max(1, Math.floor(readyDeadline - MONOTONIC_NOW()))) })
      .then(value => { credential = value; }));
    transfer = createBrowserKernelPrivateOwnerFormTransfer({ request, credential });
    credential = null;
    await bounded(prepared.accept(transfer).then(value => { coordinator = value; }));
    transfer = null;
    void waitBrowserKernelPrivateInstalledCoordinatorStop(coordinator).then(() => {
      drainResponses = true;
      void close().catch(() => {});
    });
    await bounded(startBrowserKernelPrivateBrokerFactorChannel({ socketPath: bootstrap.factorSocketPath,
      key, coordinator }).then(value => { factorChannel = value; }));
    key.fill(0); key = null; // The factor receiver now owns its private copy.
    current(readyDeadline);
    const ready = Buffer.from(canonicalJson({
      schema: 'apc-browser-kernel-product-owner-ready.v1', status: 'listening',
      readyNonceSha256: bootstrap.readyNonceSha256,
      ownerGenerationSha256: sha(bootstrap.coordinatorOptions.ownerGeneration),
      coordinatorSocketSha256: sha(bootstrap.coordinatorOptions.socketPath),
      factorSocketSha256: sha(bootstrap.factorSocketPath),
      // Honest new contract identity. An old broker pin must reject it until
      // separately qualified/deployed; never substitute a historical hash.
      factorChannelContractSha256: BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256,
      privateValuesIncluded: false, browserAuthority: false,
    }));
    try { await bounded(inherited.writeReady(ready)); } finally { ready.fill(0); }
    clearTimeout(startupTimer);
    lifetime = setTimeout(() => { void close().catch(() => {}); }, Math.max(1, began + 300000 - MONOTONIC_NOW()));
    lifetime.unref();
    return Object.freeze({ flowId: bootstrap.expectedStart.flowId, close, closed: closedObservation });
  } catch (error) {
    retainNested(error);
    const safe = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(failure('startup_failed'), Object.freeze({ destroy: close }));
    // No false readiness, replay, or lost late child. Cleanup remains reachable
    // even if preparation outlives the external broker's readiness deadline.
    void close().catch(() => {});
    throw safe;
  }
}
