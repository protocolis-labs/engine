// Trusted producer composition, not a public launch API or a credential broker.
// The actual installed launcher is the sole source of VM/service identity.
// A producer first observes listening, explicitly binds its committed request,
// and only after preparation supplies the original fresh binary activation.
import { createHash } from 'node:crypto';
import { beginBrowserKernelPrivateInstalledVZHostTransport } from './browser-kernel-private-installed-vz-host-transport.mjs';
import { prepareBrowserKernelPrivateBrokerHostEndpoints } from './browser-kernel-private-broker-host-endpoints.mjs';
import { snapshotBrowserKernelPrivateBrokerBridgeBinding } from './browser-kernel-private-broker-bridge-binding.mjs';
import { BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256 } from './browser-kernel-private-broker-factor-wire.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const failure = suffix => Object.assign(new Error('private installed host owner failed'), {
  code: `browser_kernel_private_installed_host_owner_${suffix}`, state: 'unknown', automaticRedispatch: false,
});

export function beginBrowserKernelPrivateInstalledHostOwner() {
  if (arguments.length !== 0) throw failure('invalid');
  let startup = null, launchFlight = null, transport = null, session = null, endpoints = null, binding = null;
  let state = 'launching', guestReceipt = null, physicalReceipt = null;
  let cleanupFlight = null, closeFlight = null, endpointFlight = null, endpointRecovery = null, transportFlight = null;
  let transportRecovery = null;
  let endpointsClosed = false;
  const work = new Set(), nested = new Map(), ownErrors = new WeakSet();
  const owner = Object.freeze({ destroy });
  const retained = suffix => {
    const error = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(failure(suffix), owner);
    ownErrors.add(error); return error;
  };
  const remember = error => {
    if (ownErrors.has(error)) return;
    const recovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    // Recovery handles wrap their destroy function; raw function identity is
    // not an owner identity. Known resource slots retain their exact wrapper.
    if (recovery && recovery !== transportRecovery && recovery !== endpointRecovery) {
      nested.set(recovery.destroy, recovery);
    }
  };
  const track = promise => {
    work.add(promise);
    void promise.then(() => work.delete(promise), () => work.delete(promise));
    return promise;
  };
  const terminal = (suffix, error) => {
    remember(error); state = 'failed';
    const safe = retained(suffix);
    // Do not wait on ourselves: destroy waits the exact stage promise below.
    void destroy().catch(() => {});
    return safe;
  };

  function beginEndpointCleanup() {
    if (!endpoints || endpointsClosed || endpointFlight) return;
    // close() synchronously prevents a concurrent enable from admitting work.
    // A failed operation may still have successfully released its resources:
    // use the retained resource owner on retry, not the terminal operation.
    const target = endpointRecovery;
    endpointFlight = (async () => {
      try {
        if (target) await target.destroy(); else await endpoints.close();
        endpointsClosed = true; endpointRecovery = null;
      } catch (error) {
        endpointRecovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(error) ?? target;
        // This resource is now owned by the endpoint retry slot. Do not also
        // retry it from the general nested set and then replay that success.
        if (endpointRecovery) nested.delete(endpointRecovery.destroy);
        throw error;
      }
    })();
    void endpointFlight.catch(() => {});
  }

  function destroy() {
    if (arguments.length !== 0) return Promise.reject(failure('invalid'));
    if (cleanupFlight) return cleanupFlight;
    state = 'destroying'; beginEndpointCleanup();
    // Destructive cancellation must interrupt the carrier while the endpoints
    // drain their native callbacks; waiting for their in-flight control request
    // first would defer cancellation for its entire 180-second response budget.
    // Normal close never takes this path until it fails or is explicitly aborted.
    const physicalOwner = transport ?? startup;
    if (physicalOwner && !physicalReceipt && !transportFlight) {
      transportFlight = physicalOwner.destroy().then(receipt => { physicalReceipt = receipt; transportRecovery = null; });
      void transportFlight.catch(() => {});
    }
    cleanupFlight = (async () => {
      // Preparation/activation can return a resource after cancellation. They
      // stay owned until observed here; none can publish readiness afterward.
      await Promise.allSettled([...work, ...(launchFlight ? [launchFlight] : [])]);
      beginEndpointCleanup();
      const failures = [];
      if (endpointFlight) {
        try { await endpointFlight; } catch (error) { failures.push(error); }
        endpointFlight = null;
      }
      // An endpoint-path quarantine cannot strand the actual native child.
      // This is physical cleanup, never a substitute guest-close receipt.
      if (transportFlight) {
        try { await transportFlight; }
        catch (error) {
          failures.push(error);
          transportRecovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(error) ?? transportRecovery;
          // The actual physical handle remains this slot's retry authority and
          // returns its receipt. Do not also retry its wrapped destroy through
          // the generic set, then replay that success from this slot later.
          if (transportRecovery) nested.delete(transportRecovery.destroy);
        }
        transportFlight = null;
      }
      for (const [key, recovery] of [...nested]) {
        if (recovery === transportRecovery) { nested.delete(key); continue; }
        try { await recovery.destroy(); nested.delete(key); }
        catch (error) { failures.push(error); }
      }
      if (failures.length) throw retained('cleanup_pending');
      state = 'destroyed';
      return Object.freeze({ schema: 'apc-private-installed-host-owner-destroyed.v1',
        endpointsClosed: endpoints === null || endpointsClosed, hostTransport: physicalReceipt,
        guestChild: guestReceipt?.brokerChild ?? null,
        ownerSettled: false, serviceParentSettled: false, automaticRedispatch: false });
    })().finally(() => { cleanupFlight = null; });
    return cleanupFlight;
  }

  async function prepare(value) {
    if (arguments.length !== 1 || state !== 'listening') throw failure('prepare');
    state = 'preparing';
    const pending = (async () => {
      try {
        // Snapshot before the first await. This explicit two-bootstrap mapping
        // is never silently synthesized from an old same-host bootstrap.
        binding = snapshotBrowserKernelPrivateBrokerBridgeBinding(value);
        session = await transport.prepare(binding);
        if (state !== 'preparing') throw failure('closed');
        endpoints = await prepareBrowserKernelPrivateBrokerHostEndpoints({ binding, request: session.request });
        if (state !== 'preparing') throw failure('closed');
        transport.assertCurrent();
        state = 'prepared';
        const prepared = Object.freeze({ schema: 'apc-private-installed-host-owner-prepared.v1',
          bindingSha256: session.bindingSha256, vmGeneration: binding.vmGeneration,
          serviceGeneration: binding.serviceGeneration, deploymentSha256: binding.deploymentSha256,
          ownerGenerationSha256: sha(binding.serviceGeneration),
          factorChannelContractSha256: BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256,
          credentialAccepted: false, browserAuthority: false });
        return Object.freeze({ prepared, activate, close, destroy });
      } catch (error) { throw terminal('prepare', error); }
    })();
    return track(pending);
  }

  function activate(value) {
    if (arguments.length !== 1 || state !== 'prepared') return Promise.reject(failure('activation'));
    state = 'activating';
    const pending = (async () => {
      try {
        // No await before the existing encoder captures these borrowed bytes.
        // No credential callback, JSON conversion, retained copy or model call.
        const guestBridgeReady = await session.activate(value);
        if (state !== 'activating') throw failure('closed');
        transport.assertCurrent();
        await endpoints.enable();
        if (state !== 'activating') throw failure('closed');
        transport.assertCurrent();
        state = 'ready';
        const host = binding.hostBootstrap;
        const hostReady = Object.freeze({ schema: 'apc-private-installed-host-endpoints-ready.v1',
          readyNonceSha256: host.readyNonceSha256, ownerGenerationSha256: sha(binding.serviceGeneration),
          coordinatorSocketSha256: sha(host.coordinatorOptions.socketPath), factorSocketSha256: sha(host.factorSocketPath),
          factorChannelContractSha256: BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256,
          privateValuesIncluded: false, browserAuthority: false });
        // Host hashes describe real newly enabled Mac listeners; the original
        // guest readiness remains intact, not relabelled as those listeners.
        return Object.freeze({ schema: 'apc-private-installed-host-owner-ready.v1',
          bindingSha256: session.bindingSha256, hostReady, guestBridgeReady,
          paths: endpoints.paths, browserAuthority: false });
      } catch (error) { throw terminal('activation', error); }
    })();
    return track(pending);
  }

  function close() {
    if (arguments.length !== 0) return Promise.reject(failure('invalid'));
    if (closeFlight) return closeFlight;
    if (state !== 'ready') return Promise.reject(failure('close'));
    state = 'closing';
    closeFlight = track((async () => {
      try {
        // Normal close drains the existing original-wire response before the
        // bridge close request. It never races a physical transport destroy.
        try { await endpoints.quiesce(); endpointsClosed = true; }
        catch (error) {
          endpointRecovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
          throw error;
        }
        if (state !== 'closing') throw failure('closed');
        guestReceipt = await session.close();
        // Retain the completed guest receipt before observing physical close.
        // A slow or failed native reap cannot erase that narrower evidence.
        physicalReceipt = await transport.destroy();
        if (state !== 'closing') throw failure('closed');
        state = 'closed';
        return Object.freeze({ schema: 'apc-private-installed-host-owner-closed.v1',
          bindingSha256: session.bindingSha256, endpointsClosed: true,
          guestChild: guestReceipt.brokerChild, hostTransport: physicalReceipt,
          ownerSettled: false, serviceParentSettled: false, automaticRedispatch: false });
      } catch (error) { throw terminal('close', error); }
    })());
    return closeFlight;
  }

  launchFlight = (async () => {
    try {
      // Own cancellation before the boot wait. Parent EOF must not leave the
      // native VM running until the 180-second readiness budget expires.
      startup = beginBrowserKernelPrivateInstalledVZHostTransport();
      transport = await startup.ready;
      if (state !== 'launching') throw failure('closed');
      state = 'listening';
      return Object.freeze({ listening: transport.listening, prepare, destroy });
    } catch (error) { throw terminal('launch', error); }
  })();
  void launchFlight.catch(() => {});
  return Object.freeze({ ready: launchFlight, destroy });
}

export async function launchBrowserKernelPrivateInstalledHostOwner() {
  if (arguments.length !== 0) throw failure('invalid');
  return await beginBrowserKernelPrivateInstalledHostOwner().ready;
}
