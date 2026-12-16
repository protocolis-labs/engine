// Private, one-flow-per-service-generation final ExecStart entrypoint. No new
// public launch surface. The trusted same-kernel producer must already own and
// supply the original FD3–6 generation; this is NOT the Mac/Linux relay.
import process from 'node:process';
import { types } from 'node:util';
import { fileURLToPath } from 'node:url';
import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { prepareBrowserKernelPrivateInstalledServiceCgroup } from './browser-kernel-private-installed-service-cgroup.mjs';
import { runBrowserKernelPrivateBrokerOwnerLifecycle } from './browser-kernel-private-broker-owner-process.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';

function unproved(owner) {
  return retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(Object.assign(new Error('private service cleanup unproved'), {
    code: 'browser_kernel_private_installed_service_process_cleanup_unproved',
  }), Object.freeze({ destroy() { return owner.destroy(); } }));
}

function settlement(value) {
  const invalid = () => { throw new Error('private broker settlement invalid'); };
  try {
    // Recovery is a same-process resource capability, not JSON/plain data.
    const result = snapshotBrowserKernelExactShallowRecord(value, ['exitCode', 'settled', 'recovery'], {
      fail: invalid, code: 'browser_kernel_private_installed_service_process_cleanup_unproved', field: 'broker settlement',
    });
    if ([0, 70].includes(result.exitCode) && result.settled === true && result.recovery === null) return result;
    if (result.exitCode === 71 && result.settled === false) {
      const recovery = snapshotBrowserKernelExactShallowRecord(result.recovery, ['destroy'], {
        fail: invalid, code: 'browser_kernel_private_installed_service_process_cleanup_unproved', field: 'broker recovery',
      });
      if (typeof recovery.destroy === 'function' && !types.isProxy(recovery.destroy)) return result;
    }
  } catch { /* A malformed observation grants no cleanup permission. */ }
  return null;
}

function orderedRecovery(nested, parent) {
  let nestedSettled = false, closed = false, closing = null;
  return Object.freeze({ destroy() {
    if (closed) return Promise.resolve();
    if (closing === null) closing = (async () => {
      if (!nestedSettled) {
        if (!nested || typeof nested.destroy !== 'function') throw new Error('private broker settlement unavailable');
        await nested.destroy(); nestedSettled = true;
      }
      await parent.destroy(); closed = true;
    })().catch(error => { closing = null; throw error; });
    return closing;
  } });
}

export async function runBrowserKernelPrivateInstalledServiceProcess() {
  if (arguments.length !== 0) throw Object.assign(new Error('private service accepts no arguments'), {
    code: 'browser_kernel_private_installed_service_process_invalid',
  });
  let parent = null;
  try {
    parent = prepareBrowserKernelPrivateInstalledServiceCgroup();
  } catch (error) {
    const retained = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    try { await retained?.destroy(); } catch { throw unproved(retained); }
    return 70;
  }
  // Setup is synchronous and precedes credential reads. Reuse the original
  // ingress, cancellation, coordinator, child launcher and settlement path.
  let outcome;
  try { outcome = settlement(await runBrowserKernelPrivateBrokerOwnerLifecycle()); }
  catch (error) {
    const nested = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    // Unexpected unowned failure is not a permit to remove the shared tree.
    // Keep the original parent reachable even if only the service manager can
    // settle this generation. No ingress/credential/operation retry is offered.
    throw unproved(orderedRecovery(nested, parent));
  }
  if (outcome?.settled !== true || ![0, 70].includes(outcome.exitCode) || outcome.recovery !== null) {
    const nested = outcome?.settled === false && outcome.exitCode === 71 ? outcome.recovery : null;
    throw unproved(orderedRecovery(nested, parent));
  }
  try { await parent.destroy(); } catch { throw unproved(parent); }
  return outcome.exitCode;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 2) process.exitCode = 70;
  else runBrowserKernelPrivateInstalledServiceProcess().then(code => { process.exitCode = code; }, () => { process.exitCode = 71; });
}
