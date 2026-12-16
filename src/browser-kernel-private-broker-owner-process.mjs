// Fixed broker-owner lifecycle entrypoint. This composes only the private
// same-host ingress; it does not turn a macOS pipe into Linux custody or
// establish upstream broker identity. The fixed launcher enforces its host.
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';
import { runBrowserKernelPrivateBrokerOwnerIngress } from './browser-kernel-private-broker-owner-ingress.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

// The service composition needs observed settlement, not an integer exit code
// mistaken for a cleanup receipt. Keep the original recovery owner reachable
// when cleanup fails; no new credential or operation dispatch is attempted.
export async function runBrowserKernelPrivateBrokerOwnerLifecycle() {
  if (arguments.length !== 0) throw Object.assign(new Error('private broker owner accepts no arguments'), {
    code: 'browser_kernel_private_broker_owner_process_invalid',
  });
  const cancellation = new AbortController();
  const signal = () => cancellation.abort();
  process.on('SIGTERM', signal); process.on('SIGINT', signal);
  let session = null, recovery = null, cleanupDone = false, closing = null;
  const destroy = () => {
    if (cleanupDone) return Promise.resolve();
    if (closing === null) closing = (async () => {
      if (session) await session.close();
      else if (recovery) await recovery.destroy();
      cleanupDone = true;
    })().catch(error => { closing = null; throw error; });
    return closing;
  };
  try {
    session = await runBrowserKernelPrivateBrokerOwnerIngress({ signal: cancellation.signal });
    if (!session || !types.isPromise(session.closed)) throw new Error('private owner lifecycle unavailable');
    // A successful startup/listener is not completion. Remain the resource
    // owner until the ingress observes actual coordinator/factor/FD cleanup.
    await session.closed;
    return Object.freeze({ exitCode: 0, settled: true, recovery: null });
  } catch (error) {
    recovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    try {
      await destroy();
    } catch {
      return Object.freeze({ exitCode: 71, settled: false, recovery: Object.freeze({ destroy }) });
    }
    return Object.freeze({ exitCode: 70, settled: true, recovery: null });
  } finally {
    process.off('SIGTERM', signal); process.off('SIGINT', signal);
  }
}

// Preserve the existing single-process CLI result contract. A service manager
// composing another resource owner must use the lifecycle function above.
export async function runBrowserKernelPrivateBrokerOwnerProcess() {
  if (arguments.length !== 0) throw Object.assign(new Error('private broker owner accepts no arguments'), {
    code: 'browser_kernel_private_broker_owner_process_invalid',
  });
  return (await runBrowserKernelPrivateBrokerOwnerLifecycle()).exitCode;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 2) process.exitCode = 70;
  else runBrowserKernelPrivateBrokerOwnerProcess().then(code => { process.exitCode = code; }, () => { process.exitCode = 71; });
}
