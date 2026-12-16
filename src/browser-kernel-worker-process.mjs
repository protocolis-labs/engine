import { BrowserKernelWorkerEntrypoint } from './browser-kernel-worker-entrypoint.mjs';
import process from 'node:process';
import { readBrowserKernelGuardianReleaseRuntime } from './browser-kernel-guardian-release-runtime.mjs';
import {
  BROWSER_KERNEL_ARM_RELEASE,
  readBrowserKernelArmReleaseRuntime,
} from './browser-kernel-arm-release.mjs';
import {
  BrowserKernelWorkerProcessError,
  readBrowserKernelWorkerBootstrap,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

export {
  BROWSER_KERNEL_NO_AUTH_READ_R3_BROWSER_BINARY_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_CONTRACT_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_CONTROLLER_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENTRYPOINT_SOURCE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_POLICY_SOURCE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
  BrowserKernelWorkerProcessError,
  createBrowserKernelNoAuthReadR3WorkerBootstrap,
  createBrowserKernelWorkerBootstrap,
  createBrowserKernelGuardianWorkerBootstrap,
  readBrowserKernelWorkerBootstrap,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

function fail(code, message) {
  throw new BrowserKernelWorkerProcessError(code, message);
}

async function startWorkerProcess({
  stream,
  playwright,
  clock,
  createEntrypoint,
  requireNoAuthReadR3,
}) {
  if (!playwright?.chromium || typeof createEntrypoint !== 'function') {
    fail('browser_kernel_worker_bootstrap_configuration_invalid', 'worker process ports are invalid');
  }
  // Keep pipelined private frames buffered through asynchronous ARM artifact
  // validation. Only the installed entrypoint may consume bytes after bootstrap.
  const bootstrap = await readBrowserKernelWorkerBootstrap(stream, { clock, resumeAfterRead: false });
  const noAuthReadR3 = bootstrap.schema
    === 'apc-browser-kernel-no-auth-read-r3-worker-bootstrap-payload.v1';
  const armRelease = bootstrap.schema
    === 'apc-browser-kernel-arm-worker-bootstrap-payload.v2';
  const guardianRelease = bootstrap.schema
    === 'apc-browser-kernel-guardian-worker-bootstrap-payload.v3';
  // Native guardian metadata may require a stricter launch path, never grant
  // one. Reject downgrade before any legacy ARM version-probe child can start.
  const guardianRequired = ['APC_GUARDIAN_LAUNCH_NONCE', 'APC_GUARDIAN_PROXY_PORT',
    'APC_GUARDIAN_CLEANUP_DEADLINE_MS'].some(key => process.env[key] !== undefined);
  if (guardianRequired && !guardianRelease) {
    fail('browser_kernel_worker_bootstrap_profile_refused', 'guardian worker cannot downgrade its bootstrap');
  }
  if (requireNoAuthReadR3 && !noAuthReadR3) {
    fail('browser_kernel_worker_bootstrap_profile_refused',
      'the R3 worker accepts only its no-auth bootstrap profile');
  }
  const guardianLaunchIdentity = guardianRelease
    ? await readBrowserKernelGuardianReleaseRuntime({ guardianReleaseSha256: bootstrap.guardianReleaseSha256,
      components: bootstrap.components,
      deadlineAtMs: Math.min(bootstrap.expiresAtMs, clock() + bootstrap.transportTimeoutMs) }) : null;
  if (armRelease) await readBrowserKernelArmReleaseRuntime();
  const finalNow = clock();
  if (!Number.isSafeInteger(finalNow) || finalNow < bootstrap.issuedAtMs || finalNow >= bootstrap.expiresAtMs) {
    fail('browser_kernel_worker_bootstrap_invalid', 'worker bootstrap expired during release validation');
  }
  const entrypoint = createEntrypoint({
    stream,
    components: bootstrap.components,
    playwright,
    executablePath: guardianRelease ? guardianLaunchIdentity.launchExecutable.path
      : armRelease ? BROWSER_KERNEL_ARM_RELEASE.executable.path : bootstrap.executablePath,
    guardianLaunchIdentity,
    proxyServer: bootstrap.proxyServer,
    proxyTrustSpkiSha256Base64: bootstrap.proxyTrustSpkiSha256Base64,
    environment: bootstrap.environment,
    leaseId: bootstrap.leaseId,
    targetBindingSha256: bootstrap.targetBindingSha256,
    planSha256: bootstrap.planSha256,
    allowLoopbackHttp: bootstrap.allowLoopbackHttp,
    allowedLoopbackOrigin: noAuthReadR3 ? bootstrap.targetOrigin : null,
    capabilityProfile: noAuthReadR3 ? 'no_auth_read_r3' : 'full',
    nativeReservationSha256: noAuthReadR3 ? bootstrap.nativeReservationSha256 : null,
    clock,
    transportTimeoutMs: bootstrap.transportTimeoutMs,
  });
  stream.resume();
  return entrypoint;
}

export function startBrowserKernelWorkerProcess({
  stream, playwright, clock = Date.now,
  createEntrypoint = input => new BrowserKernelWorkerEntrypoint(input),
} = {}) {
  return startWorkerProcess({
    stream, playwright, clock, createEntrypoint, requireNoAuthReadR3: false,
  });
}

export function startBrowserKernelNoAuthReadR3WorkerProcess({
  stream, playwright, clock = Date.now,
  createEntrypoint = input => new BrowserKernelWorkerEntrypoint(input),
} = {}) {
  return startWorkerProcess({
    stream, playwright, clock, createEntrypoint, requireNoAuthReadR3: true,
  });
}

export function browserKernelWorkerProcessVersion() {
  return 'b0-browser-kernel-worker-process-v1';
}
