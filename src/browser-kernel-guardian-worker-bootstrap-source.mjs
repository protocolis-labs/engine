import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE,
} from './browser-kernel-guardian-installed-release.mjs';
import {
  createInstalledBrowserKernelGuardianFirecrackerPlanSource,
} from './browser-kernel-guardian-pinned-plan.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelTargetLaunchGrant } from './browser-kernel-private-target-allocator.mjs';
import {
  createBrowserKernelGuardianWorkerBootstrap,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SPKI = /^[A-Za-z0-9+/]{43}=$/u;
const SOURCES = new WeakSet();
const RECOVERY_OWNERS = new WeakMap();
const REAL_DATE_NOW = Date.now.bind(Date);
const MAX_LAUNCH_MS = 30_000;
const REQUEST_KEYS = Object.freeze([
  'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
  'privateTransport', 'externalListenerCount', 'candidateOnly',
]);
const CONTEXT_KEYS = Object.freeze(['request', 'plan']);
const ENVIRONMENT = Object.freeze({
  profileSha256: '44abf943721e5294ef1672a79c44308ddc02cdbac14f05f053c26217aa66777e',
  locale: 'en-US', timezoneId: 'UTC', colorScheme: 'no-preference',
  reducedMotion: 'no-preference',
});

export class BrowserKernelGuardianWorkerBootstrapSourceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelGuardianWorkerBootstrapSourceError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelGuardianWorkerBootstrapSourceError(code, message);
}

function sourceError(code, message) {
  return new BrowserKernelGuardianWorkerBootstrapSourceError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

const imageRelease = BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE;
export const BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS = Object.freeze({
  // This identifies the rootfs carrying the guest worker, not the host Node
  // executable or its entrypoint source.
  workerImageSha256: imageRelease.rootfs.sha256,
  browserBinarySha256: imageRelease.release.chromiumSha256,
  controllerSha256: imageRelease.release.controllerSha256,
  contractSha256: imageRelease.release.contractSha256,
});
export const BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENT_SET_SHA256 = sha256(
  canonicalJson(BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS),
);

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_guardian_worker_bootstrap_detached',
    field,
  });
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_guardian_worker_bootstrap_detached', `${field} must be SHA-256`);
  }
  return value;
}

function checkedFlowBinding(value) {
  const binding = snapshotBrowserKernelExactRecord(value, [
    'leaseId', 'targetBindingSha256', 'proxyTrustSpkiSha256Base64',
  ], {
    fail,
    code: 'browser_kernel_guardian_worker_bootstrap_configuration_invalid',
    field: 'guardian flow bootstrap binding',
  });
  const pin = binding.proxyTrustSpkiSha256Base64;
  if (typeof binding.leaseId !== 'string' || !UUID.test(binding.leaseId)
    || typeof binding.targetBindingSha256 !== 'string' || !SHA256.test(binding.targetBindingSha256)
    || typeof pin !== 'string' || !SPKI.test(pin)
    || Buffer.from(pin, 'base64').length !== 32
    || Buffer.from(pin, 'base64').toString('base64') !== pin) {
    fail('browser_kernel_guardian_worker_bootstrap_configuration_invalid',
      'guardian flow bootstrap binding is invalid');
  }
  return Object.freeze({
    leaseId: binding.leaseId,
    targetBindingSha256: binding.targetBindingSha256,
    proxyTrustSpkiSha256Base64: pin,
  });
}

function currentNow() {
  const value = REAL_DATE_NOW();
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_guardian_worker_bootstrap_clock_invalid', 'source clock is invalid');
  }
  return value;
}

function requireCurrentDeadline(deadlineAtMs) {
  const remaining = deadlineAtMs - currentNow();
  if (!Number.isSafeInteger(remaining) || remaining < 1) {
    fail('browser_kernel_guardian_worker_bootstrap_timeout', 'guardian bootstrap deadline expired');
  }
  return remaining;
}

function checkedContext(value, nowMs, planSource) {
  const root = exact(value, CONTEXT_KEYS, 'guardian bootstrap context');
  const request = exact(root.request, REQUEST_KEYS, 'guardian bootstrap request');
  const grant = validateBrowserKernelTargetLaunchGrant(request.grant, { nowMs });
  const plan = snapshotBrowserKernelPlainData(root.plan, {
    fail,
    code: 'browser_kernel_guardian_worker_bootstrap_detached',
    field: 'guardian bootstrap plan',
  });
  const expectedRequestHash = sha256(
    `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
  );
  if (request.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || request.launchRequestSha256 !== expectedRequestHash
    || !Number.isSafeInteger(request.deadlineAtMs) || request.deadlineAtMs <= nowMs
    || request.deadlineAtMs > Math.min(nowMs + MAX_LAUNCH_MS, grant.expiresAtMs)
    || request.privateTransport !== 'single_duplex_stream'
    || request.externalListenerCount !== 0 || request.candidateOnly !== true
    || grant.componentSetSha256 !== BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENT_SET_SHA256
    || grant.imageSha256 !== BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS.workerImageSha256
    || plan?.schema !== 'apc-browser-kernel-firecracker-launch-plan.v3'
    || !UUID.test(plan.instanceId ?? '') || plan.leaseId !== grant.leaseId
    || plan.targetBindingSha256 !== request.launchRequestSha256
    || plan.guardianImageReleaseSha256 === undefined
    || planSource.verifyPlan(plan, request) !== true) {
    fail('browser_kernel_guardian_worker_bootstrap_detached',
      'guardian bootstrap context is detached from the fixed installed package');
  }
  return Object.freeze({
    request: Object.freeze({
      grant: Object.freeze({
        slotId: grant.slotId,
        leaseId: grant.leaseId,
      }),
      launchRequestSha256: request.launchRequestSha256,
      deadlineAtMs: request.deadlineAtMs,
    }),
    plan: Object.freeze({ instanceId: plan.instanceId, planSha256: digest(plan.planSha256, 'planSha256') }),
  });
}

function writeOperation(write, bytes) {
  return new Promise((resolve, reject) => {
    let completed = false;
    let writeReturned = false;
    let callbackReceived = false;
    let callbackFailure;
    const finish = () => {
      if (completed || !writeReturned || !callbackReceived) return;
      completed = true;
      if (callbackFailure) reject(callbackFailure); else resolve();
    };
    const settle = failure => {
      if (completed || callbackReceived) return;
      callbackReceived = true;
      callbackFailure = failure;
      finish();
    };
    try {
      // Writable.write's return value is deliberately ignored: it is a
      // backpressure boolean, not settlement or authorization evidence.
      write(bytes, failure => settle(failure));
      writeReturned = true;
      finish();
    } catch (error) {
      // A JavaScript throw may carry any value.  Undefined is not the
      // callback's successful no-error signal.
      completed = true;
      reject(error === undefined ? sourceError(
        'browser_kernel_guardian_worker_bootstrap_unavailable',
        'guardian worker stream threw without an error value',
      ) : error);
    }
  });
}

async function awaitWrite(operation, deadlineAtMs) {
  const remaining = requireCurrentDeadline(deadlineAtMs);
  let timer;
  try {
    await Promise.race([
      operation,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BrowserKernelGuardianWorkerBootstrapSourceError(
          'browser_kernel_guardian_worker_bootstrap_timeout',
          'guardian bootstrap write did not settle before its source deadline',
        )), remaining);
      }),
    ]);
    // A callback is not sufficient if it arrived after the immutable source
    // deadline. The issued write remains consumed either way.
    requireCurrentDeadline(deadlineAtMs);
  } finally { clearTimeout(timer); }
}

function createRecoveryOwner(record) {
  return Object.freeze({
    async drain() {
      // Join only the exact original write. This intentionally cannot issue a
      // replacement frame or touch the handed-off stream.
      await record.operation.then(() => {}, () => {});
      await record.settled;
      return record.outcome === 'fulfilled';
    },
    snapshot() {
      return Object.freeze({
        schema: 'apc-browser-kernel-guardian-worker-bootstrap-write-recovery.v1',
        pending: !record.settledAt,
        settled: record.settledAt,
        outcome: record.outcome,
        retryable: false,
      });
    },
  });
}

/**
 * Source-owned first frame for the installed ARM guardian guest. This source
 * binds a canonical envelope to the package tuple and a target-launch grant;
 * it is neither a native admission result nor browser authority.
 */
function createInstalledBrowserKernelGuardianWorkerBootstrapSourceWithBinding(flowBinding) {
  const planSource = createInstalledBrowserKernelGuardianFirecrackerPlanSource();
  const slotClaims = new Set();
  const leaseClaims = new Set();
  const instanceClaims = new Set();
  const streamClaims = new WeakSet();
  const source = Object.freeze({
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-guardian-worker-expectation.v1',
      platform: imageRelease.platform,
      components: BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS,
      componentSetSha256: BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENT_SET_SHA256,
      guardianReleaseSha256: imageRelease.guardianReleaseSha256,
      environment: ENVIRONMENT,
      proxyServer: `http://127.0.0.1:${imageRelease.ports.proxyPort}`,
      proxyTrustSpkiSha256Base64: flowBinding?.proxyTrustSpkiSha256Base64 ?? null,
      allowLoopbackHttp: false,
      candidateOnly: true,
      grantsAuthority: false,
      browserAuthority: false,
      sourceOnly: true,
    }),
    async write(stream, contextValue) {
      const nowMs = currentNow();
      const context = checkedContext(contextValue, nowMs, planSource);
      if (flowBinding !== null && (context.request.grant.leaseId !== flowBinding.leaseId
        || context.request.launchRequestSha256 !== flowBinding.targetBindingSha256)) {
        fail('browser_kernel_guardian_worker_bootstrap_detached',
          'guardian bootstrap request no longer matches its installed flow binding');
      }
      const streamApi = snapshotBrowserKernelResourceRecord(stream, { methods: ['write'] }, {
        fail,
        code: 'browser_kernel_guardian_worker_bootstrap_stream_invalid',
        field: 'guardian worker stream',
      });
      if (slotClaims.has(context.request.grant.slotId)
        || leaseClaims.has(context.request.grant.leaseId)
        || instanceClaims.has(context.plan.instanceId)
        || streamClaims.has(stream)) {
        fail('browser_kernel_guardian_worker_bootstrap_replayed',
          'guardian worker bootstrap identity is already reserved');
      }
      // Reserve all identities before creating bytes or issuing the write.
      slotClaims.add(context.request.grant.slotId);
      leaseClaims.add(context.request.grant.leaseId);
      instanceClaims.add(context.plan.instanceId);
      streamClaims.add(stream);
      const bytes = createBrowserKernelGuardianWorkerBootstrap({
        schema: 'apc-browser-kernel-guardian-worker-bootstrap-payload.v3',
        leaseId: context.request.grant.leaseId,
        targetBindingSha256: context.request.launchRequestSha256,
        planSha256: context.plan.planSha256,
        components: BROWSER_KERNEL_GUARDIAN_WORKER_COMPONENTS,
        guardianReleaseSha256: imageRelease.guardianReleaseSha256,
        proxyServer: `http://127.0.0.1:${imageRelease.ports.proxyPort}`,
        proxyTrustSpkiSha256Base64: flowBinding?.proxyTrustSpkiSha256Base64 ?? null,
        environment: ENVIRONMENT,
        allowLoopbackHttp: false,
        transportTimeoutMs: 90_000,
        issuedAtMs: nowMs,
        expiresAtMs: Math.min(context.request.deadlineAtMs, nowMs + 5 * 60_000),
        candidateOnly: true,
        grantsAuthority: false,
        browserAuthority: false,
      }, { nowMs });
      // This is deliberately immediately before the irreversible write.
      requireCurrentDeadline(context.request.deadlineAtMs);
      const operation = writeOperation(streamApi.write, bytes);
      // The v3 frame has only release/launch commitments, not credentials or
      // session secrets. Once handed to a Writable it must remain immutable:
      // a callback does not mean a downstream queue released its Buffer.
      // Keep the one issued operation alive; timeout never retries it.
      const record = {
        operation,
        settledAt: false,
        outcome: null,
        settled: null,
      };
      record.settled = operation.then(
        () => { record.outcome = 'fulfilled'; record.settledAt = true; },
        () => { record.outcome = 'rejected'; record.settledAt = true; },
      );
      record.settled.catch(() => {});
      try {
        await awaitWrite(operation, context.request.deadlineAtMs);
      } catch (error) {
        if (error instanceof BrowserKernelGuardianWorkerBootstrapSourceError) {
          if (!record.settledAt) RECOVERY_OWNERS.set(error, createRecoveryOwner(record));
          throw error;
        }
        const failure = sourceError('browser_kernel_guardian_worker_bootstrap_unavailable',
          'guardian worker bootstrap write failed');
        if (!record.settledAt) RECOVERY_OWNERS.set(failure, createRecoveryOwner(record));
        throw failure;
      }
      return true;
    },
  });
  SOURCES.add(source);
  return source;
}

export function createInstalledBrowserKernelGuardianWorkerBootstrapSource(...args) {
  if (args.length !== 0) {
    fail('browser_kernel_guardian_worker_bootstrap_configuration_forbidden',
      'installed guardian bootstrap source accepts no caller configuration');
  }
  return createInstalledBrowserKernelGuardianWorkerBootstrapSourceWithBinding(null);
}

/**
 * Candidate bytes for one already-authorized flow-owned proxy channel. This
 * captures the immutable lease/request/pin tuple; it does not mint a CA,
 * native admission, prelaunch brand, or browser authority.
 */
export function createInstalledBrowserKernelGuardianFlowWorkerBootstrapSource(bindingValue) {
  if (arguments.length !== 1) {
    fail('browser_kernel_guardian_worker_bootstrap_configuration_invalid',
      'guardian flow bootstrap source accepts exactly one immutable binding');
  }
  return createInstalledBrowserKernelGuardianWorkerBootstrapSourceWithBinding(
    checkedFlowBinding(bindingValue),
  );
}

export function isInstalledBrowserKernelGuardianWorkerBootstrapSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

/** Returns only the exact pending-write owner attached to a source error. */
export function browserKernelGuardianWorkerBootstrapSourceRecoveryOwner(error) {
  return error && (typeof error === 'object' || typeof error === 'function')
    ? RECOVERY_OWNERS.get(error) ?? null : null;
}

export function browserKernelGuardianWorkerBootstrapSourceVersion() {
  return 'b1-browser-kernel-guardian-worker-bootstrap-source-v1';
}
