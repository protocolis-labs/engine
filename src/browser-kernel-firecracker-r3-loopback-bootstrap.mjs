import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';
import {
  BROWSER_KERNEL_NO_AUTH_READ_R3_BROWSER_BINARY_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_CONTRACT_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_CONTROLLER_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENTRYPOINT_SOURCE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_POLICY_SOURCE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
  createBrowserKernelNoAuthReadR3WorkerBootstrap,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const SOURCES = new WeakSet();
const REAL_DATE_NOW = Date.now.bind(Date);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const TARGET_LAUNCH_GRANT_KEYS = [
  'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
  'imageSha256', 'capabilityProfileSha256', 'expiresAtMs',
  'browserAuthority', 'publicBrowserApi',
];
const TARGET_LAUNCH_REQUEST_KEYS = [
  'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
  'privateTransport', 'externalListenerCount', 'candidateOnly',
];

export const BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS = Object.freeze({
  workerImageSha256: '3e0f5f38ff68297678e9219ac1fa2728e024c890473beaec5c17595518c534ef',
  browserBinarySha256: BROWSER_KERNEL_NO_AUTH_READ_R3_BROWSER_BINARY_SHA256,
  controllerSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_CONTROLLER_SHA256,
  contractSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_CONTRACT_SHA256,
});

export const BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256 =
  '4017a0b60e5bc889c4d26b95c3e360f8cf30449098d9fb5e602800f6b50166b2';

const ENVIRONMENT = Object.freeze({
  profileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  locale: 'en-US', timezoneId: 'UTC', colorScheme: 'no-preference',
  reducedMotion: 'no-preference',
});

export class BrowserKernelFirecrackerR3LoopbackBootstrapError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerR3LoopbackBootstrapError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerR3LoopbackBootstrapError(code, message);
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_r3_bootstrap_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function checkedContext(value, nowMs) {
  const root = snapshotBrowserKernelExactShallowRecord(value, [
    'request', 'plan', 'nativeReservationSha256',
  ], {
    fail, code: 'browser_kernel_firecracker_r3_bootstrap_detached', field: 'R3 bootstrap context',
  });
  const request = snapshotBrowserKernelExactShallowRecord(root.request, TARGET_LAUNCH_REQUEST_KEYS, {
    fail, code: 'browser_kernel_firecracker_r3_bootstrap_detached', field: 'R3 bootstrap request',
  });
  const plan = snapshotBrowserKernelPlainData(root.plan, {
    fail, code: 'browser_kernel_firecracker_r3_bootstrap_detached', field: 'R3 bootstrap plan',
  });
  const grant = snapshotBrowserKernelExactShallowRecord(request.grant, TARGET_LAUNCH_GRANT_KEYS, {
    fail, code: 'browser_kernel_firecracker_r3_bootstrap_detached', field: 'R3 bootstrap grant',
  });
  if (request?.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || plan?.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || plan.leaseId !== grant?.leaseId
    || plan.targetBindingSha256 !== request.launchRequestSha256
    || grant?.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || !UUID.test(grant?.slotId ?? '') || !UUID.test(grant?.leaseId ?? '')
    || !SHA256.test(grant?.flowGrantSha256 ?? '')
    || grant?.flowGrantSha256 !== root.nativeReservationSha256
    || grant?.componentSetSha256
      !== BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256
    || grant?.imageSha256
      !== BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256
    || grant.capabilityProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256
    || !Number.isSafeInteger(grant.expiresAtMs) || grant.expiresAtMs <= nowMs
    || grant.browserAuthority !== false || grant.publicBrowserApi !== false
    || !SHA256.test(request.launchRequestSha256 ?? '')
    || request.launchRequestSha256 !== createHash('sha256').update(
      `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
    ).digest('hex')
    || !Number.isSafeInteger(request.deadlineAtMs)
    || request.deadlineAtMs <= nowMs || request.deadlineAtMs > grant.expiresAtMs
    || request.privateTransport !== 'single_duplex_stream'
    || request.externalListenerCount !== 0 || request.candidateOnly !== true
    || !SHA256.test(plan.planSha256 ?? '')
    || !Number.isSafeInteger(nowMs) || request.deadlineAtMs <= nowMs) {
    fail('browser_kernel_firecracker_r3_bootstrap_detached', 'R3 bootstrap context is detached');
  }
  digest(root.nativeReservationSha256, 'nativeReservationSha256');
  return Object.freeze({
    request: Object.freeze({
      grant: Object.freeze({ leaseId: grant.leaseId }),
      launchRequestSha256: request.launchRequestSha256,
      deadlineAtMs: request.deadlineAtMs,
    }),
    plan: Object.freeze({ planSha256: plan.planSha256 }),
    nativeReservationSha256: root.nativeReservationSha256,
  });
}

async function writeBytes(stream, bytes) {
  if (!stream || typeof stream.write !== 'function') {
    bytes.fill(0);
    fail('browser_kernel_firecracker_r3_bootstrap_stream_invalid', 'worker stream is invalid');
  }
  try {
    await new Promise((resolve, reject) => {
      stream.write(bytes, error => error ? reject(error) : resolve());
    });
  } catch {
    fail('browser_kernel_firecracker_r3_bootstrap_unavailable', 'worker bootstrap write failed');
  } finally { bytes.fill(0); }
}

/**
 * Source-owned bootstrap for only the EXP207 no-auth, one-read synthetic flow.
 * It has no caller configuration and is bound to the reproducibly built R3
 * rootfs, exact numeric-loopback target, durable reservation, and no credential
 * or session capability.
 */
export function createPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource(...args) {
  if (args.length !== 0) {
    fail('browser_kernel_firecracker_r3_bootstrap_configuration_forbidden',
      'the pinned R3 bootstrap source accepts no caller configuration');
  }
  const source = Object.freeze({
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-r3-worker-expectation.v1',
      components: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
      componentSetSha256: BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
      environment: ENVIRONMENT,
      targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
      r3ProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
      policySourceSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_POLICY_SOURCE_SHA256,
      workerEntrypointSourceSha256:
        BROWSER_KERNEL_NO_AUTH_READ_R3_ENTRYPOINT_SOURCE_SHA256,
      playwrightVersion: '1.60.0', chromeVersion: '148.0.7778.96',
      executablePath: '/opt/apc/browser-kernel/chrome-linux64/chrome',
      proxyServer: 'http://127.0.0.1:3128',
      credentialCapability: false, sessionCapability: false,
    }),
    async write(stream, contextValue) {
      const nowMs = REAL_DATE_NOW();
      const context = checkedContext(contextValue, nowMs);
      const bytes = createBrowserKernelNoAuthReadR3WorkerBootstrap({
        schema: 'apc-browser-kernel-no-auth-read-r3-worker-bootstrap-payload.v1',
        leaseId: context.request.grant.leaseId,
        targetBindingSha256: context.request.launchRequestSha256,
        planSha256: context.plan.planSha256,
        nativeReservationSha256: context.nativeReservationSha256,
        components: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
        playwrightVersion: '1.60.0', chromeVersion: '148.0.7778.96',
        executablePath: '/opt/apc/browser-kernel/chrome-linux64/chrome',
        proxyServer: 'http://127.0.0.1:3128',
        proxyTrustSpkiSha256Base64: null,
        environment: ENVIRONMENT,
        targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
        r3ProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
        policySourceSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_POLICY_SOURCE_SHA256,
        workerEntrypointSourceSha256:
          BROWSER_KERNEL_NO_AUTH_READ_R3_ENTRYPOINT_SOURCE_SHA256,
        allowLoopbackHttp: true,
        credentialCapability: false, sessionCapability: false,
        transportTimeoutMs: 90_000,
        issuedAtMs: nowMs,
        expiresAtMs: Math.min(context.request.deadlineAtMs, nowMs + 5 * 60_000),
        candidateOnly: true, grantsAuthority: false, browserAuthority: false,
      }, { nowMs });
      await writeBytes(stream, bytes);
      return true;
    },
  });
  if (createHash('sha256').update(canonicalJson(
    BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
  )).digest('hex') !== BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256) {
    fail('browser_kernel_firecracker_r3_bootstrap_invalid', 'pinned R3 component set drifted');
  }
  SOURCES.add(source);
  return source;
}

export function isPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

export function browserKernelFirecrackerR3LoopbackBootstrapVersion() {
  return 'r3-browser-kernel-firecracker-loopback-bootstrap-v1';
}
