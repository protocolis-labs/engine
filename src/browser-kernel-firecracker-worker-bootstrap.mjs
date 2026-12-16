import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';
import {
  createBrowserKernelWorkerBootstrap,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SPKI = /^[A-Za-z0-9+/]{43}=$/u;
const SOURCES = new WeakSet();
const REAL_DATE_NOW = Date.now.bind(Date);
const TARGET_LAUNCH_GRANT_KEYS = [
  'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
  'imageSha256', 'capabilityProfileSha256', 'expiresAtMs',
  'browserAuthority', 'publicBrowserApi',
];
const TARGET_LAUNCH_REQUEST_KEYS = [
  'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
  'privateTransport', 'externalListenerCount', 'candidateOnly',
];

export const BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS = Object.freeze({
  workerImageSha256: '39f38eff0faf2fb27d4cec2f3a2b4eb1732ed41a6932b196d0c2d9499cc8c045',
  browserBinarySha256: 'adc1c21ceed5c2a67184766376fe816ac03e556cc0ca3f782e8212235fe05c6f',
  controllerSha256: 'cfd896a8ad5924fb8fe07c9998fce88e83a538afc66443152fc4f065337d3473',
  contractSha256: 'b683156f64f446e4b936cf645731cd150d50b9a470588eab0cec67c521145fb1',
});

export const BROWSER_KERNEL_FIRECRACKER_COMPONENT_SET_SHA256 =
  '1db2ed1d5e9612a7584964f6b661bba28660f3e88c34e1f4cb325420146ffbee';

const ENVIRONMENT = Object.freeze({
  profileSha256: '44abf943721e5294ef1672a79c44308ddc02cdbac14f05f053c26217aa66777e',
  locale: 'en-US', timezoneId: 'UTC', colorScheme: 'no-preference',
  reducedMotion: 'no-preference',
});

export class BrowserKernelFirecrackerWorkerBootstrapError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerWorkerBootstrapError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerWorkerBootstrapError(code, message);
}

function checkedConfiguration(value) {
  const configuration = snapshotBrowserKernelExactRecord(value, ['proxyTrustSpkiSha256Base64'], {
    fail, code: 'browser_kernel_firecracker_worker_bootstrap_invalid', field: 'bootstrap configuration',
  });
  if (configuration.proxyTrustSpkiSha256Base64 !== null
    && !SPKI.test(configuration.proxyTrustSpkiSha256Base64 ?? '')) {
    fail('browser_kernel_firecracker_worker_bootstrap_invalid', 'bootstrap configuration is invalid');
  }
  return Object.freeze({ proxyTrustSpkiSha256Base64: configuration.proxyTrustSpkiSha256Base64 });
}

function checkedContext(value, nowMs) {
  const root = snapshotBrowserKernelExactShallowRecord(value, ['request', 'plan'], {
    fail, code: 'browser_kernel_firecracker_worker_bootstrap_detached', field: 'bootstrap context',
  });
  const request = snapshotBrowserKernelExactRecord(root.request, TARGET_LAUNCH_REQUEST_KEYS, {
    fail, code: 'browser_kernel_firecracker_worker_bootstrap_detached', field: 'bootstrap request',
  });
  const plan = snapshotBrowserKernelPlainData(root.plan, {
    fail, code: 'browser_kernel_firecracker_worker_bootstrap_detached', field: 'bootstrap plan',
  });
  const grant = snapshotBrowserKernelExactRecord(request.grant, TARGET_LAUNCH_GRANT_KEYS, {
    fail, code: 'browser_kernel_firecracker_worker_bootstrap_detached', field: 'bootstrap grant',
  });
  if (request?.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || plan?.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || plan.leaseId !== grant?.leaseId
    || plan.targetBindingSha256 !== request.launchRequestSha256
    || grant?.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || !UUID.test(grant?.slotId ?? '') || !UUID.test(grant?.leaseId ?? '')
    || !SHA256.test(grant?.flowGrantSha256 ?? '')
    || grant?.componentSetSha256 !== BROWSER_KERNEL_FIRECRACKER_COMPONENT_SET_SHA256
    || grant?.imageSha256 !== BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS.workerImageSha256
    || !SHA256.test(grant?.capabilityProfileSha256 ?? '')
    || !Number.isSafeInteger(grant?.expiresAtMs) || grant.expiresAtMs <= nowMs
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
    fail('browser_kernel_firecracker_worker_bootstrap_detached', 'bootstrap context is detached');
  }
  return Object.freeze({
    request: Object.freeze({
      grant: Object.freeze({ leaseId: grant.leaseId }),
      launchRequestSha256: request.launchRequestSha256,
      deadlineAtMs: request.deadlineAtMs,
    }),
    plan: Object.freeze({ planSha256: plan.planSha256 }),
  });
}

async function writeBytes(stream, bytes) {
  if (!stream || typeof stream.write !== 'function') {
    bytes.fill(0);
    fail('browser_kernel_firecracker_worker_bootstrap_stream_invalid', 'worker stream is invalid');
  }
  try {
    await new Promise((resolve, reject) => {
      stream.write(bytes, error => error ? reject(error) : resolve());
    });
  } catch {
    fail('browser_kernel_firecracker_worker_bootstrap_unavailable', 'worker bootstrap write failed');
  } finally { bytes.fill(0); }
}

/**
 * Exact source of the first bytes sent to the private-current-guest worker.
 * Components are the reproducible rootfs, embedded controller/contract and
 * Chrome binary—not caller claims. Only the per-flow lease, plan binding,
 * current deadline and independently selected interception CA pin vary.
 */
export function createPinnedBrowserKernelFirecrackerWorkerBootstrapSource(configurationValue) {
  const configuration = checkedConfiguration(configurationValue);
  const source = Object.freeze({
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-worker-expectation.v1',
      components: BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS,
      componentSetSha256: BROWSER_KERNEL_FIRECRACKER_COMPONENT_SET_SHA256,
      environment: ENVIRONMENT,
      playwrightVersion: '1.60.0', chromeVersion: '148.0.7778.96',
      executablePath: '/opt/apc/browser-kernel/chrome-linux64/chrome',
      proxyServer: 'http://127.0.0.1:3128',
    }),
    async write(stream, contextValue) {
      const nowMs = REAL_DATE_NOW();
      const context = checkedContext(contextValue, nowMs);
      const bytes = createBrowserKernelWorkerBootstrap({
        schema: 'apc-browser-kernel-worker-bootstrap-payload.v1',
        leaseId: context.request.grant.leaseId,
        targetBindingSha256: context.request.launchRequestSha256,
        planSha256: context.plan.planSha256,
        components: BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS,
        playwrightVersion: '1.60.0', chromeVersion: '148.0.7778.96',
        executablePath: '/opt/apc/browser-kernel/chrome-linux64/chrome',
        proxyServer: 'http://127.0.0.1:3128',
        proxyTrustSpkiSha256Base64: configuration.proxyTrustSpkiSha256Base64,
        environment: ENVIRONMENT,
        allowLoopbackHttp: false,
        // The source-owned command deadline remains authoritative. Keep the
        // multiplex liveness timer outside the 75 s federated post-credential
        // hydration wait so transport cannot fail first.
        transportTimeoutMs: 90_000,
        issuedAtMs: nowMs,
        expiresAtMs: Math.min(context.request.deadlineAtMs, nowMs + 5 * 60_000),
        browserAuthority: false,
      }, { nowMs });
      await writeBytes(stream, bytes);
      return true;
    },
  });
  if (createHash('sha256').update(canonicalJson(
    BROWSER_KERNEL_FIRECRACKER_WORKER_COMPONENTS,
  )).digest('hex') !== BROWSER_KERNEL_FIRECRACKER_COMPONENT_SET_SHA256) {
    fail('browser_kernel_firecracker_worker_bootstrap_invalid', 'pinned component shape drifted');
  }
  SOURCES.add(source);
  return source;
}

export function isPinnedBrowserKernelFirecrackerWorkerBootstrapSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

export function browserKernelFirecrackerWorkerBootstrapVersion() {
  return 'b4-browser-kernel-firecracker-worker-bootstrap-v3';
}
