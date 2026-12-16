import { createHash } from 'node:crypto';
import { join } from 'node:path/posix';

import { canonicalJson } from './canonical-json.mjs';
import { createBrowserKernelFirecrackerLaunchPlan } from './browser-kernel-firecracker-launch-plan.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256,
  BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
} from './browser-kernel-firecracker-r3-loopback-bootstrap.mjs';
import {
  BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const SOURCES = new WeakSet();
const INSTALLED_SOURCES = new WeakSet();
const TARGET_LAUNCH_GRANT_KEYS = Object.freeze([
  'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
  'imageSha256', 'capabilityProfileSha256', 'expiresAtMs',
  'browserAuthority', 'publicBrowserApi',
]);
const TARGET_LAUNCH_REQUEST_KEYS = Object.freeze([
  'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
  'privateTransport', 'externalListenerCount', 'candidateOnly',
]);

export const BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256 =
  '3e0f5f38ff68297678e9219ac1fa2728e024c890473beaec5c17595518c534ef';

// Keep the R3 launch identity self-contained. The older generic/authenticated
// plan source intentionally remains pinned to a different guest image and is
// not an authority input for this no-auth experiment.
export const BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS = Object.freeze({
  firecrackerVersion: '1.16.1',
  firecrackerSha256: '2fd0171309af7e24cf8dafc8a6f921c1434c49b5f9349bb996b7ed0a4deb8aa7',
  jailerSha256: '1f3a0c1fe86212d0001819bfe0819071c01208b3ccc9398c3b3bc1b84cf21edd',
  seccompFilterSha256: '1b683d5c9fc51174ab1926b84aaf10dc2164678f6c2fe7c38a910556d7b5dc39',
  guestKernelVersion: '6.1.155',
  guestKernelSha256: 'e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2',
});

export const BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN = Object.freeze({
  jailerPath: '/opt/apc/firecracker/jailer-v1.16.1-x86_64',
  firecrackerPath: '/opt/apc/firecracker/firecracker-v1.16.1-x86_64',
  seccompFilterPath: '/opt/apc/firecracker/seccomp-filter-v1.16.1-x86_64.json',
  guestKernelPath: '/opt/apc/browser-kernel/vmlinux-6.1.155',
  // This must never alias the authenticated Browser Kernel rootfs path.
  rootfsPath: '/opt/apc/browser-kernel/no-auth-read-r3-rootfs.ext4',
  chrootBaseDir: '/opt/apc/j',
  netnsBaseDir: '/run/netns',
  guestCid: 53,
  controlPort: 5_001,
  // The immutable R3 bootstrap points Chromium at this guest-local listener.
  // It may share the numeric port with the older guest because each target
  // has its own network namespace and VSOCK CID.
  proxyPort: 3_128,
  vcpuCount: 2,
  memoryMiB: 3_072,
  cgroupParent: 'apc-browser-kernel',
  hostMemoryMaxBytes: 3_221_225_472,
  hostPidsMax: 128,
  maxOpenFiles: 1_024,
  maxFileBytes: 536_870_912,
});

export class BrowserKernelFirecrackerR3PinnedPlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerR3PinnedPlanError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerR3PinnedPlanError(code, message);
}

function checkedContext(value) {
  const context = snapshotBrowserKernelExactRecord(value, [
    'instanceId', 'leaseId', 'targetBindingSha256',
  ], {
    fail, code: 'browser_kernel_firecracker_r3_pinned_plan_invalid', field: 'R3 plan context',
  });
  if (!UUID.test(context.instanceId ?? '') || !UUID.test(context.leaseId ?? '')
    || !SHA256.test(context.targetBindingSha256 ?? '')) {
    fail('browser_kernel_firecracker_r3_pinned_plan_invalid', 'R3 plan context is invalid');
  }
  return Object.freeze({
    instanceId: context.instanceId,
    leaseId: context.leaseId,
    targetBindingSha256: context.targetBindingSha256,
  });
}

function checkedRequest(value) {
  const request = snapshotBrowserKernelExactRecord(value, TARGET_LAUNCH_REQUEST_KEYS, {
    fail, code: 'browser_kernel_firecracker_r3_pinned_plan_invalid', field: 'R3 launch request',
  });
  const grant = snapshotBrowserKernelExactRecord(request.grant, TARGET_LAUNCH_GRANT_KEYS, {
    fail, code: 'browser_kernel_firecracker_r3_pinned_plan_invalid', field: 'R3 launch grant',
  });
  if (request.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || grant.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || !UUID.test(grant.slotId ?? '') || !UUID.test(grant.leaseId ?? '')
    || !SHA256.test(grant.flowGrantSha256 ?? '')
    || grant.componentSetSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_COMPONENT_SET_SHA256
    || grant.imageSha256 !== BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS.workerImageSha256
    || grant.capabilityProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256
    || !Number.isSafeInteger(grant.expiresAtMs) || grant.expiresAtMs < 1
    || grant.browserAuthority !== false || grant.publicBrowserApi !== false
    || !SHA256.test(request.launchRequestSha256 ?? '')
    || request.launchRequestSha256 !== createHash('sha256').update(
      `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
    ).digest('hex')
    || !Number.isSafeInteger(request.deadlineAtMs) || request.deadlineAtMs < 1
    || request.deadlineAtMs > grant.expiresAtMs
    || request.privateTransport !== 'single_duplex_stream'
    || request.externalListenerCount !== 0 || request.candidateOnly !== true) {
    return null;
  }
  return Object.freeze({
    leaseId: grant.leaseId,
    targetBindingSha256: request.launchRequestSha256,
  });
}

function render(contextValue) {
  const context = checkedContext(contextValue);
  const fixed = BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN;
  return createBrowserKernelFirecrackerLaunchPlan({
    schema: 'apc-browser-kernel-firecracker-plan-input.v1',
    ...context,
    jailerPath: fixed.jailerPath,
    firecrackerPath: fixed.firecrackerPath,
    chrootBaseDir: fixed.chrootBaseDir,
    netnsPath: join(fixed.netnsBaseDir, context.instanceId),
    jailerSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.jailerSha256,
    firecrackerSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.firecrackerSha256,
    seccompFilterSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.seccompFilterSha256,
    guestKernelPath: fixed.guestKernelPath,
    guestKernelSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.guestKernelSha256,
    rootfsPath: fixed.rootfsPath,
    rootfsSha256: BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256,
    uid: 65_532,
    gid: 65_532,
    vcpuCount: fixed.vcpuCount,
    memoryMiB: fixed.memoryMiB,
    guestCid: fixed.guestCid,
    controlPort: fixed.controlPort,
    proxyPort: fixed.proxyPort,
    cgroupParent: fixed.cgroupParent,
    hostMemoryMaxBytes: fixed.hostMemoryMaxBytes,
    hostPidsMax: fixed.hostPidsMax,
    maxOpenFiles: fixed.maxOpenFiles,
    maxFileBytes: fixed.maxFileBytes,
  });
}

/**
 * Zero-configuration source for the only EXP207 R3 guest plan.  It only
 * describes pinned bytes; staging, launch, and containment attestation remain
 * the source-owned outer-boundary responsibility.
 */
export function createPinnedBrowserKernelFirecrackerR3PlanSource(...args) {
  if (args.length !== 0) {
    fail('browser_kernel_firecracker_r3_pinned_plan_configuration_forbidden',
      'the R3 pinned plan source accepts no caller configuration');
  }
  const source = Object.freeze({
    createPlan: render,
    verifyPlan(candidate, request) {
      try {
        const binding = checkedRequest(request);
        const checkedCandidate = snapshotBrowserKernelPlainData(candidate, {
          fail, code: 'browser_kernel_firecracker_r3_pinned_plan_invalid', field: 'R3 candidate plan',
        });
        if (binding === null || !UUID.test(checkedCandidate.instanceId ?? '')) return false;
        const expected = render({ instanceId: checkedCandidate.instanceId, ...binding });
        return canonicalJson(checkedCandidate) === canonicalJson(expected);
      } catch { return false; }
    },
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-r3-pinned-expectation.v1',
      firecrackerVersion: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.firecrackerVersion,
      firecrackerSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.firecrackerSha256,
      jailerSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.jailerSha256,
      seccompFilterSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.seccompFilterSha256,
      seccompRuntime: 'firecracker_embedded_default',
      seccompRetainedJsonRole: 'release_attestation_only',
      postlaunchSeccompModeRequired: 2,
      guestKernelVersion: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.guestKernelVersion,
      guestKernelSha256: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS.guestKernelSha256,
      rootfsSha256: BROWSER_KERNEL_FIRECRACKER_R3_ROOTFS_SHA256,
      jailerPath: BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN.jailerPath,
      firecrackerPath: BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN.firecrackerPath,
      seccompFilterPath: BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN.seccompFilterPath,
      guestKernelPath: BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN.guestKernelPath,
      rootfsPath: BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN.rootfsPath,
      guestUid: 65_532,
      guestGid: 65_532,
      externalListenerCount: 0,
      guestNetworkInterfaces: 0,
      apiServer: 'disabled',
    }),
  });
  SOURCES.add(source);
  return source;
}

export function isPinnedBrowserKernelFirecrackerR3PlanSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

/** Fixed installed composition identity, distinct from the candidate R3 source.
 * Construction describes pinned bytes only; host/artifact/native admission is
 * still required. No generic plan-source predicate is widened by this wrapper.
 */
export function createInstalledBrowserKernelFirecrackerR3PlanSource(...args) {
  if (args.length !== 0) {
    fail('browser_kernel_firecracker_r3_pinned_plan_configuration_forbidden',
      'installed R3 plan source accepts no caller configuration');
  }
  const source = createPinnedBrowserKernelFirecrackerR3PlanSource();
  INSTALLED_SOURCES.add(source);
  return source;
}

export function isInstalledBrowserKernelFirecrackerR3PlanSource(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_SOURCES.has(value));
}

export function browserKernelFirecrackerR3PinnedPlanVersion() {
  return 'r3-browser-kernel-firecracker-pinned-plan-v1';
}
