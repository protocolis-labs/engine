import { normalize, join } from 'node:path/posix';

import { canonicalJson } from './canonical-json.mjs';
import { createBrowserKernelFirecrackerLaunchPlan } from './browser-kernel-firecracker-launch-plan.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const PINNED_PLAN_SOURCES = new WeakSet();
const INSTALLED_PLAN_SOURCES = new WeakSet();

export const BROWSER_KERNEL_FIRECRACKER_PINS = Object.freeze({
  firecrackerVersion: '1.16.1',
  firecrackerSha256: '2fd0171309af7e24cf8dafc8a6f921c1434c49b5f9349bb996b7ed0a4deb8aa7',
  jailerSha256: '1f3a0c1fe86212d0001819bfe0819071c01208b3ccc9398c3b3bc1b84cf21edd',
  seccompFilterSha256: '1b683d5c9fc51174ab1926b84aaf10dc2164678f6c2fe7c38a910556d7b5dc39',
  guestKernelVersion: '6.1.155',
  guestKernelSha256: 'e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2',
  rootfsSha256: '39f38eff0faf2fb27d4cec2f3a2b4eb1732ed41a6932b196d0c2d9499cc8c045',
});

export const BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-pinned-host.v1',
  jailerPath: '/opt/apc/firecracker/jailer-v1.16.1-x86_64',
  firecrackerPath: '/opt/apc/firecracker/firecracker-v1.16.1-x86_64',
  seccompFilterPath: '/opt/apc/firecracker/seccomp-filter-v1.16.1-x86_64.json',
  guestKernelPath: '/opt/apc/browser-kernel/vmlinux-6.1.155',
  rootfsPath: '/opt/apc/browser-kernel/rootfs.ext4',
  chrootBaseDir: '/opt/apc/j',
  netnsBaseDir: '/run/netns',
  guestCid: 52,
  controlPort: 5_000,
  proxyPort: 3_128,
  vcpuCount: 2,
  memoryMiB: 3_072,
  cgroupParent: 'apc-browser-kernel',
  hostMemoryMaxBytes: 3_221_225_472,
  hostPidsMax: 128,
  maxOpenFiles: 1_024,
  maxFileBytes: 536_870_912,
});

export class BrowserKernelFirecrackerPinnedPlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerPinnedPlanError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerPinnedPlanError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_pinned_plan_invalid', field,
  });
}

function path(value, field) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 400
    || !value.startsWith('/') || normalize(value) !== value || value.endsWith('/')
    || value.includes('\0')) {
    fail('browser_kernel_firecracker_pinned_plan_invalid', `${field} is invalid`);
  }
  return value;
}

function integer(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_firecracker_pinned_plan_invalid', `${field} is outside its bound`);
  }
  return value;
}

function checkedConfiguration(value) {
  exact(value, [
    'schema', 'jailerPath', 'firecrackerPath', 'seccompFilterPath',
    'guestKernelPath', 'rootfsPath', 'chrootBaseDir', 'netnsBaseDir',
    'guestCid', 'controlPort', 'proxyPort', 'vcpuCount', 'memoryMiB',
    'cgroupParent', 'hostMemoryMaxBytes', 'hostPidsMax', 'maxOpenFiles',
    'maxFileBytes',
  ], 'pinned host configuration');
  if (value.schema !== 'apc-browser-kernel-firecracker-pinned-host.v1'
    || !/^apc-browser-kernel$/u.test(value.cgroupParent ?? '')
    || value.netnsBaseDir !== '/run/netns'
    || value.chrootBaseDir !== '/opt/apc/j') {
    fail('browser_kernel_firecracker_pinned_plan_invalid', 'pinned host identity is invalid');
  }
  const config = {
    schema: value.schema,
    jailerPath: path(value.jailerPath, 'jailerPath'),
    firecrackerPath: path(value.firecrackerPath, 'firecrackerPath'),
    seccompFilterPath: path(value.seccompFilterPath, 'seccompFilterPath'),
    guestKernelPath: path(value.guestKernelPath, 'guestKernelPath'),
    rootfsPath: path(value.rootfsPath, 'rootfsPath'),
    chrootBaseDir: path(value.chrootBaseDir, 'chrootBaseDir'),
    netnsBaseDir: path(value.netnsBaseDir, 'netnsBaseDir'),
    cgroupParent: value.cgroupParent,
    guestCid: integer(value.guestCid, 'guestCid', 3, 4_294_967_294),
    controlPort: integer(value.controlPort, 'controlPort', 1_024, 65_535),
    proxyPort: integer(value.proxyPort, 'proxyPort', 1_024, 65_535),
    vcpuCount: integer(value.vcpuCount, 'vcpuCount', 2, 4),
    memoryMiB: integer(value.memoryMiB, 'memoryMiB', 2_048, 8_192),
    hostMemoryMaxBytes: integer(value.hostMemoryMaxBytes, 'hostMemoryMaxBytes',
      value.memoryMiB * 1_048_576, 10 * 1_024 ** 3),
    hostPidsMax: integer(value.hostPidsMax, 'hostPidsMax', 16, 512),
    maxOpenFiles: integer(value.maxOpenFiles, 'maxOpenFiles', 128, 4_096),
    maxFileBytes: integer(value.maxFileBytes, 'maxFileBytes', 1_048_576, 1_073_741_824),
  };
  if (config.controlPort === config.proxyPort) {
    fail('browser_kernel_firecracker_pinned_plan_invalid', 'control and proxy ports overlap');
  }
  return Object.freeze(config);
}

function checkedContext(value) {
  exact(value, ['instanceId', 'leaseId', 'targetBindingSha256'], 'plan context');
  if (!UUID.test(value.instanceId ?? '') || !UUID.test(value.leaseId ?? '')
    || !SHA256.test(value.targetBindingSha256 ?? '')) {
    fail('browser_kernel_firecracker_pinned_plan_invalid', 'plan context is invalid');
  }
  return Object.freeze({
    instanceId: value.instanceId,
    leaseId: value.leaseId,
    targetBindingSha256: value.targetBindingSha256,
  });
}

/** Fixed plan identities; guest bytes measured in private-current-guest. */
export function createPinnedBrowserKernelFirecrackerPlanSource(configurationValue) {
  const configuration = checkedConfiguration(configurationValue);
  const render = contextValue => {
    const context = checkedContext(contextValue);
    return createBrowserKernelFirecrackerLaunchPlan({
      schema: 'apc-browser-kernel-firecracker-plan-input.v1',
      instanceId: context.instanceId,
      leaseId: context.leaseId,
      targetBindingSha256: context.targetBindingSha256,
      jailerPath: configuration.jailerPath,
      firecrackerPath: configuration.firecrackerPath,
      chrootBaseDir: configuration.chrootBaseDir,
      netnsPath: join(configuration.netnsBaseDir, context.instanceId),
      jailerSha256: BROWSER_KERNEL_FIRECRACKER_PINS.jailerSha256,
      firecrackerSha256: BROWSER_KERNEL_FIRECRACKER_PINS.firecrackerSha256,
      // The retained JSON is release-attestation evidence only. Firecracker's
      // embedded default filter is the intended runtime policy; postlaunch
      // observation separately requires Seccomp:2.
      seccompFilterSha256: BROWSER_KERNEL_FIRECRACKER_PINS.seccompFilterSha256,
      guestKernelPath: configuration.guestKernelPath,
      guestKernelSha256: BROWSER_KERNEL_FIRECRACKER_PINS.guestKernelSha256,
      rootfsPath: configuration.rootfsPath,
      rootfsSha256: BROWSER_KERNEL_FIRECRACKER_PINS.rootfsSha256,
      uid: 65_532, gid: 65_532,
      vcpuCount: configuration.vcpuCount, memoryMiB: configuration.memoryMiB,
      guestCid: configuration.guestCid, controlPort: configuration.controlPort,
      proxyPort: configuration.proxyPort, cgroupParent: configuration.cgroupParent,
      hostMemoryMaxBytes: configuration.hostMemoryMaxBytes,
      hostPidsMax: configuration.hostPidsMax, maxOpenFiles: configuration.maxOpenFiles,
      maxFileBytes: configuration.maxFileBytes,
    });
  };
  const source = Object.freeze({
    createPlan: render,
    verifyPlan(candidate, request) {
      try {
        const checkedCandidate = snapshotBrowserKernelPlainData(candidate, {
          fail, code: 'browser_kernel_firecracker_pinned_plan_invalid', field: 'candidate plan',
        });
        const checkedRequest = snapshotBrowserKernelShallowRecord(request, {
          fail, code: 'browser_kernel_firecracker_pinned_plan_invalid', field: 'launch request',
        });
        const checkedGrant = snapshotBrowserKernelShallowRecord(checkedRequest.grant, {
          fail, code: 'browser_kernel_firecracker_pinned_plan_invalid', field: 'launch grant',
        });
        const expected = render({
          instanceId: checkedCandidate.instanceId,
          leaseId: checkedGrant.leaseId,
          targetBindingSha256: checkedRequest.launchRequestSha256,
        });
        return canonicalJson(checkedCandidate) === canonicalJson(expected);
      } catch { return false; }
    },
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-pinned-expectation.v1',
      ...BROWSER_KERNEL_FIRECRACKER_PINS,
      seccompFilterPath: configuration.seccompFilterPath,
      seccompRuntime: 'firecracker_embedded_default',
      seccompRetainedJsonRole: 'release_attestation_only',
      postlaunchSeccompModeRequired: 2,
      guestUid: 65_532, guestGid: 65_532,
    }),
  });
  PINNED_PLAN_SOURCES.add(source);
  return source;
}

/** Production source root. No path, resource bound, pin, or test seam is caller supplied. */
export function createInstalledBrowserKernelFirecrackerPlanSource(...args) {
  if (args.length !== 0) {
    fail(
      'browser_kernel_firecracker_pinned_plan_invalid',
      'installed Firecracker plan source accepts no caller configuration',
    );
  }
  const source = createPinnedBrowserKernelFirecrackerPlanSource(
    BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION,
  );
  INSTALLED_PLAN_SOURCES.add(source);
  return source;
}

export function isPinnedBrowserKernelFirecrackerPlanSource(value) {
  return Boolean(value && typeof value === 'object' && PINNED_PLAN_SOURCES.has(value));
}

export function isInstalledBrowserKernelFirecrackerPlanSource(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_PLAN_SOURCES.has(value));
}

export function browserKernelFirecrackerPinnedPlanVersion() {
  return 'b4-browser-kernel-firecracker-pinned-plan-v2';
}
