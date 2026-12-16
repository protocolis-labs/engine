import { canonicalJson } from './canonical-json.mjs';
import { createBrowserKernelGuardianFirecrackerLaunchPlan } from './browser-kernel-firecracker-launch-plan.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE,
  BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST,
} from './browser-kernel-guardian-installed-release.mjs';
import { browserKernelGuardianImageReleaseDigest } from './browser-kernel-guardian-image-release.mjs';
import { BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT } from './browser-kernel-guardian-cgroup-leaf.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const INSTALLED_SOURCES = new WeakSet();
const SECCOMP_FILTER_PATH = '/opt/apc/firecracker/seccomp-filter-v1.16.1-aarch64.json';
const SECCOMP_FILTER_SHA256 = '57e2f2b9bb8b7ec090b023ea7fc5e973c9cd8182db067f5c30d7417b50007179';

function fail(message) {
  const error = new Error(message);
  error.code = 'browser_kernel_guardian_pinned_plan_invalid';
  throw error;
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_guardian_pinned_plan_invalid', field,
  });
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail(`${field} is not a SHA-256 digest`);
  return value;
}

function artifact(value, role) {
  const record = exact(value, ['path', 'sha256', 'size'], `${role} artifact`);
  if (typeof record.path !== 'string' || !record.path.startsWith('/')
    || !Number.isSafeInteger(record.size) || record.size < 1) {
    fail(`${role} artifact is invalid`);
  }
  return Object.freeze({ path: record.path, sha256: sha256(record.sha256, `${role}.sha256`), size: record.size });
}

const imageRelease = BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE;
const trustedArtifacts = BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST;
const installedArtifacts = exact(trustedArtifacts, [
  'schema', 'jailer', 'firecracker', 'kernel', 'rootfs', 'helper', 'guardianRelease',
], 'installed trusted artifact manifest');
if (installedArtifacts.schema !== 'apc-browser-kernel-firecracker-trusted-artifact-manifest.v2'
  || installedArtifacts.helper !== null) {
  fail('installed trusted artifact manifest is invalid');
}

const BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_ARTIFACTS = Object.freeze({
  jailer: artifact(installedArtifacts.jailer, 'jailer'),
  firecracker: artifact(installedArtifacts.firecracker, 'firecracker'),
  kernel: artifact(installedArtifacts.kernel, 'kernel'),
  rootfs: artifact(installedArtifacts.rootfs, 'rootfs'),
  guardianRelease: artifact(installedArtifacts.guardianRelease, 'guardian release'),
});

const canonicalImageRelease = canonicalJson(imageRelease);
if (imageRelease.platform !== 'linux-arm64'
  || BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_ARTIFACTS.rootfs.sha256 !== imageRelease.rootfs.sha256
  || BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_ARTIFACTS.rootfs.size !== imageRelease.rootfs.bytes
  || BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_ARTIFACTS.guardianRelease.sha256
    !== browserKernelGuardianImageReleaseDigest(imageRelease)
  || BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_ARTIFACTS.guardianRelease.size
    !== Buffer.byteLength(canonicalImageRelease, 'utf8')) {
  fail('installed guardian package is detached');
}

/**
 * Fixed package expectations for the installed ARM guardian composition.
 * These are release data expectations only: they neither establish installed
 * bytes nor admit a VM, process, transport, or containment result.
 */
export const BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION = Object.freeze({
  schema: 'apc-browser-kernel-guardian-installed-plan-configuration.v2',
  platform: imageRelease.platform,
  artifacts: BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_ARTIFACTS,
  imageReleaseSha256: browserKernelGuardianImageReleaseDigest(imageRelease),
  guardianReleaseSha256: imageRelease.guardianReleaseSha256,
  seccompFilter: Object.freeze({ path: SECCOMP_FILTER_PATH, sha256: SECCOMP_FILTER_SHA256 }),
  chrootBaseDir: '/opt/apc/j',
  guestCid: 52,
  uid: 65_532,
  gid: 65_532,
  vcpuCount: 2,
  memoryMiB: 3_072,
  cgroupParent: BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT,
  hostMemoryMaxBytes: 4_294_967_296,
  hostPidsMax: 256,
  maxOpenFiles: 1_024,
  maxFileBytes: 536_870_912,
  ports: Object.freeze({ ...imageRelease.ports }),
});

function checkedContext(value) {
  const context = exact(value, ['instanceId', 'leaseId', 'targetBindingSha256'], 'installed plan context');
  if (!UUID.test(context.instanceId ?? '') || !UUID.test(context.leaseId ?? '')
    || !SHA256.test(context.targetBindingSha256 ?? '')) {
    fail('installed plan context is invalid');
  }
  return Object.freeze({
    instanceId: context.instanceId,
    leaseId: context.leaseId,
    targetBindingSha256: context.targetBindingSha256,
  });
}

function checkedRequest(value) {
  const request = snapshotBrowserKernelShallowRecord(value, {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_guardian_pinned_plan_invalid', field: 'installed launch request',
  });
  const grant = snapshotBrowserKernelShallowRecord(request.grant, {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_guardian_pinned_plan_invalid', field: 'installed launch grant',
  });
  if (!UUID.test(grant.leaseId ?? '') || !SHA256.test(request.launchRequestSha256 ?? '')) return null;
  return Object.freeze({
    leaseId: grant.leaseId,
    targetBindingSha256: request.launchRequestSha256,
  });
}

function render(contextValue) {
  const context = checkedContext(contextValue);
  const fixed = BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION;
  return createBrowserKernelGuardianFirecrackerLaunchPlan({
    schema: 'apc-browser-kernel-firecracker-guardian-plan-input.v2',
    ...context,
    jailerPath: fixed.artifacts.jailer.path,
    firecrackerPath: fixed.artifacts.firecracker.path,
    chrootBaseDir: fixed.chrootBaseDir,
    jailerSha256: fixed.artifacts.jailer.sha256,
    firecrackerSha256: fixed.artifacts.firecracker.sha256,
    seccompFilterSha256: fixed.seccompFilter.sha256,
    guestKernelPath: fixed.artifacts.kernel.path,
    guestKernelSha256: fixed.artifacts.kernel.sha256,
    rootfsPath: fixed.artifacts.rootfs.path,
    rootfsSha256: fixed.artifacts.rootfs.sha256,
    uid: fixed.uid,
    gid: fixed.gid,
    vcpuCount: fixed.vcpuCount,
    memoryMiB: fixed.memoryMiB,
    guestCid: fixed.guestCid,
    controlPort: fixed.ports.controlPort,
    proxyPort: fixed.ports.proxyPort,
    cgroupParent: fixed.cgroupParent,
    hostMemoryMaxBytes: fixed.hostMemoryMaxBytes,
    hostPidsMax: fixed.hostPidsMax,
    maxOpenFiles: fixed.maxOpenFiles,
    maxFileBytes: fixed.maxFileBytes,
  }, imageRelease);
}

/**
 * Renders the single installed guardian package plan. It accepts no caller
 * configuration and performs no filesystem, VM, process, or network action.
 */
export function createInstalledBrowserKernelGuardianFirecrackerPlanSource(...args) {
  if (args.length !== 0) fail('installed guardian plan source accepts no caller configuration');
  const fixed = BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION;
  const source = Object.freeze({
    createPlan: render,
    verifyPlan(candidate, request) {
      try {
        const binding = checkedRequest(request);
        const checkedCandidate = snapshotBrowserKernelPlainData(candidate, {
          fail: (_code, message) => fail(message),
          code: 'browser_kernel_guardian_pinned_plan_invalid', field: 'installed guardian candidate plan',
        });
        if (binding === null || !UUID.test(checkedCandidate.instanceId ?? '')) return false;
        const expected = render({ instanceId: checkedCandidate.instanceId, ...binding });
        return canonicalJson(checkedCandidate) === canonicalJson(expected);
      } catch { return false; }
    },
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-guardian-installed-plan-expectation.v1',
      platform: fixed.platform,
      package: Object.freeze({
        imageReleaseSha256: fixed.imageReleaseSha256,
        guardianReleaseSha256: fixed.guardianReleaseSha256,
        artifacts: fixed.artifacts,
      }),
      ports: fixed.ports,
      roles: Object.freeze({
        jailer: fixed.artifacts.jailer.path,
        firecracker: fixed.artifacts.firecracker.path,
        kernel: fixed.artifacts.kernel.path,
        rootfs: fixed.artifacts.rootfs.path,
        guardianRelease: fixed.artifacts.guardianRelease.path,
      }),
      // Retained JSON is an expected release reference, not a held, measured
      // artifact role. Runtime seccomp is Firecracker's embedded filter.
      seccompReleaseAttestation: fixed.seccompFilter,
      seccompRuntime: 'firecracker_embedded_default',
      seccompRetainedJsonRole: 'release_attestation_only',
      postlaunchSeccompModeRequired: 2,
      guestUid: fixed.uid,
      guestGid: fixed.gid,
      externalListenerCount: 0,
      guestNetworkInterfaces: 0,
      apiServer: 'disabled',
    }),
  });
  INSTALLED_SOURCES.add(source);
  return source;
}

export function isInstalledBrowserKernelGuardianFirecrackerPlanSource(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_SOURCES.has(value));
}
