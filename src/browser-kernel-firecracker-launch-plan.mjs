import { basename, join, normalize } from 'node:path/posix';
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  browserKernelGuardianImageReleaseDigest,
  validateBrowserKernelGuardianImageRelease,
} from './browser-kernel-guardian-image-release.mjs';
import { BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING } from './browser-kernel-guardian-namespace-binding.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT,
  BROWSER_KERNEL_GUARDIAN_CGROUP_LEAF_PROFILE } from './browser-kernel-guardian-cgroup-leaf.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const TOKEN = /^[a-z][a-z0-9_-]{0,63}$/u;

export class BrowserKernelFirecrackerLaunchPlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerLaunchPlanError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerLaunchPlanError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_plan_shape_invalid', field,
  });
}

function absolutePath(value, field) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 512
    || !value.startsWith('/') || normalize(value) !== value || value.endsWith('/')
    || value.includes('\0')) {
    fail('browser_kernel_firecracker_plan_path_invalid', `${field} is not a canonical absolute path`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_plan_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_firecracker_plan_bound_invalid', `${field} is outside its production bound`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  Object.values(value).forEach(deepFreeze);
  return Object.freeze(value);
}

const LEGACY_INPUT_KEYS = Object.freeze([
  'schema', 'instanceId', 'leaseId', 'targetBindingSha256',
  'jailerPath', 'firecrackerPath', 'chrootBaseDir', 'netnsPath',
  'jailerSha256', 'firecrackerSha256', 'seccompFilterSha256',
  'guestKernelPath', 'guestKernelSha256', 'rootfsPath', 'rootfsSha256',
  'uid', 'gid', 'vcpuCount', 'memoryMiB', 'guestCid',
  'controlPort', 'proxyPort', 'cgroupParent', 'hostMemoryMaxBytes',
  'hostPidsMax', 'maxOpenFiles', 'maxFileBytes',
]);
const GUARDIAN_INPUT_KEYS = Object.freeze(LEGACY_INPUT_KEYS.filter(key => key !== 'netnsPath'));

function renderPlan(input, options) {
  const {
    domain, planSchema, platform, firecrackerName, jailerName,
    initPath, guardianImageReleaseSha256, guardianPort,
    manifestControlPort, manifestProxyPort,
  } = options;
  const guardianCgroup = platform === 'linux-arm64';
  if (!UUID.test(input.instanceId ?? '') || !UUID.test(input.leaseId ?? '')
    || (guardianCgroup ? input.cgroupParent !== BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT
      : !TOKEN.test(input.cgroupParent ?? ''))) {
    fail('browser_kernel_firecracker_plan_shape_invalid', 'Firecracker plan identity is invalid');
  }
  const jailerPath = absolutePath(input.jailerPath, 'jailerPath');
  const firecrackerPath = absolutePath(input.firecrackerPath, 'firecrackerPath');
  const chrootBaseDir = absolutePath(input.chrootBaseDir, 'chrootBaseDir');
  const netnsPath = options.networkNamespaceBinding === null
    ? absolutePath(input.netnsPath, 'netnsPath') : null;
  const guestKernelPath = absolutePath(input.guestKernelPath, 'guestKernelPath');
  const rootfsPath = absolutePath(input.rootfsPath, 'rootfsPath');
  const targetBindingSha256 = digest(input.targetBindingSha256, 'targetBindingSha256');
  const jailerSha256 = digest(input.jailerSha256, 'jailerSha256');
  const firecrackerSha256 = digest(input.firecrackerSha256, 'firecrackerSha256');
  const seccompFilterSha256 = digest(input.seccompFilterSha256, 'seccompFilterSha256');
  const guestKernelSha256 = digest(input.guestKernelSha256, 'guestKernelSha256');
  const rootfsSha256 = digest(input.rootfsSha256, 'rootfsSha256');
  const uid = integer(input.uid, 'uid', 1, 65_535);
  const gid = integer(input.gid, 'gid', 1, 65_535);
  if (uid !== 65_532 || gid !== 65_532) {
    fail('browser_kernel_firecracker_plan_identity_invalid', 'guest worker identity must be 65532:65532');
  }
  const vcpuCount = integer(input.vcpuCount, 'vcpuCount', 2, 4);
  if (vcpuCount !== 2 && vcpuCount !== 4) {
    fail('browser_kernel_firecracker_plan_bound_invalid', 'vcpuCount must be 2 or 4');
  }
  const memoryMiB = integer(input.memoryMiB, 'memoryMiB', 2_048, 8_192);
  const guestCid = integer(input.guestCid, 'guestCid', 3, 4_294_967_294);
  const requestedControlPort = integer(input.controlPort, 'controlPort', 1_024, 65_535);
  const requestedProxyPort = integer(input.proxyPort, 'proxyPort', 1_024, 65_535);
  const controlPort = manifestControlPort ?? requestedControlPort;
  const proxyPort = manifestProxyPort ?? requestedProxyPort;
  if (controlPort === proxyPort) {
    fail('browser_kernel_firecracker_plan_channel_invalid', 'control and proxy ports must differ');
  }
  const hostMemoryMaxBytes = integer(
    input.hostMemoryMaxBytes, 'hostMemoryMaxBytes',
    memoryMiB * 1_048_576, 10 * 1_024 * 1_024 * 1_024,
  );
  const hostPidsMax = integer(input.hostPidsMax, 'hostPidsMax', 16, 512);
  if (guardianCgroup && (`${hostMemoryMaxBytes}\n` !== BROWSER_KERNEL_GUARDIAN_CGROUP_LEAF_PROFILE.memoryMax
    || `${hostPidsMax}\n` !== BROWSER_KERNEL_GUARDIAN_CGROUP_LEAF_PROFILE.pidsMax)) {
    fail('browser_kernel_firecracker_plan_bound_invalid', 'Guardian plan differs from original native leaf limits');
  }
  const maxOpenFiles = integer(input.maxOpenFiles, 'maxOpenFiles', 128, 4_096);
  const maxFileBytes = integer(input.maxFileBytes, 'maxFileBytes', 1_048_576, 1_073_741_824);

  const executableName = basename(firecrackerPath);
  if (executableName !== firecrackerName
    || (jailerName !== null && basename(jailerPath) !== jailerName)) {
    fail('browser_kernel_firecracker_plan_component_invalid', 'Firecracker executable name is detached');
  }
  const jailRoot = join(chrootBaseDir, executableName, input.instanceId, 'root');
  const vsockPath = '/v.sock';
  const controlSocketPath = join(jailRoot, vsockPath);
  const proxySocketPath = `${controlSocketPath}_${proxyPort}`;
  if (Buffer.byteLength(controlSocketPath) > 100 || Buffer.byteLength(proxySocketPath) > 100) {
    fail(
      'browser_kernel_firecracker_plan_socket_path_invalid',
      'Firecracker VSOCK paths exceed the production AF_UNIX bound',
    );
  }
  const bootArgs = [
    'console=ttyS0', 'reboot=k', 'panic=1', 'pci=off', 'nomodules',
    'random.trust_cpu=on', `init=${initPath}`,
    `apc_control_port=${controlPort}`, `apc_proxy_port=${proxyPort}`,
    ...(guardianPort === null ? [] : [`apc_guardian_port=${guardianPort}`]),
  ].join(' ');
  const machineConfig = {
    'boot-source': {
      kernel_image_path: '/vmlinux',
      boot_args: bootArgs,
    },
    drives: [{
      drive_id: 'rootfs',
      path_on_host: '/rootfs.ext4',
      is_root_device: true,
      is_read_only: true,
    }],
    'machine-config': {
      vcpu_count: vcpuCount,
      mem_size_mib: memoryMiB,
      smt: false,
      track_dirty_pages: false,
    },
    vsock: {
      guest_cid: guestCid,
      uds_path: vsockPath,
    },
  };
  const configBytes = Buffer.from(`${canonicalJson(machineConfig)}\n`, 'utf8');
  const staged = [
    {
      kind: 'kernel', sourcePath: guestKernelPath,
      destinationPath: join(jailRoot, 'vmlinux'), sha256: guestKernelSha256,
      mode: 0o444,
    },
    {
      kind: 'rootfs', sourcePath: rootfsPath,
      destinationPath: join(jailRoot, 'rootfs.ext4'), sha256: rootfsSha256,
      mode: 0o444,
    },
    {
      kind: 'configuration', sourcePath: null,
      destinationPath: join(jailRoot, 'machine-config.json'),
      sha256: sha256(configBytes), mode: 0o444,
    },
  ];
  const argv = [
    '--id', input.instanceId,
    '--exec-file', firecrackerPath,
    '--uid', String(uid), '--gid', String(gid),
    '--chroot-base-dir', chrootBaseDir,
    '--netns', options.networkNamespaceBinding ?? netnsPath,
    '--cgroup-version', '2',
    // Pinned Jailer v1.16.1's no-property v2 branch joins the EXACT existing
    // path, without appending the instance. APC alone creates/configures it.
    '--parent-cgroup', guardianCgroup ? `${input.cgroupParent}/${input.instanceId}` : input.cgroupParent,
    ...(guardianCgroup ? [] : ['--cgroup', `memory.max=${hostMemoryMaxBytes}`,
      '--cgroup', `pids.max=${hostPidsMax}`]),
    '--resource-limit', `no-file=${maxOpenFiles}`,
    '--resource-limit', `fsize=${maxFileBytes}`,
    '--new-pid-ns',
    '--', '--no-api', '--config-file', '/machine-config.json',
  ];
  const planCore = {
    schema: planSchema,
    ...(platform === null ? {} : { platform }),
    instanceId: input.instanceId,
    leaseId: input.leaseId,
    targetBindingSha256,
    jailerPath,
    jailerSha256,
    firecrackerPath,
    firecrackerSha256,
    seccompFilterSha256,
    seccomp: Object.freeze({
      runtime: 'firecracker_embedded_default',
      retainedReleaseAttestationSha256: seccompFilterSha256,
      retainedReleaseAttestationOnly: true,
      postlaunchSeccompModeRequired: 2,
    }),
    chrootBaseDir,
    jailRoot,
    ...(options.networkNamespaceBinding === null
      ? { netnsPath }
      : { networkNamespaceBinding: options.networkNamespaceBinding }),
    cgroupParent: input.cgroupParent,
    hostMemoryMaxBytes,
    hostPidsMax,
    uid,
    gid,
    machineConfig,
    machineConfigBytesBase64: configBytes.toString('base64'),
    staged,
    argv,
    channels: {
      control: { transport: 'vsock', guestCid, port: controlPort },
      proxy: { transport: 'vsock', guestCid, port: proxyPort },
      ...(guardianPort === null
        ? {}
        : { guardian: { transport: 'vsock', guestCid, port: guardianPort } }),
    },
    externalListenerCount: 0,
    guestNetworkInterfaces: 0,
    apiServer: 'disabled',
    browserAuthority: false,
    ...(guardianImageReleaseSha256 === null ? {} : { guardianImageReleaseSha256 }),
  };
  const planSha256 = sha256(`${domain}\0${canonicalJson(planCore)}`);
  configBytes.fill(0);
  return deepFreeze({ ...planCore, planSha256 });
}

/**
 * Render the complete immutable Firecracker launch input for one APC flow.
 *
 * This function performs no filesystem, process, KVM, network, credential, or
 * browser operation. A privileged native target host must independently prove
 * every source path/digest/ownership fact before staging these bytes, and the
 * native containment verifier must authenticate prelaunch/postlaunch/teardown.
 * `seccompFilterSha256` identifies retained release-attestation material only:
 * this plan uses Firecracker's embedded default filter and requires postlaunch
 * confirmation of Seccomp:2. It does not load a caller-selected filter path.
 */
export function createBrowserKernelFirecrackerLaunchPlan(input) {
  input = exact(input, LEGACY_INPUT_KEYS, 'Firecracker plan input');
  if (input.schema !== 'apc-browser-kernel-firecracker-plan-input.v1') {
    fail('browser_kernel_firecracker_plan_shape_invalid', 'Firecracker plan identity is invalid');
  }
  return renderPlan(input, {
    domain: 'APC-BROWSER-KERNEL-FIRECRACKER-LAUNCH-PLAN-V1',
    planSchema: 'apc-browser-kernel-firecracker-launch-plan.v1',
    platform: null,
    firecrackerName: 'firecracker-v1.16.1-x86_64',
    jailerName: null,
    initPath: '/sbin/apc-browser-kernel-init',
    guardianImageReleaseSha256: null,
    guardianPort: null,
    manifestControlPort: null,
    manifestProxyPort: null,
    networkNamespaceBinding: null,
  });
}

/**
 * Renders an ARM guardian-plan candidate from inert image package metadata.
 * The metadata records only expectations; separately pinned/admitted image
 * bytes and native launch evidence remain the host's responsibility.
 */
export function createBrowserKernelGuardianFirecrackerLaunchPlan(input, imageRelease) {
  input = exact(input, GUARDIAN_INPUT_KEYS, 'guardian Firecracker plan input');
  if (input.schema !== 'apc-browser-kernel-firecracker-guardian-plan-input.v2') {
    fail('browser_kernel_firecracker_plan_shape_invalid', 'guardian Firecracker plan identity is invalid');
  }
  imageRelease = validateBrowserKernelGuardianImageRelease(imageRelease);
  if (input.rootfsSha256 !== imageRelease.rootfs.sha256
    || input.controlPort !== imageRelease.ports.controlPort
    || input.proxyPort !== imageRelease.ports.proxyPort) {
    fail('browser_kernel_firecracker_plan_component_invalid', 'guardian image metadata is detached');
  }
  return renderPlan(input, {
    domain: 'APC-BROWSER-KERNEL-FIRECRACKER-LAUNCH-PLAN-V3',
    planSchema: 'apc-browser-kernel-firecracker-launch-plan.v3',
    platform: 'linux-arm64',
    firecrackerName: 'firecracker-v1.16.1-aarch64',
    jailerName: 'jailer-v1.16.1-aarch64',
    initPath: '/usr/sbin/apc-browser-kernel-init',
    guardianImageReleaseSha256: browserKernelGuardianImageReleaseDigest(imageRelease),
    guardianPort: imageRelease.ports.guardianPort,
    manifestControlPort: imageRelease.ports.controlPort,
    manifestProxyPort: imageRelease.ports.proxyPort,
    networkNamespaceBinding: BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING,
  });
}

export function browserKernelFirecrackerLaunchPlanVersion() {
  return 'b0-browser-kernel-firecracker-launch-plan-v1';
}
