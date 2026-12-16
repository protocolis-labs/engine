import { createHash } from 'node:crypto';
import {
  lstat, open, readFile, readlink, stat as fsStat,
} from 'node:fs/promises';
import { basename, join } from 'node:path/posix';
import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

import {
  isInstalledBrowserKernelFirecrackerPlanSource,
  isPinnedBrowserKernelFirecrackerPlanSource,
} from './browser-kernel-firecracker-pinned-plan.mjs';
import {
  isInstalledBrowserKernelFirecrackerR3PlanSource,
  isPinnedBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION,
  isInstalledBrowserKernelGuardianFirecrackerPlanSource,
} from './browser-kernel-guardian-pinned-plan.mjs';
import {
  readBrowserKernelGuardianNativeConnectionEvidence,
} from './browser-kernel-firecracker-native-port.mjs';
import {
  readBrowserKernelGuardianNetworkNamespaceBindingEvidence,
} from './browser-kernel-firecracker-native-transport.mjs';
import { consumeBrowserKernelGuardianJailerLifetimeEvidence } from './browser-kernel-firecracker-installed-jailer-spawn.mjs';
import {
  isSourceOwnedBrowserKernelGuardianInstalledContainmentLifecycleObserver,
  isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentLifecycleObserver,
} from './browser-kernel-firecracker-installed-containment-observer.mjs';
import {
  inspectBrowserKernelNetworkNamespace,
} from './browser-kernel-firecracker-network-namespace.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const DIGITS = /^[0-9]+$/u;
const MAX_REGISTRATION_MS = 90_000;
const MAX_TEARDOWN_MS = 10_000;
const MAX_BINDING_LIFETIME_MS = 24 * 60 * 60 * 1_000;
const EXPECTED_JAILER_PATH = '/opt/apc/firecracker/jailer-v1.16.1-x86_64';
const EXPECTED_FIRECRACKER_PATH = '/opt/apc/firecracker/firecracker-v1.16.1-x86_64';
const EXPECTED_CHROOT_BASE = '/opt/apc/j';
const EXPECTED_NETNS_BASE = '/run/netns';
const EXPECTED_CGROUP_PARENT = 'apc-browser-kernel';
const FACTS = Object.freeze([
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed', 'networkNamespaceGone',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
]);
// Guardian v3 has no host pathname to inspect.  Its two namespace facts are
// deliberately narrower than global namespace destruction: they describe the
// source-owned retained descriptor and its helpers only.
const GUARDIAN_FACTS = Object.freeze([
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed',
  'networkNamespaceBindingReleased', 'namespaceHelpersReaped',
  'jailGone', 'scratchDestroyed', 'profileDestroyed', 'guardianVsockClosed',
]);
const BINDINGS = new WeakSet();
const SOURCES = new WeakSet();
const GUARDIAN_SOURCES = new WeakSet();
const SOURCE_OWNED_PAIRS = new WeakMap();
const GUARDIAN_SOURCE_OWNED_PAIRS = new WeakMap();
const SOURCE_LIFECYCLE_OBSERVERS = new WeakMap();
const LIFECYCLE_OBSERVERS = new WeakSet();
const LIFECYCLE_REGISTRATIONS = new WeakSet();
const GUARDIAN_CHECKED_LIFECYCLE = new WeakMap();
// Capture the platform clock at module initialization. A later replacement of
// Date.now is a caller-controlled test seam and must never acquire source
// evidence authority.
const PLATFORM_DATE_NOW = Date.now;

export class BrowserKernelFirecrackerInstalledOuterTeardownError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerInstalledOuterTeardownError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerInstalledOuterTeardownError(code, message);
}

/** A checked guardian lifecycle fact is usable only by the exact installed
 * observer, during the outer attester's synchronous delivery. Neither copied
 * process records nor a caller-created lifecycle wrapper can mint it. */
export function consumeBrowserKernelGuardianCheckedOuterLifecycle(receipt, observer, method) {
  const record = GUARDIAN_CHECKED_LIFECYCLE.get(receipt);
  if (!record || !record.active || record.consumed
    || record.observer !== observer || record.method !== method) {
    fail('browser_kernel_guardian_outer_lifecycle_unproved', 'guardian host lifecycle receipt is detached or consumed');
  }
  record.consumed = true;
  return record.value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_firecracker_outer_teardown_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function exactForFlavor(value, keys, field, flavor) {
  if (!flavor?.guardian) return exact(value, keys, field);
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid', field,
  });
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_outer_teardown_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_firecracker_outer_teardown_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function integer(value, field, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_firecracker_outer_teardown_shape_invalid', `${field} is outside its bound`);
  }
  return value;
}

function checkedDeadline(value, clock, maximum, expiresAtMs, field) {
  const nowMs = clock();
  integer(nowMs, 'trusted time');
  if (!Number.isSafeInteger(value) || value <= nowMs || value > nowMs + maximum
    || value > expiresAtMs) {
    fail('browser_kernel_firecracker_outer_teardown_not_current', `${field} is stale or invalid`);
  }
  return value;
}

const GENERIC_INSTALLED_FLAVOR = Object.freeze({
  source: isInstalledBrowserKernelFirecrackerPlanSource,
  pinned: isPinnedBrowserKernelFirecrackerPlanSource,
  r3: false,
  requireInstalled: false,
  architecture: 'x64',
  facts: FACTS,
});
const R3_INSTALLED_FLAVOR = Object.freeze({
  source: isInstalledBrowserKernelFirecrackerR3PlanSource,
  pinned: isPinnedBrowserKernelFirecrackerR3PlanSource,
  r3: true,
  requireInstalled: true,
  architecture: 'x64',
  facts: FACTS,
});
const GUARDIAN_INSTALLED_FLAVOR = Object.freeze({
  source: isInstalledBrowserKernelGuardianFirecrackerPlanSource,
  pinned: isInstalledBrowserKernelGuardianFirecrackerPlanSource,
  r3: false,
  requireInstalled: true,
  guardian: true,
  architecture: 'arm64',
  facts: GUARDIAN_FACTS,
});

function checkedInstalledPlan(plan, planSource, launchRequestSha256, flavor) {
  if (flavor.guardian) return checkedGuardianInstalledPlan(plan, planSource, launchRequestSha256);
  if (!plan || typeof plan !== 'object' || Array.isArray(plan)
    || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || plan.instanceId === undefined || plan.leaseId === undefined
    || plan.targetBindingSha256 !== launchRequestSha256
    || plan.jailerPath !== EXPECTED_JAILER_PATH
    || plan.firecrackerPath !== EXPECTED_FIRECRACKER_PATH
    || plan.chrootBaseDir !== EXPECTED_CHROOT_BASE
    || plan.netnsPath !== `${EXPECTED_NETNS_BASE}/${plan.instanceId}`
    || plan.cgroupParent !== EXPECTED_CGROUP_PARENT
    || plan.jailRoot !== join(
      EXPECTED_CHROOT_BASE, basename(EXPECTED_FIRECRACKER_PATH), plan.instanceId, 'root',
    )
    || plan.channels?.control?.transport !== 'vsock'
    || plan.channels?.proxy?.transport !== 'vsock'
    || plan.channels.control.port === plan.channels.proxy.port
    || plan.machineConfig?.drives?.length !== 1
    || plan.machineConfig.drives[0]?.path_on_host !== '/rootfs.ext4'
    || plan.machineConfig.drives[0]?.is_root_device !== true
    || plan.machineConfig.drives[0]?.is_read_only !== true
    || plan.externalListenerCount !== 0 || plan.guestNetworkInterfaces !== 0
    || plan.apiServer !== 'disabled' || plan.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_outer_teardown_plan_refused',
      'outer teardown plan is not the exact installed, memory-ephemeral plan',
    );
  }
  uuid(plan.instanceId, 'plan.instanceId');
  uuid(plan.leaseId, 'plan.leaseId');
  digest(plan.planSha256, 'plan.planSha256');
  digest(plan.jailerSha256, 'plan.jailerSha256');
  digest(plan.firecrackerSha256, 'plan.firecrackerSha256');
  const verified = flavor.r3
    ? (() => {
      // Strict R3 request verification must keep requiring its full cold
      // grant. This teardown receives only a bound plan identity, so it
      // compares the pure zero-config rendering rather than widening R3.
      try {
        return canonicalJson(plan) === canonicalJson(planSource.createPlan(Object.freeze({
          instanceId: plan.instanceId, leaseId: plan.leaseId,
          targetBindingSha256: launchRequestSha256,
        })));
      } catch { return false; }
    })()
    : planSource.verifyPlan(plan, {
      grant: { leaseId: plan.leaseId }, launchRequestSha256,
    });
  if (verified && typeof verified.then === 'function') {
    fail(
      'browser_kernel_firecracker_outer_teardown_verifier_invalid',
      'the pinned plan verifier must be synchronous',
    );
  }
  if (verified !== true) {
    fail(
      'browser_kernel_firecracker_outer_teardown_plan_refused',
      'the pinned plan source refused the outer teardown plan',
    );
  }
  return plan;
}

/**
 * Guardian v3 is structurally re-rendered from the zero-configuration source.
 * Do not call its request-shaped verifyPlan here: this observer owns no launch
 * grant and a matching lease/request tuple is not a source-evidence grant.
 */
function checkedGuardianInstalledPlan(value, planSource, launchRequestSha256) {
  const plan = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
    field: 'guardian outer teardown plan',
  });
  const fixed = BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION;
  if (!plan || typeof plan !== 'object' || Array.isArray(plan)
    || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v3'
    || plan.platform !== 'linux-arm64'
    || plan.instanceId === undefined || plan.leaseId === undefined
    || plan.targetBindingSha256 !== launchRequestSha256
    || plan.jailerPath !== fixed.artifacts.jailer.path
    || plan.firecrackerPath !== fixed.artifacts.firecracker.path
    || plan.jailerSha256 !== fixed.artifacts.jailer.sha256
    || plan.firecrackerSha256 !== fixed.artifacts.firecracker.sha256
    || plan.chrootBaseDir !== fixed.chrootBaseDir
    || plan.networkNamespaceBinding !== 'apc-retained-anonymous-network-namespace.v1'
    || plan.cgroupParent !== fixed.cgroupParent
    || plan.guardianImageReleaseSha256 !== fixed.imageReleaseSha256
    || plan.jailRoot !== join(
      fixed.chrootBaseDir, basename(fixed.artifacts.firecracker.path), plan.instanceId, 'root',
    )
    || plan.channels?.control?.transport !== 'vsock'
    || plan.channels?.proxy?.transport !== 'vsock'
    || plan.channels?.guardian?.transport !== 'vsock'
    || plan.channels.control.guestCid !== fixed.guestCid
    || plan.channels.proxy.guestCid !== fixed.guestCid
    || plan.channels.guardian.guestCid !== fixed.guestCid
    || plan.channels.control.port !== fixed.ports.controlPort
    || plan.channels.proxy.port !== fixed.ports.proxyPort
    || plan.channels.guardian.port !== fixed.ports.guardianPort
    || plan.channels.control.port === plan.channels.proxy.port
    || plan.machineConfig?.drives?.length !== 1
    || plan.machineConfig.drives[0]?.path_on_host !== '/rootfs.ext4'
    || plan.machineConfig.drives[0]?.is_root_device !== true
    || plan.machineConfig.drives[0]?.is_read_only !== true
    || plan.externalListenerCount !== 0 || plan.guestNetworkInterfaces !== 0
    || plan.apiServer !== 'disabled' || plan.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_outer_teardown_plan_refused',
      'outer teardown plan is not the exact installed ARM guardian v3 plan',
    );
  }
  uuid(plan.instanceId, 'plan.instanceId');
  uuid(plan.leaseId, 'plan.leaseId');
  digest(plan.planSha256, 'plan.planSha256');
  let expected;
  try {
    expected = planSource.createPlan(Object.freeze({
      instanceId: plan.instanceId,
      leaseId: plan.leaseId,
      targetBindingSha256: launchRequestSha256,
    }));
  } catch {
    fail(
      'browser_kernel_firecracker_outer_teardown_plan_refused',
      'the fixed guardian plan source could not re-render the plan',
    );
  }
  if (canonicalJson(plan) !== canonicalJson(expected)) {
    fail(
      'browser_kernel_firecracker_outer_teardown_plan_refused',
      'the guardian plan differs from its exact installed rendering',
    );
  }
  return plan;
}

function checkedAnchor(value, expectedPath) {
  exact(value, ['schema', 'path', 'device', 'inode', 'uid', 'mode'], 'anchor identity');
  if (value.schema !== 'apc-browser-kernel-firecracker-outer-anchor.v1'
    || value.path !== expectedPath || value.uid !== 0
    || !DIGITS.test(value.device ?? '') || !DIGITS.test(value.inode ?? '')
    || !Number.isSafeInteger(value.mode) || (value.mode & 0o022) !== 0) {
    fail(
      'browser_kernel_firecracker_outer_teardown_anchor_unsafe',
      'a fixed outer teardown anchor is unsafe',
    );
  }
  return Object.freeze({ ...value });
}

function checkedProcessIdentity(value, request) {
  exact(value, [
    'schema', 'role', 'pid', 'startTimeTicks', 'device', 'inode',
    'executableSha256',
  ], 'process identity');
  if (value.schema !== 'apc-browser-kernel-firecracker-outer-process.v1'
    || value.role !== request.role || value.pid !== request.pid
    || !DIGITS.test(value.startTimeTicks ?? '') || !DIGITS.test(value.device ?? '')
    || !DIGITS.test(value.inode ?? '')
    || value.executableSha256 !== request.expectedExecutableSha256) {
    fail(
      'browser_kernel_firecracker_outer_teardown_process_invalid',
      'a registered process identity is malformed or detached',
    );
  }
  return Object.freeze({ ...value });
}

function checkedIo(value) {
  const fields = [
    'captureAnchor', 'anchorCurrent', 'captureProcess', 'captureProcessIfPresent',
    'processGone', 'pathKind',
  ];
  exact(value, fields, 'outer teardown inspection port');
  const retained = {};
  for (const field of fields) {
    if (typeof value[field] !== 'function') {
      fail(
        'browser_kernel_firecracker_outer_teardown_configuration_invalid',
        `inspection port ${field} must be callable`,
      );
    }
    const operation = value[field];
    retained[field] = (...args) => operation(...args);
  }
  return Object.freeze(retained);
}

function parseStartTime(value) {
  const close = value.lastIndexOf(') ');
  if (close < 1) {
    fail('browser_kernel_firecracker_outer_teardown_inspection_invalid', 'process stat is invalid');
  }
  const fields = value.slice(close + 2).trim().split(/\s+/u);
  if (fields.length < 20 || !DIGITS.test(fields[19])) {
    fail('browser_kernel_firecracker_outer_teardown_inspection_invalid', 'process start time is invalid');
  }
  return fields[19];
}

function checkedProcessStatus(value, expectedUid) {
  const match = /^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)$/mu.exec(value);
  if (!match || expectedUid !== null && match.slice(1).some(uid => Number(uid) !== expectedUid)) {
    fail('browser_kernel_firecracker_outer_teardown_process_invalid', 'process uid is detached');
  }
}

async function namespaceIdentity(path) {
  try {
    return await inspectBrowserKernelNetworkNamespace(path, 0);
  } catch {
    fail(
      'browser_kernel_firecracker_outer_teardown_process_invalid',
      'network namespace identity is invalid',
    );
  }
}

async function readBasicProcess(pid, role) {
  const procPath = `/proc/${pid}`;
  let directory;
  try { directory = await lstat(procPath); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  if (!directory.isDirectory() || directory.isSymbolicLink()) {
    fail('browser_kernel_firecracker_outer_teardown_process_invalid', 'process path is unsafe');
  }
  const executableStat = await fsStat(`${procPath}/exe`);
  if (!executableStat.isFile() || executableStat.size < 1 || executableStat.size > 64 * 1_024 * 1_024) {
    fail('browser_kernel_firecracker_outer_teardown_process_invalid', 'process executable is invalid');
  }
  const [statText, executableBytes] = await Promise.all([
    readFile(`${procPath}/stat`, 'utf8'), readFile(`${procPath}/exe`),
  ]);
  try {
    return Object.freeze({
      schema: 'apc-browser-kernel-firecracker-outer-process.v1',
      role,
      pid,
      startTimeTicks: parseStartTime(statText),
      device: String(executableStat.dev),
      inode: String(executableStat.ino),
      executableSha256: createHash('sha256').update(executableBytes).digest('hex'),
    });
  } finally {
    executableBytes.fill(0);
  }
}

function sameProcess(left, right) {
  return Boolean(left && right && left.pid === right.pid && left.role === right.role
    && left.startTimeTicks === right.startTimeTicks
    && left.device === right.device && left.inode === right.inode
    && left.executableSha256 === right.executableSha256);
}

function sameRegistration(left, right) {
  return Boolean(left && right
    && Object.keys(left).length === Object.keys(right).length
    && Object.entries(left).every(([field, value]) => (
      field === 'deadlineAtMs' || right[field] === value
    )));
}

async function processGoneOrRecovered(state, io, identityField, requestField) {
  // A checked original successful close is durable lifetime evidence, not a
  // lookup of a possibly reused transient PID. Other processes still require
  // their independent birth/executable identity and original recovery owner.
  if (identityField === 'launcherIdentity' && state.launcherLifetime !== null) return true;
  let identity = state[identityField];
  const request = state[requestField];
  if (identity === null && request !== null) {
    const candidate = await io.captureProcessIfPresent(request);
    if (candidate === null) return true;
    identity = checkedProcessIdentity(candidate, request);
    state[identityField] = identity;
  }
  return identity === null ? true : io.processGone(identity);
}

function createLinuxInspectionPort({
  platform = process.platform,
  architecture = process.arch,
  expectedArchitecture = 'x64',
} = {}) {
  if (platform !== 'linux' || architecture !== expectedArchitecture) {
    fail(
      'browser_kernel_firecracker_outer_teardown_host_unsupported',
      `installed outer teardown inspection requires Linux ${expectedArchitecture}`,
    );
  }
  const captureProcessIfPresent = async request => {
    const identity = await readBasicProcess(request.pid, request.role);
    if (identity === null) return null;
    if (identity.executableSha256 !== request.expectedExecutableSha256) {
      fail(
        'browser_kernel_firecracker_outer_teardown_process_invalid',
        'the exact registered executable is not running',
      );
    }
    if (request.role === 'microvm') {
      const [status, cgroup] = await Promise.all([
        readFile(`/proc/${request.pid}/status`, 'utf8'),
        readFile(`/proc/${request.pid}/cgroup`, 'utf8'),
      ]);
      checkedProcessStatus(status, request.expectedUid);
      if (!cgroup.trim().split('\n').includes(`0::${request.cgroupMembership}`)) {
        fail(
          'browser_kernel_firecracker_outer_teardown_process_invalid',
          'the microVM process is outside its exact cgroup',
        );
      }
      // Legacy installed plans retain their pathname identity check. Guardian
      // v3 instead binds its namespace through the retained native descriptor
      // evidence below; it intentionally has no renderable host path here.
      if (request.netnsPath !== undefined) {
        const [processNetns, expectedNetns] = await Promise.all([
          readlink(`/proc/${request.pid}/ns/net`), namespaceIdentity(request.netnsPath),
        ]);
        if (processNetns !== expectedNetns) {
          fail(
            'browser_kernel_firecracker_outer_teardown_process_invalid',
            'the microVM process is outside its exact network namespace',
          );
        }
      }
    }
    return identity;
  };
  return Object.freeze({
    async captureAnchor(path) {
      const state = await lstat(path);
      if (!state.isDirectory() || state.isSymbolicLink()) {
        fail('browser_kernel_firecracker_outer_teardown_anchor_unsafe', 'anchor is not a directory');
      }
      return Object.freeze({
        schema: 'apc-browser-kernel-firecracker-outer-anchor.v1',
        path, device: String(state.dev), inode: String(state.ino), uid: state.uid,
        mode: state.mode & 0o777,
      });
    },
    async anchorCurrent(identity) {
      let state;
      try { state = await lstat(identity.path); } catch { return false; }
      return state.isDirectory() && !state.isSymbolicLink()
        && String(state.dev) === identity.device && String(state.ino) === identity.inode
        && state.uid === identity.uid && (state.mode & 0o777) === identity.mode;
    },
    async captureProcess(request) {
      const identity = await captureProcessIfPresent(request);
      if (identity === null) {
        fail(
          'browser_kernel_firecracker_outer_teardown_process_invalid',
          'the exact registered executable is not running',
        );
      }
      return identity;
    },
    captureProcessIfPresent,
    async processGone(identity) {
      const current = await readBasicProcess(identity.pid, identity.role);
      return !sameProcess(current, identity);
    },
    async pathKind(path) {
      let state;
      try { state = await lstat(path); } catch (error) {
        if (error?.code === 'ENOENT') return 'absent';
        throw error;
      }
      if (state.isSymbolicLink()) return 'symlink';
      if (state.isDirectory()) return 'directory';
      if (state.isSocket()) return 'socket';
      if (state.isFile()) return 'file';
      return 'other';
    },
  });
}

async function bounded(operation, deadlineAtMs, clock) {
  const remaining = deadlineAtMs - clock();
  if (!Number.isSafeInteger(remaining) || remaining < 1) {
    fail('browser_kernel_firecracker_outer_teardown_not_current', 'inspection deadline expired');
  }
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BrowserKernelFirecrackerInstalledOuterTeardownError(
          'browser_kernel_firecracker_outer_teardown_timeout',
          'outer teardown inspection exceeded its deadline',
        )), remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function checkedPathKind(value, field) {
  if (!['absent', 'file', 'directory', 'socket', 'symlink', 'other'].includes(value)) {
    fail(
      'browser_kernel_firecracker_outer_teardown_inspection_invalid',
      `${field} inspection returned a malformed result`,
    );
  }
  if (value === 'symlink') {
    fail(
      'browser_kernel_firecracker_outer_teardown_symlink_unsafe',
      `${field} was replaced with a symbolic link`,
    );
  }
  return value;
}

function checkedBoolean(value, field) {
  if (value !== true && value !== false) {
    fail(
      'browser_kernel_firecracker_outer_teardown_inspection_invalid',
      `${field} inspection returned a malformed result`,
    );
  }
  return value;
}

const GUARDIAN_CONNECTION_EVIDENCE_FIELDS = Object.freeze([
  'schema', 'targetId', 'launchRequestSha256', 'planSha256', 'processTreeSha256',
  'imageReleaseSha256', 'rootfsSha256', 'guardianReleaseSha256', 'guestPort',
  'assignedHostPort', 'proxyPort', 'connectionClosed', 'browserAuthority', 'candidateOnly',
]);

function readCheckedGuardianConnectionEvidence(capability, state, requireClosed) {
  let raw;
  try {
    raw = readBrowserKernelGuardianNativeConnectionEvidence(capability);
  } catch {
    fail(
      'browser_kernel_firecracker_outer_teardown_binding_detached',
      'guardian native connection evidence is unavailable or detached',
    );
  }
  const evidence = snapshotBrowserKernelExactShallowRecord(raw, GUARDIAN_CONNECTION_EVIDENCE_FIELDS, {
    fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
    field: 'guardian native connection evidence',
  });
  const fixed = BROWSER_KERNEL_GUARDIAN_INSTALLED_PLAN_CONFIGURATION;
  if (evidence.schema !== 'apc-browser-kernel-guardian-native-connection-evidence.v1'
    || evidence.targetId !== state.plan.instanceId
    || evidence.launchRequestSha256 !== state.launchRequestSha256
    || evidence.planSha256 !== state.plan.planSha256
    || evidence.processTreeSha256 !== state.processTreeSha256
    || evidence.imageReleaseSha256 !== state.plan.guardianImageReleaseSha256
    || evidence.rootfsSha256 !== fixed.artifacts.rootfs.sha256
    || evidence.guardianReleaseSha256 !== fixed.guardianReleaseSha256
    || evidence.guestPort !== state.plan.channels.guardian.port
    || evidence.proxyPort !== state.plan.channels.proxy.port
    || !Number.isSafeInteger(evidence.assignedHostPort)
    || evidence.assignedHostPort < 1 || evidence.assignedHostPort > 4_294_967_295
    || evidence.browserAuthority !== false || evidence.candidateOnly !== true
    || evidence.connectionClosed !== requireClosed) {
    fail(
      'browser_kernel_firecracker_outer_teardown_binding_detached',
      'guardian native connection evidence does not match the exact bound plan',
    );
  }
  return evidence;
}

function sameGuardianConnectionEvidence(left, right) {
  return Boolean(left && right
    && GUARDIAN_CONNECTION_EVIDENCE_FIELDS.every(field => field === 'connectionClosed'
      || left[field] === right[field]));
}

const GUARDIAN_NAMESPACE_BINDING_EVIDENCE_FIELDS = Object.freeze([
  'schema', 'instanceId', 'planSha256', 'launchRequestSha256', 'state', 'kernelIdentity',
  'ownedDescriptorClosed', 'ownedHelpersReaped', 'resourceAcquisitionAttempted',
  'browserAuthority', 'globalNamespaceDestructionProved',
]);

function readCheckedGuardianNamespaceBindingEvidence(capability, state, requiredState) {
  let raw;
  try {
    raw = readBrowserKernelGuardianNetworkNamespaceBindingEvidence(capability, state.plan);
  } catch {
    fail(
      'browser_kernel_firecracker_outer_teardown_binding_detached',
      'guardian retained namespace custody evidence is unavailable or detached',
    );
  }
  const evidence = snapshotBrowserKernelExactShallowRecord(
    raw, GUARDIAN_NAMESPACE_BINDING_EVIDENCE_FIELDS, {
      fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
      field: 'guardian retained namespace custody evidence',
    },
  );
  if (evidence.schema !== 'apc-browser-kernel-guardian-namespace-binding-evidence.v1'
    || evidence.instanceId !== state.plan.instanceId
    || evidence.planSha256 !== state.plan.planSha256
    || evidence.launchRequestSha256 !== state.launchRequestSha256
    || evidence.state !== requiredState
    || !(evidence.kernelIdentity === null || typeof evidence.kernelIdentity === 'string')
    || typeof evidence.ownedDescriptorClosed !== 'boolean'
    || typeof evidence.ownedHelpersReaped !== 'boolean'
    || typeof evidence.resourceAcquisitionAttempted !== 'boolean'
    || evidence.browserAuthority !== false
    || evidence.globalNamespaceDestructionProved !== false
    || requiredState === 'closed' && (!evidence.ownedDescriptorClosed || !evidence.ownedHelpersReaped)) {
    fail(
      'browser_kernel_firecracker_outer_teardown_binding_detached',
      'guardian retained namespace custody evidence does not match the exact bound plan',
    );
  }
  return evidence;
}

/**
 * Source-owned join from the native lifecycle to an installed containment
 * observer. Preparation is deliberately synchronous: once the checked outer
 * binding exists, cancellation cannot strand a late observer registration.
 * The returned registration receives only normalized, already-captured
 * process identities and never a raw browser/controller handle.
 */
export function createBrowserKernelFirecrackerOuterLifecycleObserver({ prepare } = {}) {
  if (typeof prepare !== 'function') {
    fail(
      'browser_kernel_firecracker_outer_teardown_configuration_invalid',
      'the outer lifecycle observer requires a synchronous prepare operation',
    );
  }
  const observer = Object.freeze({
    prepare(value) {
      const candidate = prepare(value);
      if (candidate && typeof candidate.then === 'function') {
        fail(
          'browser_kernel_firecracker_outer_teardown_configuration_invalid',
          'the outer lifecycle observer prepared asynchronously',
        );
      }
      exact(candidate, [
        'observeLifecycle', 'abortLifecycle', 'closeLifecycle', 'browserAuthority',
      ], 'outer lifecycle observer registration');
      if (candidate.browserAuthority !== false
        || typeof candidate.observeLifecycle !== 'function'
        || typeof candidate.abortLifecycle !== 'function'
        || typeof candidate.closeLifecycle !== 'function') {
        fail(
          'browser_kernel_firecracker_outer_teardown_configuration_invalid',
          'the outer lifecycle observer registration is invalid or requests authority',
        );
      }
      const invoke = (operation, input, field) => {
        const result = operation(input);
        if (result && typeof result.then === 'function') {
          fail(
            'browser_kernel_firecracker_outer_teardown_configuration_invalid',
            `the outer lifecycle observer handled ${field} asynchronously`,
          );
        }
        if (result !== true) {
          fail(
            'browser_kernel_firecracker_outer_teardown_observer_refused',
            `the outer lifecycle observer refused ${field}`,
          );
        }
        return true;
      };
      const registration = Object.freeze({
        observeLifecycle: input => invoke(
          candidate.observeLifecycle, input, 'a checked process registration',
        ),
        abortLifecycle: input => invoke(
          candidate.abortLifecycle, input, 'an aborted lifecycle closure',
        ),
        closeLifecycle: input => invoke(
          candidate.closeLifecycle, input, 'a completed lifecycle closure',
        ),
        browserAuthority: false,
      });
      LIFECYCLE_REGISTRATIONS.add(registration);
      return registration;
    },
  });
  LIFECYCLE_OBSERVERS.add(observer);
  return observer;
}

export function isBrowserKernelFirecrackerOuterLifecycleObserver(value) {
  return Boolean(value && typeof value === 'object' && LIFECYCLE_OBSERVERS.has(value));
}

/**
 * Source-owned installed observer for the final Firecracker outer teardown.
 *
 * The lifecycle observer is intentionally a two-event, one-use registration:
 * NativePort must present the live jailer at spawn and the exact bound
 * Firecracker process-tree identity after resolution. The later v2 callback
 * cannot invent extinct PIDs from a digest and has no browser authority.
 */
function createInstalledBrowserKernelFirecrackerOuterTeardownAttesterCore({
  planSource,
  lifecycleObserver = null,
  clock = PLATFORM_DATE_NOW,
  _testIo = null,
  _testHost = null,
} = {}, flavor = GENERIC_INSTALLED_FLAVOR) {
  const lifecycleObserverAccepted = lifecycleObserver === null || (flavor.guardian
    ? isSourceOwnedBrowserKernelGuardianInstalledContainmentLifecycleObserver(lifecycleObserver)
    : flavor.r3
      ? isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentLifecycleObserver(lifecycleObserver)
      : isBrowserKernelFirecrackerOuterLifecycleObserver(lifecycleObserver));
  if (!(flavor.requireInstalled ? flavor.source(planSource) : flavor.pinned(planSource))
    || !lifecycleObserverAccepted
    || typeof clock !== 'function') {
    fail(
      'browser_kernel_firecracker_outer_teardown_configuration_invalid',
      'a pinned plan source and trusted clock are required',
    );
  }
  const io = checkedIo(_testIo ?? createLinuxInspectionPort({
    ...(_testHost ?? {}), expectedArchitecture: flavor.architecture,
  }));
  const records = new Map();
  const bindings = new Map();

  function deliverLifecycle(state, method, value) {
    const target = method === 'prepare' ? lifecycleObserver : state.lifecycleRegistration;
    if (!flavor.guardian) return target[method](value);
    if (!GUARDIAN_SOURCES.has(source)) {
      fail('browser_kernel_guardian_outer_lifecycle_unproved', 'guardian outer source is not initialized');
    }
    const receipt = Object.freeze({
      schema: 'apc-browser-kernel-guardian-checked-outer-lifecycle.v1', browserAuthority: false,
    });
    const record = { observer: lifecycleObserver, method, value,
      active: true, consumed: false };
    GUARDIAN_CHECKED_LIFECYCLE.set(receipt, record);
    try {
      const result = target[method](receipt);
      if (!record.consumed) {
        fail('browser_kernel_guardian_outer_lifecycle_unproved', 'guardian observer did not consume its exact host receipt');
      }
      return result;
    } finally {
      record.active = false;
      GUARDIAN_CHECKED_LIFECYCLE.delete(receipt);
    }
  }

  const source = Object.freeze({
    async prepare(value, { signal = null } = {}) {
      const bindingFields = [
        'schema', 'plan', 'launchRequestSha256', 'deadlineAtMs',
        'expiresAtMs', 'browserAuthority',
        ...(flavor.guardian ? ['namespaceCustody'] : []),
      ];
      // namespaceCustody is an opaque native capability.  Guardian must retain
      // this exact object, never clone it through a plain-data binding.
      value = flavor.guardian
        ? snapshotBrowserKernelExactShallowRecord(value, bindingFields, {
          fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
          field: 'outer teardown binding request',
        })
        : exact(value, bindingFields, 'outer teardown binding request');
      const nowMs = clock();
      integer(nowMs, 'trusted time');
      if (signal !== null && (!signal || typeof signal !== 'object'
        || typeof signal.aborted !== 'boolean')) {
        fail(
          'browser_kernel_firecracker_outer_teardown_configuration_invalid',
          'outer teardown cancellation signal is invalid',
        );
      }
      if (signal?.aborted) {
        fail(
          'browser_kernel_firecracker_outer_teardown_not_current',
          'outer teardown preparation was cancelled',
        );
      }
      if (value.schema !== (flavor.guardian
        ? 'apc-browser-kernel-firecracker-outer-teardown-binding.v2'
        : 'apc-browser-kernel-firecracker-outer-teardown-binding.v1')
        || value.browserAuthority !== false
        || !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs <= nowMs
        || value.expiresAtMs > nowMs + MAX_BINDING_LIFETIME_MS) {
        fail(
          'browser_kernel_firecracker_outer_teardown_not_current',
          'outer teardown binding request is stale, invalid, or has browser authority',
        );
      }
      const launchRequestSha256 = digest(value.launchRequestSha256, 'launchRequestSha256');
      const plan = checkedInstalledPlan(value.plan, planSource, launchRequestSha256, flavor);
      if (flavor.guardian && (!value.namespaceCustody
        || typeof value.namespaceCustody !== 'object')) {
        fail(
          'browser_kernel_firecracker_outer_teardown_binding_detached',
          'guardian outer teardown requires an opaque retained namespace custody binding',
        );
      }
      if (bindings.has(plan.instanceId)) {
        fail(
          'browser_kernel_firecracker_outer_teardown_binding_replayed',
          'outer teardown target binding was already prepared',
        );
      }
      checkedDeadline(
        value.deadlineAtMs, clock, MAX_REGISTRATION_MS, value.expiresAtMs,
        'outer teardown preparation deadline',
      );
      const anchorPaths = Object.freeze(flavor.guardian
        ? [EXPECTED_CHROOT_BASE, `/sys/fs/cgroup/${plan.cgroupParent}`]
        : [EXPECTED_CHROOT_BASE, EXPECTED_NETNS_BASE, `/sys/fs/cgroup/${EXPECTED_CGROUP_PARENT}`]);
      const anchors = await bounded(
        () => Promise.all(anchorPaths.map(async path => checkedAnchor(
          await io.captureAnchor(path), path,
        ))),
        value.deadlineAtMs,
        clock,
      );
      if (signal?.aborted) {
        fail(
          'browser_kernel_firecracker_outer_teardown_not_current',
          'outer teardown preparation was cancelled',
        );
      }
      const namespaceCustodyEvidence = flavor.guardian
        ? readCheckedGuardianNamespaceBindingEvidence(value.namespaceCustody, {
          plan, launchRequestSha256,
        }, 'prepared')
        : null;
      const paths = Object.freeze({
        cgroup: `/sys/fs/cgroup/${plan.cgroupParent}/${plan.instanceId}`,
        ...(flavor.guardian ? {} : { netns: plan.netnsPath }),
        jail: plan.jailRoot,
        control: join(plan.jailRoot, 'v.sock'),
        proxy: join(plan.jailRoot, `v.sock_${plan.channels.proxy.port}`),
      });
      const state = {
        plan, launchRequestSha256, expiresAtMs: value.expiresAtMs,
        anchors: Object.freeze(anchors), paths,
        namespaceCustody: flavor.guardian ? value.namespaceCustody : null,
        namespaceCustodyEvidence,
        launcherIdentity: null, microvmIdentity: null, processTreeSha256: null,
        launcherLifetime: null, launcherLifetimeReceipt: null,
        launcherLifecycleDelivered: false, launcherDeliveryInFlight: false,
        launcherRequest: null, launcherRegistration: null,
        microvmRequest: null, microvmRegistration: null,
        guardianConnectionCapability: null, guardianConnectionEvidence: null,
        microvmCapturedDuringRegistration: false,
        attestationInFlight: false, attestationConsumed: false,
        lifecycleRegistration: null,
      };
      if (signal?.aborted) {
        fail(
          'browser_kernel_firecracker_outer_teardown_not_current',
          'outer teardown preparation was cancelled',
        );
      }
      if (lifecycleObserver !== null) {
        state.lifecycleRegistration = deliverLifecycle(state, 'prepare', Object.freeze({
          schema: value.schema,
          plan,
          launchRequestSha256,
          deadlineAtMs: value.deadlineAtMs,
          expiresAtMs: value.expiresAtMs,
          ...(flavor.guardian ? { namespaceCustody: value.namespaceCustody } : {}),
          browserAuthority: false,
        }));
        if (!LIFECYCLE_REGISTRATIONS.has(state.lifecycleRegistration)) {
          fail(
            'browser_kernel_firecracker_outer_teardown_configuration_invalid',
            'the outer lifecycle registration is not source-owned',
          );
        }
      }
      bindings.set(plan.instanceId, state);
      const observeLifecycle = async event => {
        if (flavor.guardian) {
          event = snapshotBrowserKernelShallowRecord(event, {
            fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
            field: 'guardian outer lifecycle event',
          });
        }
        if (state.attestationInFlight || state.attestationConsumed || state.launcherDeliveryInFlight
          || clock() >= state.expiresAtMs) {
          fail(
            'browser_kernel_firecracker_outer_teardown_binding_replayed',
            'outer teardown lifecycle binding is expired or already consumed',
          );
        }
        if (flavor.guardian && event?.schema === 'apc-browser-kernel-guardian-outer-launcher-registration.v1') {
          const registration = snapshotBrowserKernelExactShallowRecord(event, [
            'schema', 'launchRequestSha256', 'planSha256', 'launcherLifetime', 'deadlineAtMs', 'browserAuthority',
          ], { fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid', field: 'Guardian launcher registration' });
          checkedDeadline(registration.deadlineAtMs, clock, MAX_REGISTRATION_MS, state.expiresAtMs,
            'Guardian launcher registration deadline');
          if (registration.browserAuthority !== false || registration.launchRequestSha256 !== state.launchRequestSha256
            || registration.planSha256 !== state.plan.planSha256) {
            fail('browser_kernel_firecracker_outer_teardown_binding_detached', 'Guardian launcher registration is detached');
          }
          if (state.launcherLifecycleDelivered) fail('browser_kernel_firecracker_outer_teardown_binding_replayed',
            'Guardian launcher registration is one-use');
          if (state.launcherLifetime !== null) {
            if (registration.launcherLifetime !== state.launcherLifetimeReceipt
              || !sameRegistration(state.launcherRegistration, registration)) {
              fail('browser_kernel_firecracker_outer_teardown_binding_detached', 'Guardian launcher retry changed its original receipt');
            }
          } else {
            const lifetime = consumeBrowserKernelGuardianJailerLifetimeEvidence(registration.launcherLifetime, {
              instanceId: state.plan.instanceId, leaseId: state.plan.leaseId,
              launchRequestSha256: state.launchRequestSha256, planSha256: state.plan.planSha256,
              jailerSha256: state.plan.jailerSha256, firecrackerSha256: state.plan.firecrackerSha256,
            });
            // Publish original-close recovery before auxiliary lifecycle
            // delivery. A rejected notification must not lose this owner.
            state.launcherLifetime = lifetime;
            state.launcherLifetimeReceipt = registration.launcherLifetime;
            state.launcherRegistration = Object.freeze({ ...registration });
          }
          state.launcherDeliveryInFlight = true;
          try {
            if (state.lifecycleRegistration !== null) {
              const accepted = deliverLifecycle(state, 'observeLifecycle', Object.freeze({
                schema: 'apc-browser-kernel-guardian-checked-launcher-lifecycle.v1',
                launchRequestSha256: state.launchRequestSha256, planSha256: state.plan.planSha256,
                launcherLifetime: state.launcherLifetime, deadlineAtMs: registration.deadlineAtMs,
                browserAuthority: false,
              }));
              // The fixed Guardian coordinator consumes and joins synchronously;
              // do not leave an unowned asynchronous callback behind a timeout.
              if (accepted !== true) fail('browser_kernel_guardian_outer_lifecycle_unproved',
                'Guardian launcher lifecycle was not synchronously acknowledged');
            }
            state.launcherLifecycleDelivered = true;
          } finally { state.launcherDeliveryInFlight = false; }
          return true;
        }
        if (!flavor.guardian && event?.schema === 'apc-browser-kernel-firecracker-outer-jailer-registration.v1') {
          exact(event, [
            'schema', 'launchRequestSha256', 'planSha256', 'pid',
            'deadlineAtMs', 'browserAuthority',
          ], 'jailer registration');
          if (state.launcherIdentity !== null) {
            fail(
              'browser_kernel_firecracker_outer_teardown_binding_replayed',
              'jailer registration is one-use',
            );
          }
          checkedDeadline(
            event.deadlineAtMs, clock, MAX_REGISTRATION_MS, state.expiresAtMs,
            'jailer registration deadline',
          );
          if (event.browserAuthority !== false
            || event.launchRequestSha256 !== state.launchRequestSha256
            || event.planSha256 !== state.plan.planSha256) {
            fail(
              'browser_kernel_firecracker_outer_teardown_binding_detached',
              'jailer registration is detached or requests browser authority',
            );
          }
          integer(event.pid, 'jailer pid', 2, 4_194_304);
          const request = Object.freeze({
            role: 'jailer', pid: event.pid,
            expectedExecutableSha256: state.plan.jailerSha256,
            cgroupMembership: null, netnsPath: null, expectedUid: null,
          });
          if (state.launcherRegistration !== null
            && !sameRegistration(state.launcherRegistration, event)) {
            fail(
              'browser_kernel_firecracker_outer_teardown_binding_detached',
              'a jailer capture retry changed its exact registration',
            );
          }
          state.launcherRegistration ??= Object.freeze({ ...event });
          state.launcherRequest ??= request;
          state.launcherIdentity = checkedProcessIdentity(
            await bounded(
              () => io.captureProcess(state.launcherRequest), event.deadlineAtMs, clock,
            ),
            state.launcherRequest,
          );
          if (state.lifecycleRegistration !== null) {
            await bounded(
              () => deliverLifecycle(state, 'observeLifecycle', Object.freeze({
                schema: 'apc-browser-kernel-firecracker-checked-jailer-lifecycle.v1',
                launchRequestSha256: state.launchRequestSha256,
                planSha256: state.plan.planSha256,
                processIdentity: state.launcherIdentity,
                deadlineAtMs: event.deadlineAtMs,
                browserAuthority: false,
              })),
              event.deadlineAtMs,
              clock,
            );
          }
          return true;
        }
        if (flavor.guardian
          && event?.schema === 'apc-browser-kernel-guardian-outer-connection-registration.v1') {
          const registration = snapshotBrowserKernelExactShallowRecord(event, [
            'schema', 'launchRequestSha256', 'planSha256', 'processTreeSha256',
            'connectionCapability', 'deadlineAtMs', 'browserAuthority',
          ], {
            fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
            field: 'guardian connection registration',
          });
          if (state.guardianConnectionCapability !== null || !state.microvmIdentity
            || state.processTreeSha256 === null) {
            fail(
              'browser_kernel_firecracker_outer_teardown_binding_replayed',
              'guardian connection registration is out of order or one-use',
            );
          }
          checkedDeadline(
            registration.deadlineAtMs, clock, MAX_REGISTRATION_MS, state.expiresAtMs,
            'guardian connection registration deadline',
          );
          if (registration.browserAuthority !== false
            || registration.launchRequestSha256 !== state.launchRequestSha256
            || registration.planSha256 !== state.plan.planSha256
            || registration.processTreeSha256 !== state.processTreeSha256
            || !registration.connectionCapability
            || typeof registration.connectionCapability !== 'object') {
            fail(
              'browser_kernel_firecracker_outer_teardown_binding_detached',
              'guardian connection registration is detached or requests browser authority',
            );
          }
          const evidence = readCheckedGuardianConnectionEvidence(
            registration.connectionCapability, state, false,
          );
          state.guardianConnectionCapability = registration.connectionCapability;
          state.guardianConnectionEvidence = evidence;
          return true;
        }
        exact(event, [
          'schema', 'targetId', 'launchRequestSha256', 'planSha256',
          'processTreeSha256', 'pid', 'deadlineAtMs', 'browserAuthority',
        ], 'process-tree registration');
        if (event.schema !== 'apc-browser-kernel-firecracker-outer-process-registration.v1'
          || state.microvmIdentity !== null) {
          fail(
            'browser_kernel_firecracker_outer_teardown_binding_replayed',
            'process-tree registration is invalid or already consumed',
          );
        }
        checkedDeadline(
          event.deadlineAtMs, clock, MAX_REGISTRATION_MS, state.expiresAtMs,
          'process-tree registration deadline',
        );
        if (!(flavor.guardian ? state.launcherLifetime && state.launcherLifecycleDelivered : state.launcherIdentity)
          || event.browserAuthority !== false
          || event.targetId !== state.plan.instanceId
          || event.launchRequestSha256 !== state.launchRequestSha256
          || event.planSha256 !== state.plan.planSha256) {
          fail(
            'browser_kernel_firecracker_outer_teardown_binding_detached',
            'process-tree registration is detached or requests browser authority',
          );
        }
        uuid(event.targetId, 'targetId');
        digest(event.processTreeSha256, 'processTreeSha256');
        integer(event.pid, 'microvm pid', 2, 4_194_304);
        if (event.pid === (flavor.guardian ? state.launcherLifetime.originalPid : state.launcherIdentity.pid)
          || records.has(event.targetId) && records.get(event.targetId) !== state) {
          fail(
            'browser_kernel_firecracker_outer_teardown_binding_detached',
            'process identities overlap or the target was already registered',
          );
        }
          const request = Object.freeze({
            role: 'microvm', pid: event.pid,
            expectedExecutableSha256: state.plan.firecrackerSha256,
            cgroupMembership: `/${state.plan.cgroupParent}/${state.plan.instanceId}`,
            ...(flavor.guardian ? {} : { netnsPath: state.plan.netnsPath }),
            expectedUid: state.plan.uid,
        });
        if (state.microvmRegistration !== null
          && !sameRegistration(state.microvmRegistration, event)) {
          fail(
            'browser_kernel_firecracker_outer_teardown_binding_detached',
            'a microVM capture retry changed its exact registration',
          );
        }
        state.microvmRegistration ??= Object.freeze({ ...event });
        state.microvmRequest ??= request;
        state.processTreeSha256 ??= event.processTreeSha256;
        // The process-tree digest is already source-validated at this point.
        // Publish recovery before capture so an ENOENT or transient /proc
        // failure cannot make the exact full-teardown query unreachable.
        records.set(event.targetId, state);
        state.microvmIdentity = checkedProcessIdentity(
          await bounded(
            () => io.captureProcess(state.microvmRequest), event.deadlineAtMs, clock,
          ),
          state.microvmRequest,
        );
        state.microvmCapturedDuringRegistration = true;
        // Once the exact Firecracker identity has been captured, full outer
        // teardown is the only truthful recovery path. Publish that recovery
        // record before notifying the auxiliary containment observer so an
        // observer refusal/timeout cannot strand a live or later-dead VM in an
        // unreachable half-registration state.
        if (state.lifecycleRegistration !== null) {
          await bounded(
            () => deliverLifecycle(state, 'observeLifecycle', Object.freeze({
              schema: 'apc-browser-kernel-firecracker-checked-microvm-lifecycle.v1',
              targetId: state.plan.instanceId,
              launchRequestSha256: state.launchRequestSha256,
              planSha256: state.plan.planSha256,
              processTreeSha256: state.processTreeSha256,
              processIdentity: state.microvmIdentity,
              deadlineAtMs: event.deadlineAtMs,
              browserAuthority: false,
            })),
            event.deadlineAtMs,
            clock,
          );
        }
        return true;
      };
      const abortLifecycle = async query => {
        query = exactForFlavor(query, [
          'schema', 'targetId', 'launchRequestSha256', 'planSha256',
          'deadlineAtMs', 'browserAuthority',
        ], 'aborted launch teardown query', flavor);
        if (query.schema !== 'apc-browser-kernel-firecracker-aborted-launch-query.v1'
          || query.browserAuthority !== false
          || query.targetId !== state.plan.instanceId
          || query.launchRequestSha256 !== state.launchRequestSha256
          || query.planSha256 !== state.plan.planSha256
          || bindings.get(query.targetId) !== state
          || state.attestationInFlight || state.attestationConsumed || state.launcherDeliveryInFlight
          || !flavor.guardian && state.processTreeSha256 !== null
          || flavor.guardian && state.guardianConnectionCapability !== null) {
          fail(
            state.attestationInFlight || state.attestationConsumed
              ? 'browser_kernel_firecracker_outer_teardown_binding_replayed'
              : 'browser_kernel_firecracker_outer_teardown_binding_detached',
            'aborted launch teardown query is replayed or detached',
          );
        }
        uuid(query.targetId, 'targetId');
        digest(query.launchRequestSha256, 'launchRequestSha256');
        digest(query.planSha256, 'planSha256');
        state.attestationInFlight = true;
        try {
          checkedDeadline(
            query.deadlineAtMs, clock, MAX_TEARDOWN_MS, state.expiresAtMs,
            'aborted launch teardown deadline',
          );
          const [jailerGoneValue, microvmGoneValue, anchorsCurrent, pathKinds] = await bounded(
            () => Promise.all([
              processGoneOrRecovered(state, io, 'launcherIdentity', 'launcherRequest'),
              flavor.guardian
                ? processGoneOrRecovered(state, io, 'microvmIdentity', 'microvmRequest')
                : true,
              Promise.all(state.anchors.map(anchor => io.anchorCurrent(anchor))),
              Promise.all(Object.entries(state.paths).map(async ([field, path]) => [
                field, await io.pathKind(path),
              ])),
            ]),
            query.deadlineAtMs,
            clock,
          );
          const jailerGone = checkedBoolean(jailerGoneValue, 'jailer process');
          const microvmGone = checkedBoolean(microvmGoneValue, 'microVM process');
          if (!jailerGone || !microvmGone
            || !Array.isArray(anchorsCurrent) || anchorsCurrent.length !== state.anchors.length
            || anchorsCurrent.some((current, index) => checkedBoolean(
              current, `anchor ${index}`,
            ) !== true)
            || !Array.isArray(pathKinds)
            || pathKinds.length !== Object.keys(state.paths).length) {
            fail(
              'browser_kernel_firecracker_outer_teardown_resource_survived',
              'aborted launch containment is incomplete',
            );
          }
          const resources = Object.fromEntries(pathKinds.map(([field, kind]) => [
            field, checkedPathKind(kind, field),
          ]));
          if (Object.values(resources).some(kind => kind !== 'absent')) {
            fail(
              'browser_kernel_firecracker_outer_teardown_resource_survived',
              'an aborted launch resource survived teardown',
            );
          }
          if (flavor.guardian) {
            readCheckedGuardianNamespaceBindingEvidence(
              state.namespaceCustody, state, 'closed',
            );
          }
          if (state.lifecycleRegistration !== null) {
            await bounded(
              () => deliverLifecycle(state, 'abortLifecycle', Object.freeze({ ...query })),
              query.deadlineAtMs,
              clock,
            );
          }
          state.attestationConsumed = true;
          bindings.delete(query.targetId);
          return Object.freeze(Object.fromEntries(flavor.facts.map(field => [field, true])));
        } finally {
          state.attestationInFlight = false;
        }
      };
      const binding = Object.freeze({
        schema: 'apc-browser-kernel-firecracker-outer-teardown-registration.v1',
        observeLifecycle, abortLifecycle,
        browserAuthority: false,
      });
      BINDINGS.add(binding);
      return binding;
    },

    async attestTeardown(query) {
      query = exactForFlavor(query, [
        'schema', 'targetId', 'launchRequestSha256', 'planSha256',
        'processTreeSha256', 'deadlineAtMs', 'browserAuthority',
      ], 'outer teardown query', flavor);
      if (query.schema !== 'apc-browser-kernel-firecracker-native-teardown-query.v2'
        || query.browserAuthority !== false) {
        fail(
          'browser_kernel_firecracker_outer_teardown_binding_detached',
          'outer teardown query is invalid or requests browser authority',
        );
      }
      uuid(query.targetId, 'targetId');
      digest(query.launchRequestSha256, 'launchRequestSha256');
      digest(query.planSha256, 'planSha256');
      digest(query.processTreeSha256, 'processTreeSha256');
      const state = records.get(query.targetId);
      if (!state || state.attestationInFlight || state.attestationConsumed || state.launcherDeliveryInFlight
        || query.launchRequestSha256 !== state.launchRequestSha256
        || query.planSha256 !== state.plan.planSha256
        || query.processTreeSha256 !== state.processTreeSha256
        || flavor.guardian && state.guardianConnectionCapability === null) {
        fail(
          state?.attestationInFlight || state?.attestationConsumed
            ? 'browser_kernel_firecracker_outer_teardown_binding_replayed'
            : 'browser_kernel_firecracker_outer_teardown_binding_detached',
          'outer teardown query is replayed or detached',
        );
      }
      state.attestationInFlight = true;
      try {
        checkedDeadline(
          query.deadlineAtMs, clock, MAX_TEARDOWN_MS, state.expiresAtMs,
          'outer teardown deadline',
        );
        const [microvmGoneValue, jailerGoneValue, anchorsCurrent, pathKinds] = await bounded(
          () => Promise.all([
            processGoneOrRecovered(state, io, 'microvmIdentity', 'microvmRequest'),
            processGoneOrRecovered(state, io, 'launcherIdentity', 'launcherRequest'),
            Promise.all(state.anchors.map(anchor => io.anchorCurrent(anchor))),
            Promise.all(Object.entries(state.paths).map(async ([field, path]) => [
              field, await io.pathKind(path),
            ])),
          ]),
          query.deadlineAtMs,
          clock,
        );
        const microvmGone = checkedBoolean(microvmGoneValue, 'microVM process');
        const jailerGone = checkedBoolean(jailerGoneValue, 'jailer process');
        if (!Array.isArray(anchorsCurrent) || anchorsCurrent.length !== state.anchors.length
          || anchorsCurrent.some((current, index) => checkedBoolean(
            current, `anchor ${index}`,
          ) !== true)) {
          fail(
            'browser_kernel_firecracker_outer_teardown_anchor_unsafe',
            'a fixed inspection anchor was replaced or removed',
          );
        }
        if (!Array.isArray(pathKinds) || pathKinds.length !== Object.keys(state.paths).length) {
          fail(
            'browser_kernel_firecracker_outer_teardown_inspection_invalid',
            'outer resource inspection is incomplete',
          );
        }
        const resources = Object.fromEntries(pathKinds.map(([field, kind]) => [
          field, checkedPathKind(kind, field),
        ]));
        if (!microvmGone || !jailerGone
          || Object.values(resources).some(kind => kind !== 'absent')) {
          fail(
            'browser_kernel_firecracker_outer_teardown_resource_survived',
            'one or more exact outer resources survived teardown',
          );
        }
        if (flavor.guardian) {
          readCheckedGuardianNamespaceBindingEvidence(state.namespaceCustody, state, 'closed');
        }
        if (flavor.guardian) {
          const closedEvidence = readCheckedGuardianConnectionEvidence(
            state.guardianConnectionCapability, state, true,
          );
          if (!sameGuardianConnectionEvidence(state.guardianConnectionEvidence, closedEvidence)) {
            fail(
              'browser_kernel_firecracker_outer_teardown_binding_detached',
              'guardian native connection evidence changed before closure',
            );
          }
        }
        if (state.lifecycleRegistration !== null) {
          if (state.microvmCapturedDuringRegistration) {
            await bounded(
              () => deliverLifecycle(state, 'closeLifecycle', Object.freeze({ ...query })),
              query.deadlineAtMs,
              clock,
            );
          } else {
            await bounded(
              () => deliverLifecycle(state, 'abortLifecycle', Object.freeze({
                schema: 'apc-browser-kernel-firecracker-aborted-launch-query.v1',
                targetId: query.targetId,
                launchRequestSha256: query.launchRequestSha256,
                planSha256: query.planSha256,
                deadlineAtMs: query.deadlineAtMs,
                browserAuthority: false,
              })),
              query.deadlineAtMs,
              clock,
            );
          }
        }
        state.attestationConsumed = true;
        records.delete(query.targetId);
        bindings.delete(query.targetId);
        // Scratch and profile have no host path: the admitted plan has one
        // read-only drive, so both identities are guest-RAM-owned. Exact VM and
        // cgroup absence is therefore their outer destruction fact; the distinct
        // guest teardown attestation proves profile-path closure before VM exit.
        return Object.freeze(Object.fromEntries(flavor.facts.map(field => [field, true])));
      } finally {
        state.attestationInFlight = false;
      }
    },
  });
  if (flavor.guardian) GUARDIAN_SOURCES.add(source);
  else SOURCES.add(source);
  if (_testIo === null && _testHost === null && clock === PLATFORM_DATE_NOW
    && flavor.source(planSource)) {
    if (flavor.guardian) {
      GUARDIAN_SOURCE_OWNED_PAIRS.set(source.prepare, source.attestTeardown);
    } else {
      SOURCE_OWNED_PAIRS.set(source.prepare, source.attestTeardown);
    }
  }
  SOURCE_LIFECYCLE_OBSERVERS.set(source, lifecycleObserver);
  return source;
}

export function createInstalledBrowserKernelFirecrackerOuterTeardownAttester(options = {}) {
  return createInstalledBrowserKernelFirecrackerOuterTeardownAttesterCore(
    options, GENERIC_INSTALLED_FLAVOR,
  );
}

/** Exact no-auth R3 fixed-plan wrapper. No flavor, clock, or I/O option is
 * public; normal test hooks remain available only through the generic source. */
export function createBrowserKernelFirecrackerR3InstalledOuterTeardownAttester(options = {}) {
  const { planSource, lifecycleObserver } = exact(
    options, ['planSource', 'lifecycleObserver'], 'R3 installed outer teardown options',
  );
  if (!isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentLifecycleObserver(
    lifecycleObserver,
  )) {
    fail(
      'browser_kernel_firecracker_outer_teardown_configuration_invalid',
      'R3 teardown requires the exact installed R3 containment lifecycle observer',
    );
  }
  return createInstalledBrowserKernelFirecrackerOuterTeardownAttesterCore({
    planSource, lifecycleObserver,
  }, R3_INSTALLED_FLAVOR);
}

/**
 * Exact ARM guardian wrapper. It accepts neither a test I/O port nor a
 * caller-created observer: the containment observer must carry the guardian
 * flavor's source-owned lifecycle brand before this outer evidence source is
 * constructed.
 */
export function createBrowserKernelGuardianInstalledOuterTeardownAttester(options = {}) {
  const { planSource, lifecycleObserver } = snapshotBrowserKernelExactShallowRecord(
    options, ['planSource', 'lifecycleObserver'], {
      fail, code: 'browser_kernel_firecracker_outer_teardown_shape_invalid',
      field: 'guardian installed outer teardown options',
    },
  );
  if (!isSourceOwnedBrowserKernelGuardianInstalledContainmentLifecycleObserver(
    lifecycleObserver,
  )) {
    fail(
      'browser_kernel_firecracker_outer_teardown_configuration_invalid',
      'guardian teardown requires the exact installed guardian containment lifecycle observer',
    );
  }
  return createInstalledBrowserKernelFirecrackerOuterTeardownAttesterCore({
    planSource, lifecycleObserver,
  }, GUARDIAN_INSTALLED_FLAVOR);
}

export function isInstalledBrowserKernelFirecrackerOuterTeardownAttester(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

export function isBrowserKernelGuardianInstalledOuterTeardownAttester(value) {
  return Boolean(value && typeof value === 'object' && GUARDIAN_SOURCES.has(value));
}

export function isBrowserKernelGuardianInstalledOuterTeardownAttesterBoundTo(
  value,
  lifecycleObserver,
) {
  return isBrowserKernelGuardianInstalledOuterTeardownAttester(value)
    && lifecycleObserver !== null
    && SOURCE_LIFECYCLE_OBSERVERS.get(value) === lifecycleObserver;
}

export function isInstalledBrowserKernelFirecrackerOuterTeardownAttesterBoundTo(
  value,
  lifecycleObserver,
) {
  return isInstalledBrowserKernelFirecrackerOuterTeardownAttester(value)
    && lifecycleObserver !== null
    && SOURCE_LIFECYCLE_OBSERVERS.get(value) === lifecycleObserver;
}

/**
 * Exact source-evidence predicate for NativePort. It deliberately brands the
 * two methods as a pair, rather than the enclosing factory object: callers
 * pass those fixed callbacks separately and cannot mint this relation.
 */
export function isSourceOwnedBrowserKernelFirecrackerOuterTeardownPair(
  prepare,
  attestTeardown,
) {
  return typeof prepare === 'function' && typeof attestTeardown === 'function'
    && SOURCE_OWNED_PAIRS.get(prepare) === attestTeardown;
}

/** Guardian-only pair predicate. It intentionally cannot make a guardian
 * source appear as a generic/R3 NativePort teardown source. */
export function isSourceOwnedBrowserKernelGuardianOuterTeardownPair(
  prepare,
  attestTeardown,
) {
  return typeof prepare === 'function' && typeof attestTeardown === 'function'
    && GUARDIAN_SOURCE_OWNED_PAIRS.get(prepare) === attestTeardown;
}

export function isBrowserKernelFirecrackerOuterTeardownRegistration(value) {
  return Boolean(value && typeof value === 'object' && BINDINGS.has(value));
}

export function browserKernelFirecrackerInstalledOuterTeardownVersion() {
  return 'b4-browser-kernel-firecracker-installed-outer-teardown-v1';
}
