// Guardian-installed lifecycle join.  This is deliberately only a host-side
// process-lifecycle consumer: it neither reads guest output nor manufactures a
// NativePort, containment, or browser-authority result.
import { canonicalJson } from './canonical-json.mjs';
import { checkedBrowserKernelGuardianLauncherLifetime } from './browser-kernel-guardian-launcher-lifetime.mjs';
import {
  consumeBrowserKernelGuardianCheckedOuterLifecycle,
  createBrowserKernelFirecrackerOuterLifecycleObserver,
} from './browser-kernel-firecracker-installed-outer-teardown.mjs';
import {
  isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator,
  readInstalledBrowserKernelGuardianLaunchAdmission,
} from './browser-kernel-guardian-launch-admission-coordinator.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const DIGITS = /^[0-9]+$/u;
const OBSERVERS = new WeakSet();
// This is a composition-only identity join.  It deliberately retains neither
// a public callback nor a browser/containment verdict: the reader below is
// the sole way for the exact outer source to recover the original admitted
// lifecycle record while it remains at the microVM stage.
const COORDINATOR_BINDINGS = new WeakMap();

function fail(message) {
  throw Object.assign(new Error(message), {
    code: 'browser_kernel_guardian_installed_lifecycle_invalid',
  });
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_guardian_installed_lifecycle_invalid',
    field,
  });
}

function sha256(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail(`${field} is not a SHA-256 digest`);
  return value;
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) fail(`${field} is not a UUID`);
  return value;
}

function deadline(value, field) {
  if (!Number.isSafeInteger(value) || value < 1) fail(`${field} is invalid`);
  return value;
}

function checkedIdentity(value, role, executableSha256) {
  const identity = exact(value, [
    'schema', 'role', 'pid', 'startTimeTicks', 'device', 'inode', 'executableSha256',
  ], `${role} process identity`);
  if (identity.schema !== 'apc-browser-kernel-firecracker-outer-process.v1'
    || identity.role !== role || !Number.isSafeInteger(identity.pid) || identity.pid < 2
    || ![identity.startTimeTicks, identity.device, identity.inode]
      .every(value => typeof value === 'string' && DIGITS.test(value))
    || identity.executableSha256 !== executableSha256) {
    fail(`${role} process identity is detached or malformed`);
  }
  return Object.freeze({ ...identity });
}

function checkedPrepare(value, admission) {
  // This is the synchronous source-only delivery of the outer binding.  Keep
  // the custody capability shallow: this lifecycle coordinator neither owns
  // it nor may serialize it, but exact shape prevents a detached wrapper.
  const binding = snapshotBrowserKernelExactShallowRecord(value, [
    'schema', 'plan', 'launchRequestSha256', 'deadlineAtMs', 'expiresAtMs',
    'namespaceCustody', 'browserAuthority',
  ], {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_guardian_installed_lifecycle_invalid',
    field: 'guardian outer lifecycle preparation',
  });
  if (binding.schema !== 'apc-browser-kernel-firecracker-outer-teardown-binding.v2'
    || binding.browserAuthority !== false
    || !binding.namespaceCustody || typeof binding.namespaceCustody !== 'object'
    || binding.launchRequestSha256 !== admission.launchRequestSha256
    || binding.deadlineAtMs !== admission.deadlineAtMs
    || !Number.isSafeInteger(binding.expiresAtMs) || binding.expiresAtMs < binding.deadlineAtMs
    || canonicalJson(binding.plan) !== canonicalJson(admission.plan)) {
    fail('guardian outer lifecycle preparation is detached from installed admission');
  }
  const plan = exact(admission.plan, [
    'schema', 'platform', 'instanceId', 'leaseId', 'targetBindingSha256', 'jailerPath',
    'jailerSha256', 'firecrackerPath', 'firecrackerSha256', 'seccompFilterSha256', 'seccomp',
    'chrootBaseDir', 'jailRoot', 'networkNamespaceBinding', 'cgroupParent', 'hostMemoryMaxBytes',
    'hostPidsMax', 'uid', 'gid', 'machineConfig', 'machineConfigBytesBase64', 'staged', 'argv',
    'channels', 'externalListenerCount', 'guestNetworkInterfaces', 'apiServer',
    'guardianImageReleaseSha256', 'planSha256', 'browserAuthority',
  ], 'installed guardian plan');
  if (plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v3'
    || plan.platform !== 'linux-arm64' || plan.browserAuthority !== false
    || plan.targetBindingSha256 !== admission.launchRequestSha256
    || plan.leaseId !== admission.grant?.leaseId
    || plan.networkNamespaceBinding !== 'apc-retained-anonymous-network-namespace.v1') {
    fail('installed guardian plan does not match its admitted lease');
  }
  uuid(plan.instanceId, 'plan instanceId');
  uuid(plan.leaseId, 'plan leaseId');
  sha256(plan.planSha256, 'plan hash');
  sha256(plan.jailerSha256, 'jailer executable hash');
  sha256(plan.firecrackerSha256, 'microVM executable hash');
  return Object.freeze({
    plan,
    deadlineAtMs: binding.deadlineAtMs,
    // The downstream Linux containment observation needs the original opaque
    // binding, not a path, FD number, or reconstructed manager lookup.
    namespaceCustody: binding.namespaceCustody,
  });
}

function checkedLauncher(value, record) {
  const event = exact(value, [
    'schema', 'launchRequestSha256', 'planSha256', 'launcherLifetime', 'deadlineAtMs',
    'browserAuthority',
  ], 'checked jailer lifecycle');
  if (event.schema !== 'apc-browser-kernel-guardian-checked-launcher-lifecycle.v1'
    || event.browserAuthority !== false || event.launchRequestSha256 !== record.requestSha256
    || event.planSha256 !== record.plan.planSha256 || event.deadlineAtMs !== record.deadlineAtMs) {
    fail('checked jailer lifecycle is detached');
  }
  try { return checkedBrowserKernelGuardianLauncherLifetime(event.launcherLifetime, record.plan); }
  catch { fail('checked Guardian launcher lifetime is detached or wrongly graded'); }
}

function checkedMicrovm(value, record) {
  const event = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256', 'processTreeSha256',
    'processIdentity', 'deadlineAtMs', 'browserAuthority',
  ], 'checked microVM lifecycle');
  if (event.schema !== 'apc-browser-kernel-firecracker-checked-microvm-lifecycle.v1'
    || event.browserAuthority !== false || event.targetId !== record.plan.instanceId
    || event.launchRequestSha256 !== record.requestSha256
    || event.planSha256 !== record.plan.planSha256
    || event.deadlineAtMs !== record.deadlineAtMs) {
    fail('checked microVM lifecycle is detached');
  }
  sha256(event.processTreeSha256, 'process tree hash');
  return Object.freeze({
    identity: checkedIdentity(event.processIdentity, 'microvm', record.plan.firecrackerSha256),
    processTreeSha256: event.processTreeSha256,
  });
}

function checkedAbort(value, record) {
  const query = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256', 'deadlineAtMs', 'browserAuthority',
  ], 'checked aborted lifecycle');
  if (query.schema !== 'apc-browser-kernel-firecracker-aborted-launch-query.v1'
    || query.browserAuthority !== false || query.targetId !== record.plan.instanceId
    || query.launchRequestSha256 !== record.requestSha256
    || query.planSha256 !== record.plan.planSha256) {
    fail('checked aborted lifecycle is detached');
  }
  deadline(query.deadlineAtMs, 'aborted lifecycle deadline');
}

function checkedClose(value, record) {
  const query = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256', 'processTreeSha256',
    'deadlineAtMs', 'browserAuthority',
  ], 'checked completed lifecycle');
  if (query.schema !== 'apc-browser-kernel-firecracker-native-teardown-query.v2'
    || query.browserAuthority !== false || query.targetId !== record.plan.instanceId
    || query.launchRequestSha256 !== record.requestSha256
    || query.planSha256 !== record.plan.planSha256
    || query.processTreeSha256 !== record.processTreeSha256) {
    fail('checked completed lifecycle is detached');
  }
  deadline(query.deadlineAtMs, 'completed lifecycle deadline');
}

/**
 * Creates the guardian-only consumer for opaque, host-checked outer lifecycle
 * receipts.  The installed admission brand is necessary but not sufficient for
 * any containment conclusion; this producer exposes no guest or browser data.
 */
export function createBrowserKernelGuardianInstalledLifecycleCoordinator(optionsValue) {
  // This is a capability option, not emitted plain data: preserve the exact
  // private admission identity rather than cloning it through a data snapshot.
  const options = snapshotBrowserKernelExactShallowRecord(optionsValue, ['admissionCoordinator'], {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_guardian_installed_lifecycle_invalid',
    field: 'guardian lifecycle configuration',
  });
  if (!isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator(options.admissionCoordinator)) {
    fail('guardian lifecycle requires an installed admission coordinator');
  }

  const admissionCoordinator = options.admissionCoordinator;
  let originalAdmission = null;
  let observer = null;
  let record = null;
  let state = 'new';
  let destroyed = false;

  function requireLive() {
    if (destroyed) fail('guardian lifecycle coordinator is destroyed');
  }

  const prepare = receipt => {
    requireLive();
    if (state !== 'new') fail('guardian lifecycle preparation is one-use');
    // Consume before any admission callback: re-entrant callers cannot retain
    // a live outer receipt across a failing or delayed admission read.
    const value = consumeBrowserKernelGuardianCheckedOuterLifecycle(receipt, observer, 'prepare');
    state = 'failed';
    const admission = readInstalledBrowserKernelGuardianLaunchAdmission(admissionCoordinator);
    if (admission.browserAuthority !== false || typeof admission.isCurrent !== 'function'
      || admission.isCurrent() !== true) {
      fail('installed guardian admission is not current');
    }
    const prepared = checkedPrepare(value, admission);
    // Capture the exact admission's full-lease currentness closure now.  A
    // later read of the admission coordinator would intentionally reapply its
    // short launch-deadline gate, which is not the lifetime of post-launch
    // root observation.  The captured closure remains the original allocator
    // authority cut and is rechecked by the private reader below.
    originalAdmission = admission;
    record = Object.freeze({
      plan: prepared.plan,
      requestSha256: admission.launchRequestSha256,
      deadlineAtMs: prepared.deadlineAtMs,
      namespaceCustody: prepared.namespaceCustody,
      stage: 'prepared',
      launcherLifetime: null,
      microvm: null,
      processTreeSha256: null,
    });
    state = 'prepared';

    const registration = Object.freeze({
      observeLifecycle(eventReceipt) {
        requireLive();
        const event = consumeBrowserKernelGuardianCheckedOuterLifecycle(
          eventReceipt, observer, 'observeLifecycle',
        );
        if (state === 'prepared') {
          const launcherLifetime = checkedLauncher(event, record);
          record = Object.freeze({ ...record, stage: 'jailer', launcherLifetime });
          state = 'jailer';
          return true;
        }
        if (state === 'jailer') {
          const microvm = checkedMicrovm(event, record);
          record = Object.freeze({
            ...record,
            stage: 'microvm', microvm: microvm.identity, processTreeSha256: microvm.processTreeSha256,
          });
          state = 'microvm';
          return true;
        }
        fail('checked guardian process lifecycle is out of order');
      },
      abortLifecycle(queryReceipt) {
        requireLive();
        const query = consumeBrowserKernelGuardianCheckedOuterLifecycle(
          queryReceipt, observer, 'abortLifecycle',
        );
        // The guardian connection is deliberately registered after the native
        // microVM identity.  A source-stamped outer abort may therefore prove
        // cleanup after that identity but before any guardian channel exists.
        if (state !== 'prepared' && state !== 'jailer' && state !== 'microvm') {
          fail('guardian aborted lifecycle is out of order');
        }
        checkedAbort(query, record);
        state = 'aborted';
        return true;
      },
      closeLifecycle(queryReceipt) {
        requireLive();
        const query = consumeBrowserKernelGuardianCheckedOuterLifecycle(
          queryReceipt, observer, 'closeLifecycle',
        );
        if (state !== 'microvm') fail('guardian completed lifecycle is out of order');
        checkedClose(query, record);
        state = 'closed';
        return true;
      },
      browserAuthority: false,
    });
    return registration;
  };

  observer = createBrowserKernelFirecrackerOuterLifecycleObserver({ prepare });
  OBSERVERS.add(observer);
  const owner = Object.freeze({
    destroy() {
      if (destroyed) return true;
      if (state === 'prepared' || state === 'jailer' || state === 'microvm') {
        fail('guardian lifecycle remains pending');
      }
      destroyed = true;
      state = 'destroyed';
      return true;
    },
    snapshot() {
      return Object.freeze({
        schema: 'apc-browser-kernel-guardian-installed-lifecycle-snapshot.v1',
        state,
        lifecyclePending: state === 'prepared' || state === 'jailer' || state === 'microvm',
        browserAuthority: false,
      });
    },
  });
  const coordinator = Object.freeze({
    lifecycleObserver: observer,
    owner,
    snapshot: owner.snapshot,
    browserAuthority: false,
  });
  COORDINATOR_BINDINGS.set(coordinator, Object.freeze({
    admissionCoordinator,
    read() {
      if (destroyed || state !== 'microvm' || record === null || originalAdmission === null
        || originalAdmission.browserAuthority !== false
        || typeof originalAdmission.isCurrent !== 'function') {
        fail('guardian lifecycle binding is unavailable');
      }
      let current = false;
      try { current = originalAdmission.isCurrent() === true; } catch { current = false; }
      if (!current) fail('guardian lifecycle admission is no longer current');
      return Object.freeze({
        schema: 'apc-browser-kernel-guardian-installed-lifecycle-binding.v2',
        targetId: record.plan.instanceId,
        leaseId: record.plan.leaseId,
        launchRequestSha256: record.requestSha256,
        planSha256: record.plan.planSha256,
        processTreeSha256: record.processTreeSha256,
        launcherLifetime: record.launcherLifetime,
        microvm: record.microvm,
        namespaceCustody: record.namespaceCustody,
        candidateOnly: true,
        browserAuthority: false,
      });
    },
  }));
  return coordinator;
}

/**
 * Reads the exact source-owned launcher lifetime and independently observed
 * live VMM identity. It is not a containment result and
 * does not extend the launch deadline or mint browser authority.
 */
export function readSourceOwnedBrowserKernelGuardianInstalledLifecycleBinding(
  coordinator, admissionCoordinator,
) {
  if (arguments.length !== 2) fail('guardian lifecycle binding reader has invalid arity');
  const binding = COORDINATOR_BINDINGS.get(coordinator);
  if (!binding || binding.admissionCoordinator !== admissionCoordinator) {
    fail('guardian lifecycle binding is detached');
  }
  return binding.read();
}

/** Distinct private source brand; generic and R3 observers never satisfy it. */
export function isSourceOwnedBrowserKernelGuardianInstalledLifecycleObserver(value) {
  return Boolean(value && typeof value === 'object' && OBSERVERS.has(value));
}
