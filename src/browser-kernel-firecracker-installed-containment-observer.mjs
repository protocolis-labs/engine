import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import {
  isInstalledBrowserKernelFirecrackerHostPreflightSource,
  isBrowserKernelFirecrackerHostPreflightSource,
} from './browser-kernel-firecracker-host-preflight.mjs';
import {
  createBrowserKernelFirecrackerOuterLifecycleObserver,
} from './browser-kernel-firecracker-installed-outer-teardown.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_PINS,
  isInstalledBrowserKernelFirecrackerPlanSource,
  isPinnedBrowserKernelFirecrackerPlanSource,
} from './browser-kernel-firecracker-pinned-plan.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS,
  isInstalledBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  isInstalledBrowserKernelFirecrackerTrustedArtifactSource,
  isBrowserKernelFirecrackerTrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  readInstalledBrowserKernelFirecrackerR3TrustedArtifactSourceExpectation,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';
import {
  createBrowserKernelInstalledOuterContainmentBindingSource,
  createBrowserKernelFirecrackerR3InstalledOuterContainmentBindingSource,
} from './browser-kernel-installed-outer-infrastructure.mjs';
import { BrowserKernelNativeContainmentVerifier } from './browser-kernel-native-containment.mjs';
import {
  isSourceOwnedBrowserKernelGuardianInstalledLifecycleObserver,
} from './browser-kernel-guardian-installed-lifecycle.mjs';
import {
  evaluateBrowserKernelLinuxPostlaunchSnapshot,
  matchBrowserKernelLinuxJailBoundary,
  observeBrowserKernelLinuxPostlaunchSnapshot,
  parseBrowserKernelLinuxRouteInventory,
} from './browser-kernel-linux-containment-observation.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const DIGITS = /^[0-9]+$/u;
const COORDINATORS = new WeakSet();
const LAUNCH_ADMISSION_PORTS = new WeakSet();
const SOURCE_OWNED_CONTAINMENT_BINDING_SOURCES = new WeakSet();
const SOURCE_OWNED_R3_CONTAINMENT_BINDING_SOURCES = new WeakSet();
const SOURCE_OWNED_R3_CONTAINMENT_LIFECYCLE_OBSERVERS = new WeakSet();
const MAX_OBSERVATION_MS = 90_000;
const MAX_BROWSER_PROCESSES = 64;
const MAX_BROWSER_RESIDENT_BYTES = 768 * 1_024 * 1_024;
const MAX_PROFILE_BYTES = 128 * 1_024 * 1_024;
// Capture the platform clock before any caller can construct containment.
// Candidate composition may receive a deterministic test clock; production
// containment never reads a caller-controlled or subsequently patched clock.
const PLATFORM_REAL_CLOCK = Date.now.bind(Date);

export class BrowserKernelFirecrackerInstalledContainmentObserverError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerInstalledContainmentObserverError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerInstalledContainmentObserverError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_installed_containment_shape_invalid',
    field,
  });
}

function exactShallow(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_installed_containment_shape_invalid',
    field,
  });
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_installed_containment_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_firecracker_installed_containment_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function processIdentity(value, role, expectedSha256) {
  value = exact(value, [
    'schema', 'role', 'pid', 'startTimeTicks', 'device', 'inode', 'executableSha256',
  ], `${role} process identity`);
  if (value.schema !== 'apc-browser-kernel-firecracker-outer-process.v1'
    || value.role !== role || value.executableSha256 !== expectedSha256
    || !Number.isSafeInteger(value.pid) || value.pid < 2 || value.pid > 4_194_304
    || !DIGITS.test(value.startTimeTicks ?? '') || !DIGITS.test(value.device ?? '')
    || !DIGITS.test(value.inode ?? '')) {
    fail(
      'browser_kernel_firecracker_installed_containment_identity_detached',
      `${role} process identity is detached`,
    );
  }
  return value;
}

function rethrowLinuxObservation(error) {
  if (error?.code === 'browser_kernel_linux_containment_host_unsupported') {
    fail('browser_kernel_firecracker_installed_containment_host_unsupported', error.message);
  }
  if (error?.code?.startsWith('browser_kernel_linux_containment_observation_')) {
    fail(
      error.code.endsWith('_not_current')
        ? 'browser_kernel_firecracker_installed_containment_not_current'
        : 'browser_kernel_firecracker_installed_containment_observation_invalid',
      error.message,
    );
  }
  throw error;
}

// Compatibility exports retain their existing generic error taxonomy while
// delegating their read-only parsing/matching mechanics to the unbranded Linux
// collector. Neither wrapper creates a source capability or containment brand.
export function parseBrowserKernelFirecrackerRouteInventory(value) {
  // Historical generic callers receive a mutable array of frozen route rows.
  // Keep that compatibility detail while the collector retains a frozen
  // snapshot array internally.
  try { return [...parseBrowserKernelLinuxRouteInventory(value)]; }
  catch (error) { return rethrowLinuxObservation(error); }
}

export function matchBrowserKernelFirecrackerJailBoundary(value) {
  try { return matchBrowserKernelLinuxJailBoundary(value); }
  catch (error) { return rethrowLinuxObservation(error); }
}

// The installed x86 wrapper retains its historical schema and decision logic.
// The Linux reads/sampling live in the unbranded collector so a Guardian-only
// wrapper can reuse them without inheriting generic/R3 brands or evidence.
async function defaultObservePostlaunch({ plan, jailerIdentity, microvmIdentity, deadlineAtMs }) {
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    fail(
      'browser_kernel_firecracker_installed_containment_host_unsupported',
      'installed containment observation requires Linux x86_64',
    );
  }
  try {
    const collected = await observeBrowserKernelLinuxPostlaunchSnapshot(Object.freeze({
      plan, microvmIdentity, deadlineAtMs,
    }));
    const inspection = evaluateBrowserKernelLinuxPostlaunchSnapshot(Object.freeze({
      snapshot: collected,
      plan,
      microvmIdentity,
      jailerIdentityPresent: jailerIdentity !== null,
    }));
    return Object.freeze({
      schema: 'apc-browser-kernel-firecracker-installed-postlaunch-inspection.v1',
      ...inspection,
    });
  } catch (error) {
    return rethrowLinuxObservation(error);
  }
}

function checkedInspection(value) {
  value = exact(value, [
    'schema', 'microvmCurrent', 'jailerBoundaryMatched', 'cgroupMatched',
    'cgroupLimitsMatched', 'networkNamespaceMatched', 'namespacePidMatched',
    'capabilitiesDropped',
    'firecrackerSeccompLevel', 'nonLoopbackInterfaceCount', 'routeCount',
    'externalListenerCount', 'controlVsockPresent', 'proxyVsockPresent',
  ], 'postlaunch inspection');
  if (value.schema !== 'apc-browser-kernel-firecracker-installed-postlaunch-inspection.v1') {
    fail('browser_kernel_firecracker_installed_containment_observation_invalid', 'inspection schema is invalid');
  }
  for (const field of [
    'microvmCurrent', 'jailerBoundaryMatched', 'cgroupMatched', 'cgroupLimitsMatched',
    'networkNamespaceMatched', 'namespacePidMatched', 'capabilitiesDropped',
    'controlVsockPresent', 'proxyVsockPresent',
  ]) {
    if (value[field] !== true && value[field] !== false) {
      fail('browser_kernel_firecracker_installed_containment_observation_invalid', `${field} is malformed`);
    }
  }
  for (const field of [
    'firecrackerSeccompLevel', 'nonLoopbackInterfaceCount', 'routeCount',
    'externalListenerCount',
  ]) integer(value[field], field, 0, 65_535);
  return value;
}

function evidenceDigest(value) {
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-NATIVE-CONTAINMENT-EVIDENCE-V1\0${canonicalJson(value)}`)
    .digest('hex');
}

function trustedPlanMatches(plan, artifactExpectation) {
  const artifacts = artifactExpectation?.artifacts;
  return artifacts?.jailer?.path === plan.jailerPath
    && artifacts.jailer.sha256 === plan.jailerSha256 && artifacts.jailer.mode === 0o555
    && artifacts?.firecracker?.path === plan.firecrackerPath
    && artifacts.firecracker.sha256 === plan.firecrackerSha256
    && artifacts.firecracker.mode === 0o555
    && artifacts?.kernel?.path === plan.staged?.[0]?.sourcePath
    && artifacts.kernel.sha256 === plan.staged[0].sha256 && artifacts.kernel.mode === 0o444
    && artifacts?.rootfs?.path === plan.staged?.[1]?.sourcePath
    && artifacts.rootfs.sha256 === plan.staged[1].sha256 && artifacts.rootfs.mode === 0o444;
}

function fixedPlanMatches(plan, options, flavor, launchRequestSha256) {
  if (!flavor.r3) {
    return options.planSource.verifyPlan(plan, {
      grant: { leaseId: plan.leaseId }, launchRequestSha256,
    }) === true;
  }
  // R3's strict verifier intentionally requires the complete cold-launch
  // grant. This observer has only its source-bound identity, so recompute the
  // pure fixed plan instead of weakening that verifier with a partial grant.
  try {
    return canonicalJson(plan) === canonicalJson(options.planSource.createPlan(Object.freeze({
      instanceId: plan.instanceId, leaseId: plan.leaseId,
      targetBindingSha256: launchRequestSha256,
    })));
  } catch { return false; }
}

function queryHeader(query, record, clock) {
  query = exact(query, [
    'schema', 'stage', 'leaseId', 'targetBindingSha256', 'planSha256',
    'sequence', 'deadlineAtMs',
  ], 'containment query');
  const nowMs = clock();
  if (query.schema !== 'apc-browser-kernel-native-containment-query.v1'
    || !['prelaunch', 'postlaunch'].includes(query.stage)
    || query.leaseId !== record.context.leaseId
    || query.targetBindingSha256 !== record.context.launchRequestSha256
    || query.planSha256 !== record.context.planSha256
    || !Number.isSafeInteger(query.sequence) || query.sequence < 0
    || !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(query.deadlineAtMs)
    || query.deadlineAtMs <= nowMs || query.deadlineAtMs > nowMs + MAX_OBSERVATION_MS) {
    fail('browser_kernel_firecracker_installed_containment_not_current', 'containment query is stale or detached');
  }
  return nowMs;
}

const GENERIC_INSTALLED_FLAVOR = Object.freeze({
  plan: isInstalledBrowserKernelFirecrackerPlanSource,
  artifacts: isInstalledBrowserKernelFirecrackerTrustedArtifactSource,
  pins: BROWSER_KERNEL_FIRECRACKER_PINS,
  r3: false,
  artifactExpectation: source => source.expectation,
});
const R3_INSTALLED_FLAVOR = Object.freeze({
  plan: isInstalledBrowserKernelFirecrackerR3PlanSource,
  artifacts: isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  pins: BROWSER_KERNEL_FIRECRACKER_R3_PLATFORM_PINS,
  r3: true,
  artifactExpectation: readInstalledBrowserKernelFirecrackerR3TrustedArtifactSourceExpectation,
});

function checkedCoordinatorOptions(value, { installed, flavor = GENERIC_INSTALLED_FLAVOR }) {
  if (installed) {
    value = exactShallow(value, [
      'planSource', 'hostPreflightSource', 'trustedArtifactSource',
    ], 'installed containment coordinator options');
  } else {
    value = snapshotBrowserKernelShallowRecord(value, {
      fail,
      code: 'browser_kernel_firecracker_installed_containment_shape_invalid',
      field: 'candidate containment coordinator options',
    });
    const allowed = new Set([
      'planSource', 'hostPreflightSource', 'trustedArtifactSource', 'clock', '_testObservePostlaunch',
    ]);
    if (!['planSource', 'hostPreflightSource', 'trustedArtifactSource']
      .every(key => Object.hasOwn(value, key))
      || Object.keys(value).some(key => !allowed.has(key))) {
      fail('browser_kernel_firecracker_installed_containment_shape_invalid', 'candidate containment coordinator options are invalid');
    }
  }
  if (!(installed
    ? flavor.plan(value.planSource)
    : isPinnedBrowserKernelFirecrackerPlanSource(value.planSource))
    || !(installed
      ? isInstalledBrowserKernelFirecrackerHostPreflightSource(value.hostPreflightSource)
      : isBrowserKernelFirecrackerHostPreflightSource(value.hostPreflightSource))
    || !(installed
    ? flavor.artifacts(value.trustedArtifactSource)
      : isBrowserKernelFirecrackerTrustedArtifactSource(value.trustedArtifactSource))
    || !installed && (Object.hasOwn(value, 'clock') && typeof value.clock !== 'function'
      || Object.hasOwn(value, '_testObservePostlaunch')
        && typeof value._testObservePostlaunch !== 'function')) {
    fail(
      'browser_kernel_firecracker_installed_containment_configuration_invalid',
      'containment requires the exact pinned plan, host, and artifact sources',
    );
  }
  return Object.freeze({
    planSource: value.planSource,
    hostPreflightSource: value.hostPreflightSource,
    trustedArtifactSource: value.trustedArtifactSource,
    clock: installed ? PLATFORM_REAL_CLOCK : value.clock ?? PLATFORM_REAL_CLOCK,
    observePostlaunch: installed ? defaultObservePostlaunch
      : value._testObservePostlaunch ?? defaultObservePostlaunch,
  });
}

/**
 * Shared containment coordinator core. Only the installed wrapper below may
 * produce an installed coordinator or launch-admission authority.
 *
 * It joins only source-authenticated host/launch admissions, the exact pinned
 * plan, and normalized process identities captured by the independent outer
 * teardown observer. Chromium, Playwright, the guest and callers receive no
 * observer handle and cannot manufacture or settle host evidence.
 */
function createBrowserKernelFirecrackerContainmentCoordinator(value, {
  installed, flavor = GENERIC_INSTALLED_FLAVOR,
}) {
  const options = checkedCoordinatorOptions(value, { installed, flavor });
  const artifactExpectation = installed
    ? flavor.artifactExpectation(options.trustedArtifactSource) : options.trustedArtifactSource.expectation;
  const records = new Map();
  let hostAdmission = null;
  let planExpectationSha256 = null;
  let closed = false;

  const bindHostAdmission = input => {
    input = exactShallow(input, [
      'schema', 'hostAdmission', 'planExpectationSha256', 'browserAuthority',
    ], 'host admission binding');
    if (closed || hostAdmission !== null
      || input.schema !== 'apc-browser-kernel-firecracker-containment-host-binding.v1'
      || input.browserAuthority !== false) {
      fail('browser_kernel_firecracker_installed_containment_binding_replayed', 'host admission is unavailable');
    }
    digest(input.planExpectationSha256, 'planExpectationSha256');
    if (options.hostPreflightSource.validateHostAdmission(
      input.hostAdmission, input.planExpectationSha256,
    ) !== true || input.hostAdmission.currentUntilMs <= options.clock()) {
      fail('browser_kernel_firecracker_installed_containment_host_unproved', 'host admission is unproved');
    }
    hostAdmission = input.hostAdmission;
    planExpectationSha256 = input.planExpectationSha256;
    return true;
  };

  const registerLaunchAdmission = input => {
    input = exactShallow(input, [
      'schema', 'launchAdmission', 'launchRequestSha256', 'planSha256',
      'instanceId', 'deadlineAtMs', 'browserAuthority',
    ], 'launch admission binding');
    if (closed || hostAdmission === null
      || input.schema !== 'apc-browser-kernel-firecracker-containment-launch-binding.v1'
      || input.browserAuthority !== false || records.has(input.planSha256)) {
      fail('browser_kernel_firecracker_installed_containment_binding_replayed', 'launch admission is unavailable');
    }
    digest(input.launchRequestSha256, 'launchRequestSha256');
    digest(input.planSha256, 'planSha256');
    if (!Number.isSafeInteger(input.deadlineAtMs) || input.deadlineAtMs <= options.clock()) {
      fail('browser_kernel_firecracker_installed_containment_not_current', 'launch admission is stale');
    }
    if (typeof options.hostPreflightSource.validateLaunchAdmission !== 'function'
      || options.hostPreflightSource.validateLaunchAdmission(input.launchAdmission, Object.freeze({
        hostAdmission,
        planExpectationSha256,
        launchRequestSha256: input.launchRequestSha256,
        planSha256: input.planSha256,
        instanceId: input.instanceId,
        deadlineAtMs: input.deadlineAtMs,
      })) !== true) {
      fail('browser_kernel_firecracker_installed_containment_host_unproved', 'launch admission is unproved');
    }
    const record = {
      launchAdmission: input.launchAdmission,
      launchRequestSha256: input.launchRequestSha256,
      planSha256: input.planSha256,
      instanceId: input.instanceId,
      context: null,
      verifier: null,
      plan: null,
      jailerIdentity: null,
      microvmIdentity: null,
      processTreeSha256: null,
      lifecycleStage: 0,
      pendingEvidence: new Map(),
      closed: false,
    };
    records.set(input.planSha256, record);
    return true;
  };

  const abortUnstartedLaunch = input => {
    input = exactShallow(input, [
      'schema', 'launchAdmission', 'launchRequestSha256', 'planSha256',
      'instanceId', 'deadlineAtMs', 'browserAuthority',
    ], 'unstarted launch closure');
    if (input.schema !== 'apc-browser-kernel-firecracker-containment-unstarted-abort.v1'
      || input.browserAuthority !== false || !Number.isSafeInteger(input.deadlineAtMs)) {
      fail(
        'browser_kernel_firecracker_installed_containment_identity_detached',
        'unstarted launch closure is invalid',
      );
    }
    const record = records.get(input.planSha256);
    if (!record) return true;
    if (record.launchAdmission !== input.launchAdmission
      || record.launchRequestSha256 !== input.launchRequestSha256
      || record.instanceId !== input.instanceId) {
      fail(
        'browser_kernel_firecracker_installed_containment_identity_detached',
        'unstarted launch closure is detached',
      );
    }
    // If lifecycle preparation occurred, the independent outer teardown path
    // alone may close the record. This operation only erases a launch receipt
    // that never crossed into native resource ownership.
    if (record.plan !== null) return true;
    record.closed = true;
    record.pendingEvidence.clear();
    records.delete(record.planSha256);
    return true;
  };

  const containmentBindingSource = (flavor.r3
    ? createBrowserKernelFirecrackerR3InstalledOuterContainmentBindingSource
    : createBrowserKernelInstalledOuterContainmentBindingSource)({
    bind(context) {
      if (closed || hostAdmission === null) {
        fail('browser_kernel_firecracker_installed_containment_not_current', 'containment coordinator is closed');
      }
      const record = records.get(context.planSha256);
      if (!record || record.context !== null
        || record.launchRequestSha256 !== context.launchRequestSha256
        || record.launchAdmission.currentUntilMs <= options.clock()) {
        fail('browser_kernel_firecracker_installed_containment_identity_detached', 'containment context is detached');
      }
      record.context = context;
      const expected = Object.freeze({
        components: context.expectedComponents,
        capabilityProfileSha256: context.capabilityProfileSha256,
        firecrackerSha256: flavor.pins.firecrackerSha256,
        jailerSha256: flavor.pins.jailerSha256,
        seccompFilterSha256: flavor.pins.seccompFilterSha256,
        guestKernelSha256: flavor.pins.guestKernelSha256,
        rootfsSha256: flavor.r3 ? options.planSource.expectation.rootfsSha256
          : flavor.pins.rootfsSha256,
        guestUid: options.planSource.expectation.guestUid,
        guestGid: options.planSource.expectation.guestGid,
        maxBrowserProcesses: MAX_BROWSER_PROCESSES,
        maxResidentBytes: MAX_BROWSER_RESIDENT_BYTES,
        maxProfileBytes: MAX_PROFILE_BYTES,
      });
      const observe = async query => {
        const queryObservedAtMs = queryHeader(query, record, options.clock);
        if (record.closed || record.plan === null) {
          fail('browser_kernel_firecracker_installed_containment_not_current', 'native plan is not lifecycle-bound');
        }
        let evidence;
        if (query.stage === 'prelaunch') {
          evidence = Object.freeze({
            schema: 'apc-browser-kernel-native-containment-evidence.v1',
            stage: query.stage,
            leaseId: query.leaseId,
            targetBindingSha256: query.targetBindingSha256,
            planSha256: query.planSha256,
            sequence: query.sequence,
            observedAtMs: queryObservedAtMs,
            hostOs: 'linux',
            hostArchitecture: 'x86_64',
            kvmAvailable: true,
            kvmApiVersion: 12,
            firecrackerSha256: expected.firecrackerSha256,
            jailerSha256: expected.jailerSha256,
            seccompFilterSha256: expected.seccompFilterSha256,
            guestKernelSha256: expected.guestKernelSha256,
            rootfsSha256: expected.rootfsSha256,
            rootfsReadOnly: record.plan.machineConfig.drives.length === 1
              && record.plan.machineConfig.drives[0].is_read_only === true,
            workerImageSha256: expected.components.workerImageSha256,
            capabilityProfileSha256: expected.capabilityProfileSha256,
            jailerInputsReadOnly: artifactExpectation.artifacts.jailer.mode === 0o555
              && artifactExpectation.artifacts.firecracker.mode === 0o555
              && artifactExpectation.artifacts.kernel.mode === 0o444
              && artifactExpectation.artifacts.rootfs.mode === 0o444,
            principalFlowExclusive: record.plan.leaseId === context.leaseId,
            networkMode: record.plan.guestNetworkInterfaces === 0
              && record.plan.channels.proxy.transport === 'vsock'
              ? 'proxy_vsock_only' : 'unproved',
            externalListenerCount: record.plan.externalListenerCount,
            displayServerPresent: false,
          });
        } else {
          if (record.jailerIdentity === null || record.microvmIdentity === null) {
            fail('browser_kernel_firecracker_installed_containment_not_current', 'postlaunch identities are incomplete');
          }
          const inspection = checkedInspection(await options.observePostlaunch(Object.freeze({
            plan: record.plan,
            jailerIdentity: record.jailerIdentity,
            microvmIdentity: record.microvmIdentity,
            deadlineAtMs: query.deadlineAtMs,
          })));
          evidence = Object.freeze({
            schema: 'apc-browser-kernel-native-containment-evidence.v1',
            stage: query.stage,
            leaseId: query.leaseId,
            targetBindingSha256: query.targetBindingSha256,
            planSha256: query.planSha256,
            sequence: query.sequence,
            observedAtMs: queryObservedAtMs,
            microvmRunning: inspection.microvmCurrent && inspection.cgroupMatched
              && inspection.cgroupLimitsMatched && inspection.networkNamespaceMatched
              && inspection.namespacePidMatched && inspection.capabilitiesDropped,
            jailerBoundaryActive: inspection.jailerBoundaryMatched,
            firecrackerSeccompLevel: inspection.firecrackerSeccompLevel,
            proxyOnlyEgress: inspection.nonLoopbackInterfaceCount === 0
              && inspection.routeCount === 0 && inspection.externalListenerCount === 0
              && inspection.controlVsockPresent && inspection.proxyVsockPresent,
            externalListenerCount: inspection.externalListenerCount,
          });
        }
        const key = `${query.stage}\0${query.sequence}`;
        if (record.pendingEvidence.has(key)) {
          fail('browser_kernel_firecracker_installed_containment_binding_replayed', 'containment evidence was replayed');
        }
        record.pendingEvidence.set(key, Object.freeze({
          digest: evidenceDigest(evidence), canonical: canonicalJson(evidence),
        }));
        return evidence;
      };
      const verifyObservation = (evidence, candidateDigest) => {
        const key = `${evidence?.stage}\0${evidence?.sequence}`;
        const pending = record.pendingEvidence.get(key);
        if (!pending || pending.digest !== candidateDigest
          || pending.canonical !== canonicalJson(evidence)) return false;
        record.pendingEvidence.delete(key);
        return true;
      };
      record.verifier = new BrowserKernelNativeContainmentVerifier({
        leaseId: context.leaseId,
        targetBindingSha256: context.launchRequestSha256,
        planSha256: context.planSha256,
        expected,
        observe,
        verifyObservation,
        clock: options.clock,
      });
      return record.verifier;
    },
  });

  const lifecycleObserver = createBrowserKernelFirecrackerOuterLifecycleObserver({
    prepare(input) {
      if (closed || hostAdmission === null) {
        fail('browser_kernel_firecracker_installed_containment_not_current', 'lifecycle observer is closed');
      }
      const record = records.get(input.plan.planSha256);
      if (!record || record.plan !== null || record.context === null
        || input.launchRequestSha256 !== record.launchRequestSha256
        || input.plan.instanceId !== record.instanceId
        || input.plan.leaseId !== record.context.leaseId
        || !trustedPlanMatches(input.plan, artifactExpectation)
        || !fixedPlanMatches(input.plan, options, flavor, input.launchRequestSha256)) {
        fail('browser_kernel_firecracker_installed_containment_identity_detached', 'lifecycle plan is detached');
      }
      record.plan = input.plan;
      return Object.freeze({
        observeLifecycle(event) {
          if (record.closed) return false;
          if (event.schema === 'apc-browser-kernel-firecracker-checked-jailer-lifecycle.v1') {
            if (record.lifecycleStage !== 0
              || event.launchRequestSha256 !== record.launchRequestSha256
              || event.planSha256 !== record.planSha256) return false;
            record.jailerIdentity = processIdentity(
              event.processIdentity, 'jailer', flavor.pins.jailerSha256,
            );
            record.lifecycleStage = 1;
            return true;
          }
          if (event.schema !== 'apc-browser-kernel-firecracker-checked-microvm-lifecycle.v1'
            || record.lifecycleStage !== 1 || event.targetId !== record.instanceId
            || event.launchRequestSha256 !== record.launchRequestSha256
            || event.planSha256 !== record.planSha256) return false;
          digest(event.processTreeSha256, 'processTreeSha256');
          record.microvmIdentity = processIdentity(
            event.processIdentity, 'microvm', flavor.pins.firecrackerSha256,
          );
          record.processTreeSha256 = event.processTreeSha256;
          record.lifecycleStage = 2;
          return true;
        },
        abortLifecycle(query) {
          if (record.closed || record.processTreeSha256 !== null
            || query.targetId !== record.instanceId
            || query.launchRequestSha256 !== record.launchRequestSha256
            || query.planSha256 !== record.planSha256) return false;
          record.closed = true;
          record.pendingEvidence.clear();
          records.delete(record.planSha256);
          return true;
        },
        closeLifecycle(query) {
          if (record.closed || record.processTreeSha256 === null
            || query.targetId !== record.instanceId
            || query.launchRequestSha256 !== record.launchRequestSha256
            || query.planSha256 !== record.planSha256
            || query.processTreeSha256 !== record.processTreeSha256) return false;
          record.closed = true;
          record.pendingEvidence.clear();
          records.delete(record.planSha256);
          return true;
        },
        browserAuthority: false,
      });
    },
  });

  let destruction = null;
  const owner = Object.freeze({
    destroy() {
      if (destruction !== null) return destruction;
      if (records.size !== 0) {
        return Promise.reject(new BrowserKernelFirecrackerInstalledContainmentObserverError(
          'browser_kernel_firecracker_installed_containment_cleanup_unproved',
          'one or more native containment lifecycles remain unclosed',
        ));
      }
      closed = true;
      hostAdmission = null;
      planExpectationSha256 = null;
      destruction = Promise.resolve();
      return destruction;
    },
  });
  const launchAdmissionPort = Object.freeze({
    register: registerLaunchAdmission,
    abortUnstarted: abortUnstartedLaunch,
    browserAuthority: false,
  });
  if (installed) LAUNCH_ADMISSION_PORTS.add(launchAdmissionPort);
  const coordinator = Object.freeze({
    containmentBindingSource,
    lifecycleObserver,
    bindHostAdmission,
    registerLaunchAdmission,
    abortUnstartedLaunch,
    launchAdmissionPort,
    owner,
  });
  if (installed) {
    // Installed construction accepts exactly its three source dependencies,
    // captures the platform clock, and has no test or I/O injection surface.
    // Keep this narrower brand distinct from the public binding-source wrapper.
    (flavor.r3 ? SOURCE_OWNED_R3_CONTAINMENT_BINDING_SOURCES
      : SOURCE_OWNED_CONTAINMENT_BINDING_SOURCES).add(containmentBindingSource);
    if (flavor.r3) {
      SOURCE_OWNED_R3_CONTAINMENT_LIFECYCLE_OBSERVERS.add(lifecycleObserver);
    }
    COORDINATORS.add(coordinator);
  }
  return coordinator;
}

/**
 * Production containment accepts only the non-injectable installed host
 * source. Candidate sources are intentionally unable to mint this brand.
 */
export function createBrowserKernelFirecrackerInstalledContainmentCoordinator(value) {
  return createBrowserKernelFirecrackerContainmentCoordinator(value, {
    installed: true, flavor: GENERIC_INSTALLED_FLAVOR,
  });
}

/** Fixed R3 no-auth installed source. It accepts the same three source ports
 * as the generic installed coordinator, but no caller-selected flavor, clock,
 * observer, plan, or artifact authority. */
export function createBrowserKernelFirecrackerR3InstalledContainmentCoordinator(value) {
  return createBrowserKernelFirecrackerContainmentCoordinator(value, {
    installed: true, flavor: R3_INSTALLED_FLAVOR,
  });
}

/**
 * Candidate-only composition for deterministic tests. It is deliberately not
 * recognized as an installed coordinator or launch-admission authority.
 */
export function createBrowserKernelFirecrackerCandidateContainmentCoordinator(value) {
  return createBrowserKernelFirecrackerContainmentCoordinator(value, { installed: false });
}

export function isBrowserKernelFirecrackerInstalledContainmentLaunchAdmissionPort(value) {
  return Boolean(value && typeof value === 'object' && LAUNCH_ADMISSION_PORTS.has(value));
}

export function isSourceOwnedBrowserKernelFirecrackerInstalledContainmentBindingSource(value) {
  return Boolean(value && typeof value === 'object'
    && SOURCE_OWNED_CONTAINMENT_BINDING_SOURCES.has(value));
}

export function isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentBindingSource(value) {
  return Boolean(value && typeof value === 'object'
    && SOURCE_OWNED_R3_CONTAINMENT_BINDING_SOURCES.has(value));
}

/** Exact lifecycle observer created by the fixed installed R3 containment
 * coordinator. A public lifecycle-observer wrapper or cloned methods cannot
 * mint this source-evidence brand. */
export function isSourceOwnedBrowserKernelFirecrackerR3InstalledContainmentLifecycleObserver(value) {
  return Boolean(value && typeof value === 'object'
    && SOURCE_OWNED_R3_CONTAINMENT_LIFECYCLE_OBSERVERS.has(value));
}

/** Guardian lifecycle composition has its own original-admission and checked
 * outer-receipt identity. This compatibility predicate does not promote the
 * legacy x86 coordinator, a public wrapper, or a native containment verifier. */
export function isSourceOwnedBrowserKernelGuardianInstalledContainmentLifecycleObserver(value) {
  return isSourceOwnedBrowserKernelGuardianInstalledLifecycleObserver(value);
}

export function isBrowserKernelFirecrackerInstalledContainmentCoordinator(value) {
  return Boolean(value && typeof value === 'object' && COORDINATORS.has(value));
}

export function browserKernelFirecrackerInstalledContainmentObserverVersion() {
  return 'b4-browser-kernel-firecracker-installed-containment-observer-v2';
}
