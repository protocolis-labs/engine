// Private, single-launch admission join. This component does not start a VM,
// mint installed/native evidence, or expose a browser or an original flow grant.
import { createHash, randomUUID } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import {
  browserKernelGuardianHostPreflightRecoveryOwner,
  createInstalledBrowserKernelGuardianHostPreflightSource,
  isBrowserKernelGuardianHostPreflightSource,
} from './browser-kernel-guardian-host-preflight.mjs';
import { BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING } from './browser-kernel-guardian-namespace-binding.mjs';
import { createInstalledBrowserKernelGuardianFirecrackerPlanSource } from './browser-kernel-guardian-pinned-plan.mjs';
import {
  consumeBrowserKernelProductTargetLaunchAuthorization,
  consumeBrowserKernelProductGuardianContextAuthorization,
} from './browser-kernel-private-runtime-allocation.mjs';
import { validateBrowserKernelTargetLaunchGrant } from './browser-kernel-private-target-allocator.mjs';
import { browserKernelFlowGrantDigest } from './browser-kernel-contract.mjs';
import { projectBrowserKernelGuardianResourcePolicy } from './browser-kernel-guardian-resource-policy.mjs';
import { isBrowserKernelPrivateInstalledCgroupParentCustody } from './browser-kernel-private-installed-cgroup-parent.mjs';

const CODE = 'browser_kernel_guardian_launch_admission_invalid';
const MAX_LAUNCH_MS = 30_000;
const INSTALLED_COORDINATORS = new WeakMap();
const INSTALLED_CONTEXT_HANDOFFS = new WeakMap();
const INSTALLED_CGROUP_PARENTS = new WeakMap();
const PLATFORM_CLOCK = Date.now.bind(Date);
const PLATFORM_UUID = randomUUID;
const hash = value => createHash('sha256').update(value).digest('hex');
function fail(code, message) { throw Object.assign(new Error(message), { code }); }
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, { fail, code: CODE, field });

/**
 * A source-level admission component, deliberately NOT a NativePort verifier
 * producer. The installed guardian composition still needs its own lifecycle,
 * outer-resource ownership, and request-bound containment join before it can
 * acquire that brand. Supplying a candidate preflight never establishes it.
 *
 * `recipient` is the exact target allocator configured on ProductRuntimeAllocator.
 * Its synchronous authorizeTargetLaunch hook forwards here. No copied flow grant
 * or independently supplied launch grant can create a pending authorization.
 */
function createLaunchAdmissionCoordinator(optionsValue, { installed = false } = {}) {
  const options = snapshotBrowserKernelShallowRecord(optionsValue, { fail, code: CODE, field: 'guardian admission configuration' });
  const allowed = ['recipient', 'hostPreflightSource', 'clock', 'createInstanceId'];
  if (Object.keys(options).some(key => !allowed.includes(key))
    || !Object.hasOwn(options, 'recipient') || !Object.hasOwn(options, 'hostPreflightSource')) {
    fail(CODE, 'guardian admission configuration is invalid');
  }
  const { recipient, hostPreflightSource } = options;
  const clock = options.clock ?? Date.now;
  const createInstanceId = options.createInstanceId ?? randomUUID;
  if (!recipient || typeof recipient !== 'object' || types.isProxy(recipient)
    || typeof clock !== 'function' || types.isProxy(clock)
    || typeof createInstanceId !== 'function' || types.isProxy(createInstanceId)
    || !isBrowserKernelGuardianHostPreflightSource(hostPreflightSource)) {
    fail(CODE, 'guardian admission capabilities are invalid');
  }
  const preflight = snapshotBrowserKernelResourceRecord(hostPreflightSource, {
    methods: ['admitHost', 'admitLaunch', 'validateHostAdmission', 'validateLaunchAdmission'],
  }, { fail, code: CODE, field: 'guardian preflight source' });
  const planSource = createInstalledBrowserKernelGuardianFirecrackerPlanSource();
  const planExpectationSha256 = hash(canonicalJson(planSource.expectation));
  let stage = 'empty';
  let authority = null;
  let request = null;
  let plan = null;
  let hostAdmission = null;
  let launchAdmission = null;
  let preparation = null;
  let preparationPending = false;
  let recovery = null;
  let cancelled = false;
  let nativeAdmitted = false;
  let lastNow = -1;

  function now() {
    const current = clock();
    if (!Number.isSafeInteger(current) || current < 0 || current < lastNow) {
      fail(CODE, 'guardian admission clock is invalid or moved backwards');
    }
    lastNow = current;
    return current;
  }
  function requireCurrent(expectedStage) {
    const current = now();
    if (cancelled || stage !== expectedStage || !authority || authority.isCurrent() !== true
      || current < authority.flowGrant.issuedAtMs || current >= authority.flowGrant.expiresAtMs
      || (request !== null && current >= request.deadlineAtMs)) {
      fail(CODE, 'guardian launch admission is retired, expired, or out of order');
    }
    return current;
  }
  function captureRequest(value) {
    const candidate = exact(value, [
      'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
      'privateTransport', 'externalListenerCount', 'candidateOnly',
    ], 'guardian target launch request');
    const current = now();
    const grant = validateBrowserKernelTargetLaunchGrant(candidate.grant, { nowMs: current });
    if (candidate.schema !== 'apc-browser-kernel-target-launch-request.v1'
      || canonicalJson(grant) !== canonicalJson(authority.grant)
      || candidate.launchRequestSha256 !== hash(`APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(authority.grant)}`)
      || !Number.isSafeInteger(candidate.deadlineAtMs) || candidate.deadlineAtMs <= current
      || candidate.deadlineAtMs > Math.min(current + MAX_LAUNCH_MS, authority.grant.expiresAtMs)
      || candidate.privateTransport !== 'single_duplex_stream'
      || candidate.externalListenerCount !== 0 || candidate.candidateOnly !== true) {
      fail(CODE, 'guardian target request differs from original allocator authority');
    }
    return candidate;
  }
  const coordinator = Object.freeze({
    authorizeTargetLaunch(token, grant) {
      if (stage !== 'empty') fail(CODE, 'guardian launch authorization is already reserved');
      // Reserve the one-shot coordinator even if consumption or validation fails.
      stage = 'failed';
      const original = consumeBrowserKernelProductTargetLaunchAuthorization(token, recipient, grant);
      const validated = validateBrowserKernelTargetLaunchGrant(original.grant, { nowMs: now() });
      if (validated.flowGrantSha256 !== browserKernelFlowGrantDigest(original.flowGrant)) {
        fail(CODE, 'guardian launch authority lost its original flow binding');
      }
      authority = original;
      stage = 'authorized';
      return true;
    },
    prepareLaunch(value) {
      try {
        requireCurrent('authorized');
        // All launch claims are retired on ANY attempted preparation, before
        // rendering or the first host effect. This object cannot be recycled.
        stage = 'failed';
        if (installed && !INSTALLED_CGROUP_PARENTS.has(coordinator)) {
          fail(CODE, 'installed Guardian launch has no original foundation-owned cgroup parent');
        }
        request = captureRequest(value);
        plan = planSource.createPlan({
          instanceId: createInstanceId(), leaseId: authority.grant.leaseId,
          targetBindingSha256: request.launchRequestSha256,
        });
        if (planSource.verifyPlan(plan, request) !== true) fail(CODE, 'guardian fixed plan is detached');
        if (cancelled) fail(CODE, 'guardian launch admission was cancelled during preparation');
        stage = 'preparing';
        preparationPending = true;
        // Retain the exact operation. A caller timing out cannot reopen this
        // coordinator or abandon the preflight source's private recovery owner.
        preparation = (async () => {
          try {
            hostAdmission = await preflight.admitHost({
              schema: 'apc-browser-kernel-guardian-host-admission-request.v1',
              planExpectationSha256, browserAuthority: false,
            });
            requireCurrent('preparing');
            if (preflight.validateHostAdmission(hostAdmission, planExpectationSha256) !== true) {
              fail(CODE, 'guardian host receipt is unproved');
            }
            launchAdmission = await preflight.admitLaunch({
              schema: 'apc-browser-kernel-guardian-launch-admission-request.v2',
              hostAdmission, grant: authority.grant,
              launchRequestSha256: request.launchRequestSha256, planSha256: plan.planSha256,
              instanceId: plan.instanceId, deadlineAtMs: request.deadlineAtMs,
              cgroupParent: plan.cgroupParent,
              networkNamespaceBinding: BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING,
              browserAuthority: false,
            });
            requireCurrent('preparing');
            // The second collection has its own wait cap, not permission to
            // extend the first receipt's evidence lifetime. Refuse here if it
            // already expired; verifyPrelaunch still rechecks both receipts.
            if (preflight.validateHostAdmission(hostAdmission, planExpectationSha256) !== true) {
              fail(CODE, 'guardian host receipt expired during launch preparation');
            }
            stage = 'prepared';
            return Object.freeze({
              schema: 'apc-browser-kernel-firecracker-native-launch.v1',
              launchRequestSha256: request.launchRequestSha256, plan,
              deadlineAtMs: request.deadlineAtMs, candidateOnly: true, browserAuthority: false,
            });
          } catch (error) {
            stage = 'failed';
            recovery = browserKernelGuardianHostPreflightRecoveryOwner(error);
            throw error;
          } finally { preparationPending = false; }
        })();
        // Preserve rejection for the caller, but retain an observer when the
        // caller abandons its wait. Native source Promises, no thenable input.
        preparation.catch(() => {});
        return preparation;
      } catch (error) {
        if (!nativeAdmitted) stage = 'failed';
        const rejected = Promise.reject(error);
        rejected.catch(() => {});
        return rejected;
      }
    },
    verifyPrelaunch(value) {
      try {
        requireCurrent('prepared');
        // One attempt, including malformed requests or a stale receipt.
        stage = 'failed';
        const candidate = exact(value, [
          'schema', 'launchRequestSha256', 'planSha256', 'deadlineAtMs', 'browserAuthority',
        ], 'guardian native prelaunch');
        if (candidate.schema !== 'apc-browser-kernel-firecracker-native-prelaunch.v1'
          || candidate.launchRequestSha256 !== request.launchRequestSha256
          || candidate.planSha256 !== plan.planSha256
          || candidate.deadlineAtMs !== request.deadlineAtMs || candidate.browserAuthority !== false) {
          fail(CODE, 'guardian native prelaunch differs from its fixed plan');
        }
        if (preflight.validateLaunchAdmission(launchAdmission, {
          hostAdmission, grant: authority.grant,
          launchRequestSha256: request.launchRequestSha256, planSha256: plan.planSha256,
          planExpectationSha256, instanceId: plan.instanceId, deadlineAtMs: request.deadlineAtMs,
        }) !== true) fail(CODE, 'guardian launch receipt is unproved');
        nativeAdmitted = true;
        stage = 'admitted';
        return true;
      } catch (error) { if (!nativeAdmitted) stage = 'failed'; throw error; }
    },
    cancel() {
      // True means admission was retired, NOT that preparation settled or
      // resources closed. preparationPending and recoveryOwner retain those
      // separate facts; in-flight collection must still finish its cleanup.
      // After admission the native lifecycle owner, not this preflight join,
      // owns containment. Never claim that cancelling admission tears it down.
      if (nativeAdmitted) return false;
      cancelled = true;
      stage = 'failed';
      return true;
    },
    recoveryOwner() { return recovery; },
    snapshot() { return Object.freeze({ stage, preparationPending, candidateOnly: true, browserAuthority: false }); },
  });
  if (installed) INSTALLED_COORDINATORS.set(coordinator, () => {
    const current = requireCurrent('admitted');
    return Object.freeze({
      grant: authority.grant, plan, launchRequestSha256: request.launchRequestSha256,
      deadlineAtMs: request.deadlineAtMs, isCurrent: authority.isCurrent,
      guestResourcePolicy: projectBrowserKernelGuardianResourcePolicy(
        authority.flowGrant, authority.grant, current,
      ),
      browserAuthority: false,
    });
  });
  if (installed) INSTALLED_CONTEXT_HANDOFFS.set(coordinator, (token, candidate) => {
    // This is a new original-flow handoff, not reuse of the launch token. Its
    // lifetime is the full execution lease; the native preparation deadline
    // remains applicable only to preparing/initializing that native launch.
    const original = consumeBrowserKernelProductGuardianContextAuthorization(token, recipient, candidate);
    const current = now();
    if (!nativeAdmitted || cancelled || stage !== 'admitted' || authority === null
      || authority.isCurrent() !== true || original.isCurrent() !== true
      || current < authority.flowGrant.issuedAtMs || current >= authority.flowGrant.expiresAtMs
      || canonicalJson(original.flowGrant) !== canonicalJson(authority.flowGrant)
      || original.command.slotId !== authority.grant.slotId) {
      fail(CODE, 'Guardian context handoff differs from the original live launch owner');
    }
    return original;
  });
  return coordinator;
}

/** Injected/candidate admission never obtains the installed composition brand. */
export function createBrowserKernelGuardianLaunchAdmissionCoordinator(optionsValue) {
  return createLaunchAdmissionCoordinator(optionsValue);
}

/** Fixed installed host collection, clock, identity source, and ARM plan. The
 * recipient is still the exact private ProductRuntimeAllocator target object.
 * This brand establishes source composition, not measured bytes or VM evidence. */
export function createInstalledBrowserKernelGuardianLaunchAdmissionCoordinator(optionsValue) {
  const options = snapshotBrowserKernelShallowRecord(optionsValue, {
    fail, code: CODE, field: 'installed guardian admission configuration',
  });
  const hasParent = Object.hasOwn(options, 'cgroupParentCustody');
  if (Object.keys(options).length !== (hasParent ? 2 : 1) || !Object.hasOwn(options, 'recipient')
    || hasParent && !isBrowserKernelPrivateInstalledCgroupParentCustody(options.cgroupParentCustody)) {
    fail(CODE, 'installed guardian admission requires its exact allocator recipient and original private cgroup parent');
  }
  const coordinator = createLaunchAdmissionCoordinator({
    recipient: options.recipient,
    hostPreflightSource: hasParent
      ? createInstalledBrowserKernelGuardianHostPreflightSource(options.cgroupParentCustody)
      : createInstalledBrowserKernelGuardianHostPreflightSource(),
    clock: PLATFORM_CLOCK, createInstanceId: PLATFORM_UUID,
  }, { installed: true });
  // A no-effect source identity may still be constructed before foundation
  // resources exist. It is not launch-ready: prepareLaunch refuses BEFORE any
  // host effect unless the original foundation supplied this private parent.
  if (hasParent) INSTALLED_CGROUP_PARENTS.set(coordinator, options.cgroupParentCustody);
  return coordinator;
}

/** Private ownership read only. This capability is not serialized in the
 * admission DTO and cannot authorize a leaf without the separately consumed,
 * current target launch grant. Candidate coordinators have no parent entry.
 */
export function readInstalledBrowserKernelGuardianCgroupParentCustody(coordinator) {
  const parent = arguments.length === 1 && INSTALLED_CGROUP_PARENTS.get(coordinator);
  if (!parent) fail(CODE, 'Guardian cgroup ownership requires its original installed coordinator');
  return parent;
}

export function isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_COORDINATORS.has(value));
}

/** Private lifecycle composition read. It cannot mint or replay admission and
 * returns no credential, original flow grant, browser object, or guest claim. */
export function readInstalledBrowserKernelGuardianLaunchAdmission(coordinator) {
  const read = INSTALLED_COORDINATORS.get(coordinator);
  if (!read) fail(CODE, 'guardian lifecycle requires its exact installed admission coordinator');
  return read();
}

export function consumeInstalledBrowserKernelGuardianContextAuthorization(coordinator, token, request) {
  const consume = INSTALLED_CONTEXT_HANDOFFS.get(coordinator);
  if (arguments.length !== 3 || !consume) fail(CODE, 'Guardian context requires its exact installed admission coordinator');
  return consume(token, request);
}
