import { BrowserKernelFirecrackerNativePort } from './browser-kernel-firecracker-native-port.mjs';
import {
  isBrowserKernelFirecrackerInstalledContainmentLaunchAdmissionPort,
} from './browser-kernel-firecracker-installed-containment-observer.mjs';
import {
  isBrowserKernelFirecrackerHostPreflightSource,
  isInstalledBrowserKernelFirecrackerHostPreflightSource,
} from './browser-kernel-firecracker-host-preflight.mjs';
import { BrowserKernelFirecrackerTargetHost } from './browser-kernel-private-firecracker-target-host.mjs';
import {
  isPinnedBrowserKernelFirecrackerPlanSource,
} from './browser-kernel-firecracker-pinned-plan.mjs';
import {
  isPinnedBrowserKernelFirecrackerR3PlanSource,
  isInstalledBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  isBrowserKernelFirecrackerCandidatePlanSource,
} from './browser-kernel-firecracker-candidate-plan-source.mjs';
import {
  isPinnedBrowserKernelFirecrackerWorkerBootstrapSource,
} from './browser-kernel-firecracker-worker-bootstrap.mjs';
import {
  isPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource,
} from './browser-kernel-firecracker-r3-loopback-bootstrap.mjs';
import {
  isBrowserKernelFirecrackerTrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';
import { BrowserKernelTargetAllocator } from './browser-kernel-private-target-allocator.mjs';
import { isBrowserKernelFirecrackerR3LifecycleOwner } from './browser-kernel-firecracker-r3-lifecycle-owner.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const PLATFORM_DATE_NOW = Date.now;

// Cold native launch verifies and stages the complete pinned guest image before
// Firecracker can boot it. Keep that work bounded independently of later
// per-command browser deadlines, while remaining inside the allocator's hard
// 90-second construction limit.
export const BROWSER_KERNEL_FIRECRACKER_COLD_START_TIMEOUT_MS = 60_000;

export class BrowserKernelFirecrackerProductTargetError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerProductTargetError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerProductTargetError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_firecracker_product_target_invalid', `${field} must be callable`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_product_target_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function checkedLaunchAdmission(value, request, hostAdmission, planExpectationSha256, clock) {
  const keys = [
    'schema', 'hostBindingSha256', 'planExpectationSha256', 'launchRequestSha256',
    'planSha256', 'evidenceSha256', 'observedAtMs', 'currentUntilMs',
    'browserAuthority',
  ];
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== keys.sort().join(',')
    || value.schema !== 'apc-browser-kernel-firecracker-launch-admission.v1'
    || value.planExpectationSha256 !== planExpectationSha256
    || value.launchRequestSha256 !== request.launchRequestSha256
    || value.planSha256 !== request.plan?.planSha256
    || value.browserAuthority !== false
    || !Number.isSafeInteger(value.observedAtMs)
    || !Number.isSafeInteger(value.currentUntilMs)
    || value.currentUntilMs <= clock()
    || value.currentUntilMs > request.deadlineAtMs
    || hostAdmission.hostBindingSha256 !== value.hostBindingSha256
    || hostAdmission.planExpectationSha256 !== value.planExpectationSha256) {
    fail(
      'browser_kernel_firecracker_product_target_preflight_unproved',
      'native launch preflight is detached or stale',
    );
  }
  digest(value.hostBindingSha256, 'launch admission hostBindingSha256');
  digest(value.evidenceSha256, 'launch admission evidenceSha256');
  return value;
}

/**
 * Fixed composition of the source-owned native mechanism, Firecracker
 * authority adapter, and APC's generic disposable-target allocator.
 *
 * This returns only the allocator surface consumed by the private product
 * runtime. It does not expose the jailer process, native port, proxy bridge,
 * guest stream or Firecracker host to the coordinator or CLI.
 */
export function createBrowserKernelFirecrackerProductTarget({
  planSource, authorizeLaunch,
  hostPreflightSource, hostAdmission, planExpectationSha256,
  workerBootstrapSource, trustedArtifactSource,
  createProxyBridge, verifyPrelaunch, prepareOuterTeardown, attestTeardown,
  containmentLaunchAdmissionPort,
  r3LifecycleOwner = null,
  spawn, connect, stage, createInstanceId, candidateRemoveJail,
  networkNamespace, processTracker,
  clock = PLATFORM_DATE_NOW,
  timeoutMs = BROWSER_KERNEL_FIRECRACKER_COLD_START_TIMEOUT_MS,
  cancellationCleanupMs = 5_000,
} = {}) {
  callable(authorizeLaunch, 'authorizeLaunch');
  callable(createProxyBridge, 'createProxyBridge');
  callable(verifyPrelaunch, 'verifyPrelaunch');
  callable(prepareOuterTeardown, 'prepareOuterTeardown');
  callable(attestTeardown, 'attestTeardown');
  if (containmentLaunchAdmissionPort !== undefined
    && !isBrowserKernelFirecrackerInstalledContainmentLaunchAdmissionPort(
      containmentLaunchAdmissionPort,
    )) {
    fail(
      'browser_kernel_firecracker_product_target_invalid',
      'containment launch admission port is not source-owned',
    );
  }
  const genericPlan = isPinnedBrowserKernelFirecrackerPlanSource(planSource);
  const r3Plan = isPinnedBrowserKernelFirecrackerR3PlanSource(planSource);
  const candidatePlan = isBrowserKernelFirecrackerCandidatePlanSource(planSource);
  const genericBootstrap = isPinnedBrowserKernelFirecrackerWorkerBootstrapSource(
    workerBootstrapSource,
  );
  const r3Bootstrap = isPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource(
    workerBootstrapSource,
  );
  if (!((genericPlan || candidatePlan) && genericBootstrap) && !(r3Plan && r3Bootstrap)) {
    fail(
      'browser_kernel_firecracker_product_target_invalid',
      'planSource and workerBootstrapSource must be a branded pinned pair',
    );
  }
  if (r3Plan ? !isBrowserKernelFirecrackerR3LifecycleOwner(r3LifecycleOwner)
    || clock !== PLATFORM_DATE_NOW : r3LifecycleOwner !== null) {
    fail('browser_kernel_firecracker_product_target_invalid',
      'R3 requires its exact private lifecycle owner and the platform clock');
  }
  if (r3Plan && (!isInstalledBrowserKernelFirecrackerR3PlanSource(planSource)
    || !isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(trustedArtifactSource))) {
    fail('browser_kernel_firecracker_product_target_invalid',
      'R3 requires its fixed installed plan and artifact source pair');
  }
  if (candidateRemoveJail !== undefined && !candidatePlan) {
    fail(
      'browser_kernel_firecracker_product_target_invalid',
      'candidateRemoveJail is available only to the explicit candidate test source',
    );
  }
  if (!isBrowserKernelFirecrackerHostPreflightSource(hostPreflightSource)
    || (!candidatePlan
      && !isInstalledBrowserKernelFirecrackerHostPreflightSource(hostPreflightSource))) {
    fail(
      'browser_kernel_firecracker_product_target_invalid',
      'production hostPreflightSource must be the installed APC admission source',
    );
  }
  digest(planExpectationSha256, 'planExpectationSha256');
  if (hostPreflightSource.validateHostAdmission(hostAdmission, planExpectationSha256) !== true) {
    fail(
      'browser_kernel_firecracker_product_target_preflight_unproved',
      'host admission is unproved',
    );
  }
  if (!(r3Plan ? isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(trustedArtifactSource)
    : isBrowserKernelFirecrackerTrustedArtifactSource(trustedArtifactSource))) {
    fail(
      'browser_kernel_firecracker_product_target_invalid',
      'trustedArtifactSource must be the APC-owned exact artifact source',
    );
  }
  callable(clock, 'clock');
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 90_000) {
    fail('browser_kernel_firecracker_product_target_invalid', 'timeoutMs is invalid');
  }
  const nativeOptions = {
    createProxyBridge, verifyPrelaunch, prepareOuterTeardown,
    attestTeardown, trustedArtifactSource, clock,
    ...(spawn === undefined ? {} : { spawn: callable(spawn, 'spawn') }),
    ...(connect === undefined ? {} : { connect: callable(connect, 'connect') }),
    ...(stage === undefined ? {} : { stage: callable(stage, 'stage') }),
    ...(candidateRemoveJail === undefined
      ? {} : { removeJail: callable(candidateRemoveJail, 'candidateRemoveJail') }),
    ...(networkNamespace === undefined ? {} : { networkNamespace }),
    ...(processTracker === undefined ? {} : { processTracker }),
  };
  const native = new BrowserKernelFirecrackerNativePort(nativeOptions);
  const nativePort = native.port();
  const preflightNativePort = Object.freeze({
    async launch(request, options) {
      const admission = await hostPreflightSource.admitLaunch(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-launch-admission-request.v1',
        hostAdmission,
        launchRequestSha256: request?.launchRequestSha256,
        planSha256: request?.plan?.planSha256,
        instanceId: request?.plan?.instanceId,
        deadlineAtMs: request?.deadlineAtMs,
        cgroupParent: request?.plan?.cgroupParent,
        netnsPath: request?.plan?.netnsPath,
        browserAuthority: false,
      }));
      checkedLaunchAdmission(
        admission, request, hostAdmission, planExpectationSha256, clock,
      );
      if (containmentLaunchAdmissionPort !== undefined) {
        if (containmentLaunchAdmissionPort.register(Object.freeze({
          schema: 'apc-browser-kernel-firecracker-containment-launch-binding.v1',
          launchAdmission: admission,
          launchRequestSha256: request.launchRequestSha256,
          planSha256: request.plan.planSha256,
          instanceId: request.plan.instanceId,
          deadlineAtMs: request.deadlineAtMs,
          browserAuthority: false,
        })) !== true) {
          fail(
            'browser_kernel_firecracker_product_target_preflight_unproved',
            'native containment refused the source-authenticated launch admission',
          );
        }
      } else if (hostPreflightSource.validateLaunchAdmission(admission, Object.freeze({
        hostAdmission,
        launchRequestSha256: request.launchRequestSha256,
        planSha256: request.plan.planSha256,
        planExpectationSha256,
        instanceId: request.plan.instanceId,
        deadlineAtMs: request.deadlineAtMs,
      })) !== true) {
        fail(
          'browser_kernel_firecracker_product_target_preflight_unproved',
          'native launch admission is not source-authenticated',
        );
      }
      try {
        return await nativePort.launch(request, options);
      } catch (error) {
        if (containmentLaunchAdmissionPort !== undefined) {
          const closed = containmentLaunchAdmissionPort.abortUnstarted(Object.freeze({
            schema: 'apc-browser-kernel-firecracker-containment-unstarted-abort.v1',
            launchAdmission: admission,
            launchRequestSha256: request.launchRequestSha256,
            planSha256: request.plan.planSha256,
            instanceId: request.plan.instanceId,
            deadlineAtMs: request.deadlineAtMs,
            browserAuthority: false,
          }));
          if (closed && typeof closed.then === 'function' || closed !== true) {
            fail(
              'browser_kernel_firecracker_product_target_preflight_unproved',
              'native containment launch cleanup is unproved',
            );
          }
        }
        throw error;
      }
    },
    terminate: nativePort.terminate,
    attestTeardown: nativePort.attestTeardown,
    emergencyStop: nativePort.emergencyStop,
    recoverFailedLaunch: nativePort.recoverFailedLaunch,
  });
  const targetHost = new BrowserKernelFirecrackerTargetHost({
    nativePort: preflightNativePort, planSource, workerBootstrapSource, r3LifecycleOwner,
    // Only the explicit candidate source may use the deterministic local test
    // clock. Installed generic composition never forwards caller time as host
    // authority and therefore always captures the platform clock in the host.
    ...(candidatePlan && clock !== PLATFORM_DATE_NOW ? { candidateClock: clock } : {}),
    ...(createInstanceId === undefined
      ? {} : { createInstanceId: callable(createInstanceId, 'createInstanceId') }),
  });
  return new BrowserKernelTargetAllocator({
    targetHostPort: targetHost.port(),
    authorizeLaunch: r3Plan ? grant => {
      const admitted = authorizeLaunch(grant);
      if (admitted !== true) return false;
      return r3LifecycleOwner.authorizeLaunch(grant);
    } : authorizeLaunch,
    clock, timeoutMs,
    cancellationCleanupMs,
    ...(r3Plan ? { r3LifecycleOwner } : {}),
  });
}

export function browserKernelFirecrackerProductTargetVersion() {
  return 'b4-browser-kernel-firecracker-product-target-v2';
}
