// Private lifecycle adapter: authority comes from the installed APC composition's
// supplied native capabilities, never from candidate records or this module's exports.
import { createHash, randomUUID } from 'node:crypto';

import {
  isPinnedBrowserKernelFirecrackerWorkerBootstrapSource,
} from './browser-kernel-firecracker-worker-bootstrap.mjs';
import {
  isPinnedBrowserKernelFirecrackerPlanSource,
} from './browser-kernel-firecracker-pinned-plan.mjs';
import {
  isPinnedBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  isBrowserKernelFirecrackerCandidatePlanSource,
} from './browser-kernel-firecracker-candidate-plan-source.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  isPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource,
} from './browser-kernel-firecracker-r3-loopback-bootstrap.mjs';
import { isBrowserKernelFirecrackerR3LifecycleOwner } from './browser-kernel-firecracker-r3-lifecycle-owner.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const OUTER_TEARDOWN_FACTS = [
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed', 'networkNamespaceGone',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
];
const FAILED_LAUNCH_RECOVERY_HANDLES = new WeakSet();
const REAL_DATE_NOW = Date.now.bind(Date);
const REASON = /^[a-z][a-z0-9_]{0,63}$/u;
const SECCOMP = Object.freeze({
  runtime: 'firecracker_embedded_default',
  retainedReleaseAttestationOnly: true,
  postlaunchSeccompModeRequired: 2,
});

export class BrowserKernelFirecrackerTargetHostError extends Error {
  constructor(code, message, { recoveryHandle = null } = {}) {
    super(message);
    this.name = 'BrowserKernelFirecrackerTargetHostError';
    this.code = code;
    if (recoveryHandle !== null) this.recoveryHandle = recoveryHandle;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerTargetHostError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_target_shape_invalid', field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_firecracker_target_configuration_invalid', `${field} is unavailable`);
  }
  return value;
}

function now(clock) {
  const value = clock();
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_firecracker_target_not_current', 'target host clock is invalid');
  }
  return value;
}

function checkedAbortSignal(value) {
  if (!value || typeof value !== 'object'
    || typeof value.aborted !== 'boolean'
    || typeof value.addEventListener !== 'function'
    || typeof value.removeEventListener !== 'function') {
    fail('browser_kernel_firecracker_target_configuration_invalid', 'allocation signal is invalid');
  }
  return value;
}

function throwIfAborted(signal) {
  if (signal.aborted) {
    fail('browser_kernel_firecracker_target_cancelled', 'target allocation was cancelled');
  }
}

async function interruptible(operation, signal) {
  throwIfAborted(signal);
  let onAbort;
  try {
    return await Promise.race([
      new Promise((_, reject) => {
        onAbort = () => reject(new BrowserKernelFirecrackerTargetHostError(
          'browser_kernel_firecracker_target_cancelled', 'target allocation was cancelled',
        ));
        signal.addEventListener('abort', onAbort, { once: true });
      }),
      // Install cancellation first: a synchronous stream write can itself
      // trigger abort before returning an otherwise still-pending operation.
      Promise.resolve().then(() => {
        throwIfAborted(signal);
        return operation();
      }),
    ]);
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort);
  }
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_firecracker_target_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_target_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function launchRequest(value, clock) {
  value = exact(value, [
    'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
    'privateTransport', 'externalListenerCount', 'candidateOnly',
  ], 'target launch request');
  const grant = exact(value.grant, [
    'schema', 'slotId', 'leaseId', 'flowGrantSha256', 'componentSetSha256',
    'imageSha256', 'capabilityProfileSha256', 'expiresAtMs',
    'browserAuthority', 'publicBrowserApi',
  ], 'target launch grant');
  uuid(grant.slotId, 'slotId');
  uuid(grant.leaseId, 'leaseId');
  for (const field of ['flowGrantSha256', 'componentSetSha256', 'imageSha256', 'capabilityProfileSha256']) {
    digest(grant[field], field);
  }
  const current = now(clock);
  if (value.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || value.privateTransport !== 'single_duplex_stream'
    || value.externalListenerCount !== 0 || value.candidateOnly !== true
    || !Number.isSafeInteger(value.deadlineAtMs) || value.deadlineAtMs <= current
    || !UUID.test(grant.slotId ?? '') || !UUID.test(grant.leaseId ?? '')
    || !SHA256.test(grant.flowGrantSha256 ?? '')
    || !SHA256.test(grant.componentSetSha256 ?? '')
    || !SHA256.test(grant.imageSha256 ?? '')
    || !SHA256.test(grant.capabilityProfileSha256 ?? '')
    || !Number.isSafeInteger(grant.expiresAtMs) || grant.expiresAtMs <= current
    || value.deadlineAtMs > grant.expiresAtMs
    || grant.schema !== 'apc-browser-kernel-target-launch-grant.v1'
    || grant.browserAuthority !== false || grant.publicBrowserApi !== false) {
    fail('browser_kernel_firecracker_target_request_invalid', 'target launch request is invalid');
  }
  digest(value.launchRequestSha256, 'launchRequestSha256');
  if (value.launchRequestSha256 !== createHash('sha256').update(
    `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
  ).digest('hex')) {
    fail('browser_kernel_firecracker_target_request_invalid', 'target launch request hash is detached');
  }
  return Object.freeze({ ...value, grant });
}

function pairedPinnedSources(planSource, workerBootstrapSource) {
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
      'browser_kernel_firecracker_target_configuration_invalid',
      'plan source and worker bootstrap source are not a pinned pair',
    );
  }
}

function teardownRequest(value, clock) {
  value = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
    'reasonCode', 'deadlineAtMs', 'browserAuthority',
  ], 'target teardown request');
  const current = now(clock);
  if (value.schema !== 'apc-browser-kernel-target-teardown-request.v1'
    || value.browserAuthority !== false || !Number.isSafeInteger(value.deadlineAtMs)
    || value.deadlineAtMs <= current || value.deadlineAtMs > current + 10_000
    || typeof value.reasonCode !== 'string' || !REASON.test(value.reasonCode)) {
    fail('browser_kernel_firecracker_target_request_invalid', 'target teardown request is invalid');
  }
  uuid(value.targetId, 'targetId');
  digest(value.launchRequestSha256, 'launchRequestSha256');
  digest(value.processTreeSha256, 'processTreeSha256');
  return Object.freeze({ ...value });
}

function checkedPlan(value, request, instanceId) {
  if (!value || value.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || value.instanceId !== instanceId || value.leaseId !== request.grant.leaseId
    || value.targetBindingSha256 !== request.launchRequestSha256
    || value.externalListenerCount !== 0 || value.guestNetworkInterfaces !== 0
    || value.apiServer !== 'disabled' || value.browserAuthority !== false
    || !value.seccomp || value.seccomp.runtime !== SECCOMP.runtime
    || value.seccomp.retainedReleaseAttestationOnly !== true
    || value.seccomp.postlaunchSeccompModeRequired !== 2
    || value.seccomp.retainedReleaseAttestationSha256 !== value.seccompFilterSha256) {
    fail('browser_kernel_firecracker_target_plan_detached', 'Firecracker plan is detached from APC launch authority');
  }
  digest(value.planSha256, 'planSha256');
  return value;
}

function checkedNativeHandle(value, request, plan, instanceId) {
  value = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256',
    'processTreeSha256', 'stream', 'candidateOnly',
  ], 'native target handle');
  if (value.schema !== 'apc-browser-kernel-firecracker-native-handle.v1'
    || value.launchRequestSha256 !== request.launchRequestSha256
    || value.targetId !== instanceId || value.planSha256 !== plan.planSha256 || value.candidateOnly !== true
    || !value.stream || typeof value.stream.on !== 'function'
    || typeof value.stream.write !== 'function' || typeof value.stream.destroy !== 'function') {
    fail('browser_kernel_firecracker_target_handle_detached', 'native target handle is detached');
  }
  return Object.freeze({
    targetId: uuid(value.targetId, 'targetId'),
    launchRequestSha256: request.launchRequestSha256,
    planSha256: plan.planSha256,
    processTreeSha256: digest(value.processTreeSha256, 'processTreeSha256'),
    stream: value.stream,
  });
}

/**
 * APC-side Firecracker target-host adapter.
 *
 * The native port is deliberately narrower than a process/shell API. It may
 * stage and execute only an already rendered and independently admitted plan,
 * and it must bind every handle and teardown receipt to that plan digest.
 */
export class BrowserKernelFirecrackerTargetHost {
  #clock;
  #createInstanceId;
  #failedLaunches = new Map();
  #launchClaims = new Set();
  #native;
  #targets = new Map();
  #planSource;
  #workerBootstrapSource;
  #r3LifecycleOwner;

  constructor({
    nativePort, planSource, workerBootstrapSource, r3LifecycleOwner = null,
    createInstanceId = randomUUID, candidateClock = null,
  } = {}) {
    const capturedNative = snapshotBrowserKernelShallowRecord(nativePort, {
      fail, code: 'browser_kernel_firecracker_target_shape_invalid', field: 'nativePort',
    });
    if (!['launch', 'terminate', 'attestTeardown', 'emergencyStop'].every(
      key => typeof capturedNative[key] === 'function',
    ) || Object.hasOwn(capturedNative, 'recoverFailedLaunch')
        && typeof capturedNative.recoverFailedLaunch !== 'function'
      || Object.keys(capturedNative).some(key => ![
        'launch', 'terminate', 'attestTeardown', 'emergencyStop', 'recoverFailedLaunch',
      ].includes(key))) {
      fail('browser_kernel_firecracker_target_shape_invalid', 'nativePort has an invalid fixed shape');
    }
    pairedPinnedSources(planSource, workerBootstrapSource);
    const r3 = isPinnedBrowserKernelFirecrackerR3PlanSource(planSource);
    if (r3 ? !isBrowserKernelFirecrackerR3LifecycleOwner(r3LifecycleOwner)
      || candidateClock !== null : r3LifecycleOwner !== null) {
      fail('browser_kernel_firecracker_target_configuration_invalid',
        'R3 requires its exact private lifecycle owner and the source clock');
    }
    this.#r3LifecycleOwner = r3LifecycleOwner;
    this.#planSource = planSource;
    this.#createInstanceId = callable(createInstanceId, 'createInstanceId');
    this.#clock = candidateClock === null ? REAL_DATE_NOW : callable(candidateClock, 'candidateClock');
    this.#native = snapshotBrowserKernelResourceRecord(nativePort, {
      methods: Object.keys(capturedNative),
    }, { fail, code: 'browser_kernel_firecracker_target_shape_invalid', field: 'nativePort' });
    this.#workerBootstrapSource = workerBootstrapSource;
  }

  /** Exact own-property port consumed by BrowserKernelTargetAllocator. */
  port() {
    return Object.freeze({
      allocate: (request, options) => this.allocate(request, options),
      terminate: request => this.terminate(request),
      attestTeardown: request => this.attestTeardown(request),
      emergencyStop: request => this.emergencyStop(request),
      recoverFailedLaunch: (handle, options) => this.recoverFailedLaunch(handle, options),
    });
  }

  async allocate(value, { signal } = {}) {
    const cancellation = checkedAbortSignal(signal);
    throwIfAborted(cancellation);
    const request = launchRequest(value, this.#clock);
    const instanceId = uuid(this.#createInstanceId(), 'instanceId');
    const claims = [`slot:${request.grant.slotId}`, `lease:${request.grant.leaseId}`, `target:${instanceId}`];
    if (claims.some(claim => this.#launchClaims.has(claim))) {
      fail('browser_kernel_firecracker_target_launch_replayed', 'target launch identity is already consumed');
    }
    throwIfAborted(cancellation);
    const plan = checkedPlan(this.#planSource.createPlan(Object.freeze({
      instanceId,
      leaseId: request.grant.leaseId,
      targetBindingSha256: request.launchRequestSha256,
    })), request, instanceId);
    const admitted = this.#planSource.verifyPlan(plan, request);
    if (admitted && typeof admitted.then === 'function' || admitted !== true) {
      fail('browser_kernel_firecracker_target_plan_refused', 'APC refused the Firecracker launch plan');
    }
    throwIfAborted(cancellation);
    // Consume before the first asynchronous/native operation. A failed launch
    // is recovered, never retried under the same slot, lease, or target identity.
    for (const claim of claims) this.#launchClaims.add(claim);
    let partial = null;
    let target = null;
    try {
      this.#r3LifecycleOwner?.prepareLaunch(request, plan);
      partial = await this.#native.launch(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-launch.v1',
        launchRequestSha256: request.launchRequestSha256,
        plan,
        deadlineAtMs: request.deadlineAtMs,
        candidateOnly: true,
        browserAuthority: false,
      }), Object.freeze({ signal: cancellation }));
      target = checkedNativeHandle(partial, request, plan, instanceId);
      throwIfAborted(cancellation);
      // Read the exact native handle before normalization can erase its source
      // identity. The R3 worker receives no bootstrap if native proof is absent.
      this.#r3LifecycleOwner?.admitLaunch(partial);
      const bootstrapContext = isPinnedBrowserKernelFirecrackerR3LoopbackBootstrapSource(
        this.#workerBootstrapSource,
      )
        ? Object.freeze({
          request,
          plan,
          // R3's durable reservation is the signed grant field that was
          // already bound into launchRequestSha256; callers never supply it.
          nativeReservationSha256: request.grant.flowGrantSha256,
        })
        : Object.freeze({ request, plan });
      await interruptible(
        () => this.#workerBootstrapSource.write(target.stream, bootstrapContext),
        cancellation,
      );
      throwIfAborted(cancellation);
      if (this.#targets.has(target.targetId)) {
        fail('browser_kernel_firecracker_target_handle_detached', 'native target identity was reused');
      }
      this.#targets.set(target.targetId, target);
      return Object.freeze({
        schema: 'apc-browser-kernel-target-handle.v1',
        targetId: target.targetId,
        launchRequestSha256: target.launchRequestSha256,
        processTreeSha256: target.processTreeSha256,
        stream: target.stream,
        candidateOnly: true,
      });
    } catch (error) {
      this.#r3LifecycleOwner?.revoke();
      // `partial` is untrusted until checkedNativeHandle completes, but the
      // native port created it.  Destroy its stream on every failed create,
      // including validation failures before a target handle is retained.
      try { partial?.stream?.destroy?.(); } catch { /* fail closed into emergency stop */ }
      try {
        await this.#native.emergencyStop(Object.freeze({
          schema: 'apc-browser-kernel-firecracker-native-emergency-stop.v1',
          // Cleanup is always bound to the source-created identifier, never a
          // native-returned target id that failed admission.
          targetId: instanceId,
          launchRequestSha256: request.launchRequestSha256,
          planSha256: plan.planSha256,
          reasonCode: cancellation.aborted ? 'allocation_cancelled' : 'launch_unproved',
          deadlineAtMs: now(this.#clock) + 5_000,
          browserAuthority: false,
        }));
      } catch (cleanupError) {
        {
          const recoveryHandle = Object.freeze({
            schema: 'apc-browser-kernel-firecracker-failed-launch-recovery.v1',
            recoveryId: uuid(this.#createInstanceId(), 'recoveryId'),
            targetId: instanceId,
            launchRequestSha256: request.launchRequestSha256,
            planSha256: plan.planSha256,
            ownerLifetime: true,
            oneUse: true,
            browserAuthority: false,
          });
          FAILED_LAUNCH_RECOVERY_HANDLES.add(recoveryHandle);
          this.#failedLaunches.set(recoveryHandle.recoveryId, {
            recoveryHandle, request, plan, recoveryInFlight: false,
          });
          throw new BrowserKernelFirecrackerTargetHostError(
            'browser_kernel_firecracker_target_cancellation_unproved',
            'native target cleanup was not proved',
            { recoveryHandle },
          );
        }
      }
      throw error;
    }
  }

  #targetFor(request) {
    const target = this.#targets.get(request.targetId);
    if (!target || target.launchRequestSha256 !== request.launchRequestSha256
      || target.processTreeSha256 !== request.processTreeSha256) {
      fail('browser_kernel_firecracker_target_teardown_detached', 'target teardown is detached');
    }
    return target;
  }

  async terminate(value) {
    const request = teardownRequest(value, this.#clock);
    const target = this.#targetFor(request);
    this.#r3LifecycleOwner?.revoke();
    await this.#native.terminate(Object.freeze({
      ...request,
      schema: 'apc-browser-kernel-firecracker-native-teardown.v1',
      planSha256: target.planSha256,
    }));
  }

  async attestTeardown(value) {
    const request = teardownRequest(value, this.#clock);
    const target = this.#targetFor(request);
    const nativeReceipt = await this.#native.attestTeardown(Object.freeze({
      ...request,
      schema: 'apc-browser-kernel-firecracker-native-teardown.v1',
      planSha256: target.planSha256,
    }));
    const receipt = exact(nativeReceipt, [
      'schema', 'targetId', 'launchRequestSha256', 'planSha256',
      'processTreeSha256', ...OUTER_TEARDOWN_FACTS, 'candidateOnly',
    ], 'native teardown receipt');
    if (receipt.schema !== 'apc-browser-kernel-firecracker-native-teardown-attestation.v2'
      || receipt.targetId !== target.targetId
      || receipt.launchRequestSha256 !== target.launchRequestSha256
      || receipt.planSha256 !== target.planSha256
      || receipt.processTreeSha256 !== target.processTreeSha256
      || OUTER_TEARDOWN_FACTS.some(field => receipt[field] !== true)
      || receipt.candidateOnly !== true) {
      fail('browser_kernel_firecracker_target_teardown_unproved', 'native teardown is unproved');
    }
    this.#r3LifecycleOwner?.retainTeardown(nativeReceipt);
    this.#targets.delete(target.targetId);
    return Object.freeze({
      schema: 'apc-browser-kernel-target-teardown-attestation.v2',
      targetId: target.targetId,
      launchRequestSha256: target.launchRequestSha256,
      processTreeSha256: target.processTreeSha256,
      ...Object.fromEntries(OUTER_TEARDOWN_FACTS.map(field => [field, true])),
      candidateOnly: true,
    });
  }

  async emergencyStop(value) {
    const request = teardownRequest(value, this.#clock);
    const target = this.#targetFor(request);
    this.#r3LifecycleOwner?.revoke();
    target.stream.destroy();
    await this.#native.emergencyStop(Object.freeze({
      schema: 'apc-browser-kernel-firecracker-native-emergency-stop.v1',
      targetId: target.targetId,
      launchRequestSha256: target.launchRequestSha256,
      planSha256: target.planSha256,
      reasonCode: request.reasonCode,
      deadlineAtMs: request.deadlineAtMs,
      browserAuthority: false,
    }));
    this.#targets.delete(target.targetId);
  }

  async recoverFailedLaunch(value, { deadlineAtMs } = {}) {
    const current = now(this.#clock);
    if (!value || typeof value !== 'object' || Array.isArray(value)
      || !FAILED_LAUNCH_RECOVERY_HANDLES.has(value)
      || value.schema !== 'apc-browser-kernel-firecracker-failed-launch-recovery.v1'
      || value.browserAuthority !== false || value.oneUse !== true
      || value.ownerLifetime !== true
      || !Number.isSafeInteger(deadlineAtMs) || deadlineAtMs <= current
      || deadlineAtMs > current + 10_000) {
      fail(
        'browser_kernel_firecracker_target_request_invalid',
        'failed launch recovery request is invalid',
      );
    }
    const retained = this.#failedLaunches.get(value.recoveryId);
    if (!retained || retained.recoveryHandle !== value
      || retained.plan.instanceId !== value.targetId
      || retained.plan.planSha256 !== value.planSha256
      || retained.request.launchRequestSha256 !== value.launchRequestSha256
      || retained.recoveryInFlight) {
      fail(
        'browser_kernel_firecracker_target_cancellation_unproved',
        'failed launch recovery is detached or already consumed',
      );
    }
    if (typeof this.#native.recoverFailedLaunch !== 'function') {
      fail(
        'browser_kernel_firecracker_target_cancellation_unproved',
        'the native failed-launch recovery port is unavailable',
      );
    }
    retained.recoveryInFlight = true;
    try {
      await this.#native.recoverFailedLaunch(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-emergency-stop.v1',
        targetId: value.targetId,
        launchRequestSha256: value.launchRequestSha256,
        planSha256: value.planSha256,
        reasonCode: 'launch_unproved', deadlineAtMs,
        browserAuthority: false,
      }));
      this.#failedLaunches.delete(value.recoveryId);
      return true;
    } catch (error) {
      retained.recoveryInFlight = false;
      throw error;
    }
  }
}

export function browserKernelFirecrackerTargetHostVersion() {
  return 'b0-browser-kernel-firecracker-target-host-v1';
}
