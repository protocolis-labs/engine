// Private lifecycle adapter: the APC composition retains launch authorization,
// native capabilities, custody, and journal ownership. This is not a public issuer.
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { BrowserKernelPrivateMultiplexStream } from './browser-kernel-private-multiplex.mjs';
import { isBrowserKernelFirecrackerR3LifecycleOwner } from './browser-kernel-firecracker-r3-lifecycle-owner.mjs';
import { readBrowserKernelGuardianTargetTeardownEvidence } from './browser-kernel-guardian-private-target-host.mjs';
import {
  BrowserKernelTargetAllocatorError,
  validateBrowserKernelTargetLaunchGrant,
  failBrowserKernelTargetAllocation as fail,
  snapshotBrowserKernelTargetAllocationRecord as exact,
  validateBrowserKernelTargetAllocationIdentity as identity,
  validateBrowserKernelTargetAllocationDigest as digest,
} from './browser-kernel-private-target-grant.mjs';

// Preserve exact existing bindings for private consumers, including instanceof.
export { BrowserKernelTargetAllocatorError, validateBrowserKernelTargetLaunchGrant }
  from './browser-kernel-private-target-grant.mjs';

const MAX_TEARDOWN_MS = 10_000;
const PLATFORM_DATE_NOW = Date.now;
const GUARDIAN_ALLOCATION_TEARDOWN_OBSERVATIONS = new WeakMap();
// v2 remains the generic/legacy target-host ABI. Guardian v3 is deliberately
// distinct: its namespace outcome is source-owned descriptor release/reap,
// not an assertion that a globally named namespace has vanished.
const LEGACY_OUTER_TEARDOWN_FACTS = [
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed', 'networkNamespaceGone',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
];
const GUARDIAN_OUTER_TEARDOWN_FACTS = [
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed',
  'networkNamespaceBindingReleased', 'namespaceHelpersReaped',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
];

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function checkedTargetHandle(value, launchRequestSha256) {
  exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
    'stream', 'candidateOnly',
  ], 'target handle');
  if (value.schema !== 'apc-browser-kernel-target-handle.v1'
    || value.launchRequestSha256 !== launchRequestSha256
    || value.candidateOnly !== true || !value.stream
    || typeof value.stream.on !== 'function' || typeof value.stream.write !== 'function'
    || typeof value.stream.destroy !== 'function') {
    fail('browser_kernel_target_allocation_handle_invalid', 'target handle is invalid or detached');
  }
  return Object.freeze({
    targetId: identity(value.targetId, 'targetId'),
    launchRequestSha256,
    processTreeSha256: digest(value.processTreeSha256, 'processTreeSha256'),
    stream: value.stream,
  });
}

function checkedTeardown(value, target) {
  let fields = LEGACY_OUTER_TEARDOWN_FACTS;
  try {
    exact(value, [
      'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
      ...fields, 'candidateOnly',
    ], 'target teardown attestation');
  } catch {
    fields = GUARDIAN_OUTER_TEARDOWN_FACTS;
    exact(value, [
      'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
      ...fields, 'candidateOnly',
    ], 'target teardown attestation');
  }
  if (!['apc-browser-kernel-target-teardown-attestation.v2',
    'apc-browser-kernel-target-teardown-attestation.v3'].includes(value.schema)
    || value.targetId !== target.targetId
    || value.launchRequestSha256 !== target.launchRequestSha256
    || value.processTreeSha256 !== target.processTreeSha256
    || fields.some(field => value[field] !== true)
    || value.candidateOnly !== true) {
    fail('browser_kernel_target_teardown_unproved', 'target teardown is not proved');
  }
  return Object.freeze({
    targetId: value.targetId,
    ...Object.fromEntries(fields.map(field => [field, true])),
    // Compatibility roll-ups remain for the existing product supervisor, but
    // the exact outer-resource evidence is retained rather than collapsed.
    processTreeGone: true,
    networkClosed: true,
    sandboxGone: true,
    profileDestroyed: true,
    openSockets: 0,
  });
}

function captureGuardianAllocationTeardownObservation(rawReceipt) {
  // A static function binding deliberately finishes module loading before
  // any allocation. Never await optional module evaluation in cleanup. The
  // cycle through the host grant validator has no eager host construction.
  try {
    const native = readBrowserKernelGuardianTargetTeardownEvidence(rawReceipt);
    const observedAtMs = PLATFORM_DATE_NOW();
    if (!Number.isSafeInteger(observedAtMs) || observedAtMs < 0) return null;
    return Object.freeze({
      schema: 'apc-browser-kernel-guardian-allocation-teardown-observation.v2',
      observedAtMs,
      native,
      observationOnly: true,
      browserAuthority: false,
    });
  } catch {
    // Diagnostics are never a prerequisite for the already-completed target
    // teardown, its emergency path, or its recovery owner.
    return null;
  }
}

/**
 * Reads a historical, inert Guardian observation attached only to the exact
 * normalized successful allocator teardown return. It is not a live native
 * capability, authority grant, or retirement proof.
 */
export function readBrowserKernelGuardianAllocationTeardownObservation(receipt) {
  if (arguments.length !== 1) {
    fail('browser_kernel_target_allocation_observation_invalid',
      'guardian allocation teardown observation requires exactly one receipt');
  }
  const observation = GUARDIAN_ALLOCATION_TEARDOWN_OBSERVATIONS.get(receipt);
  if (!observation) {
    fail('browser_kernel_target_allocation_observation_invalid',
      'guardian allocation teardown observation requires its exact allocator receipt');
  }
  return observation;
}

async function bounded(promise, deadlineAtMs, clock) {
  const operation = Promise.resolve(promise);
  const remaining = deadlineAtMs - clock();
  if (!Number.isSafeInteger(remaining) || remaining < 1) {
    // The host call has already been issued. If its synchronous setup spent
    // the remaining budget, retain its rejection while containment proceeds.
    void operation.catch(() => {});
    fail('browser_kernel_target_teardown_timeout', 'target teardown deadline expired');
  }
  let timer;
  try {
    return await Promise.race([
      operation,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BrowserKernelTargetAllocatorError(
          'browser_kernel_target_teardown_timeout', 'target teardown deadline expired',
        )), remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function boundedAllocation(promise, deadlineAtMs, clock) {
  const operation = Promise.resolve(promise);
  const remaining = deadlineAtMs - clock();
  if (!Number.isSafeInteger(remaining) || remaining < 1) {
    void operation.catch(() => {});
    fail('browser_kernel_target_allocation_timeout', 'target allocation deadline expired');
  }
  let timer;
  try {
    return await Promise.race([
      operation,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BrowserKernelTargetAllocatorError(
          'browser_kernel_target_allocation_timeout', 'target allocation deadline expired',
        )), remaining);
      }),
    ]);
  } finally { clearTimeout(timer); }
}

async function settleCancellation(promise, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve(promise).then(
        value => Object.freeze({ status: 'fulfilled', value }),
        reason => Object.freeze({ status: 'rejected', reason }),
      ),
      new Promise(resolve => {
        timer = setTimeout(() => resolve(Object.freeze({ status: 'unproved' })), timeoutMs);
      }),
    ]);
  } finally { clearTimeout(timer); }
}

function captureHandlers(value, r3) {
  const shallow = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_target_allocation_configuration_invalid',
    field: 'reverse handlers',
  });
  // Only the constructor's exact branded lifecycle owner selects R3. The
  // no-auth guest has no credential/session channel; do not add dummy custody
  // handlers or let a caller-supplied profile relax the generic contract.
  const required = r3 ? ['policy', 'proxy', 'containment']
    : ['custody', 'policy', 'proxy', 'containment'];
  const allowed = r3 ? required : [...required, 'session'];
  if (!required.every(channel => typeof shallow[channel] === 'function')
    || Object.hasOwn(shallow, 'session') && typeof shallow.session !== 'function'
    || Object.keys(shallow).some(channel => !allowed.includes(channel))) {
    fail('browser_kernel_target_allocation_configuration_invalid', 'reverse handlers are invalid');
  }
  return snapshotBrowserKernelResourceRecord(value, { methods: Object.keys(shallow) }, {
    fail,
    code: 'browser_kernel_target_allocation_configuration_invalid',
    field: 'reverse handlers',
  });
}

function captureTargetHostPort(value) {
  const shallow = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_target_allocation_configuration_invalid',
    field: 'target host port',
  });
  const allowed = ['allocate', 'terminate', 'attestTeardown', 'emergencyStop', 'recoverFailedLaunch'];
  if (!['allocate', 'terminate', 'attestTeardown', 'emergencyStop'].every(key => typeof shallow[key] === 'function')
    || Object.hasOwn(shallow, 'recoverFailedLaunch') && typeof shallow.recoverFailedLaunch !== 'function'
    || Object.keys(shallow).some(key => !allowed.includes(key))) {
    fail('browser_kernel_target_allocation_configuration_invalid', 'target allocator is invalid');
  }
  return snapshotBrowserKernelResourceRecord(value, { methods: Object.keys(shallow) }, {
    fail,
    code: 'browser_kernel_target_allocation_configuration_invalid',
    field: 'target host port',
  });
}

function captureAllocationInput(value) {
  return snapshotBrowserKernelExactShallowRecord(value, ['handlers', 'launchGrant'], {
    fail,
    code: 'browser_kernel_target_allocation_shape_invalid',
    field: 'target allocation input',
  });
}

function recoverableTarget(value, launchRequestSha256) {
  let record;
  try {
    record = exact(value, [
      'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
      'stream', 'candidateOnly',
    ], 'target handle');
    if (record.launchRequestSha256 !== launchRequestSha256) return null;
    return Object.freeze({
      targetId: identity(record.targetId, 'targetId'),
      launchRequestSha256,
      processTreeSha256: digest(record.processTreeSha256, 'processTreeSha256'),
      stream: record.stream,
    });
  } catch {
    return null;
  }
}

function destroyStream(stream) {
  try { stream?.destroy?.(); } catch { /* containment failure is handled by the owner path */ }
}

function destroyCapturedStream(value) {
  try {
    destroyStream(snapshotBrowserKernelShallowRecord(value, {
      fail,
      code: 'browser_kernel_target_allocation_handle_invalid',
      field: 'target handle',
    }).stream);
  } catch { /* a malformed resource cannot be safely operated by this boundary */ }
}

class BrowserKernelAllocatedTarget {
  #r3LifecycleOwner;
  #cancellationCleanupMs;
  #clock;
  #closed = false;
  #host;
  #onQuarantineCleanup;
  #state = 'allocated';
  #target;
  #transport;

  constructor({
    target, host, handlers, timeoutMs, cancellationCleanupMs, clock, onQuarantineCleanup,
    r3LifecycleOwner,
  }) {
    this.#target = target;
    this.#r3LifecycleOwner = r3LifecycleOwner;
    this.#host = host;
    this.#clock = clock;
    this.#cancellationCleanupMs = cancellationCleanupMs;
    this.#onQuarantineCleanup = onQuarantineCleanup;
    this.#transport = new BrowserKernelPrivateMultiplexStream({
      stream: target.stream, handlers, timeoutMs,
    });
  }

  get state() { return this.#state; }
  get targetId() { return this.#target.targetId; }

  exchangeWorker(frame) {
    if (this.#closed || this.#state !== 'allocated') {
      return Promise.reject(new BrowserKernelTargetAllocatorError(
        'browser_kernel_target_allocation_closed', 'target allocation is closed',
      ));
    }
    const admitted = this.#r3LifecycleOwner === null ? frame
      : this.#r3LifecycleOwner.admitWorkerFrame(frame, this.#target.targetId);
    return this.#transport.exchange('worker', admitted);
  }

  async teardown({ reasonCode = 'completed', deadlineAtMs } = {}) {
    if (this.#closed || this.#state !== 'allocated') {
      fail('browser_kernel_target_allocation_closed', 'target allocation is closed');
    }
    if (!/^[a-z][a-z0-9_]{0,63}$/u.test(reasonCode)
      || !Number.isSafeInteger(deadlineAtMs)
      || deadlineAtMs <= this.#clock() || deadlineAtMs > this.#clock() + MAX_TEARDOWN_MS) {
      fail('browser_kernel_target_teardown_invalid', 'target teardown request is invalid');
    }
    this.#state = 'terminating';
    this.#transport.close();
    const request = Object.freeze({
      schema: 'apc-browser-kernel-target-teardown-request.v1',
      targetId: this.#target.targetId,
      launchRequestSha256: this.#target.launchRequestSha256,
      processTreeSha256: this.#target.processTreeSha256,
      reasonCode,
      deadlineAtMs,
      browserAuthority: false,
    });
    try {
      await bounded(this.#host.terminate(request), deadlineAtMs, this.#clock);
      const rawAttestation = await bounded(
        this.#host.attestTeardown(request), deadlineAtMs, this.#clock,
      );
      // Keep the exact host receipt while it is still source-private. A
      // diagnostic miss is inert; publication remains conditional on the
      // ordinary compatibility validation immediately below.
      const observation = captureGuardianAllocationTeardownObservation(rawAttestation);
      const attestation = checkedTeardown(rawAttestation, this.#target);
      if (observation !== null) GUARDIAN_ALLOCATION_TEARDOWN_OBSERVATIONS.set(attestation, observation);
      this.#closed = true;
      this.#state = 'closed_attested';
      return attestation;
    } catch (error) {
      this.#closed = true;
      this.#state = 'quarantined';
      const emergencyRequest = Object.freeze({
        ...request,
        // Containment receives its own short deadline. The failed ordinary
        // operation's deadline may already be in the past.
        deadlineAtMs: this.#clock() + this.#cancellationCleanupMs,
      });
      try {
        await bounded(this.#host.emergencyStop(emergencyRequest), emergencyRequest.deadlineAtMs, this.#clock);
      } catch {
        this.#onQuarantineCleanup(emergencyRequest);
        fail(
          'browser_kernel_target_teardown_cleanup_unproved',
          'target teardown failed and emergency containment was not proved',
        );
      }
      throw error;
    }
  }
}

/**
 * APC-side allocation boundary for one disposable target. The target-host
 * implementation may be a child process, container, gVisor sandbox or
 * Firecracker guest, but it receives no credential or policy authority.
 */
export class BrowserKernelTargetAllocator {
  #r3LifecycleOwner;
  #authorize;
  #cancellationCleanupMs;
  #clock;
  #host;
  #lateAllocationSettlements = new Set();
  #quarantinedCleanupRequests = new Set();
  #quarantinedFailedLaunches = new Set();
  #reservedLeaseIds = new Set();
  #reservedSlotIds = new Set();
  #timeoutMs;
  #unresolvedLateOutcomes = new Set();

  constructor({
    targetHostPort, authorizeLaunch, clock = Date.now, timeoutMs = 30_000,
    cancellationCleanupMs = 5_000,
    r3LifecycleOwner = null,
  } = {}) {
    if (typeof authorizeLaunch !== 'function' || typeof clock !== 'function'
      || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 90_000
      || !Number.isSafeInteger(cancellationCleanupMs)
      || cancellationCleanupMs < 1 || cancellationCleanupMs > MAX_TEARDOWN_MS) {
      fail('browser_kernel_target_allocation_configuration_invalid', 'target allocator is invalid');
    }
    if (r3LifecycleOwner !== null && !isBrowserKernelFirecrackerR3LifecycleOwner(r3LifecycleOwner)) {
      fail('browser_kernel_target_allocation_configuration_invalid', 'R3 lifecycle owner is detached');
    }
    this.#r3LifecycleOwner = r3LifecycleOwner;
    this.#host = captureTargetHostPort(targetHostPort);
    this.#authorize = authorizeLaunch;
    this.#clock = clock;
    this.#timeoutMs = timeoutMs;
    this.#cancellationCleanupMs = cancellationCleanupMs;
  }

  #quarantineCleanup(request) {
    this.#quarantinedCleanupRequests.add(request);
  }

  #quarantineUnresolved(kind) {
    // Do not retain an unvalidated host value. Its existence is enough to
    // prevent the owner drain from claiming containment has been proved.
    this.#unresolvedLateOutcomes.add(Object.freeze({
      schema: 'apc-browser-kernel-unresolved-allocation.v1',
      kind,
    }));
  }

  #quarantineRecovery(error) {
    if (error?.recoveryHandle && typeof this.#host.recoverFailedLaunch === 'function') {
      this.#quarantinedFailedLaunches.add(error.recoveryHandle);
      return true;
    }
    return false;
  }

  async #cleanupTarget(target, reasonCode, deadlineAtMs) {
    destroyStream(target.stream);
    const request = Object.freeze({
      schema: 'apc-browser-kernel-target-teardown-request.v1',
      targetId: target.targetId,
      launchRequestSha256: target.launchRequestSha256,
      processTreeSha256: target.processTreeSha256,
      reasonCode,
      deadlineAtMs,
      browserAuthority: false,
    });
    try {
      await bounded(this.#host.emergencyStop(request), deadlineAtMs, this.#clock);
      return true;
    } catch {
      this.#quarantineCleanup(request);
      return false;
    }
  }

  #trackLateSettlement(promise, launchRequestSha256) {
    let tracked;
    tracked = Promise.resolve(promise).then(
      async value => {
        const target = recoverableTarget(value, launchRequestSha256);
        if (!target) {
          destroyCapturedStream(value);
          this.#quarantineUnresolved('late_handle_unbound');
          return;
        }
        const deadlineAtMs = this.#clock() + this.#cancellationCleanupMs;
        await this.#cleanupTarget(target, 'allocation_timeout', deadlineAtMs);
      },
      error => {
        if (!this.#quarantineRecovery(error)) this.#quarantineUnresolved('late_rejection_unproved');
      },
    ).finally(() => this.#lateAllocationSettlements.delete(tracked));
    this.#lateAllocationSettlements.add(tracked);
    void tracked.catch(() => {});
  }

  async allocate(value = {}) {
    const input = captureAllocationInput(value);
    const { launchGrant, handlers } = input;
    const nowMs = this.#clock();
    const grant = validateBrowserKernelTargetLaunchGrant(launchGrant, { nowMs });
    const capturedHandlers = captureHandlers(handlers, this.#r3LifecycleOwner !== null);
    const launchRequestSha256 = sha256(
      `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
    );
    if (this.#reservedSlotIds.has(grant.slotId) || this.#reservedLeaseIds.has(grant.leaseId)) {
      fail('browser_kernel_target_allocation_replayed', 'target launch grant was already reserved');
    }
    // Reserve both identities before admission or host effects. A changed
    // grant digest cannot turn either single-use capability into a new one.
    this.#reservedSlotIds.add(grant.slotId);
    this.#reservedLeaseIds.add(grant.leaseId);
    const admitted = this.#authorize(grant);
    if (admitted && typeof admitted.then === 'function' || admitted !== true) {
      fail('browser_kernel_target_allocation_unauthorized', 'APC refused the target launch grant');
    }
    const allocationDeadlineAtMs = Math.min(grant.expiresAtMs, nowMs + this.#timeoutMs);
    const request = Object.freeze({
      schema: 'apc-browser-kernel-target-launch-request.v1',
      grant,
      launchRequestSha256,
      deadlineAtMs: allocationDeadlineAtMs,
      privateTransport: 'single_duplex_stream',
      externalListenerCount: 0,
      candidateOnly: true,
    });
    let target;
    let rawTarget;
    let receivedAllocationValue = false;
    const cancellation = new AbortController();
    const allocationPromise = Promise.resolve().then(
      () => this.#host.allocate(request, Object.freeze({ signal: cancellation.signal })),
    );
    try {
      rawTarget = await boundedAllocation(
        allocationPromise,
        allocationDeadlineAtMs,
        this.#clock,
      );
      receivedAllocationValue = true;
      target = checkedTargetHandle(rawTarget, launchRequestSha256);
      return new BrowserKernelAllocatedTarget({
        target, host: this.#host, handlers: capturedHandlers,
        timeoutMs: this.#timeoutMs, cancellationCleanupMs: this.#cancellationCleanupMs,
        clock: this.#clock, onQuarantineCleanup: request => this.#quarantineCleanup(request),
        r3LifecycleOwner: this.#r3LifecycleOwner,
      });
    } catch (error) {
      let recoveryProved = false;
      if (error?.recoveryHandle && typeof this.#host.recoverFailedLaunch === 'function') {
        const recoveryHandle = error.recoveryHandle;
        const deadlineAtMs = this.#clock() + this.#cancellationCleanupMs;
        try {
          await bounded(
            this.#host.recoverFailedLaunch(recoveryHandle, { deadlineAtMs }),
            deadlineAtMs,
            this.#clock,
          );
          recoveryProved = true;
        } catch {
          this.#quarantinedFailedLaunches.add(recoveryHandle);
          fail(
            'browser_kernel_target_allocation_cancellation_unproved',
            'failed native launch remains quarantined for owner cleanup',
          );
        }
      }
      if (/(?:cleanup|cancellation)_unproved$/u.test(error?.code ?? '')
        && !recoveryProved && !this.#quarantineRecovery(error)) {
        this.#quarantineUnresolved('cancellation_rejection_unproved');
      }
      if (error?.code === 'browser_kernel_target_allocation_timeout') {
        cancellation.abort(error);
        const settled = await settleCancellation(allocationPromise, this.#cancellationCleanupMs);
        if (settled.status === 'unproved') {
          this.#trackLateSettlement(allocationPromise, launchRequestSha256);
          fail(
            'browser_kernel_target_allocation_cancellation_unproved',
            'target host did not prove cancellation cleanup',
          );
        }
        if (settled.status === 'rejected') this.#quarantineRecovery(settled.reason);
        if (settled.status === 'rejected'
          && /(?:cleanup|cancellation)_unproved$/u.test(settled.reason?.code ?? '')) {
          if (!this.#quarantineRecovery(settled.reason)) {
            this.#quarantineUnresolved('cancellation_rejection_unproved');
          }
          fail(
            'browser_kernel_target_allocation_cancellation_unproved',
            'target host could not prove cancellation cleanup',
          );
        }
        if (settled.status === 'fulfilled') {
          const lateTarget = recoverableTarget(settled.value, launchRequestSha256);
          if (!lateTarget) {
            destroyCapturedStream(settled.value);
            this.#quarantineUnresolved('late_handle_unbound');
            fail(
              'browser_kernel_target_allocation_cancellation_unproved',
              'late target identity could not be contained',
            );
          }
          const cleanupDeadlineAtMs = this.#clock() + this.#cancellationCleanupMs;
          if (!await this.#cleanupTarget(lateTarget, 'allocation_timeout', cleanupDeadlineAtMs)) {
            fail(
              'browser_kernel_target_allocation_cancellation_unproved',
              'late target emergency cleanup was not proved',
            );
          }
        }
        throw error;
      }
      const recoverable = target ?? recoverableTarget(rawTarget, launchRequestSha256);
      if (!recoverable && receivedAllocationValue) {
        destroyCapturedStream(rawTarget);
        this.#quarantineUnresolved('allocation_handle_unbound');
      }
      if (recoverable) {
        const deadlineAtMs = this.#clock() + this.#cancellationCleanupMs;
        if (!await this.#cleanupTarget(recoverable, 'allocation_failed', deadlineAtMs)) {
          fail(
            'browser_kernel_target_allocation_cancellation_unproved',
            'failed target allocation cleanup was not proved',
          );
        }
      }
      throw error;
    }
  }

  get quarantinedFailedLaunchCount() {
    return this.#quarantinedFailedLaunches.size + this.#quarantinedCleanupRequests.size
      + this.#lateAllocationSettlements.size + this.#unresolvedLateOutcomes.size;
  }

  async drainFailedLaunches({ deadlineAtMs } = {}) {
    if (!Number.isSafeInteger(deadlineAtMs) || deadlineAtMs <= this.#clock()
      || deadlineAtMs > this.#clock() + MAX_TEARDOWN_MS) {
      fail(
        'browser_kernel_target_teardown_invalid',
        'failed-launch drain deadline is invalid',
      );
    }
    if (this.#lateAllocationSettlements.size > 0) {
      await bounded(
        Promise.allSettled([...this.#lateAllocationSettlements]),
        deadlineAtMs,
        this.#clock,
      );
    }
    for (const request of [...this.#quarantinedCleanupRequests]) {
      // Keep the target/process/launch binding byte-for-byte, but give the
      // owner drain its requested fresh containment deadline.
      const refreshedRequest = Object.freeze({ ...request, deadlineAtMs });
      await bounded(this.#host.emergencyStop(refreshedRequest), deadlineAtMs, this.#clock);
      this.#quarantinedCleanupRequests.delete(request);
    }
    for (const recoveryHandle of [...this.#quarantinedFailedLaunches]) {
      await bounded(
        this.#host.recoverFailedLaunch(recoveryHandle, { deadlineAtMs }),
        deadlineAtMs,
        this.#clock,
      );
      this.#quarantinedFailedLaunches.delete(recoveryHandle);
    }
    if (this.#unresolvedLateOutcomes.size > 0) {
      fail(
        'browser_kernel_target_allocation_cancellation_unproved',
        'one or more host allocation outcomes could not be bound for cleanup',
      );
    }
    return true;
  }
}

export function browserKernelTargetAllocatorVersion() {
  return 'b3-browser-kernel-target-allocator-v1';
}
