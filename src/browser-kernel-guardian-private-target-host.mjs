// Guardian-only private target host. The outer coordinator owns the flow
// proxy/CA and lifecycle evidence; this adapter only sequences those exact
// source capabilities through the existing target allocator ABI.
import { createHash, randomUUID } from 'node:crypto';

import {
  BrowserKernelFirecrackerNativePort,
  createInstalledBrowserKernelGuardianNativeWorkerSession,
  readBrowserKernelGuardianNativeTeardownEvidence,
} from './browser-kernel-firecracker-native-port.mjs';
import {
  createInstalledBrowserKernelGuardianFirecrackerJailerSpawn,
} from './browser-kernel-firecracker-installed-jailer-spawn.mjs';
import {
  createInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';
import {
  isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator,
} from './browser-kernel-guardian-launch-admission-coordinator.mjs';
import {
  isBrowserKernelGuardianInstalledOuterInfrastructureCoordinatorBoundTo,
} from './browser-kernel-installed-outer-infrastructure.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateBrowserKernelTargetLaunchGrant } from './browser-kernel-private-target-allocator.mjs';
import {
  PRIVATE_OWNER_DIAGNOSTIC_EVENT as diagnosticEvent,
  recordBrowserKernelPrivateOwnerDiagnostic as diagnostic,
} from './browser-kernel-private-owner-diagnostics.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const REASON = /^[a-z][a-z0-9_]{0,63}$/u;
const OUTER_TEARDOWN_FACTS = [
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed',
  'networkNamespaceBindingReleased', 'namespaceHelpersReaped',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
];
const GUARDIAN_OUTER_TEARDOWN_FACTS = [...OUTER_TEARDOWN_FACTS, 'guardianVsockClosed'];
const FAILED_LAUNCH_RECOVERY_HANDLES = new WeakSet();
const GUARDIAN_TARGET_TEARDOWN_EVIDENCE = new WeakMap();
const DATE_NOW = Date.now.bind(Date);
const ABORTED_GETTER = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
const EVENT_TARGET_ADD = EventTarget.prototype.addEventListener;
const EVENT_TARGET_REMOVE = EventTarget.prototype.removeEventListener;

export class BrowserKernelGuardianPrivateTargetHostError extends Error {
  constructor(code, message, { recoveryHandle = null } = {}) {
    super(message);
    this.name = 'BrowserKernelGuardianPrivateTargetHostError';
    this.code = code;
    if (recoveryHandle !== null) this.recoveryHandle = recoveryHandle;
  }
}

function fail(code, message, options = {}) {
  throw new BrowserKernelGuardianPrivateTargetHostError(code, message, options);
}

function exact(value, keys, field, code = 'browser_kernel_guardian_private_target_host_shape_invalid') {
  return snapshotBrowserKernelExactShallowRecord(value, keys, { fail, code, field });
}

/**
 * Source-local diagnostic readback for this host's exact compatibility return.
 * The raw native receipt stays private and the native reader enforces its
 * original deadline. Neither a structural clone nor serialized IPC data can
 * acquire this provenance. This is not authority to retire or replay anything.
 */
export function readBrowserKernelGuardianTargetTeardownEvidence(receipt) {
  const retained = arguments.length === 1 && GUARDIAN_TARGET_TEARDOWN_EVIDENCE.get(receipt);
  const code = 'browser_kernel_guardian_private_target_host_evidence_invalid';
  if (!retained) fail(code, 'guardian teardown evidence requires the exact source host receipt');
  const evidence = exact(readBrowserKernelGuardianNativeTeardownEvidence(retained.nativeReceipt), [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256', 'processTreeSha256',
    ...GUARDIAN_OUTER_TEARDOWN_FACTS, 'targetLifecycle', 'openConnectionCount',
    'candidateOnly', 'browserAuthority',
  ], 'guardian native source teardown evidence', code);
  if (evidence.schema !== 'apc-browser-kernel-guardian-native-teardown-evidence-source.v2'
    || ['targetId', 'launchRequestSha256', 'planSha256', 'processTreeSha256']
      .some(field => evidence[field] !== retained[field])
    || GUARDIAN_OUTER_TEARDOWN_FACTS.some(field => evidence[field] !== true)
    || evidence.targetLifecycle !== 'closed' || evidence.openConnectionCount !== 0
    || evidence.candidateOnly !== true || evidence.browserAuthority !== false) {
    fail(code, 'guardian native source teardown evidence is detached or incomplete');
  }
  return Object.freeze({ ...evidence, schema: 'apc-browser-kernel-guardian-target-teardown-evidence-source.v2' });
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_guardian_private_target_host_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_guardian_private_target_host_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function now() {
  const value = DATE_NOW();
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_guardian_private_target_host_not_current', 'platform clock is invalid');
  }
  return value;
}

function checkedAbortSignal(value) {
  if (!value || typeof value !== 'object') {
    fail('browser_kernel_guardian_private_target_host_configuration_invalid',
      'allocation cancellation signal is invalid');
  }
  try {
    if (typeof Reflect.apply(ABORTED_GETTER, value, []) !== 'boolean') throw new Error();
  } catch {
    fail('browser_kernel_guardian_private_target_host_configuration_invalid',
      'allocation cancellation signal is invalid');
  }
  return value;
}

function throwIfAborted(signal) {
  if (Reflect.apply(ABORTED_GETTER, signal, [])) {
    fail('browser_kernel_guardian_private_target_host_cancelled', 'target allocation was cancelled');
  }
}

function addAbortListener(signal, listener) {
  try { Reflect.apply(EVENT_TARGET_ADD, signal, ['abort', listener, { once: true }]); }
  catch {
    fail('browser_kernel_guardian_private_target_host_configuration_invalid',
      'allocation cancellation signal is invalid');
  }
}

function removeAbortListener(signal, listener) {
  try { Reflect.apply(EVENT_TARGET_REMOVE, signal, ['abort', listener]); }
  catch { /* a native signal cannot revoke already-installed ownership */ }
}

async function initializeSessionInterruptibly(session, signal) {
  throwIfAborted(signal);
  let pending = null;
  let onAbort = null;
  try {
    pending = Promise.resolve().then(() => session.initialize());
    const aborted = new Promise((_, reject) => {
      onAbort = () => {
        // Retire the exact channel immediately. NativePort retains any
        // original pending bootstrap write for the only emergency/recovery
        // path; do not wait for an untrusted late initialize reply.
        try { session.close(); } catch { /* emergency cleanup remains authoritative */ }
        reject(new BrowserKernelGuardianPrivateTargetHostError(
          'browser_kernel_guardian_private_target_host_cancelled', 'target allocation was cancelled',
        ));
      };
      addAbortListener(signal, onAbort);
    });
    throwIfAborted(signal);
    return await Promise.race([pending, aborted]);
  } finally {
    if (onAbort !== null) removeAbortListener(signal, onAbort);
    // A losing initialize promise may still settle after the native emergency
    // request. Preserve it as a content-blind late drain, never a publish path.
    if (pending !== null) void pending.catch(() => {});
  }
}

function checkedLaunchRequest(value) {
  const input = exact(value, [
    'schema', 'grant', 'launchRequestSha256', 'deadlineAtMs',
    'privateTransport', 'externalListenerCount', 'candidateOnly',
  ], 'target launch request', 'browser_kernel_guardian_private_target_host_request_invalid');
  const current = now();
  const grant = validateBrowserKernelTargetLaunchGrant(input.grant, { nowMs: current });
  const expected = createHash('sha256').update(
    `APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(grant)}`,
  ).digest('hex');
  if (input.schema !== 'apc-browser-kernel-target-launch-request.v1'
    || input.launchRequestSha256 !== expected
    || input.privateTransport !== 'single_duplex_stream'
    || input.externalListenerCount !== 0 || input.candidateOnly !== true
    || !Number.isSafeInteger(input.deadlineAtMs) || input.deadlineAtMs <= current
    || input.deadlineAtMs > grant.expiresAtMs || input.deadlineAtMs > current + 90_000) {
    fail('browser_kernel_guardian_private_target_host_request_invalid',
      'target launch request is detached or expired');
  }
  return Object.freeze({ ...input, grant });
}

function checkedPreparedLaunch(value, request) {
  const prepared = exact(value, [
    'schema', 'launchRequestSha256', 'plan', 'deadlineAtMs', 'candidateOnly', 'browserAuthority',
  ], 'prepared guardian launch', 'browser_kernel_guardian_private_target_host_launch_invalid');
  // NativePort performs the complete installed-plan validation. Capture this
  // result inertly here only to bind the identifiers needed for the host's
  // recovery path; do not create a second, brittle shadow of the plan schema.
  const plan = snapshotBrowserKernelShallowRecord(prepared.plan, {
    fail,
    code: 'browser_kernel_guardian_private_target_host_launch_invalid',
    field: 'prepared guardian plan',
  });
  if (prepared.schema !== 'apc-browser-kernel-firecracker-native-launch.v1'
    || prepared.launchRequestSha256 !== request.launchRequestSha256
    || prepared.deadlineAtMs !== request.deadlineAtMs || prepared.candidateOnly !== true
    || prepared.browserAuthority !== false || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v3'
    || plan.instanceId === undefined || plan.leaseId !== request.grant.leaseId
    || plan.targetBindingSha256 !== request.launchRequestSha256 || plan.browserAuthority !== false
    || plan.externalListenerCount !== 0 || plan.guestNetworkInterfaces !== 0
    || plan.apiServer !== 'disabled') {
    fail('browser_kernel_guardian_private_target_host_launch_invalid',
      'prepared guardian launch is detached from its selected request');
  }
  uuid(plan.instanceId, 'plan.instanceId');
  digest(plan.planSha256, 'plan.planSha256');
  return Object.freeze({ prepared, plan });
}

function checkedNativeHandle(value, request, plan) {
  const handle = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256',
    'processTreeSha256', 'stream', 'candidateOnly',
  ], 'guardian native handle', 'browser_kernel_guardian_private_target_host_launch_invalid');
  if (handle.schema !== 'apc-browser-kernel-firecracker-native-handle.v1'
    || handle.targetId !== plan.instanceId
    || handle.launchRequestSha256 !== request.launchRequestSha256
    || handle.planSha256 !== plan.planSha256 || handle.candidateOnly !== true
    || !handle.stream || typeof handle.stream.on !== 'function'
    || typeof handle.stream.write !== 'function' || typeof handle.stream.destroy !== 'function') {
    fail('browser_kernel_guardian_private_target_host_launch_invalid',
      'native guardian handle is detached');
  }
  return Object.freeze({
    targetId: uuid(handle.targetId, 'targetId'),
    launchRequestSha256: request.launchRequestSha256,
    planSha256: plan.planSha256,
    processTreeSha256: digest(handle.processTreeSha256, 'processTreeSha256'),
    stream: handle.stream,
  });
}

function checkedTeardownRequest(value) {
  const request = exact(value, [
    'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
    'reasonCode', 'deadlineAtMs', 'browserAuthority',
  ], 'target teardown request', 'browser_kernel_guardian_private_target_host_request_invalid');
  const current = now();
  if (request.schema !== 'apc-browser-kernel-target-teardown-request.v1'
    || request.browserAuthority !== false || typeof request.reasonCode !== 'string'
    || !REASON.test(request.reasonCode) || !Number.isSafeInteger(request.deadlineAtMs)
    || request.deadlineAtMs <= current || request.deadlineAtMs > current + 10_000) {
    fail('browser_kernel_guardian_private_target_host_request_invalid',
      'target teardown request is invalid');
  }
  uuid(request.targetId, 'targetId');
  digest(request.launchRequestSha256, 'launchRequestSha256');
  digest(request.processTreeSha256, 'processTreeSha256');
  return Object.freeze(request);
}

function nativeEmergencyRequest(target, reasonCode, deadlineAtMs) {
  return Object.freeze({
    schema: 'apc-browser-kernel-firecracker-native-emergency-stop.v1',
    targetId: target.targetId,
    launchRequestSha256: target.launchRequestSha256,
    planSha256: target.planSha256,
    reasonCode,
    deadlineAtMs,
    browserAuthority: false,
  });
}

function captureConfiguration(value) {
  const options = exact(value, ['admissionCoordinator', 'outerCoordinator'],
    'guardian private target host options', 'browser_kernel_guardian_private_target_host_configuration_invalid');
  const { admissionCoordinator, outerCoordinator } = options;
  if (!isInstalledBrowserKernelGuardianLaunchAdmissionCoordinator(admissionCoordinator)
    || !isBrowserKernelGuardianInstalledOuterInfrastructureCoordinatorBoundTo(
      outerCoordinator, admissionCoordinator,
    )) {
    fail('browser_kernel_guardian_private_target_host_configuration_invalid',
      'guardian target host requires its exact installed admission and bound outer coordinator');
  }
  const outer = snapshotBrowserKernelResourceRecord(outerCoordinator, {
    data: ['nativeHostPorts'],
  }, {
    fail,
    code: 'browser_kernel_guardian_private_target_host_configuration_invalid',
    field: 'guardian outer coordinator',
  });
  const nativeHostPorts = exact(outer.nativeHostPorts, [
    'authorizeLaunch', 'verifyPrelaunch', 'createProxyBridge', 'readWorkerBootstrapSource',
    'prepareOuterTeardown', 'attestTeardown',
  ], 'guardian outer native ports', 'browser_kernel_guardian_private_target_host_configuration_invalid');
  const outerPorts = snapshotBrowserKernelResourceRecord(nativeHostPorts, {
    methods: [
      'authorizeLaunch', 'verifyPrelaunch', 'createProxyBridge', 'readWorkerBootstrapSource',
      'prepareOuterTeardown', 'attestTeardown',
    ],
  }, {
    fail,
    code: 'browser_kernel_guardian_private_target_host_configuration_invalid',
    field: 'guardian outer native ports',
  });
  const admission = snapshotBrowserKernelResourceRecord(admissionCoordinator, {
    methods: ['prepareLaunch', 'cancel', 'recoveryOwner'],
  }, {
    fail,
    code: 'browser_kernel_guardian_private_target_host_configuration_invalid',
    field: 'guardian admission coordinator',
  });
  // The native port's guardian pair is a WeakMap identity join. Bound method
  // wrappers are safe only for this host's own calls; NativePort must receive
  // the original four source callbacks byte-for-byte.
  const nativeCallbacks = Object.freeze({
    verifyPrelaunch: nativeHostPorts.verifyPrelaunch,
    createProxyBridge: nativeHostPorts.createProxyBridge,
    prepareOuterTeardown: nativeHostPorts.prepareOuterTeardown,
    attestTeardown: nativeHostPorts.attestTeardown,
  });
  return Object.freeze({ admissionCoordinator, admission, outerPorts, nativeCallbacks });
}

class GuardianPrivateTargetHost {
  #admission;
  #admissionCoordinator;
  #failedLaunches = new Map();
  #launchClaims = new Set();
  #native;
  #outerPorts;
  #targets = new Map();

  constructor(options) {
    const captured = captureConfiguration(options);
    this.#admissionCoordinator = captured.admissionCoordinator;
    this.#admission = captured.admission;
    this.#outerPorts = captured.outerPorts;
    const native = new BrowserKernelFirecrackerNativePort({
      createProxyBridge: captured.nativeCallbacks.createProxyBridge,
      verifyPrelaunch: captured.nativeCallbacks.verifyPrelaunch,
      prepareOuterTeardown: captured.nativeCallbacks.prepareOuterTeardown,
      attestTeardown: captured.nativeCallbacks.attestTeardown,
      trustedArtifactSource: createInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource(),
      spawn: createInstalledBrowserKernelGuardianFirecrackerJailerSpawn(),
    });
    this.#native = snapshotBrowserKernelResourceRecord(native.port(), {
      methods: ['launch', 'terminate', 'attestTeardown', 'emergencyStop', 'recoverFailedLaunch'],
    }, {
      fail,
      code: 'browser_kernel_guardian_private_target_host_configuration_invalid',
      field: 'guardian native port',
    });
  }

  port() {
    return Object.freeze({
      allocate: (value, options) => this.allocate(value, options),
      terminate: value => this.terminate(value),
      attestTeardown: value => this.attestTeardown(value),
      emergencyStop: value => this.emergencyStop(value),
      recoverFailedLaunch: (value, options) => this.recoverFailedLaunch(value, options),
    });
  }

  async allocate(value, { signal } = {}) {
    const cancellation = checkedAbortSignal(signal);
    throwIfAborted(cancellation);
    const request = checkedLaunchRequest(value);
    const claims = [`slot:${request.grant.slotId}`, `lease:${request.grant.leaseId}`];
    if (claims.some(claim => this.#launchClaims.has(claim))) {
      fail('browser_kernel_guardian_private_target_host_launch_replayed',
        'guardian target launch identity is already consumed');
    }
    for (const claim of claims) this.#launchClaims.add(claim);
    let prepared = null;
    let partial = null;
    let target = null;
    let nativeLaunchStarted = false;
    let prepareStarted = false;
    let abortCancelledAdmission = false;
    const cancelAdmission = () => {
      if (abortCancelledAdmission) return;
      abortCancelledAdmission = true;
      try { this.#admission.cancel(); } catch { /* recovery owner retains failure */ }
    };
    const onAbort = () => { cancelAdmission(); };
    addAbortListener(cancellation, onAbort);
    try {
      // The outer proxy/CA owner separately authorizes this exact allocator
      // grant. It must happen before admission preparation so native prelaunch
      // can only bind the same one-use selected request.
      if (this.#outerPorts.authorizeLaunch(request.grant) !== true) {
        fail('browser_kernel_guardian_private_target_host_launch_refused',
          'guardian outer flow refused the selected launch grant');
      }
      throwIfAborted(cancellation);
      prepareStarted = true;
      prepared = checkedPreparedLaunch(await this.#admission.prepareLaunch(request), request);
      this.#launchClaims.add(`target:${prepared.plan.instanceId}`);
      throwIfAborted(cancellation);
      nativeLaunchStarted = true;
      partial = await this.#native.launch(prepared.prepared, Object.freeze({ signal: cancellation }));
      target = checkedNativeHandle(partial, request, prepared.plan);
      throwIfAborted(cancellation);
      diagnostic(diagnosticEvent.guardianWorkerInitializationEntered);
      const bootstrap = this.#outerPorts.readWorkerBootstrapSource();
      const session = createInstalledBrowserKernelGuardianNativeWorkerSession(
        partial, this.#admissionCoordinator, bootstrap,
      );
      await initializeSessionInterruptibly(session, cancellation);
      diagnostic(diagnosticEvent.guardianWorkerInitializationReturned);
      throwIfAborted(cancellation);
      if (this.#targets.has(target.targetId)) {
        fail('browser_kernel_guardian_private_target_host_launch_invalid',
          'guardian native target identity was reused');
      }
      this.#targets.set(target.targetId, Object.freeze({ ...target, session }));
      return Object.freeze({
        schema: 'apc-browser-kernel-target-handle.v1',
        targetId: target.targetId,
        launchRequestSha256: target.launchRequestSha256,
        processTreeSha256: target.processTreeSha256,
        stream: target.stream,
        candidateOnly: true,
      });
    } catch (error) {
      try { partial?.stream?.destroy?.(); } catch { /* native recovery remains authoritative */ }
      if (prepareStarted && prepared === null) {
        cancelAdmission();
        const owner = this.#admission.recoveryOwner();
        if (owner !== null && owner !== undefined) {
          let recovery;
          try {
            recovery = snapshotBrowserKernelResourceRecord(owner, { methods: ['recover'] }, {
              fail,
              code: 'browser_kernel_guardian_private_target_host_cleanup_unproved',
              field: 'guardian preflight recovery owner',
            });
          } catch {
            fail('browser_kernel_guardian_private_target_host_cleanup_unproved',
              'guardian preflight failure retained an invalid recovery owner');
          }
          const recoveryHandle = Object.freeze({
            schema: 'apc-browser-kernel-guardian-failed-launch-recovery.v1',
            recoveryId: randomUUID(),
            kind: 'admission_preflight',
            ownerLifetime: true,
            oneUse: true,
            browserAuthority: false,
          });
          FAILED_LAUNCH_RECOVERY_HANDLES.add(recoveryHandle);
          this.#failedLaunches.set(recoveryHandle.recoveryId, Object.freeze({
            recoveryHandle, recover: recovery.recover,
          }));
          fail('browser_kernel_guardian_private_target_host_cleanup_unproved',
            'guardian preflight cleanup remains retained', { recoveryHandle });
        }
      }
      // NativePort settles an ordinary pre-spawn rejection itself. A retained
      // native target is possible only after launch begins and either bootstrap
      // or native containment cleanup is unresolved; that one exact target is
      // the only recovery lane exposed to the allocator.
      const needsRecovery = partial !== null || target !== null
        || error?.code === 'browser_kernel_firecracker_native_port_cleanup_unproved';
      if (!nativeLaunchStarted || prepared === null || !needsRecovery) throw error;
      const cleanupDeadlineAtMs = now() + 5_000;
      try {
        await this.#native.emergencyStop(nativeEmergencyRequest({
          targetId: prepared.plan.instanceId,
          launchRequestSha256: request.launchRequestSha256,
          planSha256: prepared.plan.planSha256,
        }, Reflect.apply(ABORTED_GETTER, cancellation, []) ? 'allocation_cancelled' : 'launch_unproved', cleanupDeadlineAtMs));
      } catch {
        const recoveryHandle = Object.freeze({
          schema: 'apc-browser-kernel-guardian-failed-launch-recovery.v1',
          recoveryId: randomUUID(),
          kind: 'native_target',
          targetId: prepared.plan.instanceId,
          launchRequestSha256: request.launchRequestSha256,
          planSha256: prepared.plan.planSha256,
          ownerLifetime: true,
          oneUse: true,
          browserAuthority: false,
        });
        FAILED_LAUNCH_RECOVERY_HANDLES.add(recoveryHandle);
        this.#failedLaunches.set(recoveryHandle.recoveryId, Object.freeze({ recoveryHandle }));
        fail('browser_kernel_guardian_private_target_host_cleanup_unproved',
          'guardian target cleanup was not proved', { recoveryHandle });
      }
      throw error;
    } finally {
      removeAbortListener(cancellation, onAbort);
    }
  }

  #targetFor(request) {
    const target = this.#targets.get(request.targetId);
    if (!target || target.launchRequestSha256 !== request.launchRequestSha256
      || target.processTreeSha256 !== request.processTreeSha256) {
      fail('browser_kernel_guardian_private_target_host_teardown_detached',
        'guardian target teardown is detached');
    }
    return target;
  }

  async terminate(value) {
    const request = checkedTeardownRequest(value);
    const target = this.#targetFor(request);
    await this.#native.terminate(Object.freeze({
      ...request,
      schema: 'apc-browser-kernel-firecracker-native-teardown.v1',
      planSha256: target.planSha256,
    }));
  }

  async attestTeardown(value) {
    const request = checkedTeardownRequest(value);
    const target = this.#targetFor(request);
    const nativeReceipt = await this.#native.attestTeardown(Object.freeze({
      ...request,
      schema: 'apc-browser-kernel-firecracker-native-teardown.v1',
      planSha256: target.planSha256,
    }));
    const receipt = exact(nativeReceipt, [
      'schema', 'targetId', 'launchRequestSha256', 'planSha256', 'processTreeSha256',
      ...GUARDIAN_OUTER_TEARDOWN_FACTS, 'candidateOnly',
    ], 'guardian native teardown receipt', 'browser_kernel_guardian_private_target_host_teardown_unproved');
    if (receipt.schema !== 'apc-browser-kernel-firecracker-native-teardown-attestation.v3'
      || receipt.targetId !== target.targetId
      || receipt.launchRequestSha256 !== target.launchRequestSha256
      || receipt.planSha256 !== target.planSha256
      || receipt.processTreeSha256 !== target.processTreeSha256
      || GUARDIAN_OUTER_TEARDOWN_FACTS.some(field => receipt[field] !== true)
      || receipt.candidateOnly !== true) {
      fail('browser_kernel_guardian_private_target_host_teardown_unproved',
        'guardian native teardown is not proved');
    }
    this.#targets.delete(target.targetId);
    // The allocator's legacy ABI deliberately contains no guardian socket
    // fact. Dropping it here is compatibility shaping, never a containment
    // assertion beyond the independently checked native receipt.
    const compatibilityReceipt = Object.freeze({
      schema: 'apc-browser-kernel-target-teardown-attestation.v3',
      targetId: target.targetId,
      launchRequestSha256: target.launchRequestSha256,
      processTreeSha256: target.processTreeSha256,
      ...Object.fromEntries(OUTER_TEARDOWN_FACTS.map(field => [field, true])),
      candidateOnly: true,
    });
    // Preserve identity before the allocator shapes this legacy ABI again.
    // Readback is deliberately separate from cleanup: a diagnostic expiry
    // must not retry native teardown after it has already forgotten the target.
    GUARDIAN_TARGET_TEARDOWN_EVIDENCE.set(compatibilityReceipt, Object.freeze({
      nativeReceipt, targetId: target.targetId,
      launchRequestSha256: target.launchRequestSha256, planSha256: target.planSha256,
      processTreeSha256: target.processTreeSha256,
    }));
    return compatibilityReceipt;
  }

  async emergencyStop(value) {
    const request = checkedTeardownRequest(value);
    const target = this.#targetFor(request);
    target.stream.destroy();
    await this.#native.emergencyStop(nativeEmergencyRequest(target, request.reasonCode, request.deadlineAtMs));
    this.#targets.delete(target.targetId);
  }

  async recoverFailedLaunch(value, { deadlineAtMs } = {}) {
    const current = now();
    if (!value || typeof value !== 'object' || !FAILED_LAUNCH_RECOVERY_HANDLES.has(value)
      || value.schema !== 'apc-browser-kernel-guardian-failed-launch-recovery.v1'
      || value.ownerLifetime !== true || value.oneUse !== true || value.browserAuthority !== false
      || !Number.isSafeInteger(deadlineAtMs) || deadlineAtMs <= current || deadlineAtMs > current + 10_000) {
      fail('browser_kernel_guardian_private_target_host_request_invalid',
        'guardian failed-launch recovery request is invalid');
    }
    const retained = this.#failedLaunches.get(value.recoveryId);
    if (!retained || retained.recoveryHandle !== value) {
      fail('browser_kernel_guardian_private_target_host_cleanup_unproved',
        'guardian failed-launch recovery is detached or consumed');
    }
    if (value.kind === 'admission_preflight') {
      if (typeof retained.recover !== 'function'
        || await retained.recover(Object.freeze({ deadlineAtMs })) !== true) {
        fail('browser_kernel_guardian_private_target_host_cleanup_unproved',
          'guardian preflight recovery did not prove closure');
      }
    } else if (value.kind === 'native_target') {
      await this.#native.recoverFailedLaunch(nativeEmergencyRequest(value, 'launch_unproved', deadlineAtMs));
    } else {
      fail('browser_kernel_guardian_private_target_host_cleanup_unproved',
        'guardian failed-launch recovery kind is detached');
    }
    this.#failedLaunches.delete(value.recoveryId);
    return true;
  }
}

/** Fixed guardian host factory. It accepts no substitute NativePort, host I/O,
 * clock, worker stream, bootstrap source, or recovery callback. */
export function createInstalledBrowserKernelGuardianPrivateTargetHost(optionsValue) {
  if (arguments.length !== 1) {
    fail('browser_kernel_guardian_private_target_host_configuration_invalid',
      'guardian target host accepts exactly one source-owned configuration');
  }
  return new GuardianPrivateTargetHost(optionsValue).port();
}

export function browserKernelGuardianPrivateTargetHostVersion() {
  return 'b0-browser-kernel-guardian-private-target-host-v1';
}
