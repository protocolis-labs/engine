import { createHash } from 'node:crypto';
import { createConnection } from 'node:net';
import { join } from 'node:path';
import { types } from 'node:util';
import { recordBrowserKernelPrivateOwnerDiagnostic as diagnostic,
  PRIVATE_OWNER_DIAGNOSTIC_EVENT as diagnosticEvent,
} from './browser-kernel-private-owner-diagnostics.mjs';

import {
  consumeBrowserKernelFirecrackerInheritedExecutableSpec,
  connectBrowserKernelFirecrackerControl,
  openBrowserKernelFirecrackerTrustedPlan,
  readBrowserKernelFirecrackerTrustedPlan,
  readBrowserKernelGuardianFirecrackerTrustedPlanRelease,
  removeBrowserKernelFirecrackerJail,
  retireBrowserKernelFirecrackerLaunchExecutable,
  stageBrowserKernelFirecrackerPlan,
} from './browser-kernel-firecracker-native-transport.mjs';
import {
  createInstalledBrowserKernelFirecrackerNetworkNamespaceManager,
  createInstalledBrowserKernelGuardianNetworkNamespaceManager,
  isBrowserKernelFirecrackerNetworkNamespaceManager,
  isInstalledBrowserKernelFirecrackerNetworkNamespaceManager,
  isInstalledBrowserKernelGuardianNetworkNamespaceManager,
} from './browser-kernel-firecracker-network-namespace.mjs';
import {
  createBrowserKernelFirecrackerProcessTracker,
  createBrowserKernelGuardianFirecrackerProcessTracker,
  isBrowserKernelFirecrackerProcessTracker,
} from './browser-kernel-firecracker-process-tracker.mjs';
import {
  browserKernelFirecrackerTrustedArtifactRecoveryOwner,
  isInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerTrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  isBrowserKernelFirecrackerTrustedArtifactSource,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';
import {
  consumeBrowserKernelGuardianJailerNonDispatchEvidence,
  claimBrowserKernelGuardianJailerLifetimeEvidence,
  isInstalledBrowserKernelGuardianFirecrackerJailerSpawn,
  isInstalledBrowserKernelFirecrackerJailerSpawn,
  isInstalledBrowserKernelFirecrackerR3JailerSpawn,
} from './browser-kernel-firecracker-installed-jailer-spawn.mjs';
import {
  isSourceOwnedBrowserKernelGuardianOuterTeardownPair,
  isSourceOwnedBrowserKernelFirecrackerOuterTeardownPair,
} from './browser-kernel-firecracker-installed-outer-teardown.mjs';
import {
  browserKernelFirecrackerProxyBridgeRecoveryOwner,
  isSourceOwnedBrowserKernelFirecrackerProxyBridge,
} from './browser-kernel-firecracker-proxy-bridge.mjs';
import {
  isSourceOwnedBrowserKernelGuardianVerifyPrelaunch,
  isSourceOwnedBrowserKernelGuardianNativeHostPair,
  assertSourceOwnedBrowserKernelGuardianNativeCurrent,
  readSourceOwnedBrowserKernelGuardianNativeAdmissionCoordinator,
  registerSourceOwnedBrowserKernelGuardianWorkerSession,
  readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding,
  isSourceOwnedBrowserKernelFirecrackerVerifyPrelaunch,
} from './browser-kernel-installed-outer-infrastructure.mjs';
import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { connectBrowserKernelFirecrackerGuardian } from './browser-kernel-guardian-firecracker-transport.mjs';
import { connectBrowserKernelGuardianControlReady } from './browser-kernel-guardian-control-readiness.mjs';
import { browserKernelGuardianImageReleaseDigest,
  requireBrowserKernelGuardianStartupRelease } from './browser-kernel-guardian-image-release.mjs';
import {
  BrowserKernelGuardianChannel,
  BROWSER_KERNEL_GUARDIAN_CHANNEL_LIMITS,
} from './browser-kernel-guardian-channel.mjs';
import { readInstalledBrowserKernelGuardianLaunchAdmission,
  readInstalledBrowserKernelGuardianCgroupParentCustody } from './browser-kernel-guardian-launch-admission-coordinator.mjs';
import { createBrowserKernelPrivateInstalledCgroupLeafAdapter } from './browser-kernel-private-installed-cgroup-parent.mjs';
import {
  browserKernelGuardianWorkerBootstrapSourceRecoveryOwner,
  isInstalledBrowserKernelGuardianWorkerBootstrapSource,
} from './browser-kernel-guardian-worker-bootstrap-source.mjs';
import { createBrowserKernelGuardianRootResultSequence } from './browser-kernel-guardian-root-results.mjs';
import { canonicalJson } from './canonical-json.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const MAX_LAUNCH_MS = 90_000;
const MAX_OUTER_TEARDOWN_BINDING_MS = 24 * 60 * 60 * 1_000;
const PLATFORM_DATE_NOW = Date.now;
const ABORTED_GETTER = Object.getOwnPropertyDescriptor(
  AbortSignal.prototype,
  'aborted',
).get;
const EVENT_TARGET_ADD_EVENT_LISTENER = EventTarget.prototype.addEventListener;
const EVENT_TARGET_REMOVE_EVENT_LISTENER = EventTarget.prototype.removeEventListener;
const PORT_RESULT_ENVELOPES = new WeakSet();
// These maps are deliberately keyed by the exact source-returned values. They
// are not capability constructors: a structurally identical plain record,
// clone, or Proxy has no proof entry.
const NATIVE_LAUNCH_EVIDENCE = new WeakMap();
const NATIVE_TEARDOWN_EVIDENCE = new WeakMap();
const GUARDIAN_NATIVE_TEARDOWN_EVIDENCE = new WeakMap();
const GUARDIAN_JAIL_RETIREMENT_EVIDENCE = new WeakMap();
const GUARDIAN_CONNECTION_EVIDENCE = new WeakMap();
const GUARDIAN_NATIVE_CHANNEL_SOURCES = new WeakMap();
const GUARDIAN_WORKER_SESSION_INITIALIZATIONS = new WeakMap();
const GUARDIAN_WORKER_SESSION_CURRENT = new WeakMap();
const OUTER_TEARDOWN_FACTS = [
  'microvmProcessGone', 'jailerProcessGone', 'cgroupGone',
  'controlVsockClosed', 'proxyVsockClosed', 'networkNamespaceGone',
  'jailGone', 'scratchDestroyed', 'profileDestroyed',
];
const GUARDIAN_OUTER_TEARDOWN_FACTS = [
  ...OUTER_TEARDOWN_FACTS.filter(field => field !== 'networkNamespaceGone'),
  'networkNamespaceBindingReleased', 'namespaceHelpersReaped', 'guardianVsockClosed',
];

export class BrowserKernelFirecrackerNativePortError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerNativePortError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerNativePortError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_native_port_shape_invalid', field,
  });
}

function exactShallow(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_native_port_shape_invalid', field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_firecracker_native_port_configuration_invalid', `${field} must be callable`);
  }
  return value;
}

function checkedConfiguration(value) {
  const configuration = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_firecracker_native_port_configuration_invalid',
    field: 'native port configuration',
  });
  const allowed = new Set([
    'createProxyBridge', 'verifyPrelaunch', 'prepareOuterTeardown', 'attestTeardown',
    'spawn', 'connect', 'stage', 'clock', 'removeJail', 'networkNamespace',
    'processTracker', 'trustedArtifactSource',
  ]);
  if (Object.keys(configuration).some(key => !allowed.has(key))) {
    fail(
      'browser_kernel_firecracker_native_port_configuration_invalid',
      'native port configuration has an unknown field',
    );
  }
  return configuration;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_native_port_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function uuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_firecracker_native_port_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function sourceLaunchEvidence(proof) {
  if (!proof || proof.live() !== true) {
    fail('browser_kernel_firecracker_native_port_evidence_revoked',
      'native launch evidence is no longer live');
  }
  return proof.value;
}

/**
 * Reads inert evidence only for an exact, still-live native handle created by
 * this module's installed native lane. It does not inspect caller data or
 * manufacture a receipt.
 */
export function readBrowserKernelFirecrackerNativeLaunchEvidence(handle) {
  if (arguments.length !== 1) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'native launch evidence requires exactly one source handle');
  }
  const proof = NATIVE_LAUNCH_EVIDENCE.get(handle);
  if (!proof) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'native launch evidence requires an exact source-returned handle');
  }
  return sourceLaunchEvidence(proof);
}

/**
 * Reads inert evidence only for an exact successful native teardown return.
 * The entry is installed after every containment fact has been proved.
 */
export function readBrowserKernelFirecrackerNativeTeardownEvidence(receipt) {
  if (arguments.length !== 1) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'native teardown evidence requires exactly one source receipt');
  }
  const proof = NATIVE_TEARDOWN_EVIDENCE.get(receipt);
  if (!proof) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'native teardown evidence requires an exact source-returned receipt');
  }
  return sourceLaunchEvidence(proof);
}

/**
 * Reads inert, candidate-only Guardian teardown evidence for the exact
 * successful source-returned receipt. This is intentionally distinct from
 * the legacy installed-native evidence lane: it neither grants browser
 * authority nor promotes the Guardian artifact flavor into that lane.
 */
export function readBrowserKernelGuardianNativeTeardownEvidence(receipt) {
  if (arguments.length !== 1) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian native teardown evidence requires exactly one source receipt');
  }
  const proof = GUARDIAN_NATIVE_TEARDOWN_EVIDENCE.get(receipt);
  if (!proof) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian native teardown evidence requires an exact source-returned receipt');
  }
  return sourceLaunchEvidence(proof);
}

// Only the source-owned Guardian lifecycle below can mint this one-use join.
// A caller receipt, boolean, or structurally identical clone cannot authorize
// filesystem retirement. It is bound to the exact original staging owner.
export function consumeBrowserKernelGuardianJailRetirementEvidence(capability, stagingAttestation) {
  const proof = arguments.length === 2 && GUARDIAN_JAIL_RETIREMENT_EVIDENCE.get(capability);
  if (!proof || proof.consumed || proof.stagingAttestation !== stagingAttestation || !proof.live()) {
    fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'jail retirement requires fresh source-owned quiescence for the exact staging owner');
  }
  proof.consumed = true;
  return Object.freeze({
    schema: 'apc-browser-kernel-guardian-jail-retirement-evidence.v2',
    writersClosed: true, acquisitionSealed: true, lateResourcesDrained: true,
    networkNamespaceBindingReleased: true, namespaceHelpersReaped: true, browserAuthority: false,
  });
}

/** Connection provenance only, never containment or authority. The capability
 * is issued privately after this module's own CONNECT handshake; neither a
 * stream supplied by a caller nor an echoed receipt can populate this map. */
export function readBrowserKernelGuardianNativeConnectionEvidence(capability) {
  const proof = arguments.length === 1 && GUARDIAN_CONNECTION_EVIDENCE.get(capability);
  if (!proof || !proof.live()) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian connection evidence requires its exact source-owned capability');
  }
  return Object.freeze({ ...proof.value, connectionClosed: proof.owner.closed });
}

/** Private composition handoff, not a raw transport accessor or containment
 * verifier. Only the exact returned native handle can consume its channel,
 * joined to the original installed allocator admission. No caller can provide
 * a socket, binding, clock, replacement deadline, or cleanup budget here. */
export function createInstalledBrowserKernelGuardianNativeChannel(handle, admissionCoordinator) {
  const create = arguments.length === 2 && GUARDIAN_NATIVE_CHANNEL_SOURCES.get(handle);
  if (!create) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian channel requires its exact live native handle and installed admission');
  }
  // Consume before inspecting admission: a failed attempt cannot reopen the
  // same connection, add another reader, or replace its original authority.
  GUARDIAN_NATIVE_CHANNEL_SOURCES.delete(handle);
  return create(admissionCoordinator);
}

/** Ordered source composition only. The exact native handle selects both
 * private streams; a source-produced first frame cannot run until the root
 * guardian acknowledges initialization. Parsed root facts remain candidates,
 * not native containment or an assertion of flow-owned proxy/CA custody. */
export function createInstalledBrowserKernelGuardianNativeWorkerSession(handle, admissionCoordinator, bootstrapSource) {
  const create = arguments.length === 3 && GUARDIAN_NATIVE_CHANNEL_SOURCES.get(handle);
  if (!create) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian worker session requires its exact live native handle');
  }
  GUARDIAN_NATIVE_CHANNEL_SOURCES.delete(handle);
  return create(admissionCoordinator, bootstrapSource, true);
}

/**
 * Reads the one-shot initialized guardian-session proof only while the source
 * port is between its root initialization cut and its first bootstrap write.
 * This is a source-private composition join, never a raw stream accessor.
 */
export function readSourceOwnedBrowserKernelGuardianWorkerSessionInitialization(
  session, admissionCoordinator, bootstrapSource,
) {
  if (arguments.length !== 3) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian worker session initialization requires its exact source session, admission, and bootstrap');
  }
  const proof = GUARDIAN_WORKER_SESSION_INITIALIZATIONS.get(session);
  if (!proof || proof.admissionCoordinator !== admissionCoordinator
    || proof.bootstrapSource !== bootstrapSource) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid',
      'guardian worker session initialization is detached, stale, or already consumed');
  }
  proof.assertCurrent();
  GUARDIAN_WORKER_SESSION_INITIALIZATIONS.delete(session);
  return proof.value;
}

/** Currentness of the original observed source session, never a copied phase
 * or a new query. Context admission uses the full execution lease here. */
export function assertSourceOwnedBrowserKernelGuardianWorkerSessionCurrent(session, admissionCoordinator, bootstrapSource) {
  const proof = GUARDIAN_WORKER_SESSION_CURRENT.get(session);
  if (arguments.length !== 3 || !proof || proof.admissionCoordinator !== admissionCoordinator
    || proof.bootstrapSource !== bootstrapSource) {
    fail('browser_kernel_firecracker_native_port_evidence_invalid', 'Guardian context session is detached');
  }
  proof.assertCurrent();
  return true;
}

function checkedAbortSignal(value) {
  if (!value || typeof value !== 'object' || types.isProxy(value)) {
    fail(
      'browser_kernel_firecracker_native_port_configuration_invalid',
      'launch cancellation signal is invalid',
    );
  }
  try {
    if (typeof Reflect.apply(ABORTED_GETTER, value, []) !== 'boolean') throw new Error();
  } catch {
    fail(
      'browser_kernel_firecracker_native_port_configuration_invalid',
      'launch cancellation signal is invalid',
    );
  }
  const signal = {};
  Object.defineProperties(signal, {
    aborted: {
      enumerable: true,
      get: () => Reflect.apply(ABORTED_GETTER, value, []),
    },
    addEventListener: {
      enumerable: true,
      value: (...arguments_) => Reflect.apply(
        EVENT_TARGET_ADD_EVENT_LISTENER,
        value,
        arguments_,
      ),
    },
    removeEventListener: {
      enumerable: true,
      value: (...arguments_) => Reflect.apply(
        EVENT_TARGET_REMOVE_EVENT_LISTENER,
        value,
        arguments_,
      ),
    },
  });
  return Object.freeze(signal);
}

function throwIfAborted(signal) {
  if (signal.aborted) {
    fail(
      'browser_kernel_firecracker_native_port_launch_cancelled',
      'native launch was cancelled',
    );
  }
}

function cancellationError() {
  return new BrowserKernelFirecrackerNativePortError(
    'browser_kernel_firecracker_native_port_launch_cancelled',
    'native launch was cancelled',
  );
}

function portResultEnvelope(value) {
  const envelope = Object.freeze({ value });
  PORT_RESULT_ENVELOPES.add(envelope);
  return envelope;
}

async function settlePortOperation(operation) {
  const result = await settleBrowserKernelPortValue(operation());
  return PORT_RESULT_ENVELOPES.has(result.value)
    ? result.value
    : portResultEnvelope(result.value);
}

function requireAcquiring(target) {
  if (target.retirement.signal.aborted) throw cancellationError();
}

function sealRetirement(target) {
  // A private, monotonic seal: no asynchronous cleanup can run before new
  // acquisitions are excluded and every not-yet-adopted result is retained.
  if (target.retirement.signal.aborted) return;
  for (const resource of target.lateResources) abandonLateResource(resource);
  target.retirement.abort();
  target.guardianCgroupOwner?.cancel();
}

function beginLateResource(target, field, captureDisposer, captureFailure = null) {
  requireAcquiring(target);
  const resource = {
    target,
    field,
    captureDisposer,
    captureFailure,
    abandoned: false,
    disposer: null,
    disposalPending: null,
    value: undefined,
    state: 'pending',
  };
  target.lateResources.add(resource);
  return resource;
}

function releaseLateResource(resource) {
  resource.target.lateResources.delete(resource);
}

function rejectLateResource(resource, error) {
  if (!resource.target.lateResources.has(resource)) return;
  if (resource.captureFailure === null) return releaseLateResource(resource);
  try {
    resource.disposer = resource.captureFailure(error);
    if (resource.disposer === null) return releaseLateResource(resource);
    resource.state = 'ready';
  } catch {
    // A rejected acquisition can still own its original cleanup capability.
    // Do not erase that possibility because its recovery capture failed.
    resource.state = 'failed';
  }
}

function abandonLateResource(resource) {
  if (!resource.target.lateResources.has(resource)) return;
  resource.abandoned = true;
  if (resource.state === 'settled') captureLateDisposer(resource);
}

function captureLateDisposer(resource) {
  try {
    // Capture a verifier-owned disposer only after the resource has passed its
    // narrow shape check. Never probe arbitrary late-result getters here.
    resource.disposer = resource.captureDisposer(resource.value);
    resource.state = 'ready';
  } catch {
    resource.state = 'failed';
  }
}

function settleLateResource(resource, value) {
  if (!resource.target.lateResources.has(resource)) return;
  resource.value = value;
  resource.state = 'settled';
  if (resource.abandoned || resource.target.retirement.signal.aborted) captureLateDisposer(resource);
}

function adoptLateResource(resource) {
  requireAcquiring(resource.target);
  if (resource.abandoned || resource.state !== 'settled'
    || !resource.target.lateResources.has(resource)) {
    fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'resource cannot be adopted from its retired or unsettled owner');
  }
  // Promise resolution alone is not ownership transfer. The source caller
  // must adopt without an intervening await before publishing its exact owner.
  releaseLateResource(resource);
}

function lateDestroyer(value, field) {
  const resource = snapshotBrowserKernelResourceRecord(value, {
    methods: ['destroy'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_native_port_cleanup_unproved',
    field,
  });
  return () => resource.destroy();
}

function controlRetryDelay(signal) {
  throwIfAborted(signal);
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      reject(cancellationError());
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, 20);
    signal.addEventListener('abort', onAbort, { once: true });
    if (signal.aborted) onAbort();
  });
}

async function interruptible(operation, signal, lateResource = null) {
  try { throwIfAborted(signal); } catch (error) {
    if (lateResource !== null) releaseLateResource(lateResource); // Never invoked.
    throw error;
  }
  const pending = settlePortOperation(operation);
  if (lateResource !== null) {
    pending.then(
      result => settleLateResource(lateResource, result.value),
      error => rejectLateResource(lateResource, error),
    );
  }
  let onAbort;
  try {
    return await Promise.race([
      pending,
      new Promise((_, reject) => {
        onAbort = () => reject(cancellationError());
        signal.addEventListener('abort', onAbort, { once: true });
        // A source operation may synchronously cancel while being invoked,
        // before this listener is installed. Do not lose that cancellation.
        if (signal.aborted) onAbort();
      }),
    ]);
  } catch (error) {
    if (lateResource !== null) abandonLateResource(lateResource);
    throw error;
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort);
  }
}

function checkedLaunch(value, nowMs) {
  value = exact(value, [
    'schema', 'launchRequestSha256', 'plan', 'deadlineAtMs',
    'candidateOnly', 'browserAuthority',
  ], 'native launch');
  if (value.schema !== 'apc-browser-kernel-firecracker-native-launch.v1'
    || value.candidateOnly !== true || value.browserAuthority !== false
    || !Number.isSafeInteger(value.deadlineAtMs) || value.deadlineAtMs <= nowMs
    || value.deadlineAtMs > nowMs + MAX_LAUNCH_MS
    || value.plan?.targetBindingSha256 !== value.launchRequestSha256
    || value.plan?.apiServer !== 'disabled' || value.plan?.guestNetworkInterfaces !== 0
    || value.plan?.externalListenerCount !== 0 || value.plan?.browserAuthority !== false) {
    fail('browser_kernel_firecracker_native_port_launch_invalid', 'native launch is invalid');
  }
  digest(value.launchRequestSha256, 'launchRequestSha256');
  digest(value.plan.planSha256, 'plan.planSha256');
  uuid(value.plan.instanceId, 'plan.instanceId');
  return value;
}

function checkedStop(value) {
  const input = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_firecracker_native_port_shape_invalid',
    field: 'native teardown',
  });
  const emergency = input.schema === 'apc-browser-kernel-firecracker-native-emergency-stop.v1';
  const expectedKeys = emergency ? [
    'schema', 'targetId', 'launchRequestSha256', 'planSha256',
    'reasonCode', 'deadlineAtMs', 'browserAuthority',
  ] : [
    'schema', 'targetId', 'launchRequestSha256', 'processTreeSha256',
    'reasonCode', 'deadlineAtMs', 'browserAuthority', 'planSha256',
  ];
  const actualKeys = Object.keys(input).sort();
  const canonicalKeys = [...expectedKeys].sort();
  if (actualKeys.length !== canonicalKeys.length
    || actualKeys.some((key, index) => key !== canonicalKeys[index])) {
    fail('browser_kernel_firecracker_native_port_shape_invalid',
      'native teardown has an invalid fixed shape');
  }
  if (!emergency && input.schema !== 'apc-browser-kernel-firecracker-native-teardown.v1'
    || input.browserAuthority !== false || !Number.isSafeInteger(input.deadlineAtMs)) {
    fail('browser_kernel_firecracker_native_port_teardown_invalid', 'native teardown is invalid');
  }
  uuid(input.targetId, 'targetId');
  digest(input.launchRequestSha256, 'launchRequestSha256');
  digest(input.planSha256, 'planSha256');
  if (!emergency) digest(input.processTreeSha256, 'processTreeSha256');
  return Object.freeze({ ...input, emergency });
}

function checkedDeadline(deadlineAtMs, clock, code) {
  const remaining = deadlineAtMs - clock();
  if (!Number.isSafeInteger(remaining) || remaining < 1 || remaining > MAX_LAUNCH_MS) {
    fail(code, 'native operation deadline is invalid or expired');
  }
  return remaining;
}

function checkedProxyBridge(value, socketPath, planSha256) {
  value = exactShallow(value, [
    'schema', 'socketPath', 'planSha256', 'close', 'attestClosed', 'snapshot',
  ], 'proxy bridge');
  if (value.schema !== 'apc-browser-kernel-firecracker-proxy-bridge.v1'
    || value.socketPath !== socketPath || value.planSha256 !== planSha256) {
    fail('browser_kernel_firecracker_native_port_proxy_detached', 'proxy bridge is detached');
  }
  callable(value.close, 'proxyBridge.close');
  callable(value.attestClosed, 'proxyBridge.attestClosed');
  callable(value.snapshot, 'proxyBridge.snapshot');
  return value;
}

function checkedOuterTeardownRegistration(value) {
  value = exactShallow(value, [
    'schema', 'observeLifecycle', 'abortLifecycle', 'browserAuthority',
  ], 'outer teardown registration');
  if (value.schema !== 'apc-browser-kernel-firecracker-outer-teardown-registration.v1'
    || value.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_native_port_teardown_registration_invalid',
      'outer teardown registration is detached',
    );
  }
  callable(value.observeLifecycle, 'outerTeardownRegistration.observeLifecycle');
  callable(value.abortLifecycle, 'outerTeardownRegistration.abortLifecycle');
  return value;
}

function checkedOuterTeardownEvidence(value, guardian = false) {
  const facts = guardian ? GUARDIAN_OUTER_TEARDOWN_FACTS : OUTER_TEARDOWN_FACTS;
  value = exact(value, facts, 'native teardown evidence');
  if (facts.some(field => value[field] !== true)) {
    fail('browser_kernel_firecracker_native_port_teardown_unproved', 'native teardown evidence failed');
  }
  return value;
}

function checkedLifecycleAcknowledgement(value, field) {
  if (value !== true) {
    fail(
      'browser_kernel_firecracker_native_port_teardown_registration_invalid',
      `${field} did not acknowledge the exact lifecycle registration`,
    );
  }
  return true;
}

function processLike(value) {
  if (!value || !Number.isSafeInteger(value.pid) || value.pid < 2
    || typeof value.once !== 'function' || typeof value.off !== 'function') {
    fail('browser_kernel_firecracker_native_port_process_invalid', 'jailer process is invalid');
  }
  return value;
}

async function bounded(value, deadlineAtMs, clock, code, { lateResource = null } = {}) {
  let remaining;
  try { remaining = checkedDeadline(deadlineAtMs, clock, code); } catch (error) {
    if (lateResource !== null) releaseLateResource(lateResource); // Never invoked.
    throw error;
  }
  const operation = settlePortOperation(() => (typeof value === 'function' ? value() : value));
  if (lateResource !== null) {
    operation.then(
      result => settleLateResource(lateResource, result.value),
      error => rejectLateResource(lateResource, error),
    );
  }
  let timer;
  try {
    const result = await Promise.race([
      operation,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BrowserKernelFirecrackerNativePortError(
          code, 'native operation exceeded its deadline',
        )), remaining);
      }),
    ]);
    return result;
  } catch (error) {
    if (lateResource !== null) abandonLateResource(lateResource);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function defaultConnect(socketPath, { signal, onCreated } = {}) {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    onCreated?.(socket);
    const cleanup = () => signal?.removeEventListener('abort', onAbort);
    const onAbort = () => {
      cleanup();
      socket.destroy(cancellationError());
      reject(cancellationError());
    };
    socket.once('connect', () => { cleanup(); resolve(socket); });
    socket.once('error', error => { cleanup(); reject(error); });
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort();
  });
}

function socketClosureOwner(socket) {
  let resolveClosed;
  const whenClosed = new Promise(resolve => { resolveClosed = resolve; });
  const owner = { closed: false, whenClosed, destroy: () => socket.destroy() };
  socket.on('error', () => {});
  socket.once('close', () => { owner.closed = true; resolveClosed(); });
  return owner;
}

function launcherClosureOwner(child) {
  if (!child || typeof child.once !== 'function') return null;
  let resolveClosed;
  const whenClosed = new Promise(resolve => { resolveClosed = resolve; });
  const owner = { closed: false, whenClosed };
  const observed = () => { owner.closed = true; resolveClosed(); };
  // ChildProcess exit can precede its remaining I/O closure. Capture the
  // original close notification synchronously when source spawn returns.
  child.once('close', observed);
  return owner;
}

function defaultSpawn() {
  fail(
    'browser_kernel_firecracker_native_port_inherited_exec_unproved',
    'verified inherited-descriptor jailer execution has not passed its Linux gate',
  );
}

async function spawnedProcess(value, deadlineAtMs, clock) {
  if (!value || typeof value.once !== 'function' || typeof value.off !== 'function') {
    fail('browser_kernel_firecracker_native_port_process_invalid', 'jailer process is invalid');
  }
  const remaining = checkedDeadline(
    deadlineAtMs, clock, 'browser_kernel_firecracker_native_port_launch_timeout',
  );
  return new Promise((resolve, reject) => {
    let done = false;
    let immediate;
    let timer;
    const cleanup = () => {
      clearImmediate(immediate);
      clearTimeout(timer);
      value.off('spawn', onSpawn);
      value.off('error', onError);
    };
    const settle = (operation, result) => {
      if (done) return;
      done = true;
      cleanup();
      operation(result);
    };
    const onSpawn = () => {
      try { settle(resolve, processLike(value)); } catch (error) { settle(reject, error); }
    };
    const onError = () => settle(
      reject,
      new BrowserKernelFirecrackerNativePortError(
        'browser_kernel_firecracker_native_port_spawn_failed',
        'jailer process could not be spawned',
      ),
    );
    value.once('spawn', onSpawn);
    value.once('error', onError);
    // An injected or already-observed child may have emitted `spawn` before
    // this source-owned handshake was installed. A real asynchronous spawn
    // error still wins because it is delivered before this check phase.
    if (Number.isSafeInteger(value.pid) && value.pid >= 2) immediate = setImmediate(onSpawn);
    timer = setTimeout(
      () => settle(
        reject,
        new BrowserKernelFirecrackerNativePortError(
          'browser_kernel_firecracker_native_port_launch_timeout',
          'jailer spawn did not complete before its deadline',
        ),
      ),
      remaining,
    );
  });
}

/**
 * Source-owned native Firecracker port. It is a launch mechanism, never an
 * authority source. All plan admission, outer proxy authority and teardown
 * facts are supplied and verified by independent APC-owned ports.
 */
export class BrowserKernelFirecrackerNativePort {
  #attestTeardown;
  #clock;
  #connect;
  #createProxyBridge;
  #installedEvidenceEligible;
  #networkNamespace;
  #prepareOuterTeardown;
  #processTracker;
  #removeJail;
  #spawn;
  #artifactFlavor;
  #stage;
  #targets = new Map();
  #guardianPlanTargets = new WeakMap();
  #trustedArtifactSource;
  #verifyPrelaunch;

  #assertGuardianNativeCurrent() {
    if (this.#artifactFlavor === 'guardian') {
      assertSourceOwnedBrowserKernelGuardianNativeCurrent(
        this.#verifyPrelaunch, this.#createProxyBridge,
        this.#prepareOuterTeardown, this.#attestTeardown,
      );
    }
  }

  constructor(configurationValue = {}) {
    const configuration = checkedConfiguration(configurationValue);
    const {
      createProxyBridge, verifyPrelaunch, prepareOuterTeardown, attestTeardown,
      spawn = defaultSpawn, connect = defaultConnect,
      stage = stageBrowserKernelFirecrackerPlan, clock = PLATFORM_DATE_NOW,
      removeJail = removeBrowserKernelFirecrackerJail,
      networkNamespace,
      processTracker = createBrowserKernelFirecrackerProcessTracker(),
      trustedArtifactSource,
    } = configuration;
    const sourceOwnedOuterTeardownPair = isSourceOwnedBrowserKernelFirecrackerOuterTeardownPair(
      prepareOuterTeardown, attestTeardown,
    );
    const sourceOwnedVerifyPrelaunch = isSourceOwnedBrowserKernelFirecrackerVerifyPrelaunch(
      verifyPrelaunch,
    );
    this.#createProxyBridge = callable(createProxyBridge, 'createProxyBridge');
    this.#verifyPrelaunch = callable(verifyPrelaunch, 'verifyPrelaunch');
    this.#prepareOuterTeardown = callable(prepareOuterTeardown, 'prepareOuterTeardown');
    this.#attestTeardown = callable(attestTeardown, 'attestTeardown');
    this.#spawn = callable(spawn, 'spawn');
    this.#connect = callable(connect, 'connect');
    this.#stage = callable(stage, 'stage');
    this.#removeJail = callable(removeJail, 'removeJail');
    this.#clock = callable(clock, 'clock');
    const genericArtifactSource = isBrowserKernelFirecrackerTrustedArtifactSource(
      trustedArtifactSource,
    );
    const r3ArtifactSource = isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(
      trustedArtifactSource,
    );
    const guardianArtifactSource = isInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource(
      trustedArtifactSource,
    );
    if (!genericArtifactSource && !r3ArtifactSource && !guardianArtifactSource) {
      fail(
        'browser_kernel_firecracker_native_port_configuration_invalid',
        'trustedArtifactSource must be the source-owned exact verifier',
      );
    }
    this.#trustedArtifactSource = trustedArtifactSource;
    const artifactFlavor = guardianArtifactSource ? 'guardian' : r3ArtifactSource
      ? 'r3'
      : isInstalledBrowserKernelFirecrackerTrustedArtifactSource(trustedArtifactSource)
        ? 'generic'
        : 'candidate';
    const spawnFlavor = isInstalledBrowserKernelGuardianFirecrackerJailerSpawn(spawn)
      ? 'guardian' : isInstalledBrowserKernelFirecrackerR3JailerSpawn(spawn)
      ? 'r3'
      : isInstalledBrowserKernelFirecrackerJailerSpawn(spawn)
        ? 'generic'
        : 'candidate';
    if (spawnFlavor !== artifactFlavor) {
      fail(
        'browser_kernel_firecracker_native_port_configuration_invalid',
        'candidate, generic, R3, and guardian installed spawn/artifact lanes cannot be mixed',
      );
    }
    this.#artifactFlavor = artifactFlavor;
    const installedArtifacts = artifactFlavor !== 'candidate';
    const nativeDefaults = !Object.hasOwn(configuration, 'stage')
      && !Object.hasOwn(configuration, 'connect')
      && !Object.hasOwn(configuration, 'removeJail')
      && !Object.hasOwn(configuration, 'processTracker')
      && !Object.hasOwn(configuration, 'networkNamespace')
      && this.#clock === PLATFORM_DATE_NOW;
    if (guardianArtifactSource && (!nativeDefaults
      || !isSourceOwnedBrowserKernelGuardianVerifyPrelaunch(verifyPrelaunch)
      || !isSourceOwnedBrowserKernelGuardianNativeHostPair(
        verifyPrelaunch, createProxyBridge, prepareOuterTeardown, attestTeardown,
      )
      || !isSourceOwnedBrowserKernelGuardianOuterTeardownPair(
        prepareOuterTeardown, attestTeardown,
      ))) {
      fail('browser_kernel_firecracker_native_port_configuration_invalid',
        'guardian requires non-injected native mechanisms and guardian request-bound prelaunch/lifecycle producers');
    }
    // Candidate test ports are intentionally injectable. A handle from that
    // lane must never be readable as installed-native R3 evidence. The
    // installed lane has an exact artifact source and jailer spawn, while the
    // stage/connect/tracker/namespace mechanisms remain the non-injected
    // source defaults. There is no caller-set evidence switch.
    // Guardian connection provenance must not become legacy x86 containment
    // evidence. Guardian has its own request-bound flow/lifecycle coordinator;
    // its pre-effect source admission is not legacy containment evidence.
    this.#installedEvidenceEligible = installedArtifacts && !guardianArtifactSource
      && nativeDefaults
      && sourceOwnedOuterTeardownPair
      && sourceOwnedVerifyPrelaunch;
    // Candidate namespace managers have explicitly injected test ports.  The
    // installed lane must instead select the non-injectable installed manager;
    // never silently construct a candidate manager with absent ports.
    const resolvedNetworkNamespace = networkNamespace ?? (guardianArtifactSource
      ? createInstalledBrowserKernelGuardianNetworkNamespaceManager() : installedArtifacts
      ? createInstalledBrowserKernelFirecrackerNetworkNamespaceManager()
      : null);
    if (!isBrowserKernelFirecrackerNetworkNamespaceManager(resolvedNetworkNamespace)) {
      fail(
        'browser_kernel_firecracker_native_port_configuration_invalid',
        installedArtifacts
          ? 'installed networkNamespace must be the source-owned manager'
          : 'candidate networkNamespace must be explicitly injected',
      );
    }
    if (isInstalledBrowserKernelGuardianNetworkNamespaceManager(resolvedNetworkNamespace)
      !== guardianArtifactSource
      || isInstalledBrowserKernelFirecrackerNetworkNamespaceManager(resolvedNetworkNamespace)
      !== (installedArtifacts && !guardianArtifactSource)) {
      fail(
        'browser_kernel_firecracker_native_port_configuration_invalid',
        'candidate and installed network namespace authority lanes cannot be mixed',
      );
    }
    this.#networkNamespace = resolvedNetworkNamespace;
    if (!isBrowserKernelFirecrackerProcessTracker(processTracker)) {
      fail(
        'browser_kernel_firecracker_native_port_configuration_invalid',
        'processTracker must be the source-owned tracker',
      );
    }
    this.#processTracker = guardianArtifactSource
      ? createBrowserKernelGuardianFirecrackerProcessTracker(trustedPlan => {
        const target = this.#guardianPlanTargets.get(trustedPlan);
        if (!target || target.trustedPlan !== trustedPlan || this.#targets.get(target.targetId) !== target) {
          fail('browser_kernel_firecracker_native_port_target_detached', 'Guardian leaf lookup lost its original target');
        }
        return target.guardianCgroupHandoff;
      }) : processTracker;
  }

  port() {
    return Object.freeze({
      launch: (value, options) => this.launch(value, options),
      terminate: value => this.terminate(value),
      attestTeardown: value => this.attestTeardown(value),
      emergencyStop: value => this.emergencyStop(value),
      recoverFailedLaunch: value => this.recoverFailedLaunch(value),
    });
  }

  #trackerPlan(target) {
    return this.#artifactFlavor === 'guardian' ? target.trustedPlan : target.plan;
  }

  #forgetTarget(target) {
    if (!target.retirement.signal.aborted || target.lateResources.size !== 0) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'native retirement still owns an acquisition or unsettled resource');
    }
    if (this.#artifactFlavor === 'guardian' && (!target.cgroupSettled
      || !target.upstreamWritersClosed || target.guardianCgroupOperation !== null
      || target.guardianResolveOperation !== null)) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved', 'Guardian target still owns original leaf or process debt');
    }
    if (target.guardianConnectionCapability !== null) {
      GUARDIAN_CONNECTION_EVIDENCE.delete(target.guardianConnectionCapability);
    }
    if (target.launchHandle !== null) GUARDIAN_NATIVE_CHANNEL_SOURCES.delete(target.launchHandle);
    this.#targets.delete(target.targetId);
  }

  #guardianUpstreamRetired(target, binding) {
    return this.#targets.get(target.targetId) === target && binding === target.guardianCgroupBinding
      && target.upstreamWritersClosed && target.retirement.signal.aborted
      && target.lateResources.size === 0 && target.guardianCgroupOperation === null
      && target.guardianResolveOperation === null
      && (!target.launchAttempted || (target.launcherDispatchNeverEntered
        ? target.launcher === null && target.launcherClosureOwner === null
        : target.launcherClosureOwner?.closed === true))
      && [...target.controlSocketOwners].every(owner => owner.closed)
      && (target.guardianSocketOwner === null || target.guardianSocketOwner.closed)
      && (target.proxyBridge === null || target.guardianProxyClosed);
  }

  #guardianCgroupOperation(target, operation) {
    if (target.guardianCgroupOperation !== null) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'the original Guardian leaf already has a pending operation');
    const pending = Promise.resolve().then(operation);
    target.guardianCgroupOperation = pending;
    pending.then(() => { if (target.guardianCgroupOperation === pending) target.guardianCgroupOperation = null; },
      () => { if (target.guardianCgroupOperation === pending) target.guardianCgroupOperation = null; });
    return pending;
  }

  async #prepareGuardianLeaf(target, deadlineAtMs, signal) {
    const coordinator = readSourceOwnedBrowserKernelGuardianNativeAdmissionCoordinator(
      this.#verifyPrelaunch, this.#createProxyBridge, this.#prepareOuterTeardown, this.#attestTeardown,
    );
    const binding = Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-leaf-binding.v1',
      instanceId: target.targetId, leaseId: target.plan.leaseId,
      launchRequestSha256: target.launchRequestSha256, planSha256: target.plan.planSha256,
      deadlineAtMs, browserAuthority: false });
    const isCurrent = candidate => {
      requireAcquiring(target); this.#assertGuardianNativeCurrent();
      const admitted = readInstalledBrowserKernelGuardianLaunchAdmission(coordinator);
      return canonicalJson(candidate) === canonicalJson(binding)
        && admitted.plan.instanceId === binding.instanceId && admitted.plan.leaseId === binding.leaseId
        && admitted.grant.leaseId === binding.leaseId && admitted.plan.planSha256 === binding.planSha256
        && admitted.launchRequestSha256 === binding.launchRequestSha256
        && admitted.deadlineAtMs === binding.deadlineAtMs && admitted.browserAuthority === false
        && admitted.isCurrent() === true;
    };
    if (!isCurrent(binding)) fail('browser_kernel_firecracker_native_port_prelaunch_refused', 'Guardian leaf binding has no original current admission');
    target.guardianCgroupBinding = binding;
    const adapter = createBrowserKernelPrivateInstalledCgroupLeafAdapter(
      readInstalledBrowserKernelGuardianCgroupParentCustody(coordinator), target.targetId,
    );
    // The fixed adapter's allocation has no OS resources. Publish its one
    // lifecycle owner before prepare can acquire handles or create anything.
    target.guardianCgroupOwner = adapter.createOwner({
      authority: Object.freeze({ isCurrent }), clock: this.#clock,
      writerRetirement: Object.freeze({ isRetired: candidate =>
        canonicalJson(candidate) === canonicalJson(binding) && this.#guardianUpstreamRetired(target, binding) }),
    });
    const pending = this.#guardianCgroupOperation(target, async () => {
      requireAcquiring(target); throwIfAborted(signal);
      target.guardianCgroupAcquisitionStarted = true;
      target.guardianCgroupReceipt = await target.guardianCgroupOwner.prepare(binding);
      return true;
    });
    await interruptible(() => bounded(() => pending, deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_launch_timeout'), signal);
    requireAcquiring(target); throwIfAborted(signal); this.#assertGuardianNativeCurrent();
  }

  async #admitGuardianLeafForDispatch(target, deadlineAtMs, signal) {
    requireAcquiring(target); throwIfAborted(signal); this.#assertGuardianNativeCurrent();
    const pending = this.#guardianCgroupOperation(target, async () => {
      requireAcquiring(target); throwIfAborted(signal);
      const owner = target.guardianCgroupOwner, binding = target.guardianCgroupBinding;
      target.guardianCgroupReceipt = await owner.refreshForLaunch(target.guardianCgroupReceipt, binding);
      diagnostic(diagnosticEvent.leafRefreshed);
      requireAcquiring(target); throwIfAborted(signal);
      // Retain the handoff even if a caller timeout/cancellation wins. The
      // original operation is joined before any unlaunched cleanup choice.
      target.guardianCgroupHandoff = await owner.consumeForLaunch(target.guardianCgroupReceipt, binding);
      diagnostic(diagnosticEvent.leafConsumed);
      requireAcquiring(target); throwIfAborted(signal);
      await this.#processTracker.prepare(target.trustedPlan);
      diagnostic(diagnosticEvent.trackerPrepared);
      target.processPreparationOwned = true;
      return true;
    });
    await interruptible(() => bounded(() => pending, deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_launch_timeout'), signal);
    requireAcquiring(target); throwIfAborted(signal); this.#assertGuardianNativeCurrent();
  }

  async #recoverOuterTeardown(target, registration, processTreeSha256, deadlineAtMs) {
    if (target.lateOuterOwner !== null && target.lateOuterOwner.proof !== null) {
      const owner = target.lateOuterOwner;
      if (registration !== owner.registration || processTreeSha256 !== null
        || target.launcher !== null || target.process !== null || target.namespaceProvisioned
        || target.stagingAttestation !== null || target.guardianSocketOwner !== null) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'late outer abort proof is detached from its resource-free target');
      }
      return owner.proof;
    }
    const common = {
      targetId: target.targetId, launchRequestSha256: target.launchRequestSha256,
      planSha256: target.plan.planSha256, deadlineAtMs, browserAuthority: false,
    };
    const abort = async () => {
      const result = await bounded(() => registration.abortLifecycle(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-aborted-launch-query.v1', ...common,
      })), deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
      return checkedOuterTeardownEvidence(result.value, this.#artifactFlavor === 'guardian');
    };
    const guardian = this.#artifactFlavor === 'guardian';
    if (processTreeSha256 === null || guardian && !target.guardianRegistrationAttempted) return abort();
    try {
      const result = await bounded(() => this.#attestTeardown(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-teardown-query.v2',
        ...common, processTreeSha256,
      })), deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
      return checkedOuterTeardownEvidence(result.value, guardian);
    } catch (error) {
      const code = error && typeof error === 'object' && !types.isProxy(error)
        ? Object.getOwnPropertyDescriptor(error, 'code')?.value : null;
      if (!guardian || ![
        'browser_kernel_firecracker_outer_teardown_binding_detached',
        'browser_kernel_firecracker_outer_teardown_binding_replayed',
      ].includes(code)) throw error;
      // An attempted registration may have been rejected, or its acceptance
      // acknowledgement lost. The source-owned guardian abort operation is
      // the arbiter: it refuses if ANY guardian capability was accepted. The
      // same owned raw socket has already been independently proved closed.
      return abort();
    }
  }

  #captureLateOuterRegistration(target, raw) {
    let owner = target.lateOuterOwner;
    if (owner !== null && owner.raw !== raw) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'late outer registration changed its exact resource identity');
    }
    if (owner === null) {
      const registration = checkedOuterTeardownRegistration(raw);
      owner = { raw, registration, pending: null, proof: null };
      target.lateOuterOwner = owner;
      target.outerTeardownRegistration = registration;
    }
    return deadlineAtMs => {
      if (this.#artifactFlavor === 'guardian') {
        // Transfer this late metadata registration into the original retained
        // target instead of aborting it during the writer drain. Guardian's
        // abort must observe namespace closure, but that closure must follow
        // this drain: calling abort here would create a cleanup dependency
        // cycle. #recoverOuterTeardown still performs the exact one-use abort
        // AFTER the original namespace holder is closed. Nothing is forgotten.
        if (!target.retirement.signal.aborted || !target.namespacePrepared
          || target.namespaceCustody === null || target.namespaceProvisioned
          || target.launchAttempted || target.stagingAttestation !== null
          || target.outerTeardownRegistration !== owner.registration) {
          fail('browser_kernel_firecracker_native_port_cleanup_unproved',
            'late Guardian registration cannot transfer outside its original pre-acquisition target');
        }
        return true;
      }
      if (owner.proof !== null) return owner.proof;
      if (owner.pending !== null) return owner.pending;
      // Cancellation and timeout can both retain the same late prepare result.
      // They share one exact registration owner and one in-flight abort. A
      // positive result is retained for final cleanup, never consumed twice.
      owner.pending = settlePortOperation(() => owner.registration.abortLifecycle(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-aborted-launch-query.v1',
        targetId: target.targetId, launchRequestSha256: target.launchRequestSha256,
        planSha256: target.plan.planSha256, deadlineAtMs, browserAuthority: false,
      }))).then(result => {
        owner.proof = checkedOuterTeardownEvidence(result.value, this.#artifactFlavor === 'guardian');
        return owner.proof;
      }).finally(() => { owner.pending = null; });
      return owner.pending;
    };
  }

  async #cleanupOperation(target, operation) {
    if (target.cleanupInFlight) {
      fail('browser_kernel_firecracker_native_port_teardown_in_flight',
        'the exact target already has an in-flight cleanup operation');
    }
    target.cleanupInFlight = true;
    try { return await operation(); } finally { target.cleanupInFlight = false; }
  }

  async #closeArtifacts(target, deadlineAtMs) {
    if (target.artifactRecoveryOwner !== null) {
      const owner = target.artifactRecoveryOwner;
      const reconciled = await bounded(() => owner.reconcile(), deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout');
      const closed = await bounded(() => owner.attestClosed(), deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout');
      if (reconciled.value !== true || closed.value !== true) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'trusted artifact descriptor closure remains unproved');
      }
      // The source's rejected close promise is intentionally not retried.
      // Its verifier has positively reconciled all originally acquired FDs.
      target.trustedPlan = null;
      target.artifactRecoveryOwner = null;
      return;
    }
    if (target.trustedPlan === null) return;
    const lease = target.trustedPlan;
    await bounded(async () => {
      try { await lease.close(); } catch (error) {
        // Capture even if the outer deadline wins before this close settles.
        target.artifactRecoveryOwner ??= browserKernelFirecrackerTrustedArtifactRecoveryOwner(error);
        throw error;
      }
    }, deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
    target.trustedPlan = null;
  }

  async #closeGuardian(target, deadlineAtMs) {
    if (target.guardianSocketOwner === null) return;
    const owner = target.guardianSocketOwner;
    owner.destroy();
    await bounded(() => owner.whenClosed, deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_teardown_timeout');
    if (!owner.closed) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'the owned guardian socket has not emitted close');
    }
  }

  async #joinGuardianLauncherClosure(target, deadlineAtMs) {
    if (this.#artifactFlavor !== 'guardian' || !target.launchAttempted) return;
    if (!target.retirement.signal.aborted || target.lateResources.size !== 0) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'original launcher closure requires the sealed, drained source lifecycle');
    }
    if (target.launcherDispatchNeverEntered) {
      if (target.launcher !== null || target.launcherClosureOwner !== null) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'non-dispatch cannot replace an observed original launcher owner');
      }
      // This separate branch was latched only by consuming the exact source
      // attempt proof. It never sets a close flag or invents a close event.
      return;
    }
    if (target.launcherClosureOwner === null) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'launch was attempted without an observed original launcher closure');
    }
    await bounded(() => target.launcherClosureOwner.whenClosed, deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_teardown_timeout');
    if (!target.launcherClosureOwner.closed) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'the original launcher remains unsettled');
  }

  #destroyGuardianControlSockets(target) {
    for (const owner of target.controlSocketOwners) owner.destroy();
  }

  async #proveGuardianUpstreamWritersClosed(target, deadlineAtMs) {
    if (this.#artifactFlavor !== 'guardian' || target.jailRemoved) return;
    for (const operation of [target.guardianCgroupOperation, target.guardianResolveOperation]) {
      if (operation !== null) await bounded(() => operation.then(() => true, () => true),
        deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
    }
    if (!target.retirement.signal.aborted || target.lateResources.size !== 0) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'Guardian writer retirement requires the sealed, drained source lifecycle');
    }
    this.#destroyGuardianControlSockets(target);
    for (const owner of target.controlSocketOwners) {
      await bounded(() => owner.whenClosed, deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout');
      if (!owner.closed) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'an original control socket has not emitted close');
    }
    if (target.guardianSocketOwner !== null && !target.guardianSocketOwner.closed) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'the original Guardian socket has not emitted close');
    }
    if (target.proxyBridge !== null) {
      const closed = await bounded(() => target.proxyBridge.attestClosed(), deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout');
      if (closed.value !== true) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'the original proxy bridge has not proved closure');
      target.guardianProxyClosed = true;
    }
    if (target.launchAttempted) {
      await this.#joinGuardianLauncherClosure(target, deadlineAtMs);
    }
    target.upstreamWritersClosed = true;
  }

  async #settleGuardianLeaf(target, deadlineAtMs) {
    if (target.cgroupSettled) return;
    if (!target.upstreamWritersClosed) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'Guardian leaf cannot retire before its original upstream writers');
    const finishClose = async () => {
      const closed = await bounded(() => target.guardianLeafCloseOperation, deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout');
      if (closed.value?.handlesClosed !== true || closed.value?.leafAbsent !== true) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved', 'original Guardian leaf closure is unproved');
      }
      target.cgroupSettled = true; target.processPreparationOwned = false;
    };
    if (target.guardianLeafCloseOperation !== null) {
      // A timed-out wait cannot replace or reissue its original close. Join
      // that same operation even when it completed after the caller returned.
      await finishClose(); return;
    }
    const owner = target.guardianCgroupOwner;
    if (owner === null) {
      // This flag is set immediately before the only acquisition call, after
      // publishing the original owner. Null alone never proves nonacquisition.
      if (target.guardianCgroupAcquisitionStarted || target.launchAttempted) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved', 'Guardian leaf acquisition is unaccounted for');
      }
      target.cgroupSettled = true; return;
    }
    const handoff = target.guardianCgroupHandoff;
    if (handoff === null) {
      owner.cancel();
      target.guardianLeafCloseOperation = Promise.resolve().then(() => owner.closeUnlaunched());
      target.guardianLeafCloseOperation.catch(() => {});
    } else {
      if (!this.#guardianUpstreamRetired(target, target.guardianCgroupBinding)) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved', 'original Guardian upstream custody is not retired');
      }
      if (target.guardianLeafTerminationOperation !== null) {
        const original = await bounded(() => target.guardianLeafTerminationOperation, deadlineAtMs, this.#clock,
          'browser_kernel_firecracker_native_port_teardown_timeout');
        if (original.value?.killWriteAccepted !== true) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'original Guardian leaf termination write remains unproved');
      }
      let observed = (await bounded(() => handoff.observe(), deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout')).value;
      if (!observed.emptyObserved) {
        target.guardianLeafTerminationOperation ??= Promise.resolve().then(() => handoff.requestTermination());
        target.guardianLeafTerminationOperation.catch(() => {});
        const terminated = await bounded(() => target.guardianLeafTerminationOperation, deadlineAtMs, this.#clock,
          'browser_kernel_firecracker_native_port_teardown_timeout');
        if (terminated.value?.killWriteAccepted !== true) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'original Guardian leaf termination write is unproved');
        do {
          observed = (await bounded(() => handoff.observe(), deadlineAtMs, this.#clock,
            'browser_kernel_firecracker_native_port_teardown_timeout')).value;
          if (!observed.emptyObserved) await bounded(() => new Promise(resolve => setTimeout(resolve, 20)),
            deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
        } while (!observed.emptyObserved);
      }
      if (target.launchAttempted && !target.launcherDispatchNeverEntered) {
        // The silent-skip negative may leave an empty leaf beside a live
        // child in supervisor. Independently join every retained process birth
        // before removing the leaf; no PID signalling or pathname fallback.
        const gone = await bounded(() => this.#processTracker.attestGone(target.trustedPlan, deadlineAtMs),
          deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
        if (gone.value !== true) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'original Guardian process absence is unproved');
        target.processAbsenceProved = true;
      }
      target.guardianLeafCloseOperation = Promise.resolve().then(() => handoff.settleEmpty());
      target.guardianLeafCloseOperation.catch(() => {});
    }
    await finishClose();
  }

  async #proveGuardianWritersClosed(target, deadlineAtMs) {
    if (this.#artifactFlavor !== 'guardian' || target.jailRemoved) return;
    await this.#proveGuardianUpstreamWritersClosed(target, deadlineAtMs);
    await this.#settleGuardianLeaf(target, deadlineAtMs);
    target.writersClosed = true;
  }

  async #removeOwnedJail(target, deadlineAtMs) {
    if (this.#artifactFlavor !== 'guardian' || !target.launchAttempted) {
      return this.#removeJail(target.stagingAttestation);
    }
    checkedDeadline(deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout');
    const live = () => this.#targets.get(target.targetId) === target
      && target.retirement.signal.aborted && target.lateResources.size === 0
      && target.writersClosed && target.cgroupSettled && target.networkNamespaceReleased
      && (target.launcherDispatchNeverEntered
        ? target.launcher === null && target.launcherClosureOwner === null
        : target.launcherClosureOwner?.closed === true)
      && [...target.controlSocketOwners].every(owner => owner.closed)
      && (target.guardianSocketOwner === null || target.guardianSocketOwner.closed)
      && this.#clock() < deadlineAtMs;
    if (!live()) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'Guardian jail retirement has not joined every original source owner');
    const capability = Object.freeze({});
    GUARDIAN_JAIL_RETIREMENT_EVIDENCE.set(capability, {
      stagingAttestation: target.stagingAttestation, consumed: false, live,
    });
    try {
      return await this.#removeJail(target.stagingAttestation, capability);
    } finally {
      GUARDIAN_JAIL_RETIREMENT_EVIDENCE.delete(capability);
    }
  }

  async #connectGuardian(target, deadlineAtMs, signal) {
    requireAcquiring(target);
    throwIfAborted(signal);
    const alive = await interruptible(() => bounded(
      () => this.#processTracker.isAlive(target.process, this.#trackerPlan(target)),
      deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout',
    ), signal);
    throwIfAborted(signal);
    requireAcquiring(target);
    if (target.guardianSocketOwner !== null || target.state !== 'launching'
      || alive.value !== true) {
      diagnostic(diagnosticEvent.guardianConnectPreconditionFailed);
      fail('browser_kernel_firecracker_native_port_guest_unavailable',
        'guardian connection requires the exact live owned process');
    }
    const release = readBrowserKernelGuardianFirecrackerTrustedPlanRelease(target.trustedPlan);
    // Dial the same owned jail UDS ourselves. No external stream/path setter,
    // transport retry, or injectable dialer can mint connection provenance.
    const socket = createConnection(target.controlSocketPath);
    let resolveClosed;
    const whenClosed = new Promise(resolve => { resolveClosed = resolve; });
    const owner = { closed: false, whenClosed, destroy: () => socket.destroy() };
    target.guardianSocketOwner = owner;
    socket.on('error', () => {}); // retain a content-blind late-error drain
    socket.once('close', () => { owner.closed = true; resolveClosed(); });
    let connectionCloseFailure = null;
    const connected = new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
      socket.once('close', () => reject(connectionCloseFailure = new BrowserKernelFirecrackerNativePortError(
        'browser_kernel_firecracker_native_port_guest_unavailable', 'guardian socket closed during connection',
      )));
    });
    try {
      await interruptible(() => bounded(() => connected, deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_launch_timeout'), signal);
    } catch (error) {
      // Only the rejection actually propagated by this attempt is a failure.
      // A close after connect already settled must not emit a false site event.
      if (connectionCloseFailure !== null && error === connectionCloseFailure) {
        diagnostic(diagnosticEvent.guardianSocketConnectClosed);
      }
      throw error;
    }
    throwIfAborted(signal);
    requireAcquiring(target);
    const result = await interruptible(() => bounded(
      () => connectBrowserKernelFirecrackerGuardian(socket, {
        guestPort: target.plan.channels.guardian.port,
        deadlineAtMs,
        clock: this.#clock,
      }), deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout',
    ), signal);
    const connection = result.value;
    throwIfAborted(signal);
    requireAcquiring(target);
    const stillAlive = await interruptible(() => bounded(
      () => this.#processTracker.isAlive(target.process, this.#trackerPlan(target)),
      deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout',
    ), signal);
    throwIfAborted(signal);
    requireAcquiring(target);
    checkedDeadline(deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout');
    if (owner.closed || target.state !== 'launching' || connection.stream !== socket
      || connection.guestPort !== release.ports.guardianPort
      || stillAlive.value !== true) {
      diagnostic(diagnosticEvent.guardianTransportDetached);
      fail('browser_kernel_firecracker_native_port_guest_unavailable',
        'guardian transport is detached from its live native process');
    }
    const capability = Object.freeze({});
    const value = Object.freeze({
      schema: 'apc-browser-kernel-guardian-native-connection-evidence.v1',
      targetId: target.targetId,
      launchRequestSha256: target.launchRequestSha256,
      planSha256: target.plan.planSha256,
      processTreeSha256: target.processTreeSha256,
      imageReleaseSha256: browserKernelGuardianImageReleaseDigest(release),
      rootfsSha256: release.rootfs.sha256,
      guardianReleaseSha256: release.guardianReleaseSha256,
      guestPort: connection.guestPort,
      assignedHostPort: connection.assignedHostPort,
      proxyPort: release.ports.proxyPort,
      browserAuthority: false,
      candidateOnly: true,
    });
    GUARDIAN_CONNECTION_EVIDENCE.set(capability, Object.freeze({
      value, owner,
      live: () => this.#targets.get(target.targetId) === target,
    }));
    target.guardianConnectionCapability = capability;
    // Set before calling the observer: a callback may accept the capability
    // but its acknowledgement may be lost. Never downgrade that case to an
    // abort path which asserts no connection was registered.
    target.guardianRegistrationAttempted = true;
    const acknowledgement = await interruptible(() => bounded(() => target.outerTeardownRegistration.observeLifecycle(
      Object.freeze({
        schema: 'apc-browser-kernel-guardian-outer-connection-registration.v1',
        launchRequestSha256: target.launchRequestSha256,
        planSha256: target.plan.planSha256,
        processTreeSha256: target.processTreeSha256,
        connectionCapability: capability,
        deadlineAtMs,
        browserAuthority: false,
      }),
    ), deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout'), signal);
    checkedLifecycleAcknowledgement(acknowledgement.value, 'outer guardian connection registration');
    throwIfAborted(signal);
    requireAcquiring(target);
    if (owner.closed) {
      diagnostic(diagnosticEvent.guardianSocketHandoffClosed);
      fail('browser_kernel_firecracker_native_port_guest_unavailable',
        'guardian socket closed before native handoff');
    }

    // The raw socket never leaves this lexical scope. The CONNECT helper left
    // it paused; install the sole framed reader before explicitly resuming it.
    target.guardianChannelFactory = (admissionCoordinator, bootstrapSource, workerSession = false) => {
      let channel = null;
      let port = null;
      let teardownCandidateReceived = false;
      let sessionState = 'new';
      const rootResults = workerSession ? createBrowserKernelGuardianRootResultSequence() : null;
      const quarantine = () => {
        sessionState = 'retired';
        if (port !== null) GUARDIAN_WORKER_SESSION_INITIALIZATIONS.delete(port);
        if (port !== null) GUARDIAN_WORKER_SESSION_CURRENT.delete(port);
        rootResults?.close();
        if (this.#targets.get(target.targetId) !== target || teardownCandidateReceived) return;
        // There is no usable guardian after a failed one-shot handoff. Retire
        // ordinary worker traffic immediately, but retain every native owner
        // for the caller's exact emergencyStop/recoverFailedLaunch drain.
        // Quarantine is not a claim that any process has exited.
        if (target.state === 'running' && !target.cleanupInFlight) target.state = 'quarantined';
        try { target.stream?.destroy(); } catch { /* exact native cleanup retains it */ }
      };
      // An idle peer can disappear between requests. Quarantine immediately,
      // without waiting for another caller operation to discover the loss.
      socket.once('close', quarantine);
      socket.once('error', quarantine);
      socket.once('end', quarantine);
      const requireOwnedConnection = () => {
        if (this.#targets.get(target.targetId) !== target || target.state !== 'running'
          || target.retirement.signal.aborted || target.cleanupInFlight || owner.closed || socket.destroyed) {
          fail('browser_kernel_firecracker_native_port_evidence_invalid',
            'guardian channel native connection is retired or closed');
        }
      };
      try {
        requireOwnedConnection();
        if (workerSession && !isInstalledBrowserKernelGuardianWorkerBootstrapSource(bootstrapSource)) {
          fail('browser_kernel_firecracker_native_port_evidence_invalid',
            'guardian worker session requires its exact installed bootstrap source');
        }
        const admission = readInstalledBrowserKernelGuardianLaunchAdmission(admissionCoordinator);
        const components = Object.freeze({
          workerImageSha256: release.rootfs.sha256,
          browserBinarySha256: release.release.chromiumSha256,
          controllerSha256: release.release.controllerSha256,
          contractSha256: release.release.contractSha256,
        });
        if (admission.launchRequestSha256 !== target.launchRequestSha256
          || admission.plan.planSha256 !== target.plan.planSha256
          || admission.plan.instanceId !== target.targetId
          || admission.plan.leaseId !== target.plan.leaseId
          || admission.grant.leaseId !== target.plan.leaseId
          || admission.grant.imageSha256 !== release.rootfs.sha256
          || admission.grant.componentSetSha256 !== sha256(canonicalJson(components))
          || admission.guestResourcePolicy?.flowGrantSha256 !== admission.grant.flowGrantSha256
          || admission.deadlineAtMs !== deadlineAtMs
          || admission.browserAuthority !== false || admission.isCurrent() !== true) {
          fail('browser_kernel_firecracker_native_port_evidence_invalid',
            'guardian channel admission differs from the original native launch');
        }
        checkedDeadline(deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout');
        channel = new BrowserKernelGuardianChannel({
          stream: socket,
          binding: Object.freeze({
            leaseId: target.plan.leaseId,
            targetBindingSha256: target.launchRequestSha256,
            planSha256: target.plan.planSha256,
            components,
            guardianBinarySha256: release.release.guardianSha256,
            guardianReleaseSha256: release.guardianReleaseSha256,
            transport: Object.freeze({ hostCid: 2, hostPort: connection.assignedHostPort,
              guestPort: connection.guestPort, proxyPort: release.ports.proxyPort }),
            guestResourcePolicy: admission.guestResourcePolicy,
          }),
          // The launch timeout is not the execution lease. Capture the latter
          // from original allocator authority, without minting a fresh lease.
          executionDeadlineAtMs: admission.grant.expiresAtMs,
          teardownBudgetMs: BROWSER_KERNEL_GUARDIAN_CHANNEL_LIMITS.cleanupMs,
          clock: PLATFORM_DATE_NOW,
        });
        const requireAuthority = () => {
          requireOwnedConnection();
          if (admission.isCurrent() !== true) {
            fail('browser_kernel_firecracker_native_port_evidence_invalid',
              'guardian channel execution authority is retired');
          }
          if (workerSession) {
            const flowBinding = readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding(bootstrapSource);
            if (flowBinding.leaseId !== admission.grant.leaseId
              || flowBinding.targetBindingSha256 !== admission.launchRequestSha256
              || flowBinding.planSha256 !== admission.plan.planSha256
              || flowBinding.proxyTrustSpkiSha256Base64 !== bootstrapSource.expectation.proxyTrustSpkiSha256Base64
              || flowBinding.proxyTrustSpkiSha256Base64 === null
              || flowBinding.candidateOnly !== true || flowBinding.browserAuthority !== false) {
              fail('browser_kernel_firecracker_native_port_evidence_invalid',
                'guardian bootstrap differs from its flow-owned proxy and launch');
            }
          }
        };
        const dispatch = async (method, request, teardown = false) => {
          try {
            if (teardown) requireOwnedConnection(); else requireAuthority();
            const candidate = await channel[method](request);
            if (teardown) requireOwnedConnection(); else requireAuthority();
            // Isolated root-result parsing may retain historical v2, but this
            // current product-worker session requires v3 initialization and
            // v6 root-owned birth/execution/lease/resource/endpoint/sandbox observations.
            if (workerSession && candidate.result.schema !== (method === 'initialize'
              ? 'apc-browser-kernel-guardian-initialized.v3'
              : teardown
                ? 'apc-browser-kernel-guardian-browser-settlement.v6'
                : 'apc-browser-kernel-guardian-postlaunch.v6')) {
              fail('browser_kernel_firecracker_native_port_evidence_invalid',
                'guardian worker session requires current root observations');
            }
            const result = rootResults === null ? candidate : Object.freeze({
              ...candidate, rootFacts: rootResults[method](candidate.result),
            });
            // The framed reply remains guardian_unverified_candidate. Native
            // socket provenance alone does not validate census or containment.
            if (teardown) teardownCandidateReceived = true;
            return result;
          } catch (error) { quarantine(); channel.close(); throw error; }
        };
        const requireSessionState = expected => {
          if (sessionState !== expected) {
            fail('browser_kernel_firecracker_native_port_evidence_invalid',
              'guardian worker session operation is out of sequence');
          }
        };
        const initializeWorker = async () => {
          try {
            requireSessionState('new');
            // Reserve before the first await, including before the framed
            // query. A concurrent/repeated request can never issue a frame.
            sessionState = 'initializing';
            const initialized = await dispatch('initialize', { deadlineAtMs });
            requireSessionState('initializing');
            requireAuthority();
            const flowBinding = readSourceOwnedBrowserKernelGuardianWorkerBootstrapBinding(bootstrapSource);
            const initialization = Object.freeze({
              schema: 'apc-browser-kernel-guardian-worker-session-initialization.v1',
              targetId: target.targetId,
              leaseId: admission.grant.leaseId,
              targetBindingSha256: admission.launchRequestSha256,
              planSha256: admission.plan.planSha256,
              processTreeSha256: target.processTreeSha256,
              proxyTrustSpkiSha256Base64: flowBinding.proxyTrustSpkiSha256Base64,
              initialized: initialized.rootFacts,
              candidateOnly: true,
              browserAuthority: false,
            });
            const initializationProof = Object.freeze({
              admissionCoordinator,
              bootstrapSource,
              value: initialization,
              assertCurrent: () => {
                if (sessionState !== 'initializing') {
                  fail('browser_kernel_firecracker_native_port_evidence_invalid',
                    'guardian worker session initialization is no longer pending');
                }
                requireOwnedConnection();
                requireAuthority();
              },
            });
            GUARDIAN_WORKER_SESSION_INITIALIZATIONS.set(port, initializationProof);
            const registered = registerSourceOwnedBrowserKernelGuardianWorkerSession(
              this.#verifyPrelaunch, this.#createProxyBridge,
              this.#prepareOuterTeardown, this.#attestTeardown,
              port, bootstrapSource,
            );
            if (registered !== true || GUARDIAN_WORKER_SESSION_INITIALIZATIONS.has(port)) {
              fail('browser_kernel_firecracker_native_port_evidence_invalid',
                'guardian worker initialization was not consumed by its exact outer owner');
            }
            requireSessionState('initializing');
            requireAuthority();
            const context = Object.freeze({
              request: Object.freeze({
                schema: 'apc-browser-kernel-target-launch-request.v1',
                grant: admission.grant,
                launchRequestSha256: admission.launchRequestSha256,
                deadlineAtMs: admission.deadlineAtMs,
                privateTransport: 'single_duplex_stream',
                externalListenerCount: 0,
                candidateOnly: true,
              }),
              plan: admission.plan,
            });
            // Retain a pending original write on the native owner too. Stream
            // destroy or a caller timeout is not the write callback settling.
            // This is a settlement-only owner, not a synthetic no-op disposer.
            // Only the original write or its source-owned drain can release it.
            const pending = beginLateResource(target, 'guardian worker bootstrap write', null);
            try {
              await bootstrapSource.write(target.stream, context);
              releaseLateResource(pending);
            } catch (error) {
              const recovery = browserKernelGuardianWorkerBootstrapSourceRecoveryOwner(error);
              if (recovery === null) releaseLateResource(pending);
              else recovery.drain().then(
                () => releaseLateResource(pending),
                () => { /* retain exact pending owner if settlement is unproved */ },
              );
              throw error; // Preserve the original error's opaque recovery owner.
            }
            requireSessionState('initializing');
            requireAuthority();
            sessionState = 'ready';
            return Object.freeze({ ...initialized, workerBootstrapWriteSettled: true });
          } catch (error) { quarantine(); channel.close(); throw error; }
        };
        const dispatchWorkerObservation = async (method, request, teardown, argumentCount) => {
          try {
            if (argumentCount !== 1) fail('browser_kernel_firecracker_native_port_shape_invalid',
              'guardian worker observation accepts exactly one deadline request');
            requireSessionState(teardown ? 'observed' : 'ready');
            sessionState = teardown ? 'settling' : 'observing';
            const result = await dispatch(method, request, teardown);
            requireSessionState(teardown ? 'settling' : 'observing');
            sessionState = teardown ? 'settled' : 'observed';
            return result;
          } catch (error) { quarantine(); channel.close(); throw error; }
        };
        port = Object.freeze({
          initialize(...args) {
            if (args.length !== 0) {
              quarantine();
              channel.close();
              return Promise.reject(new BrowserKernelFirecrackerNativePortError(
                'browser_kernel_firecracker_native_port_shape_invalid', 'guardian initialize accepts no configuration'));
            }
            return workerSession ? initializeWorker() : dispatch('initialize', { deadlineAtMs });
          },
          observePostlaunch(...args) {
            return workerSession
              ? dispatchWorkerObservation('observePostlaunch', args[0], false, args.length)
              : dispatch('observePostlaunch', args[0]);
          },
          // Cleanup deliberately does not require execution authority still
          // live. Its immutable ceiling remains enforced by the channel.
          observeTeardown(...args) {
            return workerSession
              ? dispatchWorkerObservation('observeTeardown', args[0], true, args.length)
              : dispatch('observeTeardown', args[0], true);
          },
          close(...args) {
            quarantine();
            channel.close();
            if (args.length !== 0) fail('browser_kernel_firecracker_native_port_shape_invalid',
              'guardian close accepts no configuration');
          },
        });
        if (workerSession) GUARDIAN_WORKER_SESSION_CURRENT.set(port, Object.freeze({
          admissionCoordinator, bootstrapSource,
          assertCurrent() { requireSessionState('observed'); requireAuthority(); },
        }));
        requireAuthority();
        socket.resume();
        requireOwnedConnection();
        return port;
      } catch (error) {
        quarantine();
        channel?.close();
        // NativePort retains the original close observer and cleanup owner;
        // destroy is never substituted for an observed close event.
        owner.destroy();
        throw error;
      }
    };
  }

  async #disposeLateResources(target, deadlineAtMs) {
    let complete = true;
    for (const resource of [...target.lateResources]) {
      if (resource.state === 'pending' || resource.disposer === null) {
        complete = false;
        continue;
      }
      try {
        if (resource.disposalPending === null) {
          // Timeout only stops this wait. It must not duplicate a still-running
          // disposer. Reconcile its original completion even between retries.
          checkedDeadline(deadlineAtMs, this.#clock,
            'browser_kernel_firecracker_native_port_teardown_timeout');
          resource.state = 'disposing';
          resource.disposalPending = settlePortOperation(() => resource.disposer(deadlineAtMs)).then(
            () => { resource.state = 'disposed'; releaseLateResource(resource); },
            error => {
              resource.state = 'failed';
              resource.disposalPending = null; // Actual rejection, not timeout.
              throw error;
            },
          );
        }
        await bounded(
          () => resource.disposalPending,
          deadlineAtMs, this.#clock,
          'browser_kernel_firecracker_native_port_teardown_timeout',
        );
      } catch {
        // Keep the source-captured disposer and exact target binding for the
        // only permitted retry path: emergencyStop/recoverFailedLaunch.
        complete = false;
      }
    }
    return complete && target.lateResources.size === 0;
  }

  async #connectControl(target, deadlineAtMs, signal) {
    // The outer deadline can expire without the operator signal changing.
    // Retirement aborts this retry loop independently of that caller signal.
    // The caller signal is a checked facade, not a raw AbortSignal. Subscribe
    // through its captured intrinsic methods rather than trusting its brand.
    const cancellation = new AbortController();
    const cancel = () => cancellation.abort();
    signal.addEventListener('abort', cancel, { once: true });
    target.retirement.signal.addEventListener('abort', cancel, { once: true });
    try {
      if (signal.aborted || target.retirement.signal.aborted) cancel();
      return await this.#acquireControl(target, deadlineAtMs, checkedAbortSignal(cancellation.signal));
    } finally {
      signal.removeEventListener('abort', cancel);
      target.retirement.signal.removeEventListener('abort', cancel);
    }
  }

  async #acquireControl(target, deadlineAtMs, signal) {
    let lastError;
    const maxAttempts = Math.max(1, Math.ceil((deadlineAtMs - this.#clock()) / 20));
    for (let attempt = 0; attempt < maxAttempts && this.#clock() < deadlineAtMs;
      attempt += 1) {
      throwIfAborted(signal);
      requireAcquiring(target);
      const alive = await interruptible(() => bounded(
        () => this.#processTracker.isAlive(target.process, this.#trackerPlan(target)),
        deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_launch_timeout',
      ), signal);
      if (alive.value !== true) {
        diagnostic(diagnosticEvent.controlGuestProcessUnavailable);
        fail(
          'browser_kernel_firecracker_native_port_guest_unavailable',
          'Firecracker exited before its guest control channel became available',
        );
      }
      throwIfAborted(signal);
      requireAcquiring(target);
      let socket;
      let controlOwner = null;
      try {
        const lateSocket = beginLateResource(
          target,
          'late Firecracker control socket',
          value => lateDestroyer(value, 'late Firecracker control socket'),
        );
        const socketResult = await interruptible(
          () => this.#connect(target.controlSocketPath, {
            signal,
            ...(this.#artifactFlavor === 'guardian' ? {
              onCreated: socket => {
                controlOwner = socketClosureOwner(socket);
                target.controlSocketOwners.add(controlOwner);
              },
            } : {}),
          }),
          signal,
          lateSocket,
        );
        throwIfAborted(signal);
        adoptLateResource(lateSocket);
        socket = socketResult.value;
      } catch (error) {
        if (signal.aborted) {
          socket?.destroy?.();
          throwIfAborted(signal);
        }
        if (this.#artifactFlavor === 'guardian') {
          // No replacement while an original dial's physical closure is
          // unknown. A local throw before ownership is not boot-wait evidence.
          if (controlOwner === null) throw error;
          await this.#awaitControlClosed(controlOwner, deadlineAtMs, signal);
        }
        lastError = error;
        await controlRetryDelay(signal);
        continue;
      }
      let lateStream = null;
      try {
        lateStream = beginLateResource(
          target,
          'late Firecracker control stream',
          value => lateDestroyer(value, 'late Firecracker control stream'),
        );
        const streamResult = await interruptible(
          async () => {
            if (this.#artifactFlavor !== 'guardian') return connectBrowserKernelFirecrackerControl(socket, {
              guestPort: target.plan.channels.control.port,
              timeoutMs: Math.max(1, Math.min(10_000, deadlineAtMs - this.#clock())),
            });
            const candidate = await connectBrowserKernelGuardianControlReady(socket, {
              guestPort: target.plan.channels.control.port, deadlineAtMs, clock: this.#clock,
            });
            // Unwrap inside the original acquisition so cancellation/late
            // settlement retains the actual stream's disposer, not metadata.
            return candidate.stream;
          },
          signal,
          lateStream,
        );
        throwIfAborted(signal);
        adoptLateResource(lateStream);
        const stream = streamResult.value;
        return portResultEnvelope(stream);
      } catch (error) {
        // A settled but unadopted stream belongs to the late-resource ledger.
        // A still-pending handshake must be interrupted to settle its original
        // operation; a destroy request alone never releases that ticket.
        if (lateStream === null || !['settled', 'ready'].includes(lateStream.state)) socket.destroy();
        if (signal.aborted) throwIfAborted(signal);
        if (error?.code !== 'browser_kernel_firecracker_native_vsock_unavailable') throw error;
        if (this.#artifactFlavor === 'guardian') {
          await this.#awaitControlClosed(controlOwner, deadlineAtMs, signal);
        }
        lastError = error;
        await controlRetryDelay(signal);
      }
    }
    if (lastError === undefined || lastError === null) {
      diagnostic(diagnosticEvent.controlGuestDeadlineUnavailable);
    }
    throw lastError ?? new BrowserKernelFirecrackerNativePortError(
      'browser_kernel_firecracker_native_port_guest_unavailable',
      'guest control channel did not become available',
    );
  }

  async #awaitControlClosed(owner, deadlineAtMs, signal) {
    if (owner === null) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'original Guardian control socket owner is absent');
    owner.destroy();
    await interruptible(() => bounded(() => owner.whenClosed, deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_cleanup_unproved'), signal);
    throwIfAborted(signal);
    if (!owner.closed) fail('browser_kernel_firecracker_native_port_cleanup_unproved',
      'original Guardian control socket closure is unproved');
  }

  async launch(value, optionsValue = {}) {
    const options = snapshotBrowserKernelExactShallowRecord(optionsValue, ['signal'], {
      fail,
      code: 'browser_kernel_firecracker_native_port_configuration_invalid',
      field: 'native launch options',
    });
    const cancellation = checkedAbortSignal(options.signal);
    throwIfAborted(cancellation);
    const input = checkedLaunch(value, this.#clock());
    let plan = input.plan;
    if (this.#targets.has(plan.instanceId)) {
      fail(
        'browser_kernel_firecracker_native_port_target_replayed',
        'native target identifier is already reserved or quarantined',
      );
    }
    // Claim the source-created instance ID before the first asynchronous
    // operation. A competing reentrant call must never share a jail/cgroup
    // cleanup domain with this launch.
    const target = {
      targetId: plan.instanceId,
      launchRequestSha256: input.launchRequestSha256,
      processTreeSha256: null,
      plan,
      launcher: null,
      process: null,
      proxyBridge: null,
      controlSocketPath: null,
      stream: null,
      state: 'launching',
      terminated: false,
      namespaceProvisioned: false,
      namespacePrepared: false,
      namespaceCustody: null,
      networkNamespaceReleased: false,
      jailRemoved: false,
      networkNamespaceIdentity: null,
      networkNamespaceAttestation: null,
      launchHandle: null,
      evidenceEligible: false,
      guardianEvidenceEligible: false,
      outerTeardownRegistration: null,
      stagingAttestation: null,
      trustedPlan: null,
      artifactRecoveryOwner: null,
      processPreparationOwned: false,
      processAbsenceProved: false,
      cleanupInFlight: false,
      lateOuterOwner: null,
      guardianSocketOwner: null,
      controlSocketOwners: new Set(),
      launcherClosureOwner: null,
      launcherDispatchNeverEntered: false,
      launchAttempted: false,
      cgroupSettled: false,
      guardianCgroupOwner: null,
      guardianCgroupBinding: null,
      guardianCgroupReceipt: null,
      guardianCgroupHandoff: null,
      guardianCgroupOperation: null,
      guardianCgroupAcquisitionStarted: false,
      guardianLeafCloseOperation: null,
      guardianLeafTerminationOperation: null,
      guardianResolveOperation: null,
      guardianProxyClosed: false,
      upstreamWritersClosed: false,
      writersClosed: false,
      guardianConnectionCapability: null,
      guardianRegistrationAttempted: false,
      guardianChannelFactory: null,
      retirement: new AbortController(),
      lateResources: new Set(),
    };
    this.#targets.set(plan.instanceId, target);
    let admitted;
    try {
      admitted = this.#verifyPrelaunch(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-prelaunch.v1',
        launchRequestSha256: input.launchRequestSha256,
        planSha256: plan.planSha256,
        deadlineAtMs: input.deadlineAtMs,
        browserAuthority: false,
      }));
      if (admitted !== true) {
        fail('browser_kernel_firecracker_native_port_prelaunch_refused', 'prelaunch evidence was refused');
      }
      throwIfAborted(cancellation);
      this.#assertGuardianNativeCurrent();
    } catch (error) {
      this.#targets.delete(plan.instanceId);
      throw error;
    }
    let namespaceProvisioned = false;
    const proxySocketPath = join(plan.jailRoot, `v.sock_${plan.channels.proxy.port}`);
    const controlSocketPath = join(plan.jailRoot, 'v.sock');
    let proxyBridge = null;
    let child = null;
    let launcherSpawned = false;
    let runtimeProcess = null;
    let processTreeSha256 = null;
    let netnsIdentity = null;
    let netnsAttestation = null;
    let sourceOwnedProxyBridge = false;
    let processPreparationOwned = false;
    let stream = null;
    let outerTeardownRegistration = null;
    let networkNamespaceReleased = false;
    let jailRemoved = false;
    let stagingAttestation = null;
    let trustedPlan = null;
    try {
      trustedPlan = await openBrowserKernelFirecrackerTrustedPlan(plan, {
        trustedArtifactSource: this.#trustedArtifactSource,
      });
      target.trustedPlan = trustedPlan;
      plan = readBrowserKernelFirecrackerTrustedPlan(trustedPlan);
      this.#assertGuardianNativeCurrent();
      if (plan.instanceId !== target.targetId
        || plan.targetBindingSha256 !== input.launchRequestSha256) {
        fail(
          'browser_kernel_firecracker_native_port_launch_invalid',
          'trusted plan capability is detached from the exact launch request',
        );
      }
      target.plan = plan;
      target.trustedPlan = trustedPlan;
      if (this.#artifactFlavor === 'guardian') {
        // The record comes from the already pinned, source-owned plan. A
        // startup marker is not authority and cannot negotiate a legacy image
        // into compatibility. Reject before leaf/namespace/staging/spawn work.
        requireBrowserKernelGuardianStartupRelease(
          readBrowserKernelGuardianFirecrackerTrustedPlanRelease(trustedPlan));
        this.#guardianPlanTargets.set(trustedPlan, target);
        await this.#prepareGuardianLeaf(target, input.deadlineAtMs, cancellation);
        // Synchronous no-resource preparation publishes the original opaque
        // owner before outer preparation and before native acquisition.
        target.namespaceCustody = this.#networkNamespace.prepare(trustedPlan);
        target.namespacePrepared = true;
      }
      const lateOuterRegistration = beginLateResource(
        target,
        'late outer teardown registration',
        value => this.#captureLateOuterRegistration(target, value),
      );
      const lateOuterRegistrationTimeout = beginLateResource(
        target,
        'timed-out outer teardown registration',
        lateOuterRegistration.captureDisposer,
      );
      const outerTeardownRegistrationResult = await interruptible(
          () => bounded(
            () => this.#prepareOuterTeardown(Object.freeze({
              schema: this.#artifactFlavor === 'guardian'
                ? 'apc-browser-kernel-firecracker-outer-teardown-binding.v2'
                : 'apc-browser-kernel-firecracker-outer-teardown-binding.v1',
              plan,
              ...(this.#artifactFlavor === 'guardian' ? { namespaceCustody: target.namespaceCustody } : {}),
              launchRequestSha256: input.launchRequestSha256,
              deadlineAtMs: input.deadlineAtMs,
              expiresAtMs: this.#clock() + MAX_OUTER_TEARDOWN_BINDING_MS,
              browserAuthority: false,
            }), Object.freeze({ signal: target.retirement.signal })),
            input.deadlineAtMs,
            this.#clock,
            'browser_kernel_firecracker_native_port_launch_timeout',
            { lateResource: lateOuterRegistrationTimeout },
          ),
          cancellation,
          lateOuterRegistration,
        );
      const checkedRegistration = checkedOuterTeardownRegistration(
        outerTeardownRegistrationResult.value,
      );
      throwIfAborted(cancellation);
      adoptLateResource(lateOuterRegistration);
      adoptLateResource(lateOuterRegistrationTimeout);
      outerTeardownRegistration = checkedRegistration;
      let executableSpec;
      try {
        throwIfAborted(cancellation);
        this.#assertGuardianNativeCurrent();
        await this.#networkNamespace.provision(trustedPlan);
        namespaceProvisioned = true;
        target.namespaceProvisioned = true;
        throwIfAborted(cancellation);
        this.#assertGuardianNativeCurrent();
        netnsAttestation = this.#networkNamespace.attestation(trustedPlan);
        if (!netnsAttestation || typeof netnsAttestation !== 'object') {
          fail('browser_kernel_firecracker_native_port_launch_invalid',
            'source-owned network namespace attestation is detached');
        }
        netnsIdentity = netnsAttestation.kernelIdentity;
        if (typeof netnsIdentity !== 'string' || netnsIdentity.length < 1) {
          fail('browser_kernel_firecracker_native_port_launch_invalid',
            'source-owned network namespace identity is invalid');
        }
        // Candidate namespace managers historically expose only their kernel
        // identity here. The fuller exact state is a requirement only for the
        // installed lane that may later publish source-native evidence.
        if ((this.#installedEvidenceEligible || this.#artifactFlavor === 'guardian')
          && (netnsAttestation.instanceId !== plan.instanceId
          || netnsAttestation.planSha256 !== plan.planSha256
          || netnsAttestation.loopbackInterfaceCount !== 1
          || netnsAttestation.nonLoopbackInterfaceCount !== 0
          || netnsAttestation.routeCount !== 0
          || netnsAttestation.browserAuthority !== false)) {
          fail('browser_kernel_firecracker_native_port_launch_invalid',
            'installed network namespace attestation is detached');
        }
        throwIfAborted(cancellation);
        stagingAttestation = await this.#stage(plan, { trustedPlan });
        target.stagingAttestation = stagingAttestation;
        if (this.#artifactFlavor === 'guardian') diagnostic(diagnosticEvent.artifactsStaged);
        throwIfAborted(cancellation);
        this.#assertGuardianNativeCurrent();
        const lateProxyBridge = beginLateResource(
          target,
          'late Firecracker proxy bridge',
          value => {
            const bridge = checkedProxyBridge(value, proxySocketPath, plan.planSha256);
            if (this.#artifactFlavor === 'guardian'
              && !isSourceOwnedBrowserKernelFirecrackerProxyBridge(value)) {
              fail('browser_kernel_firecracker_native_port_cleanup_unproved',
                'late Guardian proxy bridge lacks its original source owner');
            }
            return async () => {
              await bridge.close();
              if (this.#artifactFlavor === 'guardian' && await bridge.attestClosed() !== true) {
                fail('browser_kernel_firecracker_native_port_cleanup_unproved',
                  'late Guardian proxy bridge closure remains unproved');
              }
            };
          },
          this.#artifactFlavor === 'guardian' ? error => {
            const owner = browserKernelFirecrackerProxyBridgeRecoveryOwner(error);
            if (owner === null) return null;
            return async () => {
              await owner.destroy();
              if (await owner.attestClosed() !== true) fail(
                'browser_kernel_firecracker_native_port_cleanup_unproved',
                'rejected Guardian proxy acquisition retains its original owner',
              );
            };
          } : null,
        );
        // Keep the getter-safe caller facade inside NativePort. Typed native
        // callbacks receive our actual AbortSignal, sealed on every retirement
        // (including caller cancellation) before original-resource cleanup.
        const proxyBridgeResult = await interruptible(
          () => this.#createProxyBridge(Object.freeze({
            schema: 'apc-browser-kernel-firecracker-proxy-bridge-request.v1',
            socketPath: proxySocketPath,
            launchRequestSha256: input.launchRequestSha256,
            planSha256: plan.planSha256,
            ownerUid: plan.uid,
            ownerGid: plan.gid,
            deadlineAtMs: input.deadlineAtMs,
            browserAuthority: false,
          }), { signal: target.retirement.signal }),
          cancellation,
          lateProxyBridge,
        );
        const rawProxyBridge = proxyBridgeResult.value;
        const checkedBridge = checkedProxyBridge(rawProxyBridge, proxySocketPath, plan.planSha256);
        throwIfAborted(cancellation);
        adoptLateResource(lateProxyBridge);
        proxyBridge = checkedBridge;
        sourceOwnedProxyBridge = isSourceOwnedBrowserKernelFirecrackerProxyBridge(
          rawProxyBridge,
        );
        if (this.#artifactFlavor === 'guardian' && !sourceOwnedProxyBridge) {
          fail('browser_kernel_firecracker_native_port_proxy_detached',
            'guardian requires the source-owned proxy bridge');
        }
        throwIfAborted(cancellation);
        this.#assertGuardianNativeCurrent();
        if (this.#artifactFlavor !== 'guardian') {
          await this.#processTracker.prepare(this.#trackerPlan(target));
          processPreparationOwned = true;
          target.processPreparationOwned = true;
        }
        throwIfAborted(cancellation);
        this.#assertGuardianNativeCurrent();
        executableSpec = await trustedPlan.inheritedExecutableSpec(
          stagingAttestation?.launchExecutable,
        );
        if (this.#artifactFlavor === 'guardian') {
          diagnostic(diagnosticEvent.leafAdmitting);
          await this.#admitGuardianLeafForDispatch(target, input.deadlineAtMs, cancellation);
          diagnostic(diagnosticEvent.leafAdmitted);
          processPreparationOwned = true;
        }
        throwIfAborted(cancellation);
        this.#assertGuardianNativeCurrent();
        target.launchAttempted = true;
        if (this.#artifactFlavor !== 'candidate') {
          try {
            child = this.#spawn(executableSpec);
          } catch (error) {
            if (this.#artifactFlavor === 'guardian') {
              try {
                target.launcherDispatchNeverEntered = consumeBrowserKernelGuardianJailerNonDispatchEvidence(
                  error, this.#spawn, executableSpec,
                ) === true;
              } catch { /* Unknown or entered dispatch retains original recovery debt. */ }
            }
            throw error;
          }
        } else {
          const invocation = consumeBrowserKernelFirecrackerInheritedExecutableSpec(
            executableSpec,
          );
          child = this.#spawn(
            invocation.executable,
            invocation.argv,
            {
              env: {},
              stdio: [...invocation.stdio],
              windowsHide: true,
            },
          );
        }
        // From the instant spawn returns APC owns a possibly-live launcher.
        // Settle the bounded spawn/error handshake before observing a
        // cancellation: otherwise cleanup could remove an empty prepared
        // cgroup just before a delayed jailer attaches to or recreates it.
        launcherSpawned = true;
        if (this.#artifactFlavor === 'guardian') target.launcherClosureOwner = launcherClosureOwner(child);
        child = await spawnedProcess(child, input.deadlineAtMs, this.#clock);
        throwIfAborted(cancellation);
        let guardianLauncherLifetime = null;
        if (this.#artifactFlavor === 'guardian') {
          // The transient Jailer may already be absent from /proc. Join the
          // original source-owned lifetime instead of racing a late PID read.
          // Close is stronger than exit; the producer separately checks the
          // original terminal pair and exact consumed descriptor provenance.
          if (target.launcherClosureOwner === null) fail(
            'browser_kernel_firecracker_native_port_process_invalid', 'original Guardian launcher owner is missing');
          await bounded(() => target.launcherClosureOwner.whenClosed, input.deadlineAtMs, this.#clock,
            'browser_kernel_firecracker_native_port_launch_timeout');
          throwIfAborted(cancellation);
          guardianLauncherLifetime = claimBrowserKernelGuardianJailerLifetimeEvidence(child, this.#spawn, executableSpec);
        }
        const jailerRegistrationResult = await bounded(
          () => outerTeardownRegistration.observeLifecycle(Object.freeze({
            ...(this.#artifactFlavor === 'guardian' ? {
              schema: 'apc-browser-kernel-guardian-outer-launcher-registration.v1',
              launcherLifetime: guardianLauncherLifetime,
            } : {
              schema: 'apc-browser-kernel-firecracker-outer-jailer-registration.v1', pid: child.pid,
            }),
            launchRequestSha256: input.launchRequestSha256,
            planSha256: plan.planSha256,
            deadlineAtMs: input.deadlineAtMs,
            browserAuthority: false,
          })),
          input.deadlineAtMs, this.#clock,
          'browser_kernel_firecracker_native_port_launch_timeout',
        );
        checkedLifecycleAcknowledgement(
          jailerRegistrationResult.value, 'outer jailer registration',
        );
        throwIfAborted(cancellation);
        const resolveProcess = () => this.#processTracker.resolve(
          this.#trackerPlan(target), child, netnsIdentity, input.deadlineAtMs,
        );
        let resolveOperation = resolveProcess;
        if (this.#artifactFlavor === 'guardian') {
          const pending = Promise.resolve().then(resolveProcess);
          target.guardianResolveOperation = pending;
          pending.then(() => { target.guardianResolveOperation = null; },
            () => { target.guardianResolveOperation = null; });
          resolveOperation = () => pending;
        }
        const runtimeProcessResult = await interruptible(resolveOperation, cancellation);
        runtimeProcess = runtimeProcessResult.value;
        if (runtimeProcess.executableSha256 !== executableSpec.firecrackerSha256) {
          fail(
            'browser_kernel_firecracker_native_port_process_invalid',
            'the running Firecracker digest differs from its verified descriptor',
          );
        }
        throwIfAborted(cancellation);
      } catch (error) {
        // Observe before finally can replace this error. The synchronous,
        // nonthrowing private sink never changes propagation or authority.
        diagnostic(diagnosticEvent.nativeLaunchPrimaryFailed, error);
        throw error;
      } finally {
        if (stagingAttestation?.launchExecutable) {
          try {
            await retireBrowserKernelFirecrackerLaunchExecutable(
              stagingAttestation.launchExecutable,
            );
          } catch (error) {
            diagnostic(diagnosticEvent.nativeLaunchExecutableRetirementFailed, error);
            throw error; // Preserve the existing finally-error precedence.
          }
        }
      }
      const targetId = plan.instanceId;
      processTreeSha256 = sha256(
        [
          'APC-BROWSER-KERNEL-FIRECRACKER-PROCESS-TREE-V3', targetId,
          plan.planSha256, String(runtimeProcess.pid), runtimeProcess.startTimeTicks,
          runtimeProcess.executablePath, runtimeProcess.executableDevice,
          runtimeProcess.executableInode, runtimeProcess.executableSha256,
          executableSpec.jailerIdentitySha256,
          executableSpec.firecrackerIdentitySha256,
          executableSpec.firecrackerStagingIdentitySha256,
          runtimeProcess.expectedCgroup, runtimeProcess.networkNamespaceIdentity,
        ].join('\0'),
      );
      const processRegistrationResult = await bounded(
        () => outerTeardownRegistration.observeLifecycle(Object.freeze({
          schema: 'apc-browser-kernel-firecracker-outer-process-registration.v1',
          targetId: plan.instanceId,
          launchRequestSha256: input.launchRequestSha256,
          planSha256: plan.planSha256,
          processTreeSha256,
          pid: runtimeProcess.pid,
          deadlineAtMs: input.deadlineAtMs,
          browserAuthority: false,
        })),
        input.deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_launch_timeout',
      );
      checkedLifecycleAcknowledgement(
        processRegistrationResult.value, 'outer process-tree registration',
      );
      Object.assign(target, {
        processTreeSha256, plan, launcher: child, process: runtimeProcess,
        proxyBridge, controlSocketPath, stream: null,
        networkNamespaceIdentity: netnsIdentity,
        networkNamespaceAttestation: netnsAttestation,
        evidenceEligible: this.#installedEvidenceEligible && sourceOwnedProxyBridge,
        guardianEvidenceEligible: this.#artifactFlavor === 'guardian' && sourceOwnedProxyBridge,
        outerTeardownRegistration, stagingAttestation, trustedPlan,
      });
      const lateControlStream = beginLateResource(
        target,
        'late Firecracker control connection',
        value => lateDestroyer(value, 'late Firecracker control connection'),
      );
      // Emit once at the owning boundary, never for individual boot-wait dials.
      if (this.#artifactFlavor === 'guardian') {
        diagnostic(diagnosticEvent.guardianControlAttemptEntered);
      }
      const streamResult = await bounded(
        () => this.#connectControl(target, input.deadlineAtMs, cancellation),
        input.deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_launch_timeout',
        { lateResource: lateControlStream },
      );
      throwIfAborted(cancellation);
      adoptLateResource(lateControlStream);
      stream = streamResult.value;
      target.stream = stream;
      if (this.#artifactFlavor === 'guardian') {
        diagnostic(diagnosticEvent.guardianControlReadinessReturned);
        diagnostic(diagnosticEvent.guardianConnectionAttemptEntered);
        await this.#connectGuardian(target, input.deadlineAtMs, cancellation);
        diagnostic(diagnosticEvent.guardianConnectionReturned);
      }
      target.state = 'running';
      throwIfAborted(cancellation);
      const handle = Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-handle.v1',
        targetId, launchRequestSha256: input.launchRequestSha256,
        planSha256: plan.planSha256, processTreeSha256,
        stream, candidateOnly: true,
      });
      target.launchHandle = handle;
      if (this.#artifactFlavor === 'guardian') {
        GUARDIAN_NATIVE_CHANNEL_SOURCES.set(handle, target.guardianChannelFactory);
      }
      if (target.evidenceEligible) {
        const rootfsReadOnly = plan.machineConfig?.drives?.length === 1
          && plan.machineConfig.drives[0]?.is_read_only === true;
        if (!rootfsReadOnly || plan.guestNetworkInterfaces !== 0
          || plan.externalListenerCount !== 0 || plan.browserAuthority !== false) {
          fail('browser_kernel_firecracker_native_port_launch_invalid',
            'installed native launch does not retain the required containment facts');
        }
        const sourcePlan = snapshotBrowserKernelPlainData(plan, {
          fail,
          code: 'browser_kernel_firecracker_native_port_evidence_invalid',
          field: 'source-owned native launch plan',
        });
        const value = Object.freeze({
          schema: 'apc-browser-kernel-firecracker-native-launch-evidence-source.v1',
          targetId,
          launchRequestSha256: input.launchRequestSha256,
          planSha256: plan.planSha256,
          processIdentitySha256: processTreeSha256,
          netnsIdentitySha256: sha256([
            'APC-BROWSER-KERNEL-FIRECRACKER-NETNS-IDENTITY-V1',
            targetId, plan.planSha256, netnsIdentity,
          ].join('\0')),
          proxyBindingSha256: sha256([
            'APC-BROWSER-KERNEL-FIRECRACKER-PROXY-BINDING-V1',
            input.launchRequestSha256, plan.planSha256, proxySocketPath,
          ].join('\0')),
          rootfsSha256: (() => {
            const rootfs = plan.staged?.filter(item => item?.kind === 'rootfs') ?? [];
            if (rootfs.length !== 1 || !SHA256.test(rootfs[0].sha256 ?? '')) {
              fail('browser_kernel_firecracker_native_port_launch_invalid',
                'trusted plan does not retain one exact rootfs artifact');
            }
            return rootfs[0].sha256;
          })(),
          guestNetworkInterfaceCount: plan.guestNetworkInterfaces,
          routeCount: netnsAttestation.routeCount,
          nonLoopbackInterfaceCount: netnsAttestation.nonLoopbackInterfaceCount,
          externalListenerCount: plan.externalListenerCount,
          proxyOnlyEgress: true,
          descriptorPinned: true,
          noFollow: true,
          rootfsReadOnly: true,
          candidateOnly: true,
          browserAuthority: false,
          plan: sourcePlan,
        });
        NATIVE_LAUNCH_EVIDENCE.set(handle, Object.freeze({
          value,
          live: () => this.#targets.get(targetId) === target
            && target.state === 'running' && this.#clock() < input.deadlineAtMs,
        }));
      }
      if (this.#artifactFlavor === 'guardian') {
        diagnostic(diagnosticEvent.guardianNativeHandleReturning);
      }
      return handle;
    } catch (error) {
      sealRetirement(target);
      diagnostic(diagnosticEvent.nativeLaunchFailed, error);
      // Publish the exact local owners for the same cleanup path even when
      // launch failed before its normal all-resource adoption point.
      Object.assign(target, {
        launcher: child, process: runtimeProcess, proxyBridge, stream,
        networkNamespaceIdentity: netnsIdentity, stagingAttestation,
      });
      target.artifactRecoveryOwner ??= browserKernelFirecrackerTrustedArtifactRecoveryOwner(error);
      stream?.destroy();
      let cleanupFailed = false;
      const cleanupDeadlineAtMs = this.#clock() + 5_000;
      if (this.#artifactFlavor !== 'guardian') try {
        if (runtimeProcess) {
          await this.#processTracker.terminate(
            runtimeProcess, this.#trackerPlan(target), cleanupDeadlineAtMs, 'SIGKILL',
          );
        } else {
          if (launcherSpawned) {
            try {
              await this.#processTracker.abortLauncher(
                child, this.#trackerPlan(target), netnsIdentity, cleanupDeadlineAtMs,
              );
            } catch (abortError) {
              // A ChildProcess `error` can precede a usable PID. The exact
              // plan-owned cgroup remains the independent cleanup backstop.
              if (!child || !Number.isSafeInteger(child.pid) || child.pid < 2) {
                await this.#processTracker.emergency(
                  this.#trackerPlan(target), netnsIdentity, cleanupDeadlineAtMs,
                );
              } else {
                throw abortError;
              }
            }
          } else if (processPreparationOwned) {
            await this.#processTracker.emergency(this.#trackerPlan(target), netnsIdentity, cleanupDeadlineAtMs);
          }
        }
        target.processPreparationOwned = false;
      } catch { cleanupFailed = true; }
      try { await this.#closeGuardian(target, cleanupDeadlineAtMs); } catch { cleanupFailed = true; }
      try { await proxyBridge?.close(); } catch { cleanupFailed = true; }
      if (!await this.#disposeLateResources(target, cleanupDeadlineAtMs)) cleanupFailed = true;
      if (!cleanupFailed) {
        try { await this.#proveGuardianWritersClosed(target, cleanupDeadlineAtMs); } catch { cleanupFailed = true; }
      }
      if ((namespaceProvisioned || target.namespacePrepared) && !cleanupFailed) {
        try {
          await this.#networkNamespace.release(trustedPlan);
          networkNamespaceReleased = true;
          if (target) target.networkNamespaceReleased = true;
        } catch {
          cleanupFailed = true;
        }
      }
      if (!cleanupFailed && stagingAttestation !== null) {
        try {
          await this.#removeOwnedJail(target, cleanupDeadlineAtMs);
          jailRemoved = true;
          if (target) target.jailRemoved = true;
        } catch {
          cleanupFailed = true;
        }
      }
      // Descriptor recovery may need another cleanup attempt. Do it before
      // consuming the independent one-use outer teardown attestation.
      if (!cleanupFailed) {
        try { await this.#closeArtifacts(target, cleanupDeadlineAtMs); } catch {
          cleanupFailed = true;
        }
      }
      outerTeardownRegistration ??= target.outerTeardownRegistration;
      if (!cleanupFailed && outerTeardownRegistration !== null) {
        try {
          await this.#recoverOuterTeardown(target, outerTeardownRegistration,
            processTreeSha256, cleanupDeadlineAtMs);
        } catch { cleanupFailed = true; }
      }
      if (cleanupFailed) {
        Object.assign(target, {
          processTreeSha256, plan, launcher: child, process: runtimeProcess,
          proxyBridge, controlSocketPath, stream, state: 'quarantined',
          networkNamespaceReleased, jailRemoved,
          networkNamespaceIdentity: netnsIdentity, outerTeardownRegistration,
          stagingAttestation, trustedPlan: target.trustedPlan,
        });
        fail(
          'browser_kernel_firecracker_native_port_cleanup_unproved',
          'failed native launch could not prove complete containment cleanup',
        );
      }
      this.#forgetTarget(target);
      throw error;
    }
  }

  #target(input) {
    const target = this.#targets.get(input.targetId);
    if (!target || target.launchRequestSha256 !== input.launchRequestSha256
      || target.plan.planSha256 !== input.planSha256
      || !input.emergency && target.processTreeSha256 !== input.processTreeSha256
      || !input.emergency && !['running', 'terminating', 'terminated'].includes(target.state)
      || input.emergency && !['running', 'terminating', 'terminated', 'quarantined'].includes(
        target.state,
      )) {
      fail('browser_kernel_firecracker_native_port_target_detached', 'native target is detached');
    }
    return target;
  }

  async terminate(value) {
    const input = checkedStop(value);
    checkedDeadline(
      input.deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout',
    );
    const target = this.#target(input);
    return this.#cleanupOperation(target, () => this.#terminateTarget(target, input));
  }

  async #terminateTarget(target, input) {
    // A stop request ends the pre-dispatch native-launch evidence lifetime
    // before any mutable teardown work begins.
    if (target.launchHandle !== null) NATIVE_LAUNCH_EVIDENCE.delete(target.launchHandle);
    if (!target.terminated) {
      if (target.state !== 'running') {
        fail('browser_kernel_firecracker_native_port_target_detached', 'native target is not terminable');
      }
      sealRetirement(target);
      target.state = 'terminating';
      target.stream.destroy();
      let closeError = null;
      try { await target.proxyBridge.close(); } catch (error) { closeError = error; }
      try { await this.#closeGuardian(target, input.deadlineAtMs); } catch (error) { closeError ??= error; }
      if (this.#artifactFlavor === 'guardian') {
        if (closeError || !await this.#disposeLateResources(target, input.deadlineAtMs)) {
          fail('browser_kernel_firecracker_native_port_cleanup_unproved', 'Guardian upstream resource closure remains unproved');
        }
        await this.#proveGuardianUpstreamWritersClosed(target, input.deadlineAtMs);
        if (target.launcher?.exitCode !== 0 || target.launcher?.signalCode !== null) {
          fail('browser_kernel_firecracker_native_port_teardown_unproved', 'the original jailer did not exit successfully');
        }
        await this.#proveGuardianWritersClosed(target, input.deadlineAtMs);
      } else {
        await bounded(
          this.#processTracker.terminate(
            target.process, this.#trackerPlan(target), input.deadlineAtMs, 'SIGTERM',
          ),
          input.deadlineAtMs, this.#clock,
          'browser_kernel_firecracker_native_port_teardown_timeout',
        );
      }
      target.processPreparationOwned = false;
      target.terminated = true;
      target.state = 'terminated';
      if (closeError) {
        fail(
          'browser_kernel_firecracker_native_port_cleanup_unproved',
          'native proxy or guardian connection closure failed during teardown',
        );
      }
    }
  }

  async attestTeardown(value) {
    const input = checkedStop(value);
    checkedDeadline(
      input.deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout',
    );
    const target = this.#target(input);
    return this.#cleanupOperation(target, () => this.#attestTargetTeardown(target, input));
  }

  async #attestTargetTeardown(target, input) {
    if (!target.terminated || target.state !== 'terminated') {
      fail('browser_kernel_firecracker_native_port_teardown_unproved', 'target was not terminated');
    }
    sealRetirement(target);
    if (!target.processAbsenceProved) {
      const processAliveResult = await bounded(
        () => this.#processTracker.isAlive(target.process, this.#trackerPlan(target)),
        input.deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout',
      );
      if (processAliveResult.value !== false) {
        fail('browser_kernel_firecracker_native_port_teardown_unproved',
          'the exact Firecracker child remains alive');
      }
      // After process death a repeated descriptor-close reconciliation must
      // not need to revive a now-closed trusted artifact lease to re-read it.
      target.processAbsenceProved = true;
    }
    if (this.#artifactFlavor !== 'guardian'
        && (target.launcher.exitCode !== 0 || target.launcher.signalCode !== null)
      || target.stream.destroyed !== true) {
      fail(
        'browser_kernel_firecracker_native_port_teardown_unproved',
        'the jailer or control stream remains live',
      );
    }
    const bridgeClosedResult = await bounded(
      () => target.proxyBridge.attestClosed(),
      input.deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_teardown_timeout',
    );
    const bridgeClosed = bridgeClosedResult.value;
    if (bridgeClosed !== true) {
      fail(
        'browser_kernel_firecracker_native_port_teardown_unproved',
        'the proxy bridge remains live',
      );
    }
    await this.#closeGuardian(target, input.deadlineAtMs);
    if (!await this.#disposeLateResources(target, input.deadlineAtMs)) {
      fail('browser_kernel_firecracker_native_port_cleanup_unproved',
        'native teardown retains an unsettled source operation');
    }
    if (this.#artifactFlavor === 'guardian') {
      if (!target.launchAttempted || target.launcher === null) {
        fail('browser_kernel_firecracker_native_port_cleanup_unproved',
          'ordinary Guardian teardown has no original launcher owner');
      }
      // Destroy requests precede the launcher join on every cleanup path.
      // The independent close proofs remain below; destroy is not closure.
      this.#destroyGuardianControlSockets(target);
      // A pending terminal pair is not a failed teardown. Join the exact
      // original close within this call's budget before evaluating success.
      // Do not run post-launch cgroup settlement or downstream release on a
      // failed terminal pair; explicit emergency recovery remains separate.
      await this.#joinGuardianLauncherClosure(target, input.deadlineAtMs);
      if (target.launcher.exitCode !== 0 || target.launcher.signalCode !== null) {
        fail('browser_kernel_firecracker_native_port_teardown_unproved',
          'the original jailer did not exit successfully');
      }
    }
    await this.#proveGuardianWritersClosed(target, input.deadlineAtMs);
    if (!target.networkNamespaceReleased) {
      await bounded(
        () => this.#networkNamespace.release(target.trustedPlan),
        input.deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout',
      );
      target.networkNamespaceReleased = true;
    }
    if (!target.jailRemoved) {
      if (target.stagingAttestation === null || target.stagingAttestation === undefined) {
        fail(
          'browser_kernel_firecracker_native_port_cleanup_unproved',
          'native target has no source-owned staging attestation for jail retirement',
        );
      }
      await bounded(
        () => this.#removeOwnedJail(target, input.deadlineAtMs),
        input.deadlineAtMs, this.#clock,
        'browser_kernel_firecracker_native_port_teardown_timeout',
      );
      target.jailRemoved = true;
    }
    await this.#closeArtifacts(target, input.deadlineAtMs);
    const evidenceResult = await bounded(
      () => this.#attestTeardown(Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-teardown-query.v2',
        targetId: target.targetId,
        launchRequestSha256: target.launchRequestSha256,
        planSha256: target.plan.planSha256,
        processTreeSha256: target.processTreeSha256,
        deadlineAtMs: input.deadlineAtMs,
        browserAuthority: false,
      })),
      input.deadlineAtMs, this.#clock,
      'browser_kernel_firecracker_native_port_teardown_timeout',
    );
    const guardian = this.#artifactFlavor === 'guardian';
    checkedOuterTeardownEvidence(evidenceResult.value, guardian);
    if (target.launchHandle !== null) NATIVE_LAUNCH_EVIDENCE.delete(target.launchHandle);
    this.#forgetTarget(target);
    const receipt = Object.freeze({
      schema: guardian ? 'apc-browser-kernel-firecracker-native-teardown-attestation.v3'
        : 'apc-browser-kernel-firecracker-native-teardown-attestation.v2',
      targetId: target.targetId, launchRequestSha256: target.launchRequestSha256,
      planSha256: target.plan.planSha256, processTreeSha256: target.processTreeSha256,
      ...Object.fromEntries((guardian ? GUARDIAN_OUTER_TEARDOWN_FACTS : OUTER_TEARDOWN_FACTS)
        .map(field => [field, true])),
      candidateOnly: true,
    });
    if (target.evidenceEligible) {
      const value = Object.freeze({
        schema: 'apc-browser-kernel-firecracker-native-teardown-evidence-source.v1',
        targetId: target.targetId,
        launchRequestSha256: target.launchRequestSha256,
        planSha256: target.plan.planSha256,
        processTreeSha256: target.processTreeSha256,
        ...Object.fromEntries(OUTER_TEARDOWN_FACTS.map(field => [field, true])),
        targetLifecycle: 'closed',
        openConnectionCount: 0,
        candidateOnly: true,
        browserAuthority: false,
      });
      NATIVE_TEARDOWN_EVIDENCE.set(receipt, Object.freeze({
        value,
        live: () => this.#clock() < input.deadlineAtMs,
      }));
    }
    if (target.guardianEvidenceEligible) {
      const value = Object.freeze({
        schema: 'apc-browser-kernel-guardian-native-teardown-evidence-source.v2',
        targetId: target.targetId,
        launchRequestSha256: target.launchRequestSha256,
        planSha256: target.plan.planSha256,
        processTreeSha256: target.processTreeSha256,
        ...Object.fromEntries(GUARDIAN_OUTER_TEARDOWN_FACTS.map(field => [field, true])),
        targetLifecycle: 'closed',
        openConnectionCount: 0,
        candidateOnly: true,
        browserAuthority: false,
      });
      GUARDIAN_NATIVE_TEARDOWN_EVIDENCE.set(receipt, Object.freeze({
        value,
        live: () => this.#clock() < input.deadlineAtMs,
      }));
    }
    return receipt;
  }

  async emergencyStop(value) {
    const input = checkedStop(value);
    checkedDeadline(
      input.deadlineAtMs, this.#clock, 'browser_kernel_firecracker_native_port_teardown_timeout',
    );
    const target = this.#target(input);
    return this.#cleanupOperation(target, () => this.#emergencyStopTarget(target, input));
  }

  async #emergencyStopTarget(target, input) {
    sealRetirement(target);
    if (target.launchHandle !== null) NATIVE_LAUNCH_EVIDENCE.delete(target.launchHandle);
    if (target.state !== 'quarantined') target.state = 'terminating';
    target.stream?.destroy();
    let cleanupFailed = false;
    try { await this.#closeGuardian(target, input.deadlineAtMs); } catch { cleanupFailed = true; }
    if (this.#artifactFlavor !== 'guardian') try {
      if (target.processPreparationOwned && target.process !== null
        && await this.#processTracker.isAlive(target.process, this.#trackerPlan(target))) {
        await this.#processTracker.terminate(
          target.process, this.#trackerPlan(target), input.deadlineAtMs, 'SIGKILL',
        );
      }
      if (target.processPreparationOwned && target.process === null && target.launcher !== null) {
        try {
          await this.#processTracker.abortLauncher(
            target.launcher, this.#trackerPlan(target), target.networkNamespaceIdentity,
            input.deadlineAtMs,
          );
        } catch (abortError) {
          if (!Number.isSafeInteger(target.launcher.pid) || target.launcher.pid < 2) {
            await this.#processTracker.emergency(
              this.#trackerPlan(target), target.networkNamespaceIdentity, input.deadlineAtMs,
            );
          } else {
            throw abortError;
          }
        }
      } else if (target.processPreparationOwned) {
        await this.#processTracker.emergency(
          this.#trackerPlan(target), target.process?.networkNamespaceIdentity
            ?? target.networkNamespaceIdentity,
          input.deadlineAtMs,
        );
      }
      target.processPreparationOwned = false;
    } catch { cleanupFailed = true; }
    try { await target.proxyBridge?.close(); } catch { cleanupFailed = true; }
    if (!await this.#disposeLateResources(target, input.deadlineAtMs)) cleanupFailed = true;
    if (!cleanupFailed) {
      try { await this.#proveGuardianWritersClosed(target, input.deadlineAtMs); } catch { cleanupFailed = true; }
    }
    if (!cleanupFailed && (target.namespaceProvisioned || target.namespacePrepared)
      && !target.networkNamespaceReleased) {
      try {
        await this.#networkNamespace.release(target.trustedPlan);
        target.networkNamespaceReleased = true;
      } catch {
        cleanupFailed = true;
      }
    }
    if (!cleanupFailed && target.stagingAttestation !== null
      && target.stagingAttestation !== undefined && !target.jailRemoved) {
      try {
        if (target.stagingAttestation === null || target.stagingAttestation === undefined) {
          throw new Error('missing source-owned staging attestation');
        }
        await this.#removeOwnedJail(target, input.deadlineAtMs);
        target.jailRemoved = true;
      } catch {
        cleanupFailed = true;
      }
    }
    if (!cleanupFailed) {
      try {
        await this.#closeArtifacts(target, input.deadlineAtMs);
      } catch { cleanupFailed = true; }
    }
    if (cleanupFailed) {
      fail(
        'browser_kernel_firecracker_native_port_cleanup_unproved',
        'emergency stop could not prove complete containment cleanup',
      );
    }
    try {
      // Artifact opening can fail before any outer resource is requested.
      // In that case only the retained descriptor ledger needs reconciliation.
      if (target.outerTeardownRegistration === null) {
        if (target.processTreeSha256 !== null || target.launcher !== null
          || target.namespaceProvisioned || target.namespacePrepared && !target.networkNamespaceReleased
          || target.stagingAttestation !== null
          || target.guardianSocketOwner !== null || target.lateResources.size !== 0) {
          throw new Error('outer resource ownership is detached');
        }
        this.#forgetTarget(target);
        return;
      }
      await this.#recoverOuterTeardown(target, target.outerTeardownRegistration,
        target.processTreeSha256, input.deadlineAtMs);
    } catch {
      fail(
        'browser_kernel_firecracker_native_port_cleanup_unproved',
        'emergency stop did not obtain its independent outer teardown proof',
      );
    }
    this.#forgetTarget(target);
  }

  async recoverFailedLaunch(value) {
    const input = checkedStop(value);
    if (!input.emergency) {
      fail(
        'browser_kernel_firecracker_native_port_teardown_invalid',
        'failed-launch recovery requires the emergency request shape',
      );
    }
    return this.emergencyStop(value);
  }
}

export function browserKernelFirecrackerNativePortVersion() {
  return 'b4-browser-kernel-firecracker-native-port-v2';
}
