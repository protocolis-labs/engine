// Guardian-only private composition. This wrapper owns an opaque native handle;
// it does not admit a request, launch Jailer, or attest product settlement. The
// calling source owner must retain its capability BEFORE provision can acquire
// resources, and keep it through all process/cgroup/writer retirement barriers.
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import process from 'node:process';
import { types } from 'node:util';
import { isMainThread } from 'node:worker_threads';

import { canonicalJson } from './canonical-json.mjs';
import { browserKernelPrivateGuardianNativeBuildSpec } from './browser-kernel-private-native-build-spec.mjs';
import { readBrowserKernelPrivateInstalledNativeRelease } from './browser-kernel-private-installed-native-release.mjs';

const require = createRequire(import.meta.url);
const SPEC = browserKernelPrivateGuardianNativeBuildSpec();
const ADDON_PATH = '/opt/apc/runtime/native/network-namespace.node';
const CAPABILITIES = new WeakMap();
const METHODS = Object.freeze(['allocate', 'create', 'inspect', 'observe', 'render', 'close']);
const SHA256 = /^[a-f0-9]{64}$/u;
const DECIMAL = /^(?:0|[1-9][0-9]{0,19})$/u;
const NETNS_TYPE = 0x40000000;
const SNAPSHOT_KEYS = Object.freeze([
  'schema', 'phase', 'identity', 'namespaceReceived', 'descriptorHeld',
  'creatorStarted', 'creatorReaped', 'ownerNamespacesUnchanged',
  'descriptorCloseAttempted', 'namedAttachmentCreated', 'productSettlementProved',
  'operationErrno', 'cleanupErrno', 'auxiliaryCloseErrno', 'validationErrno',
  'renderConsumed', 'reapErrno', 'creatorStage', 'creatorErrno',
  'creatorWaitCode', 'creatorExitStatus', 'networkObservation',
]);
const SNAPSHOT_FLAGS = Object.freeze([
  'namespaceReceived', 'descriptorHeld', 'creatorStarted', 'creatorReaped',
  'ownerNamespacesUnchanged', 'descriptorCloseAttempted', 'namedAttachmentCreated',
  'productSettlementProved', 'renderConsumed',
]);
const OBSERVATION_KEYS = Object.freeze([
  'attempted', 'complete', 'helperStarted', 'helperReaped', 'helperPidfdHeld',
  'operationErrno', 'reapErrno', 'helperWaitCode', 'helperExitStatus',
  'loopbackInterfaceCount', 'nonLoopbackInterfaceCount', 'ipv4RouteCount',
  'ipv6RouteCount', 'emptyStateObserved',
]);
const OBSERVATION_FLAGS = Object.freeze([
  'attempted', 'complete', 'helperStarted', 'helperReaped', 'helperPidfdHeld', 'emptyStateObserved',
]);

function fail(suffix, message) {
  const error = new Error(message);
  error.code = `browser_kernel_private_installed_network_namespace_${suffix}`;
  throw error;
}

function record(value, keys, field, enumerable = true) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || Object.getPrototypeOf(value) !== Object.prototype) fail('invalid', `${field} is malformed`);
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) {
    fail('invalid', `${field} has an invalid shape`);
  }
  const copy = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || enumerable && !descriptor.enumerable) fail('invalid', `${field} has an accessor`);
    copy[key] = descriptor.value;
  }
  return copy;
}

function nonnegative(value) { return Number.isSafeInteger(value) && value >= 0 && value <= 0x7fffffff; }

function snapshot(value, state) {
  const result = record(value, SNAPSHOT_KEYS, 'native custody snapshot');
  result.identity = record(result.identity, ['dev', 'ino', 'namespaceType'], 'namespace identity');
  result.networkObservation = record(result.networkObservation, OBSERVATION_KEYS, 'namespace observation');
  if (result.schema !== 'apc-anonymous-netns-local-custody.v2'
    || !['empty', 'failed', 'ready', 'closed', 'uncertain'].includes(result.phase)
    || SNAPSHOT_FLAGS.some(key => typeof result[key] !== 'boolean')
    || result.namedAttachmentCreated !== false || result.productSettlementProved !== false
    || typeof result.identity.dev !== 'string' || !DECIMAL.test(result.identity.dev)
    || typeof result.identity.ino !== 'string' || !DECIMAL.test(result.identity.ino)
    || ![0, NETNS_TYPE].includes(result.identity.namespaceType)
    || SNAPSHOT_KEYS.filter(key => key.endsWith('Errno') || ['creatorStage', 'creatorWaitCode', 'creatorExitStatus'].includes(key))
      .some(key => !nonnegative(result[key]))
    || OBSERVATION_FLAGS.some(key => typeof result.networkObservation[key] !== 'boolean')
    || OBSERVATION_KEYS.filter(key => !OBSERVATION_FLAGS.includes(key))
      .some(key => !nonnegative(result.networkObservation[key]))) {
    fail('invalid', 'native custody snapshot fields are invalid');
  }
  const observed = result.networkObservation;
  const empty = observed.complete && observed.loopbackInterfaceCount === 1
    && observed.nonLoopbackInterfaceCount === 0 && observed.ipv4RouteCount === 0
    && observed.ipv6RouteCount === 0;
  if (observed.emptyStateObserved !== empty
    || result.creatorReaped && !result.creatorStarted
    || observed.helperReaped && !observed.helperStarted
    || observed.complete && (!observed.attempted || !observed.helperStarted || !observed.helperReaped
      || observed.helperPidfdHeld || observed.operationErrno !== 0 || observed.reapErrno !== 0
      || observed.helperWaitCode !== 1 || observed.helperExitStatus !== 0)
    || result.namespaceReceived && (result.identity.namespaceType !== NETNS_TYPE || result.identity.ino === '0')
    || ['closed', 'uncertain'].includes(result.phase) && result.descriptorHeld) {
    fail('invalid', 'native custody snapshot is inconsistent');
  }
  if (state.identity !== null && canonicalJson(result.identity) !== canonicalJson(state.identity)) {
    fail('detached', 'retained namespace identity changed');
  }
  if (result.namespaceReceived && state.identity === null) state.identity = Object.freeze({ ...result.identity });
  Object.freeze(result.identity);
  Object.freeze(observed);
  state.snapshot = Object.freeze(result);
  return state.snapshot;
}

function ready(value) {
  if (value.phase !== 'ready' || !value.namespaceReceived || !value.descriptorHeld
    || !value.creatorStarted || !value.creatorReaped || !value.ownerNamespacesUnchanged
    || value.descriptorCloseAttempted || value.operationErrno !== 0 || value.cleanupErrno !== 0
    || value.auxiliaryCloseErrno !== 0 || value.validationErrno !== 0 || value.reapErrno !== 0
    || value.creatorStage !== 3 || value.creatorErrno !== 0 || value.creatorWaitCode !== 1
    || value.creatorExitStatus !== 0
    || value.networkObservation.helperStarted && !value.networkObservation.helperReaped) {
    fail('unproved', 'retained namespace is not ready');
  }
  return value;
}

function release(reference = null) {
  const value = readBrowserKernelPrivateInstalledNativeRelease();
  record(value, ['schema', 'sourceReleaseSha256', 'buildSpec', 'artifacts'], 'native release');
  const artifact = SPEC.artifacts.find(item => item.name === 'network-namespace');
  if (!artifact || artifact.sourcePath !== 'src/native/browser-kernel-network-namespace.c'
    || artifact.outputPath !== 'native/network-namespace.node'
    || artifact.moduleName !== 'apc_netns_observer'
    || value.schema !== 'apc-private-native-release.v1' || value.buildSpec !== SPEC
    || typeof value.sourceReleaseSha256 !== 'string' || !SHA256.test(value.sourceReleaseSha256)
    || !Array.isArray(value.artifacts) || types.isProxy(value.artifacts)
    || value.artifacts.length !== SPEC.artifacts.length) fail('detached', 'Guardian native release is detached');
  // The fixed reader verifies every artifact and source dependency. Bind its
  // complete returned receipt, not just the source hash: rebuilt addon/library
  // bytes under the same source inventory cannot silently replace this owner.
  const fingerprint = createHash('sha256').update(canonicalJson(value)).digest('hex');
  if (reference !== null && reference !== fingerprint) fail('drift', 'Guardian native release changed');
  return fingerprint;
}

function stateFor(arguments_) {
  if (arguments_.length !== 1 || !CAPABILITIES.has(arguments_[0])) {
    fail('invalid', 'operation requires one original private custody capability');
  }
  return CAPABILITIES.get(arguments_[0]);
}

function active(state) {
  if (state.phase !== 'active' || state.handle === null) fail('terminal', 'namespace custody is not active');
}

function nativeSnapshot(state, operation) {
  try { return snapshot(state.addon[operation](state.handle), state); }
  catch (error) {
    // An observational failure cannot erase a terminal or retirement-only
    // wrapper state and thereby reopen native close or launch admission.
    if (['active', 'provisioning'].includes(state.phase)) state.phase = 'failed';
    throw error;
  }
}

/** No acquisition yet. The private owner must retain this capability first. */
export function createBrowserKernelPrivateInstalledNetworkNamespaceCustody(...arguments_) {
  if (arguments_.length !== 0) fail('invalid', 'namespace custody accepts no caller configuration');
  if (!isMainThread || process.platform !== 'linux' || process.arch !== 'arm64'
    || process.getuid?.() !== 0 || process.getgid?.() !== 0) fail('platform', 'namespace custody requires the Linux ARM64 root main owner');
  const provenance = release();
  let loaded;
  try { loaded = require(ADDON_PATH); } catch { fail('unavailable', 'fixed Guardian namespace addon is unavailable'); }
  const addon = record(loaded, METHODS, 'namespace addon', false);
  if (METHODS.some(key => typeof addon[key] !== 'function' || types.isProxy(addon[key]))) {
    fail('invalid', 'namespace addon method is invalid');
  }
  release(provenance);
  const capability = Object.freeze(Object.create(null));
  CAPABILITIES.set(capability, {
    addon: Object.freeze(addon), provenance, handle: null, phase: 'unallocated',
    identity: null, snapshot: null, consumed: false, allocationAttempted: false,
    handleValid: false, resourceAcquisitionAttempted: false, closeReceipt: null,
  });
  return capability;
}

/** Allocation is rooted in the already-published capability before create. */
export function provisionBrowserKernelPrivateInstalledNetworkNamespace(...arguments_) {
  const state = stateFor(arguments_);
  if (state.phase !== 'unallocated') fail('terminal', 'namespace provision is one-use');
  release(state.provenance);
  state.phase = 'provisioning';
  try {
    // Native allocate has no OS resources. Retain its result before inspecting
    // it or invoking the first operation that can acquire a child or nsfs FD.
    state.allocationAttempted = true;
    state.handle = state.addon.allocate();
    record(state.handle, [], 'native namespace handle');
    state.handleValid = true;
    state.resourceAcquisitionAttempted = true;
    const result = ready(nativeSnapshot(state, 'create'));
    release(state.provenance);
    state.phase = 'active';
    return result;
  } catch (error) { state.phase = 'failed'; throw error; }
}

export function inspectBrowserKernelPrivateInstalledNetworkNamespace(...arguments_) {
  const state = stateFor(arguments_);
  if (!state.handleValid) {
    if (state.phase === 'closed') return state.snapshot;
    fail('terminal', 'namespace has no inspectable retained handle');
  }
  release(state.provenance);
  const result = nativeSnapshot(state, 'inspect');
  release(state.provenance);
  return result;
}

export function observeBrowserKernelPrivateInstalledNetworkNamespace(...arguments_) {
  const state = stateFor(arguments_);
  active(state);
  release(state.provenance);
  try {
    const result = ready(nativeSnapshot(state, 'observe'));
    if (!result.networkObservation.complete) fail('unproved', 'namespace observation is incomplete');
    release(state.provenance);
    return result;
  } catch (error) { state.phase = 'failed'; throw error; }
}

/** Private Jailer-consumer ingress ONLY. Never serialize this value or expose it
 * through NativePort. The consumer must splice exactly argv[11] and synchronously
 * invoke the fixed executable with only its existing child FD3 mapping. */
export function consumeBrowserKernelPrivateInstalledNetworkNamespaceLaunchPath(...arguments_) {
  const state = stateFor(arguments_);
  active(state);
  if (state.consumed) fail('terminal', 'namespace launch binding is one-use');
  state.consumed = true; // Any attempted binding is spent, including failures.
  try {
    release(state.provenance);
    const observed = ready(nativeSnapshot(state, 'observe'));
    if (!observed.networkObservation.complete || !observed.networkObservation.emptyStateObserved
      || observed.renderConsumed) fail('unproved', 'namespace is not freshly observed empty');
    const path = state.addon.render(state.handle); // Native Live rechecks the FD.
    if (typeof path !== 'string' || !new RegExp(`^/proc/${process.pid}/fd/[1-9][0-9]{0,9}$`, 'u').test(path)
      || Number(path.slice(path.lastIndexOf('/') + 1)) > 0x7fffffff) {
      fail('invalid', 'native namespace binding is invalid');
    }
    release(state.provenance);
    return path;
  } catch (error) { state.phase = 'failed'; throw error; }
}

/** LOCAL custody facts only. Closure neither observes nor proves global namespace
 * destruction. Original process/cgroup/writer barriers belong to the owner.
 * Provenance drift blocks new work, but cannot strand this exact old handle. */
export function closeBrowserKernelPrivateInstalledNetworkNamespace(...arguments_) {
  const state = stateFor(arguments_);
  if (state.phase === 'closed') return state.closeReceipt;
  if (!state.resourceAcquisitionAttempted) {
    // Source-level non-acquisition, not an invented native observation or an
    // empty-manager-map recovery argument. Allocate() only reserves native
    // memory; until this exact owner invokes create(), no child or nsfs FD can
    // have been acquired. This is this exact original cap.
    state.phase = 'closed';
    return closeReceipt(state);
  }
  if (!state.handleValid) {
    state.phase = 'uncertain';
    fail('uncertain', 'namespace allocation did not return a valid retained handle');
  }
  if (state.phase === 'uncertain') fail('uncertain', 'namespace closure requires original-owner recovery');
  state.phase = 'closing';
  let provenanceError = null;
  try { release(state.provenance); } catch (error) { provenanceError = error; }
  let result;
  try {
    result = snapshot(state.addon.close(state.handle), state);
  } catch (error) {
    // A thrown N-API conversion can follow a native mutation. Inspect the SAME
    // opaque handle before deciding whether an explicit later retry is safe.
    state.phase = 'uncertain';
    try {
      const current = snapshot(state.addon.inspect(state.handle), state);
      classifyClose(state, current);
    } catch { /* Keep exact handle; original-owner recovery remains required. */ }
    throw error;
  }
  classifyClose(state, result);
  const receipt = closeReceipt(state);
  if (provenanceError) throw provenanceError;
  release(state.provenance);
  return receipt;
}

function closeReceipt(state) {
  // Keep wrapper custody classification separate from the narrower native FD
  // phase. A native `closed` plus an auxiliary close error is not a successful
  // wrapper retirement. This envelope never asserts product settlement.
  state.closeReceipt = Object.freeze({
    schema: 'apc-private-anonymous-netns-close.v1', phase: state.phase,
    resourceAcquisitionAttempted: state.resourceAcquisitionAttempted,
    nativeSnapshot: state.snapshot, productSettlementProved: false,
  });
  return state.closeReceipt;
}

function classifyClose(state, result) {
  const helpersReaped = (!result.creatorStarted || result.creatorReaped)
    && (!result.networkObservation.helperStarted || result.networkObservation.helperReaped)
    && !result.networkObservation.helperPidfdHeld;
  if (result.phase === 'closed' && !result.descriptorHeld && helpersReaped
    && result.cleanupErrno === 0 && result.auxiliaryCloseErrno === 0 && result.reapErrno === 0
    && result.networkObservation.reapErrno === 0) {
    state.phase = 'closed';
    state.handle = null;
    state.handleValid = false;
  } else if (['ready', 'failed', 'empty'].includes(result.phase) && !result.descriptorCloseAttempted) {
    // Native close has NOT consumed the namespace descriptor. Its opaque
    // handle retains identity and child/pidfd state for a later explicit retry.
    state.phase = 'close_pending';
  } else {
    state.phase = 'uncertain';
  }
  closeReceipt(state);
}
