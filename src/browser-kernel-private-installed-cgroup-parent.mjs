// Fixed Guardian composition, not request authority or loaded-code attestation.
// Publish the opaque custody capability to the original foundation owner BEFORE
// acquisition. No pathname, FD, addon, clock, or parent generation is injectable.
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import process from 'node:process';
import { types } from 'node:util';
import { isMainThread } from 'node:worker_threads';
import { canonicalJson } from './canonical-json.mjs';
import { browserKernelPrivateGuardianNativeBuildSpec } from './browser-kernel-private-native-build-spec.mjs';
import { readBrowserKernelPrivateInstalledNativeRelease } from './browser-kernel-private-installed-native-release.mjs';
import { createBrowserKernelGuardianFixedCgroupNativeAdapter } from './browser-kernel-guardian-cgroup-native-adapter.mjs';

const require = createRequire(import.meta.url);
const SPEC = browserKernelPrivateGuardianNativeBuildSpec();
const ADDON_PATH = '/opt/apc/runtime/native/cgroup-leaf.node';
const CAPABILITIES = new WeakMap();
const METHODS = Object.freeze(['allocateFixedParent', 'acquireFixedParent', 'inspectFixedParent',
  'releaseFixedParent', 'retainFixed', 'isFixedParentBound', 'allocate', 'retain', 'inspectCustody',
  'inspectParent', 'createLeaf', 'observeLeaf', 'validateLaunchFacilities', 'writeLimit', 'killLeaf', 'removeEmptyLeaf', 'release']);
const FLAGS = Object.freeze(['acquisitionAttempted', 'ready', 'releaseAttempted', 'closeUncertain',
  'leafCloseUncertain', 'handlesClosed', 'delegateMarkerObserved', 'installedAuthority']);
let issued = false;
let addonProvenance = null;

function fail(suffix, message) {
  throw Object.assign(new Error(message), { code: `browser_kernel_private_installed_cgroup_parent_${suffix}` });
}
function record(value, keys, field, enumerable = true) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || Object.getPrototypeOf(value) !== Object.prototype) fail('invalid', `${field} is malformed`);
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some(key => typeof key !== 'string' || !keys.includes(key))) {
    fail('invalid', `${field} has an invalid shape`);
  }
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || enumerable && !descriptor.enumerable) fail('invalid', `${field} has an accessor`);
    result[key] = descriptor.value;
  }
  return result;
}
function release(reference = null) {
  const value = readBrowserKernelPrivateInstalledNativeRelease();
  record(value, ['schema', 'sourceReleaseSha256', 'buildSpec', 'artifacts'], 'native release');
  const artifact = SPEC.artifacts.find(item => item.name === 'cgroup-leaf');
  if (!artifact || artifact.sourcePath !== 'src/native/browser-kernel-cgroup-leaf.c'
    || artifact.outputPath !== 'native/cgroup-leaf.node' || artifact.moduleName !== 'apc_cgroup_leaf'
    || value.schema !== 'apc-private-native-release.v1' || value.buildSpec !== SPEC
    || typeof value.sourceReleaseSha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(value.sourceReleaseSha256)
    || !Array.isArray(value.artifacts) || types.isProxy(value.artifacts)
    || value.artifacts.length !== SPEC.artifacts.length) fail('detached', 'Guardian cgroup release is detached');
  // The fixed reader verifies the complete source/artifact/library inventory.
  // This binds that whole receipt, not just the source or this one addon hash.
  const fingerprint = createHash('sha256').update(canonicalJson(value)).digest('hex');
  if (reference !== null && fingerprint !== reference) fail('drift', 'Guardian native release changed');
  return fingerprint;
}
function stateFor(args) {
  if (args.length !== 1 || !CAPABILITIES.has(args[0])) fail('invalid', 'original cgroup parent custody is required');
  return CAPABILITIES.get(args[0]);
}
function snapshot(state) {
  const value = record(invoke(state, 'inspectFixedParent'), ['schema', ...FLAGS, 'descriptorCount', 'leafBindings'], 'parent custody');
  if (value.schema !== 'apc-cgroup-fixed-parent-custody.v1'
    || FLAGS.some(key => typeof value[key] !== 'boolean') || value.installedAuthority !== false
    || !Number.isSafeInteger(value.descriptorCount) || value.descriptorCount < 0 || value.descriptorCount > 5
    || !Number.isSafeInteger(value.leafBindings) || value.leafBindings < 0 || value.leafBindings > 0xffffffff
    || value.ready && (!value.acquisitionAttempted || value.releaseAttempted || value.closeUncertain || value.descriptorCount !== 5)
    || value.handlesClosed && (!value.releaseAttempted || value.closeUncertain || value.leafCloseUncertain
      || value.descriptorCount !== 0 || value.leafBindings !== 0)
    || value.releaseAttempted && value.leafBindings !== 0) fail('unproved', 'native parent custody is inconsistent');
  state.snapshot = Object.freeze(value);
  return state.snapshot; // historical ledger only; never fresh hierarchy admission
}
function invoke(state, method) {
  if (state.busy) { state.reentered = true; fail('unproved', 'native parent operation reentered'); }
  state.busy = true;
  try {
    const result = state.addon[method](state.handle);
    if (state.reentered || types.isPromise(result)) fail('unproved', 'native parent operation is not synchronous');
    return result;
  } finally { state.busy = false; }
}
function ready(state) {
  if (state.phase !== 'active') fail('terminal', 'parent custody is not active');
  release(state.provenance);
  const value = snapshot(state);
  if (state.phase !== 'active' || state.releaseIssued || !value.ready || value.leafCloseUncertain) {
    fail('unproved', 'parent cannot accept new leaf ownership');
  }
}

function unallocatedAddon() {
  if (!isMainThread || process.platform !== 'linux' || process.arch !== 'arm64'
    || process.getuid?.() !== 0 || process.getgid?.() !== 0
    || process.geteuid?.() !== 0 || process.getegid?.() !== 0) fail('platform', 'fixed parent requires the Linux ARM64 root main owner');
  if (issued) fail('terminal', 'the original process parent generation is already reserved');
  // require() can cache this addon across credential-free preflight and later
  // foundation construction. Latch the first complete release BEFORE loading;
  // a later file release must not relabel that already-loaded native module.
  // This is a source-file provenance pin, not loaded-mapping attestation or a
  // generation reservation. Every call still performs both full release checks.
  const provenance = release(addonProvenance);
  addonProvenance ??= provenance;
  let loaded;
  try { loaded = require(ADDON_PATH); } catch { fail('unavailable', 'fixed Guardian cgroup addon is unavailable'); }
  const addon = record(loaded, METHODS, 'cgroup addon', false);
  if (METHODS.some(key => typeof addon[key] !== 'function' || types.isProxy(addon[key]))) {
    fail('invalid', 'cgroup addon method is invalid');
  }
  release(provenance);
  if (issued) fail('terminal', 'the original process parent generation is already reserved');
  return { addon, provenance };
}

/** Credential-free package/module preflight only. Loading the fixed addon may
 * initialize its module, but invokes no parent/leaf operation, captures no
 * cgroup handles, reserves no generation and returns no readiness/authority
 * receipt. A later foundation must repeat every check before original capture.
 * The verified deployment, not a caller option, selects this Guardian path.
 */
export function preflightBrowserKernelPrivateInstalledCgroupParent(...args) {
  if (args.length !== 0) fail('invalid', 'fixed parent preflight accepts no caller configuration');
  unallocatedAddon();
}

/** One original generation for the fresh, single-intent installed owner process.
 * This factory acquires no native handles. It is NOT a cross-process broker;
 * callers cannot import a service parent's numeric FD or replay a closed owner.
 */
export function createBrowserKernelPrivateInstalledCgroupParentCustody(...args) {
  if (args.length !== 0) fail('invalid', 'fixed parent custody accepts no caller configuration');
  const { addon, provenance } = unallocatedAddon();
  const capability = Object.freeze(Object.create(null));
  CAPABILITIES.set(capability, { addon: Object.freeze(addon), provenance, handle: null,
    allocationAttempted: false, handleValid: false, phase: 'unallocated', snapshot: null,
    busy: false, reentered: false, releaseIssued: false, closeReceipt: null, provenanceError: null });
  issued = true;
  return capability;
}

export function isBrowserKernelPrivateInstalledCgroupParentCustody(value) {
  return arguments.length === 1 && CAPABILITIES.has(value);
}

export function provisionBrowserKernelPrivateInstalledCgroupParent(...args) {
  const state = stateFor(args);
  if (state.phase !== 'unallocated') fail('terminal', 'parent acquisition is one-use');
  state.phase = 'acquiring';
  try {
    release(state.provenance);
    state.allocationAttempted = true;
    state.handle = state.addon.allocateFixedParent(); // no OS resources, retain before first capture
    if (!state.handle || typeof state.handle !== 'object' || types.isProxy(state.handle)
      || types.isPromise(state.handle)) fail('invalid', 'opaque native parent allocation is invalid');
    state.handleValid = true;
    const initial = snapshot(state);
    if (FLAGS.some(key => initial[key]) || initial.descriptorCount !== 0 || initial.leafBindings !== 0) {
      fail('unproved', 'parent allocation is not pristine');
    }
    if (invoke(state, 'acquireFixedParent') !== true) fail('unproved', 'original fixed hierarchy capture failed');
    const acquired = snapshot(state);
    if (!acquired.ready || acquired.leafCloseUncertain) fail('unproved', 'fixed parent was not acquired');
    release(state.provenance);
    state.phase = 'active';
    return acquired;
  } catch (error) { state.phase = 'failed'; throw error; }
}

/** Private installed composition only: keep the native parent inside this
 * module. The candidate adapter still needs original request-derived admission
 * and writer-retirement owners; neither this method nor a JSON receipt is one.
 */
export function createBrowserKernelPrivateInstalledCgroupLeafAdapter(capability, instanceId) {
  if (arguments.length !== 2) fail('invalid', 'leaf adapter requires its original parent and instance');
  const state = stateFor([capability]);
  ready(state);
  return createBrowserKernelGuardianFixedCgroupNativeAdapter({ native: state.addon, parent: state.handle, instanceId });
}

export function inspectBrowserKernelPrivateInstalledCgroupParent(...args) {
  const state = stateFor(args);
  if (!state.handleValid) fail('terminal', 'parent has no original inspectable handle');
  return snapshot(state);
}

/** Source-current custody/provenance only. This deliberately does not project
 * historical native ledger fields into hierarchy, controller or killability
 * facts. The actual original leaf must validate those before outer effects.
 */
export function readBrowserKernelPrivateInstalledActiveCgroupParentCustody(...args) {
  const state = stateFor(args);
  ready(state);
  release(state.provenance);
  if (state.phase !== 'active' || state.releaseIssued || state.reentered) fail('terminal', 'original parent is not active');
  return Object.freeze({ schema: 'apc-private-active-cgroup-parent-custody.v1',
    phase: 'active', provenanceSha256: state.provenance,
    hierarchyCurrentnessProved: false, browserAuthority: false });
}

/** Leaf ownership drains FIRST. A refused release with live leaf debt is not
 * dispatched and may be revisited after that original debt settles. An issued
 * native close is never retried, even after a thrown conversion or uncertain FD.
 */
export function closeBrowserKernelPrivateInstalledCgroupParent(...args) {
  const state = stateFor(args);
  if (state.busy || state.phase === 'acquiring') {
    state.reentered = true; fail('unproved', 'original parent acquisition is still in progress');
  }
  try { release(state.provenance); } catch (error) { state.provenanceError ??= error; }
  if (state.phase === 'closed') {
    if (state.provenanceError) throw state.provenanceError;
    return state.closeReceipt;
  }
  state.phase = 'retiring';
  let value = null;
  if (state.allocationAttempted) {
    if (!state.handleValid) fail('unproved', 'original parent allocation is unaccounted for');
    value = snapshot(state);
    if (value.leafBindings !== 0) fail('unproved', 'original parent still owns unsettled leaves');
    if (!value.releaseAttempted) {
      if (state.releaseIssued) fail('unproved', 'the original parent close attempt has an unknown outcome');
      state.releaseIssued = true;
      try {
        if (invoke(state, 'releaseFixedParent') !== true) fail('unproved', 'original parent release is unproved');
      } catch (error) {
        // Preserve the original exception and ledger, without issuing close twice.
        try { snapshot(state); } catch { /* exact handle remains retained */ }
        throw error;
      }
      value = snapshot(state);
    }
    if (!value.handlesClosed) fail('unproved', 'original parent descriptor closure remains uncertain');
  }
  state.phase = 'closed';
  state.closeReceipt = Object.freeze({ schema: 'apc-private-cgroup-parent-close.v1',
    acquisitionAttempted: state.allocationAttempted, nativeSnapshot: value,
    handlesClosed: true, productSettlementProved: false });
  if (state.provenanceError) throw state.provenanceError;
  return state.closeReceipt;
}
