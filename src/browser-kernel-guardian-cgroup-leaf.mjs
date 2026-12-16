// Guardian-only precreated cgroup lifecycle. This injectable source component
// has NO installed brand and NO ambient filesystem/process capability. Its
// receipts cannot establish native admission. The installed join must supply
// captured, identity-bound IO and original request-derived authority.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  settleBrowserKernelPortValue,
} from './browser-kernel-plain-snapshot.mjs';

const CODE = 'browser_kernel_guardian_cgroup_leaf_unproved';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA = /^[a-f0-9]{64}$/u;
const COUNTER = /^(?:max|0|[1-9][0-9]{0,19})\n$/u;
const RECEIPTS = new WeakMap();
const RECOVERY = new WeakMap();
const HANDOFFS = new WeakSet();
const FUNCTION_BIND = Function.prototype.bind;
export const BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT = 'system.slice/apc-browser-kernel.service/payload';
const PARENT = '/sys/fs/cgroup/' + BROWSER_KERNEL_GUARDIAN_CGROUP_PARENT;
const BINDING_KEYS = ['schema', 'instanceId', 'leaseId', 'launchRequestSha256',
  'planSha256', 'deadlineAtMs', 'browserAuthority'];

export const BROWSER_KERNEL_GUARDIAN_CGROUP_LEAF_PROFILE = Object.freeze({
  schema: 'apc-browser-kernel-guardian-cgroup-leaf-profile.v1',
  rootPath: '/sys/fs/cgroup', parentPath: PARENT,
  parentMode: 0o700, leafMode: 0o700, uid: 0, gid: 0,
  memoryMax: '4294967296\n', pidsMax: '256\n',
  filesystemMagic: 0x63677270, freshnessMs: 1_000,
});
const PROFILE = BROWSER_KERNEL_GUARDIAN_CGROUP_LEAF_PROFILE;
function fail(_code, message) { throw Object.assign(new Error(message), { code: CODE }); }
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, { fail, code: CODE, field });
const shallow = (value, keys, field) => snapshotBrowserKernelExactShallowRecord(value, keys, { fail, code: CODE, field });
const digest = value => createHash('sha256').update(canonicalJson(value)).digest('hex');
function publicWait(original) {
  // Do not expose the original Promise retained for cleanup joins. A caller
  // can decorate its wait (including .catch) without changing what close waits
  // for, or allowing a late create to occur after a successful close receipt.
  const wait = original.then(value => value);
  wait.catch(() => {});
  return wait;
}

function checkedBinding(value) {
  const binding = exact(value, BINDING_KEYS, 'leaf launch binding');
  if (binding.schema !== 'apc-browser-kernel-guardian-cgroup-leaf-binding.v1'
    || !UUID.test(binding.instanceId ?? '') || !UUID.test(binding.leaseId ?? '')
    || !SHA.test(binding.launchRequestSha256 ?? '') || !SHA.test(binding.planSha256 ?? '')
    || !Number.isSafeInteger(binding.deadlineAtMs) || binding.deadlineAtMs <= 0
    || binding.browserAuthority !== false) fail(CODE, 'leaf launch binding is invalid');
  return binding;
}
function identity(value) {
  const result = exact(value, ['device', 'inode', 'kind', 'symbolicLink', 'uid', 'gid', 'mode'], 'cgroup identity');
  if (!/^[1-9][0-9]{0,19}$/u.test(result.device ?? '') || !/^[1-9][0-9]{0,19}$/u.test(result.inode ?? '')
    || result.kind !== 'directory' || result.symbolicLink !== false
    || result.uid !== 0 || result.gid !== 0 || result.mode !== 0o700) {
    fail(CODE, 'cgroup identity is not an exact root-owned 0700 directory');
  }
  return result;
}
const same = (left, right) => canonicalJson(left) === canonicalJson(right);
function controllers(value) {
  if (typeof value !== 'string' || value.length > 1024 || !/^[a-z_ \n]*$/u.test(value)) {
    fail(CODE, 'cgroup controllers are malformed');
  }
  const tokens = value.trim().split(/\s+/u);
  if (new Set(tokens).size !== tokens.length || !tokens.includes('memory') || !tokens.includes('pids')) {
    fail(CODE, 'cgroup memory/pids controllers are unavailable');
  }
}
function children(value, expected) {
  if (!Array.isArray(value) || !same(value, expected)) fail(CODE, 'cgroup child census changed');
}
function parentChildren(value, instanceId, present) {
  // Siblings are observations, never capabilities. Independent launch owners
  // may coexist under the trusted payload parent; this owner may address only
  // its own exact instance and cannot adopt or remove any sibling.
  if (!Array.isArray(value) || value.length > 256 || new Set(value).size !== value.length
    || value.some(name => typeof name !== 'string' || !UUID.test(name))
    || value.includes(instanceId) !== present) fail(CODE, 'payload child census is invalid');
}

/**
 * Filesystem ABI (candidate only):
 * inspectParent(fixedPath) -> {path,filesystemMagic,identity,controllers,
 *   subtreeControllers,processes,children}
 * createLeaf(path,0700) -> identity from THAT exclusive creation, not adoption
 * observeLeaf(path) -> null or {path,identity,processes,children,populated,
 *   memoryMax,pidsMax}
 * validateLaunchFacilities(path,identity) -> true only after checking the
 *   original empty leaf's writable cgroup.kill and readable memory/pids.events.
 *   No kill write occurs; transient handles close before success. This is a
 *   fresh admission observation, never a guarantee of later kill success.
 * writeLimit(path,identity,name,value), killLeaf(path,identity),
 * removeEmptyLeaf(path,identity) -> true. killLeaf proves only accepted write.
 * Optional recoverFailedCreate(path) -> true only after the port removes its
 *   independently captured original leaf; no observed identity is adopted.
 * release() -> true only after all original retained/transient handles close
 * Mutators must enforce the supplied original identity, never just the path.
 * Per-call transient descriptors settle with their original operation;
 * retained parent/leaf handles stay owned until the one-shot release joins
 * their closure. An unknown close cannot be replaced with a fresh descriptor.
 * Clock/deadline values use Unix epoch milliseconds (Date.now in the eventual
 * installed composition); regression and equality at expiration both refuse.
 */
export function createBrowserKernelGuardianCgroupLeafOwner(optionsValue) {
  const options = shallow(optionsValue, ['filesystem', 'authority', 'clock', 'writerRetirement'], 'leaf owner configuration');
  const capturedFs = snapshotBrowserKernelResourceRecord(options.filesystem, {
    methods: ['inspectParent', 'createLeaf', 'observeLeaf', 'validateLaunchFacilities', 'writeLimit', 'killLeaf', 'removeEmptyLeaf', 'release'],
    optionalData: ['recoverFailedCreate'],
  }, { fail, code: CODE, field: 'candidate cgroup filesystem' });
  if (Object.hasOwn(capturedFs, 'recoverFailedCreate') && (typeof capturedFs.recoverFailedCreate !== 'function'
    || types.isProxy(capturedFs.recoverFailedCreate))) fail(CODE, 'failed-create recovery is not a private callable');
  const fs = Object.hasOwn(capturedFs, 'recoverFailedCreate') ? Object.freeze({ ...capturedFs,
    recoverFailedCreate: Reflect.apply(FUNCTION_BIND, capturedFs.recoverFailedCreate, [options.filesystem]),
  }) : capturedFs;
  const authority = snapshotBrowserKernelResourceRecord(options.authority, { methods: ['isCurrent'] },
    { fail, code: CODE, field: 'candidate launch authority' });
  // Candidate-only injected source port. The installed composition must join
  // its original launcher/late-writer retirement capability here, never JSON.
  const writers = snapshotBrowserKernelResourceRecord(options.writerRetirement, { methods: ['isRetired'] },
    { fail, code: CODE, field: 'original writer retirement owner' });
  const clock = options.clock;
  if (typeof clock !== 'function' || types.isProxy(clock)) fail(CODE, 'leaf clock is invalid');
  let state = 'idle', binding = null, path = null, parentIdentity = null, leafIdentity = null;
  let pending = null, closing = null, retired = false, createAttempted = false;
  let handedOff = false, lastNow = -1, receipt = null;
  let termination = null, terminating = false, observing = false, writerCheckBusy = false, writerCheckPoisoned = false;

  function writersRetired() {
    if (writerCheckBusy) { writerCheckPoisoned = true; fail(CODE, 'writer retirement reentered'); }
    writerCheckBusy = true;
    try {
      if (writers.isRetired(binding) !== true || writerCheckPoisoned) fail(CODE, 'original launch writers remain unretired');
    } finally { writerCheckBusy = false; }
  }

  function now() {
    const value = clock();
    if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < 0 || value < lastNow) fail(CODE, 'leaf clock regressed');
    lastNow = value;
    return value;
  }
  function current() {
    if (!binding || retired) fail(CODE, 'leaf launch authority is retired or expired');
    const before = now();
    if (retired || before >= binding.deadlineAtMs) fail(CODE, 'leaf launch authority is retired or expired');
    const authorized = authority.isCurrent(binding);
    const after = now();
    // Both callbacks may synchronously cancel. The final flag check must be
    // AFTER the last callback, with no reentrant call between it and return.
    if (retired || authorized !== true || after >= binding.deadlineAtMs) {
      fail(CODE, 'leaf launch authority is retired or expired');
    }
  }
  function invoke(method, ...args) {
    // Keep the wrapper through the Promise boundary. Returning .value from an
    // async function would assimilate a caller-supplied synchronous thenable.
    return settleBrowserKernelPortValue(fs[method](...args));
  }
  function failed() {
    state = 'failed';
    // Never inspect or expose errors supplied by an injected IO/authority port.
    const error = Object.assign(new Error('Guardian cgroup leaf ownership or closure is unproved'), { code: CODE });
    RECOVERY.set(error, owner);
    return error;
  }
  async function parent(expectedChildren) {
    const value = exact((await invoke('inspectParent', PARENT)).value, ['path', 'filesystemMagic', 'identity',
      'controllers', 'subtreeControllers', 'processes', 'children'], 'payload parent observation');
    const observed = identity(value.identity);
    if (value.path !== PARENT || value.filesystemMagic !== PROFILE.filesystemMagic || value.processes !== '') {
      fail(CODE, 'payload parent is not empty delegated cgroup2');
    }
    controllers(value.controllers); controllers(value.subtreeControllers);
    parentChildren(value.children, binding.instanceId, expectedChildren.length === 1);
    if (parentIdentity && !same(observed, parentIdentity)) fail(CODE, 'payload parent identity changed');
    parentIdentity ??= observed;
    return value;
  }
  async function leaf({ allowAbsent = false, requireLimits = false, allowPopulated = false } = {}) {
    const raw = (await invoke('observeLeaf', path)).value;
    if (raw === null && allowAbsent) return null;
    const value = exact(raw, ['path', 'identity', 'processes', 'children', 'populated', 'memoryMax', 'pidsMax'],
      'leaf observation');
    const observed = identity(value.identity);
    if (!leafIdentity || !same(observed, leafIdentity) || value.path !== path
      || typeof value.processes !== 'string' || value.processes.length > 65_536
      || !/^(?:[1-9][0-9]{0,9}\n)*$/u.test(value.processes) || typeof value.populated !== 'boolean'
      || !allowPopulated && (value.processes !== '' || value.populated !== false)
      || !COUNTER.test(value.memoryMax ?? '') || !COUNTER.test(value.pidsMax ?? '')) {
      fail(CODE, 'original leaf is replaced, populated or malformed');
    }
    children(value.children, []);
    if (requireLimits && (value.memoryMax !== PROFILE.memoryMax || value.pidsMax !== PROFILE.pidsMax)) {
      fail(CODE, 'leaf resource limits changed');
    }
    return value;
  }
  async function proveEmpty(requireLimits = false, requireAuthority = true) {
    await parent([binding.instanceId]);
    if (requireAuthority) current();
    // Only completed launch admission needs these facilities. Their later
    // loss must not prevent read-only runtime observation or owned settlement.
    if (requireLimits && requireAuthority) {
      if ((await invoke('validateLaunchFacilities', path, leafIdentity)).value !== true) {
        fail(CODE, 'original leaf launch facilities are unavailable');
      }
      current();
    }
    const value = await leaf({ requireLimits });
    if (requireAuthority) current();
    await parent([binding.instanceId]);
    if (requireAuthority) current();
    return value;
  }
  function close(transferred = false) {
    if (handedOff && !transferred) {
      // A late caller cannot revoke the transferred lifecycle owner or change
      // its state merely by attempting the prelaunch cleanup API.
      const error = Object.assign(new Error('leaf cleanup belongs to the transferred owner'), { code: CODE });
      RECOVERY.set(error, owner);
      return Promise.reject(error);
    }
    if (closing) return closing;
    // A premature cleanup call has made no IO attempt and may be retried after
    // the original writers really retire. Never cache it as successful closure.
    if (handedOff) { try { writersRetired(); } catch { return Promise.reject(failed()); } }
    retired = true;
    const original = pending;
    closing = (async () => {
      if (original) await original.catch(() => {});
      state = 'closing';
      try {
        if (handedOff) writersRetired();
        if (!createAttempted) {
          if ((await invoke('release')).value !== true) fail(CODE, 'original handle closure is unproved');
          state = 'closed';
          return Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-leaf-close.v1',
            leafAbsent: true, mutationAttempted: false, handlesClosed: true, candidateOnly: true, browserAuthority: false });
        }
        // Unknown creation is NOT repaired by adopting a later directory.
        // Read-only absence can establish that no leaf remains, but an extant
        // path without the original captured identity cannot be removed.
        if (!leafIdentity) {
          if ((await invoke('observeLeaf', path)).value !== null) {
            // This optional port owns the original native allocation before any
            // acquisition. It may clean only a separately captured creation;
            // no observed identity or pathname is supplied as new ownership.
            if (!Object.hasOwn(fs, 'recoverFailedCreate')
              || (await invoke('recoverFailedCreate', path)).value !== true
              || (await invoke('observeLeaf', path)).value !== null) fail(CODE, 'creation ownership remains unknown');
          }
          await parent([]);
        } else {
          const observed = await leaf({ allowAbsent: true });
          if (observed !== null) {
            await proveEmpty(false, false);
            if (handedOff) writersRetired();
            if ((await invoke('removeEmptyLeaf', path, leafIdentity)).value !== true) fail(CODE, 'leaf removal is unproved');
            if ((await invoke('observeLeaf', path)).value !== null) fail(CODE, 'leaf remains after removal');
          }
          await parent([]);
        }
        if (handedOff) writersRetired();
        if ((await invoke('release')).value !== true) fail(CODE, 'original handle closure is unproved');
        state = 'closed';
        return Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-leaf-close.v1',
          leafAbsent: true, mutationAttempted: true, handlesClosed: true, candidateOnly: true, browserAuthority: false });
      } catch { throw failed(); }
    })();
    closing.catch(() => {});
    return closing;
  }
  function observeOriginalLeaf(runtime, args) {
    if (args.length || !handedOff || closing || observing || terminating || writerCheckBusy) {
      return Promise.reject(Object.assign(new Error('original leaf observation is unavailable'), { code: CODE }));
    }
    observing = true;
    pending = Promise.resolve().then(async () => {
      try {
        await parent([binding.instanceId]);
        const value = await leaf({ allowPopulated: true, requireLimits: runtime });
        await parent([binding.instanceId]);
        if (runtime) return Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-runtime-observation.v1',
          bindingSha256: digest(binding), identity: leafIdentity, processes: value.processes,
          populated: value.populated, memoryMax: value.memoryMax, pidsMax: value.pidsMax,
          childrenCount: value.children.length, snapshotOnly: true, candidateOnly: true, browserAuthority: false });
        return Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-leaf-observation.v1',
          bindingSha256: digest(binding), populated: value.populated, processesPresent: value.processes !== '',
          childrenCount: value.children.length, emptyObserved: !value.populated && value.processes === '',
          snapshotOnly: true, candidateOnly: true, browserAuthority: false });
      } catch { throw failed(); }
      finally { observing = false; }
    });
    pending.catch(() => {}); return publicWait(pending);
  }
  function observeForSettlement(...args) { return observeOriginalLeaf(false, args); }
  function inspectRuntime(...args) { return observeOriginalLeaf(true, args); }
  function requestTermination(...args) {
    if (args.length || !handedOff || closing || observing) {
      return Promise.reject(Object.assign(new Error('original leaf termination is unavailable'), { code: CODE }));
    }
    if (termination) return publicWait(termination); // never dispatch a second write
    try { writersRetired(); } catch { return Promise.reject(failed()); }
    retired = true; terminating = true; state = 'terminating';
    // Publish the retained pending operation before any callback/IO can reenter.
    termination = pending = Promise.resolve().then(async () => {
      try {
        await parent([binding.instanceId]);
        // Population is expected here; identity and unknown children still refuse.
        await leaf({ allowPopulated: true }); writersRetired();
        if ((await invoke('killLeaf', path, leafIdentity)).value !== true) fail(CODE, 'termination write is unproved');
        writersRetired(); state = 'termination_requested';
        return Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-termination-request.v1',
          bindingSha256: digest(binding), killWriteAccepted: true, processQuiescenceProved: false,
          leafRemoved: false, handlesClosed: false, candidateOnly: true, browserAuthority: false });
      } catch { throw failed(); }
      finally { terminating = false; }
    });
    termination.catch(() => {}); return publicWait(termination);
  }
  function publishReceipt(observed) {
    current();
    const observedAtMs = now();
    if (observedAtMs >= binding.deadlineAtMs || retired) fail(CODE, 'leaf expired before receipt publication');
    receipt = Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-leaf-receipt.v1',
      bindingSha256: digest(binding), observationSha256: digest({ parentIdentity, observed }),
      observedAtMs, currentUntilMs: Math.min(binding.deadlineAtMs, observedAtMs + PROFILE.freshnessMs),
      candidateOnly: true, browserAuthority: false });
    RECEIPTS.set(receipt, { owner, consumed: false });
    state = 'prepared';
    return receipt;
  }
  const owner = Object.freeze({
    prepare(value) {
      if (state !== 'idle') return Promise.reject(Object.assign(new Error('leaf owner is one-shot'), { code: CODE }));
      state = 'preparing';
      pending = (async () => {
        try {
          binding = checkedBinding(value);
          path = `${PARENT}/${binding.instanceId}`;
          current();
          await parent([]); current();
          createAttempted = true;
          const createdIdentity = identity((await invoke('createLeaf', path, PROFILE.leafMode)).value);
          // A child must be on the captured cgroup2 filesystem and distinct
          // from its parent. Do not capture/adopt a malformed create result as
          // ownership, including for subsequent failure cleanup.
          if (createdIdentity.device !== parentIdentity.device || createdIdentity.inode === parentIdentity.inode) {
            fail(CODE, 'created leaf is not a distinct child on the parent filesystem');
          }
          leafIdentity = createdIdentity;
          current(); await proveEmpty(); current();
          for (const [name, limit] of [['memory.max', PROFILE.memoryMax], ['pids.max', PROFILE.pidsMax]]) {
            await proveEmpty(); current();
            if ((await invoke('writeLimit', path, leafIdentity, name, limit)).value !== true) fail(CODE, 'limit write is unproved');
            current();
            const observed = await proveEmpty(); current();
            if (observed[name === 'memory.max' ? 'memoryMax' : 'pidsMax'] !== limit) fail(CODE, 'limit readback differs');
          }
          return publishReceipt(await proveEmpty(true));
        } catch { throw failed(); }
      })();
      pending.catch(() => {});
      return publicWait(pending);
    },
    refreshForLaunch(value, context) {
      if (state !== 'prepared') return Promise.reject(Object.assign(new Error('leaf is not prepared'), { code: CODE }));
      state = 'refreshing';
      // Early preparation must precede outer effects, which can take longer
      // than one receipt lifetime. Refresh only the same captured leaf under
      // its still-current original authority, without recreating it or writing
      // limits. Invalidate the old receipt before yielding; never extend it.
      pending = Promise.resolve().then(async () => {
        try {
          const record = RECEIPTS.get(value);
          if (!record || record.owner !== owner || record.consumed || value !== receipt) fail(CODE, 'leaf receipt is detached');
          record.consumed = true;
          if (!same(checkedBinding(context), binding)) fail(CODE, 'leaf refresh launch binding differs');
          current();
          return publishReceipt(await proveEmpty(true));
        } catch { throw failed(); }
      });
      pending.catch(() => {});
      return publicWait(pending);
    },
    consumeForLaunch(value, context) {
      if (state !== 'prepared') return Promise.reject(Object.assign(new Error('leaf is not prepared'), { code: CODE }));
      state = 'consuming';
      pending = (async () => {
        try {
          const record = RECEIPTS.get(value);
          if (!record || record.owner !== owner || record.consumed || value !== receipt) fail(CODE, 'leaf receipt is detached');
          record.consumed = true;
          if (!same(checkedBinding(context), binding)) fail(CODE, 'leaf receipt launch binding differs');
          current();
          const checkedAtMs = now();
          if (retired || checkedAtMs >= receipt.currentUntilMs) fail(CODE, 'leaf preparation receipt expired');
          await proveEmpty(true); current();
          const admittedAtMs = now();
          if (retired || admittedAtMs >= receipt.currentUntilMs) fail(CODE, 'leaf preparation receipt expired during reobservation');
          handedOff = true;
          state = 'handed_off';
          // The exact recipient of this capability must be the installed
          // lifecycle in the future composition, never serialized caller JSON.
          const handoff = Object.freeze({ schema: 'apc-browser-kernel-guardian-cgroup-leaf-handoff.v2',
            binding, path, identity: leafIdentity, parentIdentity,
            observe: observeForSettlement, inspectRuntime, requestTermination,
            settleEmpty: (...args) => args.length
              ? Promise.reject(Object.assign(new Error('leaf settlement accepts no arguments'), { code: CODE }))
              : close(true), candidateOnly: true, browserAuthority: false });
          HANDOFFS.add(handoff);
          return handoff;
        } catch { throw failed(); }
      })();
      pending.catch(() => {});
      return publicWait(pending);
    },
    cancel() { if (handedOff || closing !== null || state === 'closed') return false; retired = true; return true; },
    closeUnlaunched: () => close(false),
    snapshot() { return Object.freeze({ state, retired, createAttempted, identityCaptured: leafIdentity !== null,
      handedOff, candidateOnly: true, browserAuthority: false }); },
  });
  return owner;
}

export function browserKernelGuardianCgroupLeafRecoveryOwner(error) {
  return RECOVERY.get(error) ?? null;
}

/** Source identity only, never installed/native or request authority. */
export function isBrowserKernelGuardianCgroupLeafHandoff(value) {
  return arguments.length === 1 && HANDOFFS.has(value);
}
