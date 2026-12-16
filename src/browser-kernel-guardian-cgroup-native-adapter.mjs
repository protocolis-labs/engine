// Handle-owning source adapter. No installed brand, ambient filesystem, parent
// pathname attestation, or independent launch authority is established here.
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { createBrowserKernelGuardianCgroupLeafOwner,
  BROWSER_KERNEL_GUARDIAN_CGROUP_LEAF_PROFILE as PROFILE } from './browser-kernel-guardian-cgroup-leaf.mjs';
import { snapshotBrowserKernelPlainData, snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord } from './browser-kernel-plain-snapshot.mjs';

const CODE = 'browser_kernel_guardian_cgroup_native_adapter_unproved';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const METHODS = ['allocate', 'retain', 'inspectCustody', 'inspectParent', 'createLeaf',
  'observeLeaf', 'validateLaunchFacilities', 'writeLimit', 'killLeaf', 'removeEmptyLeaf', 'release'];
const FIXED_METHODS = [...METHODS.filter(name => name !== 'retain'), 'retainFixed', 'isFixedParentBound'];
const IDENTITY_KEYS = ['device', 'inode', 'kind', 'symbolicLink', 'uid', 'gid', 'mode'];
const OBSERVATION_KEYS = ['identity', 'processes', 'children', 'populated', 'memoryMax', 'pidsMax'];
const CUSTODY_FLAGS = ['retentionAttempted', 'retained', 'parentIdentityCaptured', 'parentDescriptorHeld',
  'createAttempted', 'creationCommitted', 'leafIdentityCaptured', 'modeAttempted', 'leafReady', 'leafDescriptorHeld',
  'memoryAttempted', 'pidsAttempted', 'killAttempted', 'killWriteAttempted', 'killWriteCompleted',
  'removalAttempted', 'leafRemoved', 'releaseAttempted', 'handlesClosed', 'closeUncertain'];
const fail = () => { throw Object.assign(new Error('original native cgroup ownership or closure is unproved'), { code: CODE }); };
const exact = (value, keys) => snapshotBrowserKernelExactRecord(value, keys, { fail, code: CODE, field: 'native cgroup record' });
const same = (left, right) => canonicalJson(left) === canonicalJson(right);
function identity(value) {
  const result = exact(value, IDENTITY_KEYS);
  if (typeof result.device !== 'string' || !/^[1-9][0-9]{0,19}$/u.test(result.device)
    || typeof result.inode !== 'string' || !/^[1-9][0-9]{0,19}$/u.test(result.inode)
    || result.kind !== 'directory' || result.symbolicLink !== false || result.uid !== 0
    || result.gid !== 0 || result.mode !== 0o700) fail();
  return result;
}

export function createBrowserKernelGuardianCgroupNativeAdapter(optionsValue) {
  if (arguments.length !== 1) fail();
  return createAdapter(optionsValue, false);
}

/** Original opaque parent path for the installed composition. The adapter
 * itself still grants no installed brand or request authority. It never
 * translates a pathname/JSON receipt into a native parent or substitutes an FD.
 */
export function createBrowserKernelGuardianFixedCgroupNativeAdapter(optionsValue) {
  if (arguments.length !== 1) fail();
  return createAdapter(optionsValue, true);
}

function createAdapter(optionsValue, fixed) {
  const options = snapshotBrowserKernelExactShallowRecord(optionsValue, ['native', fixed ? 'parent' : 'parentFd', 'instanceId'],
    { fail, code: CODE, field: 'native cgroup adapter configuration' });
  if ((fixed ? !options.parent || typeof options.parent !== 'object' || types.isProxy(options.parent) || types.isPromise(options.parent)
    : !Number.isSafeInteger(options.parentFd) || Object.is(options.parentFd, -0)
      || options.parentFd < 0 || options.parentFd > 0x7fffffff) || typeof options.instanceId !== 'string'
    || !UUID.test(options.instanceId)) fail();
  const native = snapshotBrowserKernelResourceRecord(options.native, { methods: fixed ? FIXED_METHODS : METHODS },
    { fail, code: CODE, field: 'native cgroup mechanism' });
  const path = `${PROFILE.parentPath}/${options.instanceId}`;
  // allocate has no OS resources to strand. Every later effect has this owner.
  const handle = native.allocate();
  if (handle === null || typeof handle !== 'object' || types.isProxy(handle) || types.isPromise(handle)) fail();
  let busy = false, retired = false, retentionAttempted = false, retained = false;
  let createAttempted = false, removalAttempted = false, releaseAttempted = false, released = false;
  let ownerClaimed = false;
  let killAttempted = false;
  let parentIdentity = null, leafIdentity = null;
  function call(method, args = [], cleanup = false) {
    if (busy || !cleanup && retired || releaseAttempted && method !== 'release' && method !== 'inspectCustody') fail();
    busy = true;
    try {
      const result = native[method](handle, ...args);
      if (types.isPromise(result) || !cleanup && retired) fail();
      return result; // Synchronous only; never assimilate native-port thenables.
    } catch { fail(); }
    finally { busy = false; }
  }
  function retain() {
    if (retained) return;
    if (retentionAttempted) fail();
    // Qualify the versioned pristine allocation before any descriptor/effect
    // acquisition. An older native ledger cannot silently enter the v3 path.
    const initial = custody();
    if (CUSTODY_FLAGS.some(key => initial[key])) fail();
    retentionAttempted = true;
    if (call(fixed ? 'retainFixed' : 'retain', [fixed ? options.parent : options.parentFd, options.instanceId]) !== true) fail();
    if (fixed && call('isFixedParentBound', [options.parent]) !== true) fail();
    retained = true;
  }
  function custody() {
    const result = exact(call('inspectCustody', [], true), ['schema', ...CUSTODY_FLAGS]);
    if (result.schema !== 'apc-cgroup-leaf-custody.v3' || CUSTODY_FLAGS.some(key => typeof result[key] !== 'boolean')
      || result.handlesClosed && (!result.releaseAttempted || result.closeUncertain
        || result.parentDescriptorHeld || result.leafDescriptorHeld)
      || result.retained && (!result.retentionAttempted || !result.parentIdentityCaptured)
      || result.parentDescriptorHeld && !result.retentionAttempted
      || result.pidsAttempted && !result.memoryAttempted
      || result.memoryAttempted && !result.leafReady
      || result.killAttempted && (!result.leafReady || !result.pidsAttempted)
      || result.killWriteAttempted && !result.killAttempted
      || result.killWriteCompleted && !result.killWriteAttempted
      || result.modeAttempted && !result.leafIdentityCaptured
      || result.leafReady && !result.modeAttempted
      || result.leafIdentityCaptured && !result.creationCommitted
      || result.creationCommitted && (!result.createAttempted || !result.retained)
      || result.removalAttempted && !result.leafIdentityCaptured
      || result.leafRemoved && !result.removalAttempted) fail();
    return result;
  }
  const address = value => { if (value !== path) fail(); };
  const ownedIdentity = value => { if (!leafIdentity || !same(identity(value), leafIdentity)) fail(); };
  const filesystem = Object.freeze({
    inspectParent(...args) {
      if (args.length !== 1 || args[0] !== PROFILE.parentPath) fail();
      retain();
      const result = exact(call('inspectParent'), ['identity', 'filesystemMagic', 'children',
        'controllers', 'subtreeControllers', 'processes']);
      const captured = identity(result.identity);
      if (parentIdentity && !same(captured, parentIdentity)) fail();
      parentIdentity ??= captured;
      return Object.freeze({ ...result, path: PROFILE.parentPath });
    },
    createLeaf(...args) {
      if (args.length !== 2 || args[1] !== PROFILE.leafMode || createAttempted || !parentIdentity || !retained) fail();
      address(args[0]); createAttempted = true;
      const created = identity(call('createLeaf'));
      if (created.device !== parentIdentity.device || created.inode === parentIdentity.inode) fail();
      leafIdentity = created; return created;
    },
    observeLeaf(...args) {
      if (args.length !== 1 || !retained) fail(); address(args[0]);
      const raw = call('observeLeaf', [], true);
      if (raw === null) {
        const original = custody();
        if (original.leafIdentityCaptured && !original.leafRemoved) fail();
        return null;
      }
      if (!leafIdentity) {
        // Validate the entire synchronous ABI even when its identity cannot be
        // admitted. In particular do not turn an accessor/thenable or malformed
        // return into a seemingly valid failed-creation recovery observation.
        const snapshot = snapshotBrowserKernelPlainData(raw,
          { fail, code: CODE, field: 'unadmitted native cgroup observation' });
        if (snapshot && typeof snapshot === 'object' && Object.hasOwn(snapshot, 'owned')) {
          if (exact(snapshot, ['owned']).owned !== false) fail();
        } else {
          exact(snapshot, OBSERVATION_KEYS);
        }
        // owned:false includes captured-but-unready native presence. Its ledger
        // remains the only original-capture authority for failed-create cleanup.
        // Never promote an observed identity into successful create ownership.
        // Failed-creation cleanup must use the independent original native ledger.
        return Object.freeze({ owned: false });
      }
      const result = exact(raw, OBSERVATION_KEYS);
      ownedIdentity(result.identity);
      return Object.freeze({ ...result, path });
    },
    validateLaunchFacilities(...args) {
      if (args.length !== 2 || killAttempted || removalAttempted || releaseAttempted) fail();
      address(args[0]); ownedIdentity(args[1]);
      if (call('validateLaunchFacilities') !== true) fail();
      return true;
    },
    writeLimit(...args) {
      if (args.length !== 4 || removalAttempted) fail(); address(args[0]); ownedIdentity(args[1]);
      const expected = args[2] === 'memory.max' ? PROFILE.memoryMax : args[2] === 'pids.max' ? PROFILE.pidsMax : null;
      if (expected === null || args[3] !== expected || call('writeLimit', [args[2]]) !== true) fail();
      return true;
    },
    removeEmptyLeaf(...args) {
      if (args.length !== 2 || removalAttempted) fail(); address(args[0]); ownedIdentity(args[1]);
      removalAttempted = true;
      if (call('removeEmptyLeaf', [], true) !== true) fail();
      return true;
    },
    killLeaf(...args) {
      if (args.length !== 2 || killAttempted || removalAttempted || releaseAttempted) fail();
      address(args[0]); ownedIdentity(args[1]); killAttempted = true;
      if (call('killLeaf', [], true) !== true) fail();
      const original = custody();
      if (!original.killAttempted || !original.killWriteAttempted || !original.killWriteCompleted
        || original.closeUncertain || original.removalAttempted || original.releaseAttempted) fail();
      return true;
    },
    recoverFailedCreate(...args) {
      if (args.length !== 1 || !createAttempted || leafIdentity || removalAttempted || releaseAttempted) fail();
      address(args[0]);
      const original = custody();
      // A ready native leaf whose return was rejected by the adapter may also
      // be recovered; no observed identity or readiness is manufactured here.
      if (!original.retained || !original.creationCommitted || !original.leafIdentityCaptured
        || !original.parentDescriptorHeld || !original.leafDescriptorHeld || original.closeUncertain
        || original.releaseAttempted || original.removalAttempted) fail();
      removalAttempted = true;
      if (call('removeEmptyLeaf', [], true) !== true || call('observeLeaf', [], true) !== null) fail();
      if (!custody().leafRemoved) fail();
      return true;
    },
    release(...args) {
      if (args.length !== 0) fail();
      retired = true;
      if (busy) fail(); // No native close happened; original operation still owns its descriptors.
      if (releaseAttempted) { if (released) return true; fail(); }
      releaseAttempted = true;
      if (call('release', [], true) !== true) fail();
      if (!custody().handlesClosed) fail();
      released = true; return true;
    },
  });
  // The mutable filesystem capability never escapes this closure. In
  // particular, an idle second owner must not close the first owner's live
  // handle and publish a leafAbsent receipt from its own idle state.
  function createOwner(value) {
    if (ownerClaimed) fail();
    ownerClaimed = true;
    const configuration = snapshotBrowserKernelExactShallowRecord(value, ['authority', 'clock', 'writerRetirement'],
      { fail, code: CODE, field: 'native cgroup owner configuration' });
    const authority = snapshotBrowserKernelResourceRecord(configuration.authority, { methods: ['isCurrent'] },
      { fail, code: CODE, field: 'native cgroup owner authority' });
    return createBrowserKernelGuardianCgroupLeafOwner({ filesystem, clock: configuration.clock,
      writerRetirement: configuration.writerRetirement,
      authority: Object.freeze({ isCurrent(binding) {
        return binding.instanceId === options.instanceId && authority.isCurrent(binding) === true;
      } }),
    });
  }
  return Object.freeze({ createOwner, custody, candidateOnly: true, installed: false, browserAuthority: false });
}
