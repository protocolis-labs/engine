import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import {
  lstat, mkdir, open, rmdir, unlink,
} from 'node:fs/promises';
import { basename, dirname, join, normalize, relative, resolve } from 'node:path';
import { types } from 'node:util';

import {
  browserKernelFirecrackerTrustedArtifactRecoveryOwner,
  isInstalledBrowserKernelFirecrackerTrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  isInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource,
  isBrowserKernelFirecrackerTrustedArtifactSet,
  isBrowserKernelFirecrackerTrustedArtifactSource,
  readInstalledBrowserKernelFirecrackerR3TrustedArtifactSourceExpectation,
  readInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSourceExpectation,
  readBrowserKernelGuardianTrustedArtifactSetRelease,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';
import {
  createInstalledBrowserKernelGuardianFirecrackerPlanSource,
  isInstalledBrowserKernelGuardianFirecrackerPlanSource,
} from './browser-kernel-guardian-pinned-plan.mjs';
import { browserKernelGuardianImageReleaseDigest } from './browser-kernel-guardian-image-release.mjs';
import {
  createInstalledBrowserKernelFirecrackerR3PlanSource,
  isInstalledBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  inspectBrowserKernelNetworkNamespace,
} from './browser-kernel-firecracker-network-namespace-inspection.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING } from './browser-kernel-guardian-namespace-binding.mjs';
import {
  createBrowserKernelPrivateInstalledNetworkNamespaceCustody,
  provisionBrowserKernelPrivateInstalledNetworkNamespace,
  observeBrowserKernelPrivateInstalledNetworkNamespace,
  consumeBrowserKernelPrivateInstalledNetworkNamespaceLaunchPath,
  closeBrowserKernelPrivateInstalledNetworkNamespace,
} from './browser-kernel-private-installed-network-namespace.mjs';
import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_ACK_BYTES = 32;
const COPY_BUFFER_BYTES = 1 * 1_024 ** 2;
const STAGING_ATTESTATION_STATES = new WeakMap();
const STAGING_TREE_STATES = new WeakMap();
const TRUSTED_PLAN_STATES = new WeakMap();
const GUARDIAN_NAMESPACE_BINDING_STATES = new WeakMap();
const INHERITED_EXECUTABLE_SPEC_STATES = new WeakMap();
const QUARANTINED_STAGING_DESCRIPTORS = new Set();
// Exact native wrapper -> still-open ephemeral FileHandle (or null once that
// descriptor settled). A Map avoids accumulating duplicate close work when a
// wrapper reports the same retryable failure more than once.
const QUARANTINED_JAIL_RETIREMENT_ANCHORS = new Map();
let stagingDescriptorDrainPromise = null;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const FIRECRACKER_EXECUTABLE_NAME = 'firecracker-v1.16.1-x86_64';
const GUARDIAN_FIRECRACKER_EXECUTABLE_NAME = 'firecracker-v1.16.1-aarch64';
const PRIVATE_EXECUTABLE_STAGE_DIRECTORY = '.apc-firecracker-exec';
const R3_PLAN_SOURCE = createInstalledBrowserKernelFirecrackerR3PlanSource();
const GUARDIAN_PLAN_SOURCE = createInstalledBrowserKernelGuardianFirecrackerPlanSource();

// Primary-source evidence for the executable-path contract below. The signed
// v1.16.1 tag peels to this commit. In that source, main.rs closes every fd >=3
// before argument parsing; env.rs canonicalizes --exec-file, derives the jail
// tree from its basename, reopens it to copy into the jail, and writes the PID
// at /<basename>.pid. Consequently /proc/self/fd/4 cannot be --exec-file. APC
// instead executes the already-verified jailer through fd 3 and gives it a
// private, exact-basename file copied and rehashed from the verified
// Firecracker descriptor.
const PINNED_JAILER_SOURCE_EVIDENCE = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-jailer-source-evidence.v1',
  tag: 'v1.16.1',
  commit: '2038188f145fb81b8d098147a10e9d9f392fd22f',
  mainSource: Object.freeze({
    url: 'https://github.com/firecracker-microvm/firecracker/blob/2038188f145fb81b8d098147a10e9d9f392fd22f/src/jailer/src/main.rs',
    sha256: 'a120eb0886511e63cb7a114aea0aa4511b5b7312229609b777a06e7facd9031d',
    symbols: Object.freeze(['main_exec:325-353', 'close_fds_by_close_range:257-270']),
  }),
  environmentSource: Object.freeze({
    url: 'https://github.com/firecracker-microvm/firecracker/blob/2038188f145fb81b8d098147a10e9d9f392fd22f/src/jailer/src/env.rs',
    sha256: '58c7481161be69571d5dee0203f2e1ce431b75d3bc619f91d960096cccad234a',
    symbols: Object.freeze([
      'Env::new:137-274', 'Env::validate_exec_file:288-305',
      'Env::save_exec_file_pid:385-404', 'Env::copy_exec_to_chroot:468-524',
      'Env::run:641-771',
    ]),
  }),
  inheritedFirecrackerDescriptorSupported: false,
  browserAuthority: false,
});

export class BrowserKernelFirecrackerNativeTransportError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerNativeTransportError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerNativeTransportError(code, message);
}

async function closeEphemeralStagingDescriptor(handle, message) {
  try {
    const result = (await settleBrowserKernelPortValue(handle.close())).value;
    if (result !== undefined) throw new Error('descriptor close returned active state');
    QUARANTINED_STAGING_DESCRIPTORS.delete(handle);
  } catch {
    // Retain the exact locally-opened FileHandle so a failed close never turns
    // into an unreachable descriptor. The next staging attempt drains this
    // quarantine before it inspects any caller input or creates any path.
    QUARANTINED_STAGING_DESCRIPTORS.add(handle);
    fail('browser_kernel_firecracker_native_cleanup_failed', message);
  }
}

async function closeEphemeralJailRetirementAnchorDescriptor(handle, anchor, message) {
  try {
    const result = (await settleBrowserKernelPortValue(handle.close())).value;
    if (result !== undefined) throw new Error('descriptor close returned active state');
  } catch {
    // `retain` duplicated this exact descriptor into the fixed native wrapper.
    // Do not abandon either half of that custody pair when the ephemeral Node
    // FileHandle refuses to close; a later staging attempt must drain it.
    QUARANTINED_JAIL_RETIREMENT_ANCHORS.set(anchor, handle);
    fail('browser_kernel_firecracker_native_cleanup_failed', message);
  }
}

async function closeJailRetirementAnchor(anchor, message) {
  try {
    const result = (await settleBrowserKernelPortValue(anchor.close())).value;
    if (result !== true) throw new Error('native anchor close did not settle');
    // A direct pre-launch retry may settle an anchor that was quarantined
    // after a provenance-only close failure. Do not drop a still-open paired
    // FileHandle; that half remains owned by the drain path.
    if (QUARANTINED_JAIL_RETIREMENT_ANCHORS.get(anchor) === null) {
      QUARANTINED_JAIL_RETIREMENT_ANCHORS.delete(anchor);
    }
  } catch {
    QUARANTINED_JAIL_RETIREMENT_ANCHORS.set(anchor, null);
    fail('browser_kernel_firecracker_native_cleanup_failed', message);
  }
}

async function drainQuarantinedStagingDescriptors() {
  if (stagingDescriptorDrainPromise !== null) return stagingDescriptorDrainPromise;
  const drain = (async () => {
    for (const handle of [...QUARANTINED_STAGING_DESCRIPTORS]) {
      try {
        const result = (await settleBrowserKernelPortValue(handle.close())).value;
        if (result === undefined) QUARANTINED_STAGING_DESCRIPTORS.delete(handle);
      } catch { /* retain exact handle for a later retry */ }
    }
    for (const [anchor, handle] of [...QUARANTINED_JAIL_RETIREMENT_ANCHORS]) {
      try {
        if (handle !== null) {
          const closeResult = (await settleBrowserKernelPortValue(handle.close())).value;
          if (closeResult !== undefined) continue;
          QUARANTINED_JAIL_RETIREMENT_ANCHORS.set(anchor, null);
        }
        const anchorResult = (await settleBrowserKernelPortValue(anchor.close())).value;
        if (anchorResult === true) QUARANTINED_JAIL_RETIREMENT_ANCHORS.delete(anchor);
      } catch { /* retain the exact paired custody for a later retry */ }
    }
    if (QUARANTINED_STAGING_DESCRIPTORS.size !== 0
      || QUARANTINED_JAIL_RETIREMENT_ANCHORS.size !== 0) {
      fail(
        'browser_kernel_firecracker_native_cleanup_failed',
        'quarantined staging descriptor closure remains unproved',
      );
    }
  })();
  stagingDescriptorDrainPromise = drain;
  try {
    return await drain;
  } finally {
    if (stagingDescriptorDrainPromise === drain) stagingDescriptorDrainPromise = null;
  }
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_native_shape_invalid', field,
  });
}

function exactShallow(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_native_shape_invalid', field,
  });
}

function optionalShallow(value, allowed, field) {
  const snapshot = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_firecracker_native_shape_invalid', field,
  });
  if (Object.keys(snapshot).some(key => !allowed.includes(key))) {
    fail('browser_kernel_firecracker_native_shape_invalid', `${field} contains an unknown field`);
  }
  return snapshot;
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_firecracker_native_configuration_invalid', `${field} is not an inert callable`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_native_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function absolutePath(value, field) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 512
    || !value.startsWith('/') || value.includes('\0') || value.endsWith('/')) {
    fail('browser_kernel_firecracker_native_shape_invalid', `${field} must be an absolute path`);
  }
  return value;
}

async function checkedTrustedRoot(value, expectedOwnerUid) {
  const root = resolve(absolutePath(value, 'trustedRoot'));
  let stat;
  try { stat = await lstat(root); } catch {
    fail('browser_kernel_firecracker_native_trusted_root_invalid', 'trusted root is unavailable');
  }
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== expectedOwnerUid
    || (stat.mode & 0o022) !== 0) {
    fail('browser_kernel_firecracker_native_trusted_root_invalid', 'trusted root ownership is unsafe');
  }
  return root;
}

function underTrustedRoot(value, roots, field) {
  const candidate = normalize(absolutePath(value, field));
  if (!roots.some(root => candidate === root || candidate.startsWith(`${root}/`))) {
    fail('browser_kernel_firecracker_native_trusted_root_invalid', `${field} escapes trusted roots`);
  }
  return candidate;
}

function matchingTrustedRoot(path, roots) {
  return [...roots]
    .filter(root => path === root || path.startsWith(`${root}/`))
    .sort((left, right) => right.length - left.length)[0] ?? null;
}

async function checkedDirectory(path, expectedOwnerUid, { exactMode = null } = {}) {
  let stat;
  try { stat = await lstat(path); } catch {
    fail('browser_kernel_firecracker_native_jail_unavailable', 'launch directory is unavailable');
  }
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== expectedOwnerUid
    || (stat.mode & 0o022) !== 0
    || exactMode !== null && (stat.mode & 0o7777) !== exactMode) {
    fail('browser_kernel_firecracker_native_jail_unsafe', 'launch directory identity is unsafe');
  }
  return stat;
}

function directoryIdentity(stat, expectedOwnerUid, exactMode, field) {
  if (!stat || !stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== expectedOwnerUid
    || (stat.mode & 0o7777) !== exactMode || !Number.isSafeInteger(stat.dev)
    || !Number.isSafeInteger(stat.ino) || stat.ino < 1) {
    fail('browser_kernel_firecracker_native_jail_unsafe', `${field} identity is unsafe`);
  }
  return Object.freeze({
    device: String(stat.dev), inode: String(stat.ino), ownerUid: stat.uid,
    ownerGid: stat.gid, mode: stat.mode & 0o7777,
  });
}

function sameDirectoryIdentity(left, right) {
  return left.device === right.device && left.inode === right.inode
    && left.ownerUid === right.ownerUid && left.ownerGid === right.ownerGid
    && left.mode === right.mode;
}

async function createOwnedDirectory(path, expectedOwnerUid, field) {
  try {
    await mkdir(path, { mode: 0o700 });
  } catch (error) {
    if (error?.code === 'EEXIST') {
      fail('browser_kernel_firecracker_native_jail_reused', `${field} already exists`);
    }
    fail('browser_kernel_firecracker_native_jail_unavailable', `${field} cannot be created`);
  }
  return directoryIdentity(
    await checkedDirectory(path, expectedOwnerUid, { exactMode: 0o700 }),
    expectedOwnerUid, 0o700, field,
  );
}

async function removeOwnedFile(path, expected) {
  // Node exposes only pathname unlink/rmdir APIs.  Re-check both the parent
  // directory and entry immediately before deletion; a replacement or parent
  // drift leaves residue rather than receiving deletion authority.  There is
  // still no unlinkat(dirfd) primitive here, so this cannot make the final
  // pathname operation atomic against a hostile same-owner filesystem race.
  let stat;
  try { stat = await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
  await assertOwnedDirectoryCurrent(expected.parent);
  const firstIdentity = fileIdentity(
    stat, expected.expectedOwnerUid, expected.mode, expected.size, 'owned staged file',
  );
  if (!sameFileIdentity(firstIdentity, expected.identity)) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staged file identity drifted');
  }
  try { stat = await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
  const finalIdentity = fileIdentity(
    stat, expected.expectedOwnerUid, expected.mode, expected.size, 'owned staged file',
  );
  if (!sameFileIdentity(finalIdentity, expected.identity)) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staged file identity drifted');
  }
  await assertOwnedDirectoryCurrent(expected.parent);
  await unlink(path);
}

async function removeOwnedDirectory(path, expected) {
  let stat;
  try { stat = await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
  await assertOwnedDirectoryCurrent(expected.parent);
  const firstIdentity = directoryIdentity(
    stat, expected.expectedOwnerUid, expected.mode, 'owned staging directory',
  );
  if (!sameDirectoryIdentity(firstIdentity, expected.identity)) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staging directory identity drifted');
  }
  try { stat = await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
  const finalIdentity = directoryIdentity(
    stat, expected.expectedOwnerUid, expected.mode, 'owned staging directory',
  );
  if (!sameDirectoryIdentity(finalIdentity, expected.identity)) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staging directory identity drifted');
  }
  await assertOwnedDirectoryCurrent(expected.parent);
  try { await rmdir(path); } catch (error) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staging directory is not empty');
  }
}

async function retireOwnedTree(tree) {
  let firstError = null;
  for (const file of [...tree.files].reverse()) {
    try { await removeOwnedFile(file.path, file); } catch (error) { firstError ??= error; }
  }
  for (const directory of [...tree.directories].reverse()) {
    try { await removeOwnedDirectory(directory.path, directory); } catch (error) { firstError ??= error; }
  }
  if (firstError) throw firstError;
}

function observedDirectoryRecord(path, expectedOwnerUid, field) {
  return checkedDirectory(path, expectedOwnerUid).then(stat => Object.freeze({
    path,
    expectedOwnerUid,
    mode: stat.mode & 0o7777,
    identity: directoryIdentity(
      stat, expectedOwnerUid, stat.mode & 0o7777, field,
    ),
  }));
}

async function assertOriginalGuardianJailCustody(records, phase) {
  for (const record of records) {
    if (!record || typeof record !== 'object') {
      fail('browser_kernel_firecracker_native_cleanup_failed',
        'Guardian native anchor lost an original staging directory record');
    }
    const current = directoryIdentity(
      await checkedDirectory(record.path, record.expectedOwnerUid, { exactMode: record.mode }),
      record.expectedOwnerUid, record.mode, `Guardian ${phase} custody`,
    );
    if (!sameDirectoryIdentity(current, record.identity)) {
      fail('browser_kernel_firecracker_native_jail_unsafe',
        `Guardian ${phase} custody changed during native anchor retention`);
    }
  }
}

async function retainInstalledGuardianJailRetirementAnchor(records, instanceId) {
  // Load this fixed installed boundary only for Guardian staging. Legacy/R3
  // transport import must not initialize unrelated Guardian native provenance.
  const { createBrowserKernelPrivateInstalledJailRetirementAnchor } = await import(
    './browser-kernel-private-installed-jail-retirement.mjs'
  );
  const [record] = records;
  let handle = null;
  let anchor = null;
  try {
    handle = await open(
      record.path,
      fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
    );
    const descriptorBefore = directoryIdentity(
      await handle.stat(), record.expectedOwnerUid, record.mode, 'Guardian executable-root descriptor',
    );
    await assertOriginalGuardianJailCustody(records, 'pre-retain');
    if (!sameDirectoryIdentity(descriptorBefore, record.identity)) {
      fail('browser_kernel_firecracker_native_jail_unsafe',
        'Guardian executable-root custody changed before native anchor retention');
    }
    if (!Number.isSafeInteger(handle.fd) || handle.fd < 0) {
      fail('browser_kernel_firecracker_native_jail_unsafe',
        'Guardian executable-root descriptor is unavailable');
    }
    anchor = createBrowserKernelPrivateInstalledJailRetirementAnchor(handle.fd, instanceId);
    const descriptorAfter = directoryIdentity(
      await handle.stat(), record.expectedOwnerUid, record.mode, 'Guardian executable-root descriptor',
    );
    await assertOriginalGuardianJailCustody(records, 'post-retain');
    if (!sameDirectoryIdentity(descriptorAfter, record.identity)) {
      fail('browser_kernel_firecracker_native_jail_unsafe',
        'Guardian executable-root custody changed during native anchor retention');
    }
    await closeEphemeralJailRetirementAnchorDescriptor(
      handle, anchor, 'Guardian native jail-retirement descriptor closure is unproved',
    );
    handle = null;
    return anchor;
  } catch (error) {
    const pairQuarantined = QUARANTINED_JAIL_RETIREMENT_ANCHORS.get(anchor) === handle;
    if (pairQuarantined) {
      anchor = null;
      handle = null;
    } else if (handle !== null && anchor !== null) {
      try {
        await closeEphemeralJailRetirementAnchorDescriptor(
          handle, anchor, 'Guardian native jail-retirement descriptor closure is unproved',
        );
        handle = null;
      } catch {
        // The exact anchor/descriptor pair is now quarantined above.
        anchor = null;
        handle = null;
      }
    } else if (handle !== null) {
      try {
        await closeEphemeralStagingDescriptor(
          handle, 'Guardian executable-root descriptor closure is unproved',
        );
        handle = null;
      } catch { handle = null; }
    }
    if (anchor !== null) {
      try {
        await closeJailRetirementAnchor(anchor, 'Guardian native jail-retirement anchor closure is unproved');
      } catch { /* exact anchor remains quarantined */ }
    }
    throw error;
  }
}

function parentRecordFor(tree, path) {
  const parentPath = dirname(path);
  const parent = [...tree.directories, ...tree.anchors]
    .find(candidate => candidate.path === parentPath) ?? null;
  if (parent === null) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staging parent is detached');
  }
  return parent;
}

async function assertOwnedDirectoryCurrent(expected) {
  if (!expected || typeof expected !== 'object') {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staging parent is detached');
  }
  const current = directoryIdentity(
    await checkedDirectory(expected.path, expected.expectedOwnerUid, { exactMode: expected.mode }),
    expected.expectedOwnerUid, expected.mode, 'owned staging parent',
  );
  if (!sameDirectoryIdentity(current, expected.identity)) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staging parent identity drifted');
  }
}

function recordOwnedDirectory(tree, path, expectedOwnerUid, identity) {
  const record = Object.freeze({
    path,
    expectedOwnerUid,
    mode: 0o700,
    identity,
    parent: parentRecordFor(tree, path),
  });
  tree.directories.push(record);
  return record;
}

function recordOwnedFile(tree, path, expectedOwnerUid, mode, size, identity) {
  const record = Object.freeze({
    path,
    expectedOwnerUid,
    mode,
    size,
    identity,
    parent: parentRecordFor(tree, path),
  });
  tree.files.push(record);
  return record;
}

function refreshOwnedFileRecord(tree, record, identity) {
  const index = tree.files.indexOf(record);
  if (index < 0 || !sameFileNode(record.identity, identity)) {
    fail('browser_kernel_firecracker_native_cleanup_failed', 'owned staged file is detached');
  }
  const updated = Object.freeze({
    ...record,
    mode: identity.mode,
    size: identity.size,
    identity,
  });
  tree.files[index] = updated;
  return updated;
}

async function ensureTrustedDirectory(pathValue, roots, expectedOwnerUid) {
  const path = underTrustedRoot(pathValue, roots, 'launch directory');
  const root = matchingTrustedRoot(path, roots);
  if (!root) {
    fail('browser_kernel_firecracker_native_trusted_root_invalid', 'launch directory has no trusted root');
  }
  const suffix = relative(root, path);
  if (suffix === '') return root;
  if (suffix.startsWith('..') || suffix.startsWith('/')) {
    fail('browser_kernel_firecracker_native_trusted_root_invalid', 'launch directory escapes its trusted root');
  }
  let current = root;
  for (const segment of suffix.split('/')) {
    if (!segment || segment === '.' || segment === '..') {
      fail('browser_kernel_firecracker_native_trusted_root_invalid', 'launch directory is not canonical');
    }
    current = join(current, segment);
    try {
      await mkdir(current, { mode: 0o700 });
    } catch (error) {
      if (error?.code !== 'EEXIST') {
        fail('browser_kernel_firecracker_native_jail_unavailable', 'launch directory cannot be created');
      }
    }
    await checkedDirectory(current, expectedOwnerUid);
  }
  return path;
}

function checkedLaunchLayout(plan) {
  const executableName = basename(absolutePath(plan.firecrackerPath, 'firecrackerPath'));
  const chrootBaseDir = normalize(absolutePath(plan.chrootBaseDir, 'chrootBaseDir'));
  // Every caller has already validated the whole plan. V3 is admitted only
  // through the fixed guardian source and its live private trusted-plan state.
  const expectedExecutableName = plan.schema === 'apc-browser-kernel-firecracker-launch-plan.v3'
    ? GUARDIAN_FIRECRACKER_EXECUTABLE_NAME : FIRECRACKER_EXECUTABLE_NAME;
  if (executableName !== expectedExecutableName
    || !UUID.test(plan.instanceId ?? '')) {
    fail(
      'browser_kernel_firecracker_native_plan_invalid',
      'Firecracker executable identity is detached from the pinned jailer layout',
    );
  }
  const instanceRoot = join(chrootBaseDir, executableName, plan.instanceId);
  const jailRoot = join(instanceRoot, 'root');
  if (normalize(absolutePath(plan.jailRoot, 'jailRoot')) !== jailRoot) {
    fail(
      'browser_kernel_firecracker_native_plan_invalid',
      'jailRoot differs from the pinned jailer basename layout',
    );
  }
  const executableStageDirectory = join(instanceRoot, PRIVATE_EXECUTABLE_STAGE_DIRECTORY);
  return Object.freeze({
    executableName,
    chrootBaseDir,
    executableRoot: join(chrootBaseDir, executableName),
    instanceRoot,
    jailRoot,
    executableStageDirectory,
    executableStagePath: join(executableStageDirectory, executableName),
  });
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function fileIdentity(stat, expectedOwnerUid, exactMode, expectedSize, field) {
  if (!stat || !stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1
    || stat.uid !== expectedOwnerUid || (stat.mode & 0o7777) !== exactMode
    || stat.size !== expectedSize
    || !Number.isSafeInteger(stat.dev) || stat.dev < 0
    || !Number.isSafeInteger(stat.ino) || stat.ino < 1) {
    fail(
      'browser_kernel_firecracker_native_artifact_unsafe',
      `${field} has unsafe or detached identity`,
    );
  }
  return Object.freeze({
    device: String(stat.dev),
    inode: String(stat.ino),
    ownerUid: stat.uid,
    ownerGid: stat.gid,
    links: stat.nlink,
    size: stat.size,
    mode: stat.mode & 0o7777,
  });
}

function sameFileIdentity(left, right) {
  return left.device === right.device && left.inode === right.inode
    && left.ownerUid === right.ownerUid && left.ownerGid === right.ownerGid
    && left.links === right.links && left.size === right.size && left.mode === right.mode;
}

function sameFileNode(left, right) {
  return left.device === right.device && left.inode === right.inode
    && left.ownerUid === right.ownerUid && left.ownerGid === right.ownerGid
    && left.links === right.links;
}

async function digestHandle(handle, size) {
  const buffer = Buffer.allocUnsafe(Math.min(COPY_BUFFER_BYTES, size));
  const hash = createHash('sha256');
  let position = 0;
  try {
    while (position < size) {
      const requested = Math.min(buffer.length, size - position);
      const result = await handle.read(buffer, 0, requested, position);
      if (!Number.isSafeInteger(result?.bytesRead) || result.bytesRead < 1
        || result.bytesRead > requested) {
        fail(
          'browser_kernel_firecracker_native_artifact_drift',
          'staged Firecracker executable cannot be read exactly',
        );
      }
      hash.update(buffer.subarray(0, result.bytesRead));
      buffer.fill(0, 0, result.bytesRead);
      position += result.bytesRead;
    }
    const terminal = Buffer.allocUnsafe(1);
    try {
      const result = await handle.read(terminal, 0, 1, size);
      if (result?.bytesRead !== 0) {
        fail(
          'browser_kernel_firecracker_native_artifact_drift',
          'staged Firecracker executable grew after verification',
        );
      }
    } finally { terminal.fill(0); }
    return hash.digest('hex');
  } finally { buffer.fill(0); }
}

async function checkedRegularFile(path, {
  expectedSha256, exactMode = null, expectedOwnerUid = null, executable = false,
} = {}) {
  let handle;
  try {
    handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch {
    fail('browser_kernel_firecracker_native_artifact_unavailable', 'required artifact is unavailable');
  }
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1) {
      fail('browser_kernel_firecracker_native_artifact_unsafe', 'artifact is not one regular unlinked file');
    }
    if (expectedOwnerUid !== null && stat.uid !== expectedOwnerUid
      || (stat.mode & 0o022) !== 0 || executable && (stat.mode & 0o111) === 0) {
      fail('browser_kernel_firecracker_native_artifact_unsafe', 'artifact ownership or write policy is unsafe');
    }
    if (exactMode !== null && (stat.mode & 0o7777) !== exactMode) {
      fail('browser_kernel_firecracker_native_artifact_mode_invalid', 'artifact mode differs from the plan');
    }
    const identity = fileIdentity(
      stat, expectedOwnerUid ?? stat.uid, exactMode ?? (stat.mode & 0o7777), stat.size, 'artifact descriptor',
    );
    if (await digestHandle(handle, stat.size) !== expectedSha256) {
      fail('browser_kernel_firecracker_native_artifact_drift', 'artifact digest differs from the plan');
    }
    const pathStat = await lstat(path);
    const pathIdentity = fileIdentity(
      pathStat, expectedOwnerUid ?? pathStat.uid, exactMode ?? (pathStat.mode & 0o7777),
      stat.size, 'artifact path',
    );
    if (!sameFileIdentity(identity, pathIdentity)
      || !sameFileIdentity(identity, fileIdentity(
        await handle.stat(), expectedOwnerUid ?? stat.uid, exactMode ?? (stat.mode & 0o7777),
        stat.size, 'artifact descriptor',
      ))) {
      fail('browser_kernel_firecracker_native_artifact_drift', 'artifact changed while being verified');
    }
    return stat;
  } finally {
    await closeEphemeralStagingDescriptor(
      handle,
      'artifact verification descriptor closure is unproved',
    );
  }
}

async function checkedNetworkNamespace(path, expectedOwnerUid) {
  try {
    await inspectBrowserKernelNetworkNamespace(path, expectedOwnerUid);
  } catch {
    fail(
      'browser_kernel_firecracker_native_netns_unproved',
      'the admitted path is not a Linux network namespace',
    );
  }
  return true;
}

function checkedPlan(plan) {
  plan = exact(plan, [
    'schema', 'instanceId', 'leaseId', 'targetBindingSha256', 'jailerPath', 'jailerSha256',
    'firecrackerPath', 'firecrackerSha256', 'seccompFilterSha256', 'seccomp',
    'chrootBaseDir', 'jailRoot', 'netnsPath', 'cgroupParent', 'hostMemoryMaxBytes',
    'hostPidsMax', 'uid', 'gid', 'machineConfig', 'machineConfigBytesBase64', 'staged',
    'argv', 'channels', 'externalListenerCount', 'guestNetworkInterfaces', 'apiServer',
    'browserAuthority', 'planSha256',
  ], 'Firecracker launch plan');
  if (!plan || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || !SHA256.test(plan.planSha256 ?? '') || !Array.isArray(plan.staged)
    || plan.staged.length !== 3 || plan.apiServer !== 'disabled'
    || plan.guestNetworkInterfaces !== 0 || plan.externalListenerCount !== 0
    || plan.browserAuthority !== false || !plan.channels?.control
    || !plan.channels?.proxy || !SHA256.test(plan.jailerSha256 ?? '')
    || !SHA256.test(plan.firecrackerSha256 ?? '')) {
    fail('browser_kernel_firecracker_native_plan_invalid', 'Firecracker plan is invalid');
  }
  const { planSha256, ...core } = plan;
  const expectedPlanSha256 = sha256(
    Buffer.from(`APC-BROWSER-KERNEL-FIRECRACKER-LAUNCH-PLAN-V1\0${canonicalJson(core)}`, 'utf8'),
  );
  if (planSha256 !== expectedPlanSha256) {
    fail('browser_kernel_firecracker_native_plan_invalid', 'Firecracker plan digest is detached');
  }
  checkedLaunchLayout(plan);
  return plan;
}

function checkedGuardianPlan(value) {
  const plan = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_firecracker_native_shape_invalid', field: 'guardian launch plan',
  });
  if (!isInstalledBrowserKernelGuardianFirecrackerPlanSource(GUARDIAN_PLAN_SOURCE)) {
    fail('browser_kernel_firecracker_native_artifact_source_invalid', 'fixed guardian plan source is detached');
  }
  // Structural/package binding only. This descriptor layer has no independent
  // request authority. The owning host adapter must separately verify this
  // rendering against its actual grant and launchRequestSha256 before launch.
  let expected;
  try {
    expected = GUARDIAN_PLAN_SOURCE.createPlan({
      instanceId: plan?.instanceId, leaseId: plan?.leaseId,
      targetBindingSha256: plan?.targetBindingSha256,
    });
  } catch {
    fail('browser_kernel_firecracker_native_plan_invalid', 'fixed guardian plan cannot be recomputed');
  }
  if (canonicalJson(plan) !== canonicalJson(expected)) {
    fail('browser_kernel_firecracker_native_plan_invalid', 'guardian plan differs from its fixed source rendering');
  }
  checkedLaunchLayout(plan);
  return plan;
}

function checkedPlanArtifactMap(plan) {
  const result = {
    jailer: Object.freeze({
      path: absolutePath(plan.jailerPath, 'jailerPath'),
      sha256: digest(plan.jailerSha256, 'jailerSha256'),
      mode: 0o555,
    }),
    firecracker: Object.freeze({
      path: absolutePath(plan.firecrackerPath, 'firecrackerPath'),
      sha256: digest(plan.firecrackerSha256, 'firecrackerSha256'),
      mode: 0o555,
    }),
  };
  for (const item of plan.staged) {
    // `checkedPlan` already copied this nested record before any async work.
    exact(item, ['kind', 'sourcePath', 'destinationPath', 'sha256', 'mode'], 'staged artifact');
    if (item.kind === 'configuration') {
      if (item.sourcePath !== null || item.mode !== 0o444) {
        fail('browser_kernel_firecracker_native_plan_invalid', 'configuration staging is invalid');
      }
      continue;
    }
    if (!['kernel', 'rootfs'].includes(item.kind) || Object.hasOwn(result, item.kind)
      || item.mode !== 0o444) {
      fail('browser_kernel_firecracker_native_plan_invalid', 'plan artifact roles are invalid');
    }
    result[item.kind] = Object.freeze({
      path: absolutePath(item.sourcePath, `${item.kind}.sourcePath`),
      sha256: digest(item.sha256, `${item.kind}.sha256`),
      mode: 0o444,
    });
  }
  if (!result.kernel || !result.rootfs
    || plan.staged.filter(item => item.kind === 'configuration').length !== 1) {
    fail('browser_kernel_firecracker_native_plan_invalid', 'plan artifact roles are incomplete');
  }
  const expectedDestinations = Object.freeze({
    kernel: join(plan.jailRoot, 'vmlinux'),
    rootfs: join(plan.jailRoot, 'rootfs.ext4'),
    configuration: join(plan.jailRoot, 'machine-config.json'),
  });
  for (const item of plan.staged) {
    if (item.destinationPath !== expectedDestinations[item.kind]) {
      fail('browser_kernel_firecracker_native_plan_invalid', 'staged artifact destination is detached');
    }
  }
  return Object.freeze(result);
}

function checkedTrustedArtifact(value, expected, kind) {
  value = exactShallow(value, [
    'schema', 'kind', 'path', 'sha256', 'mode', 'ownerUid', 'links', 'size',
    'device', 'inode', 'identitySha256', 'browserAuthority', 'handle', 'candidateOnly',
  ], `${kind} trusted artifact`);
  if (!value || value.schema !== 'apc-browser-kernel-firecracker-trusted-artifact-identity.v1'
    || value.kind !== kind || value.path !== expected.path
    || value.sha256 !== expected.sha256 || value.mode !== expected.mode
    || value.ownerUid !== 0 || value.links !== 1
    || !Number.isSafeInteger(value.size) || value.size < 1
    || !SHA256.test(value.identitySha256 ?? '')
    || value.browserAuthority !== false || value.candidateOnly !== true || !value.handle
    || typeof value.handle.fileDescriptor !== 'function'
    || typeof value.handle.assertCurrent !== 'function'
    || typeof value.handle.read !== 'function') {
    fail(
      'browser_kernel_firecracker_native_artifact_detached',
      `${kind} is detached from the exact launch plan`,
    );
  }
  return value;
}

function checkedR3Plan(plan) {
  if (!isInstalledBrowserKernelFirecrackerR3PlanSource(R3_PLAN_SOURCE)) {
    fail('browser_kernel_firecracker_native_artifact_source_invalid', 'fixed R3 plan source is detached');
  }
  let expected;
  try {
    expected = R3_PLAN_SOURCE.createPlan(Object.freeze({
      instanceId: plan.instanceId,
      leaseId: plan.leaseId,
      targetBindingSha256: plan.targetBindingSha256,
    }));
  } catch {
    fail('browser_kernel_firecracker_native_plan_invalid', 'fixed R3 plan cannot be recomputed');
  }
  if (canonicalJson(plan) !== canonicalJson(expected)) {
    fail('browser_kernel_firecracker_native_plan_invalid', 'R3 plan differs from its fixed source rendering');
  }
}

function checkedTrustedArtifactSource(source, plan) {
  if (isInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource(source)) {
    return Object.freeze({
      flavor: 'guardian_installed',
      expectation: readInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSourceExpectation(source),
    });
  }
  if (isBrowserKernelFirecrackerTrustedArtifactSource(source)) {
    return Object.freeze({
      flavor: isInstalledBrowserKernelFirecrackerTrustedArtifactSource(source)
        ? 'generic_installed'
        : 'candidate',
      expectation: source.expectation,
    });
  }
  if (isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(source)) {
    checkedR3Plan(plan);
    return Object.freeze({
      flavor: 'r3_installed',
      expectation: readInstalledBrowserKernelFirecrackerR3TrustedArtifactSourceExpectation(source),
    });
  }
  fail(
    'browser_kernel_firecracker_native_artifact_source_invalid',
    'the source-owned trusted artifact verifier is required',
  );
}

function checkedTrustedSet(plan, expectation, set, flavor) {
  if (!isBrowserKernelFirecrackerTrustedArtifactSet(set)
    || set.state !== 'open_verified'
    || set.manifestSha256 !== expectation.manifestSha256
    || !set.artifacts || set.rawArtifactBytesRetained !== false) {
    fail(
      'browser_kernel_firecracker_native_artifact_detached',
      'trusted artifact verification is detached',
    );
  }
  const expected = { ...checkedPlanArtifactMap(plan) };
  const kinds = ['jailer', 'firecracker', 'kernel', 'rootfs'];
  if (flavor === 'guardian_installed') {
    expected.guardianRelease = expectation.artifacts.guardianRelease;
    kinds.push('guardianRelease');
  }
  const artifacts = Object.freeze(Object.fromEntries(
    kinds.map(kind => [
      kind, checkedTrustedArtifact(set.artifacts[kind], expected[kind], kind),
    ]),
  ));
  for (const [kind, artifact] of Object.entries(artifacts)) {
    const sourceExpectation = expectation.artifacts?.[kind];
    if (!sourceExpectation || sourceExpectation.path !== artifact.path
      || sourceExpectation.sha256 !== artifact.sha256
      || sourceExpectation.size !== artifact.size
      || sourceExpectation.ownerUid !== artifact.ownerUid
      || sourceExpectation.mode !== artifact.mode) {
      fail(
        'browser_kernel_firecracker_native_artifact_detached',
        `${kind} differs from the exact source manifest`,
      );
    }
  }
  return artifacts;
}

function checkedGuardianRelease(plan, artifacts, set) {
  // This reader succeeds only for the exact set whose held sidecar bytes were
  // parsed by the installed source. No caller-visible image record is authority.
  const release = readBrowserKernelGuardianTrustedArtifactSetRelease(set);
  if (browserKernelGuardianImageReleaseDigest(release) !== plan.guardianImageReleaseSha256
    || artifacts.guardianRelease.sha256 !== plan.guardianImageReleaseSha256
    || release.rootfs.sha256 !== artifacts.rootfs.sha256
    || release.rootfs.bytes !== artifacts.rootfs.size) {
    fail('browser_kernel_firecracker_native_artifact_detached', 'guardian package is detached from the exact plan and rootfs');
  }
  return release;
}

function checkedTrustedPlan(value, plan) {
  const state = value && typeof value === 'object' ? TRUSTED_PLAN_STATES.get(value) : null;
  if (!state || state.state !== 'open_verified'
    || state.set.state !== 'open_verified'
    || state.planSha256 !== plan.planSha256) {
    fail(
      'browser_kernel_firecracker_native_artifact_detached',
      'trusted plan artifacts are closed or detached',
    );
  }
  return state;
}

function checkedStagingAttestation(value, plan, trustedState) {
  const state = value && typeof value === 'object'
    ? STAGING_ATTESTATION_STATES.get(value) : null;
  if (!state || state.state !== 'staged_verified'
    || state.planSha256 !== plan.planSha256
    || state.trustedState !== trustedState
    || state.firecrackerSourceIdentitySha256
      !== trustedState.artifacts.firecracker.identitySha256) {
    fail(
      'browser_kernel_firecracker_native_artifact_detached',
      'the private Firecracker staging file is closed or detached',
    );
  }
  return state;
}

async function assertStagedExecutableCurrent(state) {
  let pathStat;
  try { pathStat = await lstat(state.path); } catch {
    fail(
      'browser_kernel_firecracker_native_artifact_drift',
      'the private Firecracker staging path disappeared',
    );
  }
  const pathIdentity = fileIdentity(
    pathStat, state.expectedOwnerUid, 0o555, state.size, 'staged Firecracker path',
  );
  let descriptorStat;
  try { descriptorStat = await state.handle.stat(); } catch {
    fail(
      'browser_kernel_firecracker_native_artifact_drift',
      'the private Firecracker staging descriptor is unavailable',
    );
  }
  const descriptorIdentity = fileIdentity(
    descriptorStat, state.expectedOwnerUid, 0o555, state.size,
    'staged Firecracker descriptor',
  );
  if (!sameFileIdentity(pathIdentity, state.identity)
    || !sameFileIdentity(descriptorIdentity, state.identity)
    || await digestHandle(state.handle, state.size) !== state.sha256) {
    fail(
      'browser_kernel_firecracker_native_artifact_drift',
      'the private Firecracker staging file changed after descriptor verification',
    );
  }
}

async function inheritedExecutableSpec(plan, state, stagingAttestation) {
  if (state.executableSpecIssued !== false) {
    fail(
      'browser_kernel_firecracker_native_executable_spec_replayed',
      'trusted plan already issued its one executable capability',
    );
  }
  const staging = checkedStagingAttestation(stagingAttestation, plan, state);
  if (staging.executableSpecIssued !== false) {
    fail(
      'browser_kernel_firecracker_native_executable_spec_replayed',
      'private Firecracker staging already issued its one executable capability',
    );
  }
  // Reserve both the descriptor lease and the exact staging object before the
  // first await. Equivalent plans opened through different leases cannot share
  // one staged executable, and reentrant issuance cannot race the rehash.
  state.executableSpecIssued = 'issuing';
  staging.executableSpecIssued = 'issuing';
  try {
    const jailerFd = state.artifacts.jailer.handle.fileDescriptor();
    if (!Number.isSafeInteger(jailerFd) || jailerFd < 0) {
      fail(
        'browser_kernel_firecracker_native_artifact_detached',
        'verified jailer descriptor is invalid',
      );
    }
    await assertStagedExecutableCurrent(staging);
    if (state.artifactFlavor === 'guardian_installed') {
      for (const artifact of Object.values(state.artifacts)) await artifact.handle.assertCurrent();
      checkedGuardianRelease(plan, state.artifacts, state.set);
    }
    if (state.state !== 'open_verified' || state.set.state !== 'open_verified'
      || staging.state !== 'staged_verified'
      || staging.executableSpecIssued !== 'issuing') {
      fail(
        'browser_kernel_firecracker_native_artifact_detached',
        'private Firecracker staging changed during executable issuance',
      );
    }
    const layout = checkedLaunchLayout(plan);
    const execIndex = plan.argv.indexOf('--exec-file');
    if (execIndex < 0 || execIndex !== plan.argv.lastIndexOf('--exec-file')
      || plan.argv[execIndex + 1] !== plan.firecrackerPath) {
      fail(
        'browser_kernel_firecracker_native_plan_invalid',
        'jailer argv is not bound to the verified Firecracker executable',
      );
    }
    const argv = [...plan.argv];
    argv[execIndex + 1] = staging.path;
    const invocation = Object.freeze({
      executable: '/proc/self/fd/3',
      argv: Object.freeze(argv),
      stdio: Object.freeze(['ignore', 'ignore', 'ignore', jailerFd]),
    });
    const spec = Object.freeze({
      schema: 'apc-browser-kernel-firecracker-inherited-executable-spec.v2',
      planSha256: plan.planSha256,
      jailerIdentitySha256: state.artifacts.jailer.identitySha256,
      firecrackerIdentitySha256: state.artifacts.firecracker.identitySha256,
      firecrackerStagingIdentitySha256: staging.identitySha256,
      firecrackerStagingPath: staging.path,
      firecrackerJailCopyPath: join(plan.jailRoot, layout.executableName),
      firecrackerPidFilePath: join(plan.jailRoot, `${layout.executableName}.pid`),
      firecrackerSha256: state.artifacts.firecracker.sha256,
      candidateOnly: true,
      browserAuthority: false,
    });
    state.executableSpecIssued = 'issued';
    staging.executableSpecIssued = 'issued';
    INHERITED_EXECUTABLE_SPEC_STATES.set(spec, {
      state: 'ready',
      artifactFlavor: state.artifactFlavor,
      trustedState: state,
      stagingState: staging,
      jailStagingAttestation: staging.jailStagingAttestation ?? null,
      invocation,
    });
    return spec;
  } catch (error) {
    state.executableSpecIssued = 'issue_failed';
    staging.executableSpecIssued = 'issue_failed';
    throw error;
  }
}

/**
 * Open and plan-bind the exact source-owned Firecracker artifact descriptors.
 * The caller must close the returned lease in `finally`; no source path may be
 * re-resolved after this point.
 */
export async function openBrowserKernelFirecrackerTrustedPlan(
  planValue,
  optionsValue = {},
) {
  const { trustedArtifactSource } = exactShallow(
    optionsValue, ['trustedArtifactSource'], 'trusted-plan options',
  );
  const plan = isInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource(trustedArtifactSource)
    ? checkedGuardianPlan(planValue) : checkedPlan(planValue);
  const source = checkedTrustedArtifactSource(trustedArtifactSource, plan);
  const set = await trustedArtifactSource.open();
  let artifacts;
  let guardianRelease = null;
  try {
    artifacts = checkedTrustedSet(plan, source.expectation, set, source.flavor);
    if (source.flavor === 'guardian_installed') guardianRelease = checkedGuardianRelease(plan, artifacts, set);
  } catch (error) {
    try { await set.close(); } catch (closeError) {
      // Preserve the exact source error: its private recovery owner is keyed
      // by identity, and must survive an unsuccessful plan-binding cleanup.
      if (browserKernelFirecrackerTrustedArtifactRecoveryOwner(closeError)) throw closeError;
      fail(
        'browser_kernel_firecracker_native_artifact_close_failed',
        'detached trusted artifacts could not be closed',
      );
    }
    throw error;
  }
  const state = {
    state: 'open_verified',
    closePromise: null,
    executableSpecIssued: false,
    artifactFlavor: source.flavor,
    plan,
    planSha256: plan.planSha256,
    manifestSha256: set.manifestSha256,
    artifacts,
    guardianRelease,
    namespaceBinding: null,
    set,
  };
  const lease = {
    schema: 'apc-browser-kernel-firecracker-trusted-plan.v1',
    planSha256: plan.planSha256,
    manifestSha256: set.manifestSha256,
    artifactSizes: Object.freeze(Object.fromEntries(Object.entries(artifacts).map(
      ([kind, artifact]) => [kind, artifact.size],
    ))),
    plan,
    get state() { return state.state; },
    inheritedExecutableSpec(stagingAttestation) {
      checkedTrustedPlan(lease, plan);
      return inheritedExecutableSpec(plan, state, stagingAttestation);
    },
    close() {
      if (state.closePromise === null) {
        state.state = 'closing';
        state.closePromise = Promise.resolve(set.close()).then(
          () => { state.state = 'closed'; },
          error => { state.state = 'close_failed'; throw error; },
        );
      }
      return state.closePromise;
    },
    candidateOnly: true,
    browserAuthority: false,
  };
  Object.freeze(lease);
  TRUSTED_PLAN_STATES.set(lease, state);
  return lease;
}

/** Candidate-only capability for the inert plan snapshot captured with trusted descriptors. */
export function isBrowserKernelFirecrackerTrustedPlan(value) {
  const state = value && typeof value === 'object' ? TRUSTED_PLAN_STATES.get(value) : null;
  return Boolean(state && state.state === 'open_verified');
}

/** Exact installed-lane predicate; generic trusted plans never acquire this brand. */
export function isInstalledBrowserKernelFirecrackerTrustedPlan(value) {
  const state = value && typeof value === 'object' ? TRUSTED_PLAN_STATES.get(value) : null;
  return Boolean(state && state.state === 'open_verified' && state.artifactFlavor === 'generic_installed');
}

/** Exact fixed-R3 installed lane, intentionally distinct from generic installation. */
export function isInstalledBrowserKernelFirecrackerR3TrustedPlan(value) {
  const state = value && typeof value === 'object' ? TRUSTED_PLAN_STATES.get(value) : null;
  return Boolean(state && state.state === 'open_verified' && state.artifactFlavor === 'r3_installed');
}

/** Exact installed guardian package lease; not a VM or containment attestation. */
export function isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(value) {
  const state = value && typeof value === 'object' ? TRUSTED_PLAN_STATES.get(value) : null;
  return Boolean(state && state.state === 'open_verified' && state.set.state === 'open_verified'
    && state.artifactFlavor === 'guardian_installed');
}

/** Read only the release joined to this exact still-open descriptor lease. */
export function readBrowserKernelGuardianFirecrackerTrustedPlanRelease(value) {
  if (!isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(value)) {
    fail('browser_kernel_firecracker_native_artifact_detached', 'guardian trusted plan is closed or detached');
  }
  const state = TRUSTED_PLAN_STATES.get(value);
  if (checkedGuardianRelease(state.plan, state.artifacts, state.set) !== state.guardianRelease) {
    fail('browser_kernel_firecracker_native_artifact_detached', 'guardian trusted plan release identity changed');
  }
  return state.guardianRelease;
}

/** Read the canonical, immutable plan only through an open trusted-plan capability. */
export function readBrowserKernelFirecrackerTrustedPlan(value) {
  const state = value && typeof value === 'object' ? TRUSTED_PLAN_STATES.get(value) : null;
  if (!state || state.state !== 'open_verified') {
    fail('browser_kernel_firecracker_native_artifact_detached', 'trusted plan capability is closed or detached');
  }
  return state.plan;
}

function guardianNamespaceRecord(trustedPlan, { requireOpen = true } = {}) {
  const state = TRUSTED_PLAN_STATES.get(trustedPlan);
  if (!state || state.artifactFlavor !== 'guardian_installed'
    || requireOpen && (state.state !== 'open_verified' || state.set.state !== 'open_verified')
    || !state.namespaceBinding) {
    fail('browser_kernel_firecracker_native_netns_unproved', 'original Guardian namespace binding is unavailable');
  }
  return state.namespaceBinding;
}

/** Publish the original evidence capability before any namespace acquisition.
 * Only a genuine fixed installed trusted-plan lease can mint this binding. */
export function prepareBrowserKernelGuardianNetworkNamespaceBinding(trustedPlan) {
  if (arguments.length !== 1 || !isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(trustedPlan)) {
    fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian namespace requires an open installed lease');
  }
  const trustedState = TRUSTED_PLAN_STATES.get(trustedPlan);
  if (trustedState.namespaceBinding !== null) {
    fail('browser_kernel_firecracker_native_netns_replayed', 'Guardian namespace preparation is one-use per original lease');
  }
  const capability = Object.freeze(Object.create(null));
  const record = {
    trustedState, capability, custody: null, state: 'prepared', snapshot: null,
    resourceAcquisitionAttempted: false, closeReceipt: null,
  };
  trustedState.namespaceBinding = record;
  GUARDIAN_NAMESPACE_BINDING_STATES.set(capability, record);
  return capability;
}

function observedGuardianNamespace(record) {
  if (record.state !== 'active' || record.custody === null) {
    fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian namespace binding is not active');
  }
  try {
    const observed = observeBrowserKernelPrivateInstalledNetworkNamespace(record.custody);
    record.snapshot = observed;
    if (!observed.networkObservation.emptyStateObserved) {
      fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian namespace is not independently observed empty');
    }
    return observed;
  } catch (error) { record.state = 'failed'; throw error; }
}

function guardianNamespaceAttestation(record, snapshot) {
  const plan = record.trustedState.plan;
  const observed = snapshot.networkObservation;
  return Object.freeze({
    schema: 'apc-browser-kernel-firecracker-netns-attestation.v2',
    instanceId: plan.instanceId, planSha256: plan.planSha256,
    kernelIdentity: `net:[${snapshot.identity.ino}]`,
    loopbackInterfaceCount: observed.loopbackInterfaceCount,
    nonLoopbackInterfaceCount: observed.nonLoopbackInterfaceCount,
    ipv4RouteCount: observed.ipv4RouteCount, ipv6RouteCount: observed.ipv6RouteCount,
    routeCount: observed.ipv4RouteCount + observed.ipv6RouteCount,
    browserAuthority: false,
  });
}

export function provisionBrowserKernelGuardianNetworkNamespaceBinding(trustedPlan) {
  const record = guardianNamespaceRecord(trustedPlan);
  if (record.state !== 'prepared') {
    fail('browser_kernel_firecracker_native_netns_replayed', 'Guardian namespace provision is one-use');
  }
  record.state = 'failed'; // Retain exact ownership even if factory or create throws.
  record.custody = createBrowserKernelPrivateInstalledNetworkNamespaceCustody();
  record.resourceAcquisitionAttempted = true;
  record.snapshot = provisionBrowserKernelPrivateInstalledNetworkNamespace(record.custody);
  record.state = 'active';
  return guardianNamespaceAttestation(record, observedGuardianNamespace(record));
}

export function attestBrowserKernelGuardianNetworkNamespaceBinding(trustedPlan) {
  const record = guardianNamespaceRecord(trustedPlan);
  return guardianNamespaceAttestation(record, observedGuardianNamespace(record));
}

/** Local original-holder closure only. The owning NativePort must first prove
 * its original process/cgroup/writer barriers. No map absence can mint closure. */
export function closeBrowserKernelGuardianNetworkNamespaceBinding(trustedPlan) {
  const record = guardianNamespaceRecord(trustedPlan, { requireOpen: false });
  if (record.state === 'closed') return true;
  if (record.custody === null) {
    // Source-owned non-acquisition: the fixed factory has not returned, and
    // provision (the first operation with OS resources) was never invoked.
    if (record.resourceAcquisitionAttempted) {
      fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian namespace acquisition owner is missing');
    }
    record.state = 'closed';
    return true;
  }
  try {
    const receipt = closeBrowserKernelPrivateInstalledNetworkNamespace(record.custody);
    record.closeReceipt = receipt;
    record.snapshot = receipt.nativeSnapshot ?? record.snapshot;
    record.resourceAcquisitionAttempted = receipt.resourceAcquisitionAttempted;
    record.state = receipt.phase === 'closed' ? 'closed'
      : receipt.phase === 'close_pending' ? 'failed' : 'uncertain';
    if (record.state !== 'closed') {
      fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian original namespace closure remains unproved');
    }
    return true;
  } catch (error) {
    if (!['closed', 'uncertain'].includes(record.state)) record.state = 'failed';
    throw error;
  }
}

function checkedGuardianNamespaceEvidenceRecord(capability, planValue) {
  const record = GUARDIAN_NAMESPACE_BINDING_STATES.get(capability);
  const plan = snapshotBrowserKernelShallowRecord(planValue, {
    fail, code: 'browser_kernel_firecracker_native_netns_unproved', field: 'Guardian namespace plan binding',
  });
  const original = record?.trustedState.plan;
  if (!record || record.trustedState.namespaceBinding !== record
    || plan.schema !== original.schema || plan.instanceId !== original.instanceId
    || plan.planSha256 !== original.planSha256
    || plan.targetBindingSha256 !== original.targetBindingSha256) {
    fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian namespace evidence is detached from its original plan');
  }
  return record;
}

/** Safe retained identity, never a pathname or FD; requires fresh native observation. */
export function readBrowserKernelGuardianNetworkNamespaceBindingIdentity(capability, plan) {
  const record = checkedGuardianNamespaceEvidenceRecord(capability, plan);
  const snapshot = observedGuardianNamespace(record);
  return Object.freeze({ ...snapshot.identity, kernelIdentity: `net:[${snapshot.identity.ino}]` });
}

/** The same opaque pre-launch binding remains readable after artifact closure. */
export function readBrowserKernelGuardianNetworkNamespaceBindingEvidence(capability, plan) {
  const record = checkedGuardianNamespaceEvidenceRecord(capability, plan);
  const closed = record.state === 'closed';
  const original = record.trustedState.plan;
  return Object.freeze({
    schema: 'apc-browser-kernel-guardian-namespace-binding-evidence.v1',
    instanceId: original.instanceId, planSha256: original.planSha256,
    launchRequestSha256: original.targetBindingSha256,
    state: record.state,
    kernelIdentity: record.snapshot?.namespaceReceived ? `net:[${record.snapshot.identity.ino}]` : null,
    ownedDescriptorClosed: closed, ownedHelpersReaped: closed,
    resourceAcquisitionAttempted: record.resourceAcquisitionAttempted,
    browserAuthority: false, globalNamespaceDestructionProved: false,
  });
}

function consumeInheritedExecutableSpec(value, { flavor }) {
  const spec = value && typeof value === 'object'
    ? INHERITED_EXECUTABLE_SPEC_STATES.get(value) : null;
  if (!spec || spec.state !== 'ready' || spec.trustedState.state !== 'open_verified'
    || spec.trustedState.set.state !== 'open_verified'
    || spec.stagingState.state !== 'staged_verified'
    || spec.stagingState.executableSpecIssued !== 'issued') {
    fail(
      'browser_kernel_firecracker_native_executable_spec_invalid',
      'inherited executable capability is forged, closed, or already consumed',
    );
  }
  if (spec.artifactFlavor !== flavor) {
    fail(
      'browser_kernel_firecracker_native_executable_spec_authority_mismatch',
      'executable capability cannot cross candidate and installed authority lanes',
    );
  }
  if (flavor === 'guardian_installed') {
    checkedGuardianRelease(spec.trustedState.plan, spec.trustedState.artifacts, spec.trustedState.set);
    const treeState = spec.jailStagingAttestation === null
      ? null : STAGING_TREE_STATES.get(spec.jailStagingAttestation);
    if (!treeState || treeState.state !== 'staged' || treeState.jailerMayHaveRun
      || treeState.jailRetirementAnchor === null) {
      fail(
        'browser_kernel_firecracker_native_executable_spec_invalid',
        'Guardian inherited executable is detached from its retained jail custody',
      );
    }
    // This is the last synchronous source-owned handoff before the installed
    // spawn adapter can invoke the jailer. Any outcome after this point may
    // have let the jailer mutate its root, so pathname tree retirement is no
    // longer a permitted fallback.
    STAGING_TREE_STATES.set(spec.jailStagingAttestation, Object.freeze({
      ...treeState,
      jailerMayHaveRun: true,
    }));
  }
  // Reacquire the number from the exact still-open capability at consumption,
  // not from a caller-visible saved invocation. The installed spawn adapter
  // must consume and invoke synchronously, with no await between these steps.
  const jailerFd = spec.trustedState.artifacts.jailer.handle.fileDescriptor();
  if (!Number.isSafeInteger(jailerFd) || jailerFd < 0) {
    fail('browser_kernel_firecracker_native_artifact_detached', 'verified jailer descriptor is invalid');
  }
  spec.state = 'consumed';
  let argv = spec.invocation.argv;
  if (flavor === 'guardian_installed') {
    const record = spec.trustedState.namespaceBinding;
    if (!record || record.state !== 'active' || record.custody === null
      // Guardian's owned-leaf ABI omits the two legacy --cgroup pairs.
      // Keep the exact installed plan/spawn shape, not the legacy 29 entries.
      || argv.length !== 25 || argv[10] !== '--netns'
      || argv[11] !== BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING) {
      fail('browser_kernel_firecracker_native_netns_unproved', 'Guardian late namespace binding is detached');
    }
    // Private, one-use, synchronous late splice. Never returned in a plan or
    // NativePort result, never an extra inherited FD (Jailer closes >=3).
    argv = [...argv];
    try {
      argv[11] = consumeBrowserKernelPrivateInstalledNetworkNamespaceLaunchPath(record.custody);
    } catch (error) { record.state = 'failed'; throw error; }
    argv = Object.freeze(argv);
  }
  return Object.freeze({
    ...spec.invocation,
    argv,
    stdio: Object.freeze(['ignore', 'ignore', 'ignore', jailerFd]),
    // Private invocation metadata comes from the consumed transport state, not
    // caller-supplied plan strings. Only the fixed Guardian adapter receives it
    // directly and can join it to its original Node ChildProcess notifications.
    // This is descriptor provenance, never a live executable observation.
    ...(flavor === 'guardian_installed' ? {
      guardianDispatchBinding: Object.freeze({
        schema: 'apc-browser-kernel-guardian-descriptor-dispatch-binding.v1',
        instanceId: spec.trustedState.plan.instanceId,
        leaseId: spec.trustedState.plan.leaseId,
        launchRequestSha256: spec.trustedState.plan.targetBindingSha256,
        planSha256: spec.trustedState.plan.planSha256,
        jailerSha256: spec.trustedState.artifacts.jailer.sha256,
        firecrackerSha256: spec.trustedState.artifacts.firecracker.sha256,
        jailerIdentitySha256: spec.trustedState.artifacts.jailer.identitySha256,
        firecrackerIdentitySha256: spec.trustedState.artifacts.firecracker.identitySha256,
        firecrackerStagingIdentitySha256: spec.stagingState.identitySha256,
        browserAuthority: false,
      }),
    } : {}),
  });
}

/** One-use candidate consumption for the generic native-port test and experiment path. */
export function consumeBrowserKernelFirecrackerInheritedExecutableSpec(value) {
  return consumeInheritedExecutableSpec(value, { flavor: 'candidate' });
}

/** One-use installed consumption that additionally requires the fixed artifact source. */
export function consumeInstalledBrowserKernelFirecrackerInheritedExecutableSpec(value) {
  return consumeInheritedExecutableSpec(value, { flavor: 'generic_installed' });
}

/** One-use fixed-R3 consumption; generic installed launcher authority is insufficient. */
export function consumeInstalledBrowserKernelFirecrackerR3InheritedExecutableSpec(value) {
  return consumeInheritedExecutableSpec(value, { flavor: 'r3_installed' });
}

/** One-use fixed guardian consumption; neither generic nor R3 authority qualifies. */
export function consumeInstalledBrowserKernelGuardianFirecrackerInheritedExecutableSpec(value) {
  return consumeInheritedExecutableSpec(value, { flavor: 'guardian_installed' });
}

async function copyTrustedArtifact(artifact, destinationPath, {
  expectedOwnerUid,
  finalMode,
  onObserved,
} = {}) {
  if (!Number.isSafeInteger(expectedOwnerUid) || expectedOwnerUid < 0
    || ![0o444, 0o555].includes(finalMode) || typeof onObserved !== 'function') {
    fail('browser_kernel_firecracker_native_configuration_invalid', 'staged artifact recorder is invalid');
  }
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
    | (fsConstants.O_NOFOLLOW ?? 0);
  const destination = await open(destinationPath, flags, 0o400);
  let buffer = null;
  let failure = null;
  const observeCurrent = async ({ exactMode = null, exactSize = null } = {}) => {
    const stat = await destination.stat();
    const mode = exactMode ?? (stat.mode & 0o7777);
    const size = exactSize ?? stat.size;
    const identity = fileIdentity(
      stat, expectedOwnerUid, mode, size, 'opened staged artifact descriptor',
    );
    onObserved(identity);
    return identity;
  };
  try {
    const initialIdentity = await observeCurrent({ exactMode: 0o400, exactSize: 0 });
    const initialPathIdentity = fileIdentity(
      await lstat(destinationPath), expectedOwnerUid, 0o400, 0,
      'newly created staged artifact path',
    );
    if (!sameFileIdentity(initialIdentity, initialPathIdentity)) {
      fail('browser_kernel_firecracker_native_artifact_drift',
        'newly created staged artifact path is detached from its descriptor');
    }
    // Allocation is deliberately inside the descriptor cleanup region and
    // after ownership registration. An allocation failure cannot strand an
    // untracked O_EXCL-created file or an unreachable open descriptor.
    buffer = Buffer.allocUnsafe(Math.min(COPY_BUFFER_BYTES, artifact.size));
    const hash = createHash('sha256');
    let position = 0;
    await artifact.handle.assertCurrent();
    while (position < artifact.size) {
      const requested = Math.min(buffer.length, artifact.size - position);
      const bytesRead = await artifact.handle.read(buffer, 0, requested, position);
      if (!Number.isSafeInteger(bytesRead) || bytesRead < 1 || bytesRead > requested) {
        fail(
          'browser_kernel_firecracker_native_artifact_drift',
          `${artifact.kind} descriptor could not be staged exactly`,
        );
      }
      hash.update(buffer.subarray(0, bytesRead));
      let written = 0;
      while (written < bytesRead) {
        const result = await destination.write(
          buffer, written, bytesRead - written, position + written,
        );
        if (!Number.isSafeInteger(result?.bytesWritten) || result.bytesWritten < 1
          || result.bytesWritten > bytesRead - written) {
          fail(
            'browser_kernel_firecracker_native_artifact_drift',
            `${artifact.kind} destination could not be written exactly`,
          );
        }
        written += result.bytesWritten;
      }
      buffer.fill(0, 0, bytesRead);
      position += bytesRead;
    }
    const actualDigest = hash.digest('hex');
    if (actualDigest !== artifact.sha256) {
      fail(
        'browser_kernel_firecracker_native_artifact_drift',
        `${artifact.kind} changed after its descriptor was verified`,
      );
    }
    await artifact.handle.assertCurrent();
    await destination.sync();
    // Change mode through the still-open O_EXCL descriptor. A pathname swap
    // can make final publication fail, but can never redirect chmod to a
    // replacement or symlink target.
    await destination.chmod(finalMode);
    const finalIdentity = await observeCurrent({ exactMode: finalMode, exactSize: artifact.size });
    const finalPathIdentity = fileIdentity(
      await lstat(destinationPath), expectedOwnerUid, finalMode, artifact.size,
      'final staged artifact path',
    );
    if (!sameFileIdentity(finalIdentity, finalPathIdentity)) {
      fail('browser_kernel_firecracker_native_artifact_drift',
        'final staged artifact path is detached from its descriptor');
    }
    await destination.sync();
  } catch (error) {
    failure = error;
    // Refresh the exact partial size/mode while the original descriptor is
    // still held. Cleanup can then remove only that recorded inode; if fstat
    // itself is unproved, cleanup failure takes precedence over the copy error.
    try { await observeCurrent(); } catch {
      failure = new BrowserKernelFirecrackerNativeTransportError(
        'browser_kernel_firecracker_native_cleanup_failed',
        'partial staged artifact ownership could not be retained',
      );
    }
  } finally {
    buffer?.fill(0);
    try {
      await closeEphemeralStagingDescriptor(
        destination,
        'staged artifact descriptor closure is unproved',
      );
    } catch (error) { failure = error; }
  }
  if (failure) throw failure;
}

async function writeInlineConfiguration(destinationPath, bytes, {
  expectedOwnerUid,
  finalMode,
  onObserved,
} = {}) {
  if (!Number.isSafeInteger(expectedOwnerUid) || expectedOwnerUid < 0
    || finalMode !== 0o444 || typeof onObserved !== 'function') {
    fail('browser_kernel_firecracker_native_configuration_invalid', 'inline configuration recorder is invalid');
  }
  const destination = await open(
    destinationPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
      | (fsConstants.O_NOFOLLOW ?? 0),
    0o400,
  );
  let failure = null;
  const observeCurrent = async ({ exactMode = null, exactSize = null } = {}) => {
    const stat = await destination.stat();
    const mode = exactMode ?? (stat.mode & 0o7777);
    const size = exactSize ?? stat.size;
    const identity = fileIdentity(
      stat, expectedOwnerUid, mode, size, 'opened inline configuration descriptor',
    );
    onObserved(identity);
    return identity;
  };
  try {
    const initialIdentity = await observeCurrent({ exactMode: 0o400, exactSize: 0 });
    const initialPathIdentity = fileIdentity(
      await lstat(destinationPath), expectedOwnerUid, 0o400, 0,
      'newly created inline configuration path',
    );
    if (!sameFileIdentity(initialIdentity, initialPathIdentity)) {
      fail('browser_kernel_firecracker_native_artifact_drift',
        'newly created inline configuration path is detached from its descriptor');
    }
    let position = 0;
    while (position < bytes.length) {
      const result = await destination.write(bytes, position, bytes.length - position, position);
      if (!Number.isSafeInteger(result?.bytesWritten) || result.bytesWritten < 1
        || result.bytesWritten > bytes.length - position) {
        fail(
          'browser_kernel_firecracker_native_artifact_drift',
          'inline configuration could not be written exactly',
        );
      }
      position += result.bytesWritten;
    }
    await destination.sync();
    await destination.chmod(finalMode);
    const finalIdentity = await observeCurrent({ exactMode: finalMode, exactSize: bytes.length });
    const finalPathIdentity = fileIdentity(
      await lstat(destinationPath), expectedOwnerUid, finalMode, bytes.length,
      'final inline configuration path',
    );
    if (!sameFileIdentity(finalIdentity, finalPathIdentity)) {
      fail('browser_kernel_firecracker_native_artifact_drift',
        'final inline configuration path is detached from its descriptor');
    }
    await destination.sync();
  } catch (error) {
    failure = error;
    try { await observeCurrent(); } catch {
      failure = new BrowserKernelFirecrackerNativeTransportError(
        'browser_kernel_firecracker_native_cleanup_failed',
        'partial inline configuration ownership could not be retained',
      );
    }
  } finally {
    try {
      await closeEphemeralStagingDescriptor(
        destination,
        'inline configuration descriptor closure is unproved',
      );
    } catch (error) { failure = error; }
  }
  if (failure) throw failure;
}

async function stageTrustedFirecrackerExecutable(
  plan,
  layout,
  trustedState,
  expectedOwnerUid,
  tree,
) {
  const artifact = trustedState.artifacts.firecracker;
  if (!artifact || artifact.path !== plan.firecrackerPath
    || artifact.sha256 !== plan.firecrackerSha256) {
    fail(
      'browser_kernel_firecracker_native_artifact_detached',
      'Firecracker launch staging is detached from its verified descriptor',
    );
  }
  let stagedFile = null;
  await copyTrustedArtifact(artifact, layout.executableStagePath, {
    expectedOwnerUid,
    finalMode: 0o555,
    onObserved: identity => {
      stagedFile = stagedFile === null
        ? recordOwnedFile(
          tree, layout.executableStagePath, expectedOwnerUid,
          identity.mode, identity.size, identity,
        )
        : refreshOwnedFileRecord(tree, stagedFile, identity);
    },
  });
  await checkedRegularFile(layout.executableStagePath, {
    expectedSha256: artifact.sha256,
    exactMode: 0o555,
    expectedOwnerUid,
    executable: true,
  });
  let handle;
  try {
    handle = await open(
      layout.executableStagePath,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
    );
    const identity = fileIdentity(
      await handle.stat(), expectedOwnerUid, 0o555, artifact.size,
      'staged Firecracker descriptor',
    );
    const pathIdentity = fileIdentity(
      await lstat(layout.executableStagePath), expectedOwnerUid, 0o555,
      artifact.size, 'staged Firecracker path',
    );
    if (!sameFileIdentity(identity, pathIdentity)
      || await digestHandle(handle, artifact.size) !== artifact.sha256) {
      fail(
        'browser_kernel_firecracker_native_artifact_drift',
        'the staged Firecracker executable differs from its verified descriptor',
      );
    }
    const identitySha256 = sha256(Buffer.from([
      'APC-BROWSER-KERNEL-FIRECRACKER-PRIVATE-EXEC-V1',
      plan.planSha256,
      layout.executableStagePath,
      artifact.identitySha256,
      identity.device,
      identity.inode,
      String(identity.ownerUid),
      String(identity.ownerGid),
      String(identity.links),
      String(identity.size),
      String(identity.mode),
      artifact.sha256,
    ].join('\0'), 'utf8'));
    const state = {
      state: 'staged_verified',
      planSha256: plan.planSha256,
      path: layout.executableStagePath,
      directory: layout.executableStageDirectory,
      expectedOwnerUid,
      size: artifact.size,
      sha256: artifact.sha256,
      firecrackerSourceIdentitySha256: artifact.identitySha256,
      identity,
      identitySha256,
      handle,
      trustedState,
      executableSpecIssued: false,
      retirementReceipt: null,
      fileRemoved: false,
      descriptorClosed: false,
      directoryRemoved: false,
      file: stagedFile,
      directoryRecord: (() => {
        const record = tree.directories.find(
          candidate => candidate.path === layout.executableStageDirectory,
        );
        if (!record) {
          fail('browser_kernel_firecracker_native_cleanup_failed', 'private executable directory is detached');
        }
        return record;
      })(),
    };
    const attestation = Object.freeze({
      schema: 'apc-browser-kernel-firecracker-private-executable-stage.v1',
      planSha256: plan.planSha256,
      path: layout.executableStagePath,
      executableName: layout.executableName,
      sha256: artifact.sha256,
      size: artifact.size,
      identitySha256,
      sourceIdentitySha256: artifact.identitySha256,
      candidateOnly: true,
      browserAuthority: false,
    });
    STAGING_ATTESTATION_STATES.set(attestation, state);
    return attestation;
  } catch (error) {
    if (handle) {
      await closeEphemeralStagingDescriptor(
        handle,
        'private Firecracker descriptor closure is unproved',
      );
    }
    throw error;
  }
}

/**
 * Remove the exact per-instance Firecracker staging file. Successful launch
 * calls this only after the running Firecracker digest is independently bound;
 * failed or cancelled launch calls it before outer jail cleanup.
 */
function beginBrowserKernelFirecrackerLaunchExecutableRetirement(
  value,
  { acceptRetired = false } = {},
) {
  const state = value && typeof value === 'object'
    ? STAGING_ATTESTATION_STATES.get(value) : null;
  if (state?.state === 'retired' && acceptRetired) {
    return Promise.resolve(state.retirementReceipt);
  }
  if (!state || !['staged_verified', 'retiring', 'retire_failed'].includes(state.state)) {
    fail(
      'browser_kernel_firecracker_native_artifact_detached',
      'private Firecracker staging retirement is detached or repeated',
    );
  }
  if (state.state === 'retiring') return state.retirePromise;
  state.state = 'retiring';
  state.retirePromise = (async () => {
    try {
      if (!state.fileRemoved) {
        await assertStagedExecutableCurrent(state);
        // Never unlink a replacement/symlink: ownership is descriptor and inode bound.
        await removeOwnedFile(state.file.path, state.file);
        state.fileRemoved = true;
      }
      if (!state.descriptorClosed) {
        let closeResult;
        try {
          closeResult = (await settleBrowserKernelPortValue(state.handle.close())).value;
        } catch {
          fail(
            'browser_kernel_firecracker_native_cleanup_failed',
            'private Firecracker descriptor closure is unproved',
          );
        }
        if (closeResult !== undefined) {
          fail(
            'browser_kernel_firecracker_native_cleanup_failed',
            'private Firecracker descriptor closure is unproved',
          );
        }
        state.descriptorClosed = true;
      }
      if (!state.directoryRemoved) {
        await removeOwnedDirectory(state.directoryRecord.path, state.directoryRecord);
        state.directoryRemoved = true;
      }
    } catch (error) {
      state.state = 'retire_failed';
      throw error;
    }
    state.retirementReceipt = Object.freeze({
      schema: 'apc-browser-kernel-firecracker-private-executable-retirement.v1',
      planSha256: state.planSha256,
      identitySha256: state.identitySha256,
      pathGone: true,
      descriptorClosed: true,
      browserAuthority: false,
    });
    state.state = 'retired';
    return state.retirementReceipt;
  })();
  return state.retirePromise;
}

export async function retireBrowserKernelFirecrackerLaunchExecutable(value) {
  return beginBrowserKernelFirecrackerLaunchExecutableRetirement(value);
}

/**
 * Stage the plan-owned kernel and rootfs exclusively from a still-open,
 * plan-bound trusted descriptor lease, then publish the inline configuration.
 * This performs no process, KVM, network or browser operation.
 */
export async function stageBrowserKernelFirecrackerPlan(planValue, optionsValue = {}) {
  await drainQuarantinedStagingDescriptors();
  const options = optionalShallow(optionsValue, [
    'beforePublish', 'expectedOwnerUid', 'trustedPlan',
    'verifyNetworkNamespace', 'trustedRoots',
  ], 'staging options');
  const beforePublish = options.beforePublish ?? null;
  const expectedOwnerUid = options.expectedOwnerUid ?? 0;
  const trustedPlan = options.trustedPlan;
  const verifyNetworkNamespace = options.verifyNetworkNamespace ?? checkedNetworkNamespace;
  const trustedRoots = snapshotBrowserKernelPlainData(options.trustedRoots ?? ['/opt/apc'], {
    fail, code: 'browser_kernel_firecracker_native_shape_invalid', field: 'trustedRoots',
  });
  const plan = isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(trustedPlan)
    ? checkedGuardianPlan(planValue) : checkedPlan(planValue);
  const trustedState = checkedTrustedPlan(trustedPlan, plan);
  const guardian = trustedState.artifactFlavor === 'guardian_installed';
  if (guardian && Object.hasOwn(options, 'verifyNetworkNamespace')) {
    fail('browser_kernel_firecracker_native_configuration_invalid', 'Guardian cannot accept a namespace verifier override');
  }
  if (beforePublish !== null) callable(beforePublish, 'beforePublish');
  if (!Number.isSafeInteger(expectedOwnerUid) || expectedOwnerUid < 0) {
    fail('browser_kernel_firecracker_native_configuration_invalid', 'expectedOwnerUid is invalid');
  }
  callable(verifyNetworkNamespace, 'verifyNetworkNamespace');
  if (!Array.isArray(trustedRoots) || trustedRoots.length < 1 || trustedRoots.length > 4) {
    fail('browser_kernel_firecracker_native_configuration_invalid', 'trustedRoots is invalid');
  }
  const roots = [];
  for (const root of trustedRoots) roots.push(await checkedTrustedRoot(root, expectedOwnerUid));
  if (guardian) {
    observedGuardianNamespace(guardianNamespaceRecord(trustedPlan));
  } else if ((await settleBrowserKernelPortValue(
    verifyNetworkNamespace(plan.netnsPath, expectedOwnerUid),
  )).value !== true) {
    fail(
      'browser_kernel_firecracker_native_netns_unproved',
      'the admitted network namespace was not independently proved',
    );
  }
  const layout = checkedLaunchLayout(plan);
  const jailRoot = underTrustedRoot(layout.jailRoot, roots, 'jailRoot');
  underTrustedRoot(layout.executableStagePath, roots, 'Firecracker staging path');
  await ensureTrustedDirectory(layout.chrootBaseDir, roots, expectedOwnerUid);
  await ensureTrustedDirectory(layout.executableRoot, roots, expectedOwnerUid);
  const tree = {
    directories: [], files: [], anchors: [
      await observedDirectoryRecord(
        layout.chrootBaseDir, expectedOwnerUid, 'trusted chroot staging parent',
      ),
      await observedDirectoryRecord(
        layout.executableRoot, expectedOwnerUid, 'trusted executable staging parent',
      ),
    ],
  };
  try {
    recordOwnedDirectory(
      tree, layout.instanceRoot, expectedOwnerUid,
      await createOwnedDirectory(layout.instanceRoot, expectedOwnerUid, 'instance root'),
    );
    recordOwnedDirectory(
      tree, jailRoot, expectedOwnerUid,
      await createOwnedDirectory(jailRoot, expectedOwnerUid, 'jail root'),
    );
    recordOwnedDirectory(
      tree, layout.executableStageDirectory, expectedOwnerUid,
      await createOwnedDirectory(
        layout.executableStageDirectory, expectedOwnerUid, 'private executable directory',
      ),
    );
  } catch (error) {
    try { await retireOwnedTree(tree); } catch {
      fail(
        'browser_kernel_firecracker_native_cleanup_failed',
        'failed staging-directory creation left unproved residue',
      );
    }
    throw error;
  }
  const published = [];
  let launchExecutable = null;
  let jailRetirementAnchor = null;
  try {
    for (const item of plan.staged) {
      exact(item, ['kind', 'sourcePath', 'destinationPath', 'sha256', 'mode'], 'staged artifact');
      const destinationPath = absolutePath(item.destinationPath, 'destinationPath');
      if (!destinationPath.startsWith(`${jailRoot}/`) || item.mode !== 0o444) {
        fail('browser_kernel_firecracker_native_plan_invalid', 'staged artifact escapes the jail');
      }
      if (dirname(destinationPath) !== jailRoot) {
        fail('browser_kernel_firecracker_native_plan_invalid', 'staged artifact uses an unpinned jail subdirectory');
      }
      let publishedFile = null;
      if (item.kind === 'configuration') {
        if (item.sourcePath !== null) {
          fail('browser_kernel_firecracker_native_plan_invalid', 'configuration source must be inline');
        }
        const bytes = Buffer.from(plan.machineConfigBytesBase64, 'base64');
        try {
          if (sha256(bytes) !== digest(item.sha256, 'configuration.sha256')) {
            fail('browser_kernel_firecracker_native_artifact_drift', 'configuration digest differs');
          }
          await writeInlineConfiguration(destinationPath, bytes, {
            expectedOwnerUid,
            finalMode: item.mode,
            onObserved: identity => {
              publishedFile = publishedFile === null
                ? recordOwnedFile(
                  tree, destinationPath, expectedOwnerUid,
                  identity.mode, identity.size, identity,
                )
                : refreshOwnedFileRecord(tree, publishedFile, identity);
            },
          });
        } finally { bytes.fill(0); }
      } else {
        const artifact = trustedState.artifacts[item.kind];
        if (!artifact || artifact.path !== item.sourcePath
          || artifact.sha256 !== digest(item.sha256, `${item.kind}.sha256`)) {
          fail(
            'browser_kernel_firecracker_native_artifact_detached',
            `${item.kind} staging is detached from its verified descriptor`,
          );
        }
        await copyTrustedArtifact(artifact, destinationPath, {
          expectedOwnerUid,
          finalMode: item.mode,
          onObserved: identity => {
            publishedFile = publishedFile === null
              ? recordOwnedFile(
                tree, destinationPath, expectedOwnerUid,
                identity.mode, identity.size, identity,
              )
              : refreshOwnedFileRecord(tree, publishedFile, identity);
          },
        });
      }
      await checkedRegularFile(destinationPath, {
        expectedSha256: item.sha256, exactMode: item.mode, expectedOwnerUid,
      });
      published.push(destinationPath);
    }
    launchExecutable = await stageTrustedFirecrackerExecutable(
      plan, layout, trustedState, expectedOwnerUid, tree,
    );
    if (isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(trustedPlan)) {
      jailRetirementAnchor = await retainInstalledGuardianJailRetirementAnchor(
        Object.freeze([
          tree.anchors[1],
          tree.directories.find(record => record.path === layout.instanceRoot),
          tree.directories.find(record => record.path === jailRoot),
        ]),
        plan.instanceId,
      );
    }
    if (beforePublish) {
      await settleBrowserKernelPortValue(
        beforePublish(Object.freeze({ planSha256: plan.planSha256 })),
      );
    }
    const attestation = Object.freeze({
      schema: 'apc-browser-kernel-firecracker-staging-attestation.v1',
      planSha256: plan.planSha256,
      jailRoot,
      stagedArtifactCount: published.length,
      launchExecutable,
      candidateOnly: true,
      browserAuthority: false,
    });
    const treeState = Object.freeze({
      state: 'staged', planSha256: plan.planSha256, launchExecutable,
      jailRetirementAnchor,
      jailerMayHaveRun: false,
      nativeRetirementReceipt: null,
      nativeRetirementTerminalFailure: false,
      tree: Object.freeze({
        directories: Object.freeze([...tree.directories]), files: Object.freeze([...tree.files]),
        anchors: Object.freeze([...tree.anchors]),
      }),
    });
    STAGING_TREE_STATES.set(attestation, treeState);
    const launchState = STAGING_ATTESTATION_STATES.get(launchExecutable);
    if (!launchState) {
      fail('browser_kernel_firecracker_native_cleanup_failed',
        'private executable staging state is detached from jail custody');
    }
    launchState.jailStagingAttestation = attestation;
    return attestation;
  } catch (error) {
    let cleanupFailed = false;
    if (launchExecutable) {
      try { await retireBrowserKernelFirecrackerLaunchExecutable(launchExecutable); } catch {
        cleanupFailed = true;
      }
    }
    try { await retireOwnedTree(tree); } catch { cleanupFailed = true; }
    if (jailRetirementAnchor !== null) {
      try {
        await closeJailRetirementAnchor(
          jailRetirementAnchor, 'Guardian native jail-retirement anchor closure is unproved',
        );
      } catch { cleanupFailed = true; }
    }
    if (cleanupFailed) {
      fail(
        'browser_kernel_firecracker_native_cleanup_failed',
        'failed plan staging left unproved residue',
      );
    }
    throw error;
  }
}

function checkedSocket(value) {
  return snapshotBrowserKernelResourceRecord(value, {
    methods: ['write', 'destroy', 'on', 'off', 'pause', 'resume', 'unshift'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_native_socket_invalid',
    field: 'vsock bridge',
  });
}

/** Complete the Firecracker host-initiated UDS handshake from docs/vsock.md. */
export async function connectBrowserKernelFirecrackerControl(socketValue, optionsValue = {}) {
  const options = optionalShallow(optionsValue, ['guestPort', 'timeoutMs'], 'vsock options');
  const guestPort = options.guestPort;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const socket = checkedSocket(socketValue);
  if (!Number.isSafeInteger(guestPort) || guestPort < 1_024 || guestPort > 65_535
    || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000) {
    fail('browser_kernel_firecracker_native_shape_invalid', 'vsock handshake bounds are invalid');
  }
  const command = Buffer.from(`CONNECT ${guestPort}\n`, 'ascii');
  let timer;
  try {
    await new Promise((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(timer);
        socket.off('error', onError);
        socket.off('close', onClose);
        socket.off('data', onData);
      };
      const chunks = [];
      let total = 0;
      const rejectFixed = code => {
        cleanup();
        chunks.forEach(chunk => chunk.fill(0));
        reject(new BrowserKernelFirecrackerNativeTransportError(
          code, 'Firecracker control handshake failed',
        ));
      };
      const onError = () => rejectFixed('browser_kernel_firecracker_native_vsock_unavailable');
      const onClose = () => rejectFixed('browser_kernel_firecracker_native_vsock_unavailable');
      const onData = chunkValue => {
        if (!Buffer.isBuffer(chunkValue) && typeof chunkValue !== 'string') {
          rejectFixed('browser_kernel_firecracker_native_vsock_ack_invalid');
          return;
        }
        const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue, 'utf8');
        const newline = chunk.indexOf(0x0a);
        const head = newline === -1 ? chunk : chunk.subarray(0, newline + 1);
        chunks.push(Buffer.from(head));
        total += head.length;
        if (total > MAX_ACK_BYTES) {
          rejectFixed('browser_kernel_firecracker_native_vsock_ack_invalid');
          return;
        }
        if (newline !== -1) {
          socket.pause();
          cleanup();
          const line = Buffer.concat(chunks, total);
          const text = line.toString('ascii');
          const match = /^OK ([0-9]{1,10})\n$/u.exec(text);
          const assignedHostPort = match ? Number(match[1]) : 0;
          const ok = Number.isSafeInteger(assignedHostPort)
            && assignedHostPort >= 1 && assignedHostPort <= 4_294_967_295;
          line.fill(0);
          chunks.forEach(item => item.fill(0));
          if (!ok) {
            reject(new BrowserKernelFirecrackerNativeTransportError(
              'browser_kernel_firecracker_native_vsock_ack_invalid',
              'Firecracker control handshake acknowledgement is invalid',
            ));
            return;
          }
          const remainder = chunk.subarray(newline + 1);
          if (remainder.length > 0) socket.unshift(remainder);
          resolve();
          setImmediate(() => { try { socket.resume(); } catch { /* caller owns later stream state */ } });
        }
      };
      socket.pause();
      socket.on('error', onError);
      socket.on('close', onClose);
      socket.on('data', onData);
      timer = setTimeout(
        () => rejectFixed('browser_kernel_firecracker_native_vsock_timeout'), timeoutMs,
      );
      socket.write(command, error => {
        command.fill(0);
        if (error) onError();
        else socket.resume();
      });
    });
    return socketValue;
  } catch (error) {
    command.fill(0);
    socket.destroy();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function consumeGuardianJailRetirementEvidence(capability, stagingAttestation) {
  const module = await import('./browser-kernel-firecracker-native-port.mjs');
  if (typeof module.consumeBrowserKernelGuardianJailRetirementEvidence !== 'function') {
    fail('browser_kernel_firecracker_native_cleanup_unproved',
      'Guardian native retirement evidence consumer is unavailable');
  }
  const evidence = exact(
    module.consumeBrowserKernelGuardianJailRetirementEvidence(capability, stagingAttestation),
    [
      'schema', 'writersClosed', 'acquisitionSealed', 'lateResourcesDrained',
      'networkNamespaceBindingReleased', 'namespaceHelpersReaped', 'browserAuthority',
    ],
    'Guardian jail-retirement evidence',
  );
  if (evidence.schema !== 'apc-browser-kernel-guardian-jail-retirement-evidence.v2'
    || evidence.writersClosed !== true || evidence.acquisitionSealed !== true
    || evidence.lateResourcesDrained !== true || evidence.networkNamespaceBindingReleased !== true
    || evidence.namespaceHelpersReaped !== true
    || evidence.browserAuthority !== false) {
    fail('browser_kernel_firecracker_native_cleanup_unproved',
      'Guardian native retirement evidence is invalid');
  }
  return Object.freeze({ ...evidence });
}

function jailRetirementReceipt(state, { nativeRootRetired }) {
  return Object.freeze({
    schema: 'apc-browser-kernel-firecracker-jail-retirement.v1',
    planSha256: state.planSha256,
    pathGone: true,
    cleanupBinding: nativeRootRetired
      ? 'native_dirfd_bound_root_then_private_parent_entry_identity_rechecked_residue'
      : 'parent_and_entry_identity_rechecked_pathname',
    // The Guardian root itself was removed by the fixed native dirfd backend;
    // residual private-executable and instance cleanup still uses Node's
    // identity-rechecked pathname primitives.
    atomicUnlinkatAvailable: nativeRootRetired,
    residualRisk: nativeRootRetired
      ? 'private_executable_and_instance_residue_use_node_pathname_unlink_rmdir'
      : 'node_pathname_unlink_rmdir_not_dirfd_bound',
    candidateOnly: true,
    browserAuthority: false,
  });
}

/**
 * Retire only the exact tree created by `stageBrowserKernelFirecrackerPlan`.
 * Raw paths are deliberately not accepted: a caller must retain the opaque
 * staging attestation and can never request recursive deletion.
 */
export async function removeBrowserKernelFirecrackerJail(value, opaqueEvidence) {
  if (arguments.length < 1 || arguments.length > 2) {
    fail('browser_kernel_firecracker_native_cleanup_detached',
      'jail cleanup accepts one staging attestation and optional opaque evidence');
  }
  const state = value && typeof value === 'object' ? STAGING_TREE_STATES.get(value) : null;
  if (!state || !['staged', 'retiring', 'retire_failed'].includes(state.state)) {
    fail('browser_kernel_firecracker_native_cleanup_detached', 'jail cleanup requires its staging attestation');
  }
  if (state.state === 'retiring') return state.retirePromise;
  if (state.nativeRetirementTerminalFailure === true) {
    fail('browser_kernel_firecracker_native_cleanup_failed',
      'Guardian jail retirement has an unresolved terminal native outcome');
  }

  // Publish the shared retirement promise before starting any asynchronous
  // filesystem operation. Replayed/concurrent callers therefore join exactly
  // one ownership-bound cleanup attempt rather than observing `staged` twice.
  let resolveRetirement;
  let rejectRetirement;
  const retirePromise = new Promise((resolve, reject) => {
    resolveRetirement = resolve;
    rejectRetirement = reject;
  });
  const retiring = Object.freeze({ ...state, state: 'retiring', retirePromise });
  STAGING_TREE_STATES.set(value, retiring);
  void (async () => {
    let working = retiring;
    let nativeRootRetired = working.nativeRetirementReceipt !== null;
    try {
      if (working.jailerMayHaveRun === true && !nativeRootRetired
        && working.guardianRetirementEvidence === undefined) {
        // The source-owned tree is synchronously reserved above, then its
        // one-use quiescence evidence is consumed before private executable
        // retirement can mutate a file a launcher may still be reading.
        const evidence = await consumeGuardianJailRetirementEvidence(opaqueEvidence, value);
        working = Object.freeze({ ...working, guardianRetirementEvidence: evidence });
        STAGING_TREE_STATES.set(value, working);
      }
      // Guardian handoff was synchronously reserved before the one-use
      // quiescence evidence await above. For legacy lanes this non-async
      // reservation changes the executable state out of `staged_verified`
      // before filesystem cleanup can yield.
      const launchRetirement = beginBrowserKernelFirecrackerLaunchExecutableRetirement(
        working.launchExecutable,
        { acceptRetired: true },
      );
      await launchRetirement;

      if (working.jailerMayHaveRun === true) {
        if (working.jailRetirementAnchor === null || working.guardianRetirementEvidence === undefined) {
          fail('browser_kernel_firecracker_native_cleanup_unproved',
            'Guardian jailer handoff lost its original native retirement anchor');
        }
        if (!nativeRootRetired) {
          try {
            const nativeReceipt = working.jailRetirementAnchor.retire();
            if (!nativeReceipt || typeof nativeReceipt !== 'object') {
              fail('browser_kernel_firecracker_native_cleanup_failed',
                'Guardian native jail retirement did not return its fixed receipt');
            }
            nativeRootRetired = true;
            working = Object.freeze({ ...working, nativeRetirementReceipt: nativeReceipt });
            STAGING_TREE_STATES.set(value, working);
          } catch (error) {
            STAGING_TREE_STATES.set(value, Object.freeze({
              ...working,
              state: 'retire_failed',
              nativeRetirementTerminalFailure: true,
            }));
            // A destructive outcome is never retried, but its originally
            // retained dirfds still have a close-only owner. The fixed wrapper
            // handles successful-retire/postcheck failures idempotently and
            // keeps ambiguous close failures in private quarantine.
            try {
              await closeJailRetirementAnchor(working.jailRetirementAnchor,
                'terminal Guardian jail retirement retains an unclosed native anchor');
            } catch { /* exact close-only owner remains quarantined */ }
            throw error;
          }
        }
      }

      await retireOwnedTree(working.tree);
      if (working.jailerMayHaveRun !== true && working.jailRetirementAnchor !== null) {
        try {
          await closeJailRetirementAnchor(
            working.jailRetirementAnchor,
            'Guardian pre-launch native jail-retirement anchor closure is unproved',
          );
        } catch (error) {
          STAGING_TREE_STATES.set(value, Object.freeze({
            ...working,
            state: 'retire_failed',
          }));
          throw error;
        }
      }
      const completedState = STAGING_TREE_STATES.get(value) ?? working;
      STAGING_TREE_STATES.set(value, Object.freeze({ ...completedState, state: 'retired' }));
      resolveRetirement(jailRetirementReceipt(working, { nativeRootRetired }));
    } catch {
      const current = STAGING_TREE_STATES.get(value) ?? working;
      if (current.state !== 'retire_failed') {
        STAGING_TREE_STATES.set(value, Object.freeze({ ...current, state: 'retire_failed' }));
      }
      rejectRetirement(new BrowserKernelFirecrackerNativeTransportError(
        'browser_kernel_firecracker_native_cleanup_failed',
        'jail cleanup did not prove owned child removal',
      ));
    }
  })();
  return retirePromise;
}

export function browserKernelFirecrackerPinnedJailerSourceEvidence() {
  return PINNED_JAILER_SOURCE_EVIDENCE;
}

export function browserKernelFirecrackerNativeTransportVersion() {
  return 'b4-browser-kernel-firecracker-native-transport-v2';
}
