import { createHash, timingSafeEqual } from 'node:crypto';
import {
  close as nodeClose,
  constants as fsConstants,
  fstat as nodeFstat,
  open as nodeOpen,
  read as nodeRead,
} from 'node:fs';
import { lstat } from 'node:fs/promises';
import { dirname, normalize } from 'node:path/posix';
import { types } from 'node:util';

import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
  settleBrowserKernelPortValue,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION,
  BROWSER_KERNEL_FIRECRACKER_PINS,
} from './browser-kernel-firecracker-pinned-plan.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SHA256,
  BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SIZE,
  BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_PATH,
} from './browser-kernel-firecracker-installed-kvm-helper.mjs';
import {
  BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE,
  BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST,
} from './browser-kernel-guardian-installed-release.mjs';
import { parseBrowserKernelGuardianImageRelease } from './browser-kernel-guardian-image-release.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_ARTIFACT_BYTES = 8 * 1_024 ** 3;
const MAX_GUARDIAN_RELEASE_BYTES = 16 * 1_024;
const HASH_BUFFER_BYTES = 1 * 1_024 ** 2;
// Node does not expose O_CLOEXEC on every supported host. Firecracker is
// Linux-only, where the numeric value is stable; O_NOFOLLOW comes from the
// running host so the focused fake-I/O tests remain platform independent.
const LINUX_O_CLOEXEC = 0o2000000;
const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0o400000;

export const BROWSER_KERNEL_FIRECRACKER_TRUSTED_ARTIFACT_OPEN_FLAGS =
  fsConstants.O_RDONLY | O_NOFOLLOW | LINUX_O_CLOEXEC;

const ARTIFACT_POLICIES = Object.freeze({
  jailer: Object.freeze({ mode: 0o555 }),
  firecracker: Object.freeze({ mode: 0o555 }),
  kernel: Object.freeze({ mode: 0o444 }),
  rootfs: Object.freeze({ mode: 0o444 }),
  helper: Object.freeze({ mode: 0o555 }),
  guardianRelease: Object.freeze({ mode: 0o444 }),
});
const REQUIRED_KINDS = Object.freeze(['jailer', 'firecracker', 'kernel', 'rootfs']);
const SOURCES = new WeakSet();
const INSTALLED_SOURCES = new WeakSet();
const R3_INSTALLED_SOURCES = new WeakSet();
const R3_INSTALLED_EXPECTATIONS = new WeakMap();
const VERIFIED_SETS = new WeakSet();
const RECOVERY_OWNERS = new WeakMap();
const GUARDIAN_INSTALLED_SOURCES = new WeakSet();
const GUARDIAN_INSTALLED_EXPECTATIONS = new WeakMap();
const GUARDIAN_TRUSTED_SET_RELEASES = new WeakMap();
const INSTALLED_MANIFEST = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-trusted-artifact-manifest.v1',
  jailer: Object.freeze({
    path: BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION.jailerPath,
    size: 2_181_264,
    sha256: BROWSER_KERNEL_FIRECRACKER_PINS.jailerSha256,
  }),
  firecracker: Object.freeze({
    path: BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION.firecrackerPath,
    size: 3_527_456,
    sha256: BROWSER_KERNEL_FIRECRACKER_PINS.firecrackerSha256,
  }),
  kernel: Object.freeze({
    path: BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION.guestKernelPath,
    size: 44_279_576,
    sha256: BROWSER_KERNEL_FIRECRACKER_PINS.guestKernelSha256,
  }),
  rootfs: Object.freeze({
    path: BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION.rootfsPath,
    size: 1_342_177_280,
    sha256: BROWSER_KERNEL_FIRECRACKER_PINS.rootfsSha256,
  }),
  helper: Object.freeze({
    path: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_PATH,
    size: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SIZE,
    sha256: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SHA256,
  }),
});

// This flavor deliberately remains separate from the generic installed
// artifact source.  Its rootfs is a fixed no-auth image, and a generic
// installed predicate must never be sufficient to admit it.
export const BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-trusted-artifact-manifest.v1',
  jailer: Object.freeze({
    path: '/opt/apc/firecracker/jailer-v1.16.1-x86_64',
    size: 2_181_264,
    sha256: '1f3a0c1fe86212d0001819bfe0819071c01208b3ccc9398c3b3bc1b84cf21edd',
  }),
  firecracker: Object.freeze({
    path: '/opt/apc/firecracker/firecracker-v1.16.1-x86_64',
    size: 3_527_456,
    sha256: '2fd0171309af7e24cf8dafc8a6f921c1434c49b5f9349bb996b7ed0a4deb8aa7',
  }),
  kernel: Object.freeze({
    path: '/opt/apc/browser-kernel/vmlinux-6.1.155',
    size: 44_279_576,
    sha256: 'e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2',
  }),
  rootfs: Object.freeze({
    path: '/opt/apc/browser-kernel/no-auth-read-r3-rootfs.ext4',
    size: 1_342_177_280,
    sha256: '3e0f5f38ff68297678e9219ac1fa2728e024c890473beaec5c17595518c534ef',
  }),
  helper: Object.freeze({
    path: '/opt/apc/firecracker/kvm-api-version-helper-v1.elf',
    size: 4_367,
    sha256: '12ce946c43718e90b5df98c772bc01c0f600cd9bd76650a2f51285e25c77e06a',
  }),
});

export class BrowserKernelFirecrackerTrustedArtifactsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerTrustedArtifactsError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerTrustedArtifactsError(code, message);
}

function privateErrorCode(error) {
  if (!error || (typeof error !== 'object' && typeof error !== 'function') || types.isProxy(error)) return null;
  let descriptor;
  try { descriptor = Object.getOwnPropertyDescriptor(error, 'code'); } catch { return null; }
  return typeof descriptor?.value === 'string' ? descriptor.value : null;
}

function isCloseFailure(error) {
  return Boolean(error && typeof error === 'object' && !types.isProxy(error)
    && Object.getPrototypeOf(error) === BrowserKernelFirecrackerTrustedArtifactsError.prototype
    && privateErrorCode(error) === 'browser_kernel_firecracker_trusted_artifacts_close_failed');
}

function createDescriptorLedger() {
  const records = [];
  return Object.freeze({
    acquire(handle, expectation) {
      const record = {
        handle,
        kind: expectation.kind,
        state: 'open',
        closeErrorCode: null,
      };
      records.push(record);
      return record;
    },
    closed(record) {
      record.state = 'closed';
      record.closeErrorCode = null;
    },
    unproved(record, error) {
      record.state = 'unproved';
      // Preserve the source-I/O code for reconciliation policy, but never
      // publish it or use it as a reason to repeat close(2).
      record.closeErrorCode = privateErrorCode(error);
    },
    records() { return records; },
  });
}

function createRecoveryOwner(io, ledger) {
  let reconciliation = null;
  const records = ledger.records();
  const snapshot = () => {
    const items = Object.freeze(records.map(record => Object.freeze({
      kind: record.kind,
      state: record.state === 'closed' ? 'closed' : 'closure_unproved',
    })));
    const unresolvedCount = items.filter(item => item.state === 'closure_unproved').length;
    return Object.freeze({
      schema: 'apc-browser-kernel-firecracker-trusted-artifact-recovery.v1',
      acquiredCount: items.length,
      closedCount: items.length - unresolvedCount,
      unresolvedCount,
      records: items,
      browserAuthority: false,
    });
  };
  return Object.freeze({
    async reconcile() {
      if (reconciliation !== null) return reconciliation;
      reconciliation = (async () => {
        for (const record of records) {
          if (record.state !== 'unproved') continue;
          // Do not retry raw numeric close: its failure can mean the number
          // was released and later reused. Only an original-I/O EBADF probe
          // positively establishes that it is not currently open.
          try {
            await settleBrowserKernelPortValue(io.fstat(record.handle));
          } catch (error) {
            if (privateErrorCode(error) === 'EBADF') ledger.closed(record);
          }
        }
        return records.every(record => record.state === 'closed');
      })().finally(() => { reconciliation = null; });
      return reconciliation;
    },
    async attestClosed() {
      return records.every(record => record.state === 'closed');
    },
    snapshot,
  });
}

/** Returns the exact private cleanup owner retained for a failed source open. */
export function browserKernelFirecrackerTrustedArtifactRecoveryOwner(error) {
  return error && (typeof error === 'object' || typeof error === 'function')
    ? RECOVERY_OWNERS.get(error) ?? null : null;
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_trusted_artifacts_shape_invalid',
    field,
  });
}

function exactShallow(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_trusted_artifacts_shape_invalid',
    field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_firecracker_trusted_artifacts_configuration_invalid', `${field} is unavailable`);
  }
  return value;
}

function optionalShallow(value, allowed, field) {
  const snapshot = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_firecracker_trusted_artifacts_shape_invalid',
    field,
  });
  if (Object.keys(snapshot).some(key => !allowed.includes(key))) {
    fail('browser_kernel_firecracker_trusted_artifacts_shape_invalid', `${field} is invalid`);
  }
  return snapshot;
}

function checkedPath(value, field) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 512
    || !value.startsWith('/') || value.endsWith('/') || value.includes('\0')
    || normalize(value) !== value) {
    fail('browser_kernel_firecracker_trusted_artifacts_manifest_invalid', `${field} is not a canonical absolute path`);
  }
  return value;
}

function checkedDigest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_firecracker_trusted_artifacts_manifest_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function checkedSize(value, field) {
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_ARTIFACT_BYTES) {
    fail('browser_kernel_firecracker_trusted_artifacts_manifest_invalid', `${field} is outside its bound`);
  }
  return value;
}

function checkedExpectation(value, kind) {
  value = exact(value, ['path', 'size', 'sha256'], `${kind} expectation`);
  return Object.freeze({
    kind,
    path: checkedPath(value.path, `${kind}.path`),
    size: checkedSize(value.size, `${kind}.size`),
    sha256: checkedDigest(value.sha256, `${kind}.sha256`),
    ownerUid: 0,
    mode: ARTIFACT_POLICIES[kind].mode,
  });
}

function checkedManifest(value) {
  value = snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_firecracker_trusted_artifacts_shape_invalid', field: 'artifact manifest',
  });
  const v1 = value?.schema === 'apc-browser-kernel-firecracker-trusted-artifact-manifest.v1';
  const v2 = value?.schema === 'apc-browser-kernel-firecracker-trusted-artifact-manifest.v2';
  value = exact(value, v1
    ? ['schema', 'jailer', 'firecracker', 'kernel', 'rootfs', 'helper']
    : ['schema', 'jailer', 'firecracker', 'kernel', 'rootfs', 'helper', 'guardianRelease'],
  'artifact manifest');
  if (!v1 && !v2) {
    fail('browser_kernel_firecracker_trusted_artifacts_manifest_invalid', 'artifact manifest schema is invalid');
  }
  const expectations = REQUIRED_KINDS.map(kind => checkedExpectation(value[kind], kind));
  if (value.helper !== null) expectations.push(checkedExpectation(value.helper, 'helper'));
  if (v2) {
    const release = checkedExpectation(value.guardianRelease, 'guardianRelease');
    if (release.size > MAX_GUARDIAN_RELEASE_BYTES) {
      fail('browser_kernel_firecracker_trusted_artifacts_manifest_invalid', 'guardian release exceeds its bound');
    }
    expectations.push(release);
  }
  if (new Set(expectations.map(item => item.path)).size !== expectations.length) {
    fail('browser_kernel_firecracker_trusted_artifacts_manifest_invalid', 'artifact paths must be distinct');
  }
  return Object.freeze({
    schema: value.schema,
    artifacts: Object.freeze(expectations),
    manifestSha256: createHash('sha256').update(canonicalJson(value)).digest('hex'),
  });
}

function checkedIo(value) {
  const io = exactShallow(
    value,
    ['lstat', 'open', 'fstat', 'read', 'close'],
    'artifact I/O port',
  );
  for (const [name, method] of Object.entries(io)) callable(method, `artifact I/O ${name}`);
  return io;
}

function nodeDescriptorOpen(path, flags) {
  return new Promise((resolve, reject) => {
    nodeOpen(path, flags, (error, fd) => {
      if (error) reject(error);
      else resolve(Object.freeze({ fd }));
    });
  });
}

function nodeDescriptorStat(handle) {
  return new Promise((resolve, reject) => {
    nodeFstat(handle.fd, { bigint: true }, (error, stat) => {
      if (error) reject(error);
      else resolve(stat);
    });
  });
}

function nodeDescriptorRead(handle, buffer, offset, length, position) {
  return new Promise((resolve, reject) => {
    nodeRead(handle.fd, buffer, offset, length, position, (error, bytesRead, returnedBuffer) => {
      if (error) reject(error);
      else resolve(Object.freeze({ bytesRead, buffer: returnedBuffer }));
    });
  });
}

function nodeDescriptorClose(handle) {
  return new Promise((resolve, reject) => {
    nodeClose(handle.fd, error => {
      if (error) reject(error);
      else resolve();
    });
  });
}

const DEFAULT_IO = Object.freeze({
  lstat: path => lstat(path, { bigint: true }),
  open: nodeDescriptorOpen,
  fstat: nodeDescriptorStat,
  read: nodeDescriptorRead,
  close: nodeDescriptorClose,
});

function integer(value, field) {
  const number = typeof value === 'bigint' ? Number(value) : value;
  if (!Number.isSafeInteger(number) || number < 0) {
    fail('browser_kernel_firecracker_trusted_artifacts_metadata_invalid', `${field} is invalid`);
  }
  return number;
}

function identityInteger(value, field) {
  if (typeof value === 'bigint') {
    if (value < 0n) fail('browser_kernel_firecracker_trusted_artifacts_metadata_invalid', `${field} is invalid`);
    return value.toString(10);
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_firecracker_trusted_artifacts_metadata_invalid', `${field} is invalid`);
  }
  return String(value);
}

function nanoseconds(stat, name) {
  const direct = stat[`${name}Ns`];
  if (typeof direct === 'bigint') return direct.toString(10);
  if (Number.isSafeInteger(direct) && direct >= 0) return String(direct);
  const milliseconds = stat[`${name}Ms`];
  if (typeof milliseconds === 'bigint') return (milliseconds * 1_000_000n).toString(10);
  if (typeof milliseconds === 'number' && Number.isFinite(milliseconds) && milliseconds >= 0) {
    return String(Math.trunc(milliseconds * 1_000_000));
  }
  fail('browser_kernel_firecracker_trusted_artifacts_metadata_invalid', `${name} timestamp is unavailable`);
}

function statIdentity(stat, field) {
  stat = snapshotBrowserKernelResourceRecord(stat, {
    data: ['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size'],
    optionalData: ['mtimeNs', 'ctimeNs', 'mtimeMs', 'ctimeMs'],
    methods: ['isFile', 'isDirectory', 'isSymbolicLink'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_trusted_artifacts_metadata_invalid',
    field: `${field} metadata`,
  });
  return Object.freeze({
    file: stat.isFile(),
    directory: stat.isDirectory(),
    symbolicLink: stat.isSymbolicLink(),
    device: identityInteger(stat.dev, `${field}.dev`),
    inode: identityInteger(stat.ino, `${field}.ino`),
    mode: integer(stat.mode, `${field}.mode`) & 0o177777,
    links: integer(stat.nlink, `${field}.nlink`),
    uid: integer(stat.uid, `${field}.uid`),
    gid: integer(stat.gid, `${field}.gid`),
    size: integer(stat.size, `${field}.size`),
    mtimeNs: nanoseconds(stat, 'mtime'),
    ctimeNs: nanoseconds(stat, 'ctime'),
  });
}

function directoryIdentity(stat, path) {
  const identity = statIdentity(stat, path);
  if (!identity.directory || identity.file || identity.symbolicLink
    || identity.uid !== 0 || (identity.mode & 0o022) !== 0) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_path_unsafe',
      'an artifact path component is not a root-owned non-writable directory',
    );
  }
  return identity;
}

function fileIdentity(stat, expectation, field) {
  const identity = statIdentity(stat, field);
  if (!identity.file || identity.directory || identity.symbolicLink
    || identity.links !== 1 || identity.uid !== expectation.ownerUid) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_file_unsafe',
      `${expectation.kind} is not one root-owned regular file`,
    );
  }
  if ((identity.mode & 0o7777) !== expectation.mode) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_mode_mismatch',
      `${expectation.kind} mode differs from the exact policy`,
    );
  }
  if (identity.size !== expectation.size) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_size_mismatch',
      `${expectation.kind} size differs from the exact manifest`,
    );
  }
  return identity;
}

function sameDirectoryIdentity(left, right) {
  return left.directory === right.directory && left.symbolicLink === right.symbolicLink
    && left.device === right.device && left.inode === right.inode
    && left.mode === right.mode && left.links === right.links
    && left.uid === right.uid && left.gid === right.gid;
}

function sameFileIdentity(left, right) {
  return left.file === right.file && left.symbolicLink === right.symbolicLink
    && left.device === right.device && left.inode === right.inode
    && left.mode === right.mode && left.links === right.links
    && left.uid === right.uid && left.gid === right.gid && left.size === right.size
    && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

function parentPaths(path) {
  const values = [];
  let current = dirname(path);
  for (;;) {
    values.push(current);
    if (current === '/') break;
    const parent = dirname(current);
    if (parent === current) {
      fail('browser_kernel_firecracker_trusted_artifacts_path_unsafe', 'artifact path cannot be rooted safely');
    }
    current = parent;
  }
  return values.reverse();
}

async function inspectParents(io, path) {
  const result = [];
  for (const component of parentPaths(path)) {
    let stat;
    try {
      stat = (await settleBrowserKernelPortValue(io.lstat(component))).value;
    } catch {
      fail('browser_kernel_firecracker_trusted_artifacts_unavailable', 'an artifact path component is unavailable');
    }
    result.push(Object.freeze({ path: component, identity: directoryIdentity(stat, component) }));
  }
  return result;
}

function sameParents(left, right) {
  return left.length === right.length && left.every((item, index) => (
    item.path === right[index].path && sameDirectoryIdentity(item.identity, right[index].identity)
  ));
}

async function readDigest(io, handle, expectation) {
  const chunk = Buffer.allocUnsafe(Math.min(HASH_BUFFER_BYTES, expectation.size));
  const extra = Buffer.allocUnsafe(1);
  const hash = createHash('sha256');
  let position = 0;
  try {
    while (position < expectation.size) {
      const requested = Math.min(chunk.length, expectation.size - position);
      const result = (await settleBrowserKernelPortValue(
        io.read(handle, chunk, 0, requested, position),
      )).value;
      const readResult = snapshotBrowserKernelExactShallowRecord(
        result,
        ['bytesRead', 'buffer'],
        {
          fail,
          code: 'browser_kernel_firecracker_trusted_artifacts_read_invalid',
          field: `${expectation.kind} descriptor read result`,
        },
      );
      const bytesRead = readResult.bytesRead;
      if (!Number.isSafeInteger(bytesRead) || bytesRead < 1 || bytesRead > requested) {
        fail('browser_kernel_firecracker_trusted_artifacts_read_invalid', `${expectation.kind} could not be read exactly`);
      }
      if (readResult.buffer !== chunk) {
        fail('browser_kernel_firecracker_trusted_artifacts_read_invalid', `${expectation.kind} read buffer is detached`);
      }
      hash.update(chunk.subarray(0, bytesRead));
      chunk.fill(0, 0, bytesRead);
      position += bytesRead;
    }
    const terminal = snapshotBrowserKernelExactShallowRecord(
      (await settleBrowserKernelPortValue(
        io.read(handle, extra, 0, 1, expectation.size),
      )).value,
      ['bytesRead', 'buffer'],
      {
        fail,
        code: 'browser_kernel_firecracker_trusted_artifacts_read_invalid',
        field: `${expectation.kind} terminal read result`,
      },
    );
    if (terminal.buffer !== extra || terminal.bytesRead !== 0) {
      fail('browser_kernel_firecracker_trusted_artifacts_race', `${expectation.kind} grew while it was verified`);
    }
    return hash.digest();
  } finally {
    chunk.fill(0);
    extra.fill(0);
  }
}

async function closeHandle(io, record, ledger) {
  try {
    const result = (await settleBrowserKernelPortValue(io.close(record.handle))).value;
    if (result !== undefined) {
      fail(
        'browser_kernel_firecracker_trusted_artifacts_close_failed',
        'trusted artifact descriptor closure is unproved',
      );
    }
    ledger.closed(record);
  } catch (error) {
    ledger.unproved(record, error);
    if (isCloseFailure(error)) throw error;
    fail(
      'browser_kernel_firecracker_trusted_artifacts_close_failed',
      'trusted artifact descriptor closure is unproved',
    );
  }
}

async function verifyOne(io, expectation, ledger) {
  const parentsBefore = await inspectParents(io, expectation.path);
  let pathBefore;
  try {
    const pathBeforeResult = await settleBrowserKernelPortValue(io.lstat(expectation.path));
    pathBefore = fileIdentity(pathBeforeResult.value, expectation, expectation.path);
  } catch (error) {
    if (error instanceof BrowserKernelFirecrackerTrustedArtifactsError) throw error;
    fail('browser_kernel_firecracker_trusted_artifacts_unavailable', `${expectation.kind} is unavailable`);
  }
  let handle;
  try {
    handle = (await settleBrowserKernelPortValue(
      io.open(expectation.path, BROWSER_KERNEL_FIRECRACKER_TRUSTED_ARTIFACT_OPEN_FLAGS),
    )).value;
  } catch {
    fail('browser_kernel_firecracker_trusted_artifacts_unavailable', `${expectation.kind} cannot be opened without following links`);
  }
  const record = ledger.acquire(handle, expectation);
  let fileDescriptor;
  try {
    const capturedHandle = snapshotBrowserKernelResourceRecord(
      handle,
      { data: ['fd'] },
      {
        fail,
        code: 'browser_kernel_firecracker_trusted_artifacts_metadata_invalid',
        field: `${expectation.kind} descriptor`,
      },
    );
    fileDescriptor = capturedHandle.fd;
    if (!Number.isSafeInteger(fileDescriptor) || fileDescriptor < 0) {
      fail('browser_kernel_firecracker_trusted_artifacts_metadata_invalid', `${expectation.kind} descriptor is invalid`);
    }
    const descriptorBefore = fileIdentity(
      (await settleBrowserKernelPortValue(io.fstat(handle))).value,
      expectation,
      `${expectation.kind} descriptor`,
    );
    if (!sameFileIdentity(pathBefore, descriptorBefore)) {
      fail('browser_kernel_firecracker_trusted_artifacts_race', `${expectation.kind} changed before its descriptor was bound`);
    }
    const actualDigest = await readDigest(io, handle, expectation);
    const expectedDigest = Buffer.from(expectation.sha256, 'hex');
    try {
      if (actualDigest.length !== expectedDigest.length
        || !timingSafeEqual(actualDigest, expectedDigest)) {
        fail('browser_kernel_firecracker_trusted_artifacts_digest_mismatch', `${expectation.kind} digest differs from the manifest`);
      }
    } finally {
      actualDigest.fill(0);
      expectedDigest.fill(0);
    }
    const descriptorAfter = fileIdentity(
      (await settleBrowserKernelPortValue(io.fstat(handle))).value,
      expectation,
      `${expectation.kind} descriptor`,
    );
    let pathAfter;
    try {
      const pathAfterResult = await settleBrowserKernelPortValue(io.lstat(expectation.path));
      pathAfter = fileIdentity(pathAfterResult.value, expectation, expectation.path);
    } catch {
      fail('browser_kernel_firecracker_trusted_artifacts_race', `${expectation.kind} path changed during verification`);
    }
    const parentsAfter = await inspectParents(io, expectation.path);
    if (!sameFileIdentity(descriptorBefore, descriptorAfter)
      || !sameFileIdentity(descriptorAfter, pathAfter)
      || !sameParents(parentsBefore, parentsAfter)) {
      fail('browser_kernel_firecracker_trusted_artifacts_race', `${expectation.kind} identity changed during verification`);
    }
    const identity = Object.freeze({
      schema: 'apc-browser-kernel-firecracker-trusted-artifact-identity.v1',
      kind: expectation.kind,
      path: expectation.path,
      sha256: expectation.sha256,
      size: expectation.size,
      ownerUid: expectation.ownerUid,
      mode: expectation.mode,
      device: descriptorAfter.device,
      inode: descriptorAfter.inode,
      links: descriptorAfter.links,
      browserAuthority: false,
    });
    return Object.freeze({
      expectation,
      identity,
      statIdentity: descriptorAfter,
      identitySha256: createHash('sha256').update(canonicalJson(identity)).digest('hex'),
      handle,
      record,
      fileDescriptor,
    });
  } catch (error) {
    // A failed close leaves an unreachable CLOEXEC descriptor. That cleanup
    // failure is more consequential than the verification error and must win.
    await closeHandle(io, record, ledger);
    throw error;
  }
}

async function closeVerified(io, verified, ledger) {
  let firstError = null;
  for (const item of [...verified].reverse()) {
    try {
      await closeHandle(io, item.record, ledger);
    } catch (error) {
      firstError ??= error;
    }
  }
  if (firstError) {
    fail('browser_kernel_firecracker_trusted_artifacts_close_failed', 'one or more trusted artifact descriptors could not be closed');
  }
}

function createHandleCapability(io, item, lifecycle) {
  const capability = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-trusted-artifact-handle.v1',
    kind: item.expectation.kind,
    identitySha256: item.identitySha256,
    fileDescriptor() {
      if (lifecycle.state !== 'open_verified') {
        fail('browser_kernel_firecracker_trusted_artifacts_closed', 'trusted artifact descriptors are closed');
      }
      return item.fileDescriptor;
    },
    async assertCurrent() {
      if (lifecycle.state !== 'open_verified') {
        fail('browser_kernel_firecracker_trusted_artifacts_closed', 'trusted artifact descriptors are closed');
      }
      const current = fileIdentity(
        (await settleBrowserKernelPortValue(io.fstat(item.handle))).value,
        item.expectation,
        `${item.expectation.kind} descriptor`,
      );
      if (!sameFileIdentity(item.statIdentity, current)) {
        fail(
          'browser_kernel_firecracker_trusted_artifacts_race',
          `${item.expectation.kind} descriptor changed after verification`,
        );
      }
      return true;
    },
    async read(buffer, offset, length, position) {
      if (lifecycle.state !== 'open_verified') {
        fail('browser_kernel_firecracker_trusted_artifacts_closed', 'trusted artifact descriptors are closed');
      }
      if (!Buffer.isBuffer(buffer) || !Number.isSafeInteger(offset) || offset < 0
        || !Number.isSafeInteger(length) || length < 0 || offset + length > buffer.length
        || !Number.isSafeInteger(position) || position < 0
        || position + length > item.expectation.size) {
        fail('browser_kernel_firecracker_trusted_artifacts_read_invalid', 'trusted artifact read is outside its bound');
      }
      const result = snapshotBrowserKernelExactShallowRecord(
        (await settleBrowserKernelPortValue(
          io.read(item.handle, buffer, offset, length, position),
        )).value,
        ['bytesRead', 'buffer'],
        {
          fail,
          code: 'browser_kernel_firecracker_trusted_artifacts_read_invalid',
          field: `${item.expectation.kind} descriptor read result`,
        },
      );
      if (result.buffer !== buffer || !Number.isSafeInteger(result.bytesRead)
        || result.bytesRead < 0 || result.bytesRead > length) {
        fail('browser_kernel_firecracker_trusted_artifacts_read_invalid', 'trusted artifact read result is invalid');
      }
      return result.bytesRead;
    },
    candidateOnly: true,
    browserAuthority: false,
  });
  return capability;
}

function createVerifiedSet(io, manifest, verified, ledger, onCloseFailed) {
  const lifecycle = { state: 'open_verified', closePromise: null };
  const entries = Object.fromEntries(verified.map(item => [item.expectation.kind, Object.freeze({
    ...item.identity,
    identitySha256: item.identitySha256,
    handle: createHandleCapability(io, item, lifecycle),
    candidateOnly: true,
  })]));
  if (!Object.hasOwn(entries, 'helper')) entries.helper = null;
  const result = {
    schema: 'apc-browser-kernel-firecracker-trusted-artifact-set.v1',
    manifestSha256: manifest.manifestSha256,
    artifacts: Object.freeze(entries),
    rawArtifactBytesRetained: false,
    get state() { return lifecycle.state; },
    close() {
      if (lifecycle.closePromise === null) {
        lifecycle.state = 'closing';
        lifecycle.closePromise = closeVerified(io, verified, ledger).then(
          () => { lifecycle.state = 'closed'; },
          error => {
            lifecycle.state = 'close_failed';
            onCloseFailed(error);
            throw error;
          },
        );
      }
      return lifecycle.closePromise;
    },
    candidateOnly: true,
    browserAuthority: false,
  };
  Object.freeze(result);
  VERIFIED_SETS.add(result);
  return result;
}

/**
 * Source-owned, descriptor-pinning verifier for the exact Firecracker inputs.
 *
 * The source accepts one complete manifest at composition time, never at
 * launch time. Every path component and final file is checked twice around a
 * no-follow, close-on-exec descriptor and a streamed digest. The returned
 * branded set exposes only bounded reads and the descriptor number needed by
 * a future FD-based staging seam. It retains no artifact bytes and must be
 * closed explicitly.
 */
export function createBrowserKernelFirecrackerTrustedArtifactSource(
  manifestValue,
  optionsValue = {},
) {
  const options = optionalShallow(optionsValue, ['io'], 'trusted artifact source options');
  const io = options.io ?? DEFAULT_IO;
  const manifest = checkedManifest(manifestValue);
  const artifactIo = checkedIo(io);
  const sourceLifecycle = { state: 'ready' };
  const retainUnprovedClosure = (error, ledger) => {
    sourceLifecycle.state = 'quarantined';
    if (error && (typeof error === 'object' || typeof error === 'function')) {
      RECOVERY_OWNERS.set(error, createRecoveryOwner(artifactIo, ledger));
    }
  };
  const source = Object.freeze({
    expectation: Object.freeze({
      schema: manifest.schema,
      manifestSha256: manifest.manifestSha256,
      artifactCount: manifest.artifacts.length,
      artifacts: Object.freeze(Object.fromEntries(manifest.artifacts.map(item => [
        item.kind,
        Object.freeze({
          path: item.path,
          size: item.size,
          sha256: item.sha256,
          ownerUid: item.ownerUid,
          mode: item.mode,
        }),
      ]))),
      ownerUid: 0,
      browserAuthority: false,
    }),
    async open() {
      if (sourceLifecycle.state !== 'ready') {
        fail(
          'browser_kernel_firecracker_trusted_artifacts_source_quarantined',
          'trusted artifact source is quarantined after unproved descriptor closure',
        );
      }
      const verified = [];
      const ledger = createDescriptorLedger();
      try {
        for (const expectation of manifest.artifacts) {
          verified.push(await verifyOne(artifactIo, expectation, ledger));
        }
        const identities = new Set(verified.map(item => (
          `${item.identity.device}:${item.identity.inode}`
        )));
        if (identities.size !== verified.length) {
          fail('browser_kernel_firecracker_trusted_artifacts_file_unsafe', 'one inode cannot fill multiple artifact roles');
        }
        if (sourceLifecycle.state !== 'ready') {
          const concurrentVerified = verified.splice(0);
          await closeVerified(artifactIo, concurrentVerified, ledger);
          fail(
            'browser_kernel_firecracker_trusted_artifacts_source_quarantined',
            'trusted artifact source became quarantined during verification',
          );
        }
        return createVerifiedSet(
          artifactIo,
          manifest,
          verified,
          ledger,
          error => { retainUnprovedClosure(error, ledger); },
        );
      } catch (error) {
        let closeError = null;
        try { await closeVerified(artifactIo, verified, ledger); } catch (candidate) {
          closeError = candidate;
        }
        const terminalError = closeError ?? error;
        if (closeError !== null || isCloseFailure(error)) {
          retainUnprovedClosure(terminalError, ledger);
          throw terminalError;
        }
        throw error;
      }
    },
  });
  SOURCES.add(source);
  return source;
}

/**
 * Production-only composition of a fixed manifest with Node's descriptor
 * verifier. Unlike the generic factory, this seam does not accept caller I/O
 * and is the only artifact source accepted by installed containment.
 */
export function createInstalledBrowserKernelFirecrackerTrustedArtifactSource(...args) {
  if (args.length !== 0) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_configuration_invalid',
      'installed trusted artifacts accept no caller configuration',
    );
  }
  const source = createBrowserKernelFirecrackerTrustedArtifactSource(INSTALLED_MANIFEST);
  INSTALLED_SOURCES.add(source);
  return source;
}

/**
 * Fixed no-auth R3 artifact source.  This intentionally creates an opaque
 * wrapper rather than reusing the generic installed source identity: callers
 * must not be able to pass this rootfs through a generic installed lane.
 */
export function createInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(...args) {
  if (args.length !== 0) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_configuration_invalid',
      'installed R3 trusted artifacts accept no caller configuration',
    );
  }
  const verifier = createBrowserKernelFirecrackerTrustedArtifactSource(
    BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST,
  );
  const source = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-r3-trusted-artifact-source.v1',
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-r3-trusted-artifact-source.v1',
      manifest: BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST,
      artifactCount: 5,
      candidateOnly: true,
      browserAuthority: false,
    }),
    async open(...openArgs) {
      if (openArgs.length !== 0) {
        fail(
          'browser_kernel_firecracker_trusted_artifacts_configuration_invalid',
          'installed R3 trusted artifacts accept no open configuration',
        );
      }
      return verifier.open();
    },
    candidateOnly: true,
    browserAuthority: false,
  });
  R3_INSTALLED_SOURCES.add(source);
  R3_INSTALLED_EXPECTATIONS.set(source, verifier.expectation);
  return source;
}

async function readGuardianReleaseFromVerifiedSet(set) {
  const releaseArtifact = set.artifacts?.guardianRelease;
  const rootfsArtifact = set.artifacts?.rootfs;
  if (!releaseArtifact || !rootfsArtifact
    || releaseArtifact.size !== BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST.guardianRelease.size
    || releaseArtifact.sha256 !== BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST.guardianRelease.sha256
    || rootfsArtifact.size !== BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE.rootfs.bytes
    || rootfsArtifact.sha256 !== BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE.rootfs.sha256) {
    fail('browser_kernel_firecracker_trusted_artifacts_release_detached', 'guardian release descriptor is detached');
  }
  const bytes = Buffer.alloc(releaseArtifact.size);
  try {
    let position = 0;
    while (position < bytes.length) {
      const count = await releaseArtifact.handle.read(
        bytes, position, bytes.length - position, position,
      );
      if (!Number.isSafeInteger(count) || count < 1 || count > bytes.length - position) {
        fail('browser_kernel_firecracker_trusted_artifacts_read_invalid', 'guardian release could not be read exactly');
      }
      position += count;
    }
    const parsed = parseBrowserKernelGuardianImageRelease(bytes);
    if (canonicalJson(parsed) !== canonicalJson(BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE)
      || parsed.rootfs.bytes !== rootfsArtifact.size
      || parsed.rootfs.sha256 !== rootfsArtifact.sha256) {
      fail('browser_kernel_firecracker_trusted_artifacts_release_detached', 'guardian release metadata is detached');
    }
    // Sidecar parsing happens after the earlier roles were hashed. Recheck the
    // complete held set before publishing the package join, including an early
    // executable mutated while a later role was being verified. Issuance still
    // rechecks these identities; publication is not a lifetime immutability claim.
    for (const artifact of Object.values(set.artifacts)) {
      if (artifact !== null) await artifact.handle.assertCurrent();
    }
    return parsed;
  } finally {
    bytes.fill(0);
  }
}

/**
 * Fixed ARM guardian package source. Its static record is a release
 * specification only; opening it verifies local descriptors but proves no VM
 * launch, browser containment, or external effect.
 */
export function createInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource(...args) {
  if (args.length !== 0) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_configuration_invalid',
      'installed guardian trusted artifacts accept no caller configuration',
    );
  }
  const verifier = createBrowserKernelFirecrackerTrustedArtifactSource(
    BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST,
  );
  const source = Object.freeze({
    schema: 'apc-browser-kernel-guardian-trusted-artifact-source.v1',
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-guardian-trusted-artifact-source.v1',
      manifest: BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST,
      imageRelease: BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE,
      artifactCount: 5,
      candidateOnly: true,
      browserAuthority: false,
    }),
    async open(...openArgs) {
      if (openArgs.length !== 0) {
        fail(
          'browser_kernel_firecracker_trusted_artifacts_configuration_invalid',
          'installed guardian trusted artifacts accept no open configuration',
        );
      }
      const set = await verifier.open();
      try {
        const release = await readGuardianReleaseFromVerifiedSet(set);
        GUARDIAN_TRUSTED_SET_RELEASES.set(set, release);
        return set;
      } catch (error) {
        try { await set.close(); } catch (closeError) { throw closeError; }
        throw error;
      }
    },
    candidateOnly: true,
    browserAuthority: false,
  });
  GUARDIAN_INSTALLED_SOURCES.add(source);
  GUARDIAN_INSTALLED_EXPECTATIONS.set(source, verifier.expectation);
  return source;
}

export function isBrowserKernelFirecrackerTrustedArtifactSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

export function isInstalledBrowserKernelFirecrackerTrustedArtifactSource(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_SOURCES.has(value));
}

/** Exact fixed-R3 source brand; it deliberately does not imply generic installation. */
export function isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(value) {
  return Boolean(value && typeof value === 'object' && R3_INSTALLED_SOURCES.has(value));
}

/** Exact fixed guardian package source; it never implies generic/R3 installation. */
export function isInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSource(value) {
  return Boolean(value && typeof value === 'object' && GUARDIAN_INSTALLED_SOURCES.has(value));
}

export function readInstalledBrowserKernelGuardianFirecrackerTrustedArtifactSourceExpectation(value) {
  const expectation = value && typeof value === 'object'
    ? GUARDIAN_INSTALLED_EXPECTATIONS.get(value)
    : null;
  if (expectation === null || expectation === undefined) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_source_invalid',
      'installed guardian artifact source is detached',
    );
  }
  return expectation;
}

/** Reads the frozen parsed release only for the exact still-open verified set. */
export function readBrowserKernelGuardianTrustedArtifactSetRelease(value) {
  if (!isBrowserKernelFirecrackerTrustedArtifactSet(value) || value.state !== 'open_verified') {
    fail('browser_kernel_firecracker_trusted_artifacts_closed', 'guardian trusted artifact set is closed');
  }
  const release = GUARDIAN_TRUSTED_SET_RELEASES.get(value);
  if (release === undefined) {
    fail('browser_kernel_firecracker_trusted_artifacts_release_detached', 'guardian trusted artifact set is detached');
  }
  return release;
}

/**
 * Internal transport expectation for the exact fixed-R3 wrapper.  The map is
 * retained from the generic descriptor verifier, never reconstructed from a
 * caller-visible manifest.
 */
export function readInstalledBrowserKernelFirecrackerR3TrustedArtifactSourceExpectation(value) {
  const expectation = value && typeof value === 'object'
    ? R3_INSTALLED_EXPECTATIONS.get(value)
    : null;
  if (expectation === null || expectation === undefined) {
    fail(
      'browser_kernel_firecracker_trusted_artifacts_source_invalid',
      'installed R3 trusted artifact source is detached',
    );
  }
  return expectation;
}

export function isBrowserKernelFirecrackerTrustedArtifactSet(value) {
  return Boolean(value && typeof value === 'object' && VERIFIED_SETS.has(value));
}

export function browserKernelFirecrackerTrustedArtifactsVersion() {
  return 'b4-browser-kernel-firecracker-trusted-artifacts-v1';
}
