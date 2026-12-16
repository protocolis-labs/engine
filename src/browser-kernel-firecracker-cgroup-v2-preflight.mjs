import { createHash, randomUUID } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import {
  lstat, mkdir, open as nodeOpen, readdir, rmdir, statfs as nodeStatfs, writeFile,
} from 'node:fs/promises';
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

const STATFS_PORTS = new WeakSet();
const FILESYSTEM_PORTS = new WeakSet();
const INSTALLED_DEFAULT_FILESYSTEM_PORTS = new WeakSet();
const SOURCES = new WeakSet();
const INSTALLED_SOURCES = new WeakSet();
const RECOVERY_OWNERS = new WeakMap();
const DESCRIPTOR_CLOSE_UNPROVED = new WeakMap();
const ABORTED_GETTER = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')?.get;

const UUID_V4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const CONTROLLER = /^[a-z][a-z0-9_]{0,63}$/u;
const COUNTER = /^(?:0|[1-9][0-9]*)$/u;
const ROOT_PATH = '/sys/fs/cgroup';
const PARENT_PATH = `${ROOT_PATH}/apc-browser-kernel`;
const SELF_CGROUP_PATH = '/proc/self/cgroup';
const SAFE_DIRECTORY_MODE = 0o755;
const MEMORY_MAX = '16777216\n';
const PIDS_MAX = '1\n';
const PROBE_CHILD_PATH = new RegExp(
  `^${PARENT_PATH}/apc-preflight-probe-${UUID_V4.source.slice(1, -1)}$`,
  'u',
);
const PARENT_READ_FILES = new Set([
  'cgroup.controllers', 'cgroup.events', 'cgroup.procs', 'cgroup.subtree_control',
]);
const CHILD_CONTROL_FILES = new Set([
  'cgroup.events', 'cgroup.kill', 'cgroup.procs', 'memory.events', 'memory.max',
  'pids.events', 'pids.max',
]);
const MAX_INSTALLED_READ_BYTES = 65_536;
const INSTALLED_FILESYSTEM_IO = Object.freeze({
  lstat, readdir,
  open: nodeOpen,
  mkdir,
  writeFile,
  rmdir,
});

export const BROWSER_KERNEL_CGROUP_V2_SUPER_MAGIC = 0x63677270;
export const BROWSER_KERNEL_CGROUP_V2_PREFLIGHT_EVIDENCE_SCHEMA =
  'apc-browser-kernel-firecracker-cgroup-v2-preflight-evidence.v2';

const STATFS_ABI = Object.freeze({
  schema: 'apc-browser-kernel-cgroup-v2-statfs-abi.v1',
  rootPath: ROOT_PATH,
  result: Object.freeze(['schema', 'path', 'filesystemMagic', 'browserAuthority']),
  browserAuthority: false,
});

export const BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256 = createHash('sha256')
  .update(canonicalJson(STATFS_ABI)).digest('hex');

export class BrowserKernelFirecrackerCgroupV2PreflightError extends Error {
  constructor(code, message, options = undefined) {
    super(message, options);
    this.name = 'BrowserKernelFirecrackerCgroupV2PreflightError';
    this.code = code;
  }
}

const SOURCE_FAILURES = new WeakMap();
function ownedError(code, message, options = undefined) {
  const error = new BrowserKernelFirecrackerCgroupV2PreflightError(code, message);
  SOURCE_FAILURES.set(error, Object.freeze({ code, message, cause: options?.cause }));
  return error;
}
function fail(code, message, options = undefined) { throw ownedError(code, message, options); }

function sourceError(error) {
  // Only this module's private failure record may supply published diagnostics.
  // Even an instance of the exported error class can be caller-created.
  const known = SOURCE_FAILURES.get(error);
  const code = known?.code ?? 'browser_kernel_cgroup_v2_probe_unproved';
  const message = known?.message ?? 'cgroup-v2 probe failed';
  const wrapped = ownedError(code, message, { cause: error });
  if (DESCRIPTOR_CLOSE_UNPROVED.has(error)) DESCRIPTOR_CLOSE_UNPROVED.set(wrapped, true);
  return wrapped;
}

function exact(value, keys, field, code = 'browser_kernel_cgroup_v2_probe_invalid') {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code, field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_cgroup_v2_probe_configuration_invalid', `${field} is unavailable`);
  }
  return value;
}

function path(value, field) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 400
    || !value.startsWith('/') || value.includes('\0') || value.includes('//')
    || value.split('/').includes('..')) {
    fail('browser_kernel_cgroup_v2_probe_invalid', `${field} is invalid`);
  }
  return value;
}

function probeChild(value, field) {
  const checked = path(value, field);
  if (!PROBE_CHILD_PATH.test(checked)) {
    fail('browser_kernel_cgroup_v2_probe_invalid', `${field} is outside the probe-child ABI`);
  }
  return checked;
}

function childControl(value, field) {
  const checked = path(value, field);
  const separator = checked.lastIndexOf('/');
  const child = checked.slice(0, separator);
  const name = checked.slice(separator + 1);
  if (!PROBE_CHILD_PATH.test(child) || !CHILD_CONTROL_FILES.has(name)) {
    fail('browser_kernel_cgroup_v2_probe_invalid', `${field} is outside the control-file ABI`);
  }
  return Object.freeze({ path: checked, child, name });
}

function inspectPath(value) {
  const checked = path(value, 'inspect path');
  if (checked === PARENT_PATH || PROBE_CHILD_PATH.test(checked)) return checked;
  return childControl(checked, 'inspect path').path;
}

function readPath(value) {
  const checked = path(value, 'read path');
  if (checked === SELF_CGROUP_PATH) return checked;
  if (checked.startsWith(`${PARENT_PATH}/`)
    && PARENT_READ_FILES.has(checked.slice(PARENT_PATH.length + 1))) {
    return checked;
  }
  return childControl(checked, 'read path').path;
}

function text(value, field, maximum = 65_536) {
  if (typeof value !== 'string' || value.length > maximum || value.includes('\0')) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not bounded text`);
  }
  return value;
}

function checkedNode(value, field) {
  value = exact(value, ['kind', 'uid', 'gid', 'mode', 'symbolicLink'], field);
  if (!['directory', 'file'].includes(value.kind)
    || !Number.isSafeInteger(value.uid) || value.uid < 0
    || !Number.isSafeInteger(value.gid) || value.gid < 0
    || !Number.isSafeInteger(value.mode) || value.mode < 0 || value.mode > 0o7777
    || typeof value.symbolicLink !== 'boolean') {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is invalid`);
  }
  return Object.freeze({ ...value });
}

function checkedProbeIdentity(value, field) {
  value = exact(value, [
    'kind', 'uid', 'gid', 'mode', 'symbolicLink', 'device', 'inode',
  ], field);
  if (value.kind !== 'directory' || value.symbolicLink !== false
    || value.uid !== 0 || value.gid !== 0 || value.mode !== SAFE_DIRECTORY_MODE
    || !/^[1-9][0-9]*$/u.test(value.device ?? '')
    || !/^[1-9][0-9]*$/u.test(value.inode ?? '')) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not an exact safe probe directory`);
  }
  return Object.freeze({ ...value });
}

function sameProbeIdentity(left, right) {
  return left.device === right.device && left.inode === right.inode
    && left.uid === right.uid && left.gid === right.gid && left.mode === right.mode
    && left.kind === right.kind && left.symbolicLink === right.symbolicLink;
}

function childDirectoryNames(value, field) {
  const items = snapshotBrowserKernelPlainData(value, {
    fail,
    code: 'browser_kernel_cgroup_v2_probe_unproved',
    field,
  });
  if (!Array.isArray(items) || items.length > 128
    || items.some(item => typeof item !== 'string' || item.length < 1 || item.length > 128
      || !/^[A-Za-z0-9_.-]+$/u.test(item))
    || new Set(items).size !== items.length) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not a bounded directory census`);
  }
  return Object.freeze([...items].sort());
}

function inertArrayValues(value, field) {
  if (!Array.isArray(value) || types.isProxy(value)
    || Object.getPrototypeOf(value) !== Array.prototype || value.length > 128) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not an inert bounded array`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== value.length + 1) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is decorated or sparse`);
  }
  const values = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = descriptors[String(index)];
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      fail('browser_kernel_cgroup_v2_probe_unproved', `${field} contains an accessor`);
    }
    values.push(descriptor.value);
  }
  return Object.freeze(values);
}

function checkedAbortSignal(value) {
  if (value === null || value === undefined) return null;
  if (!value || typeof value !== 'object' || types.isProxy(value)
    || typeof ABORTED_GETTER !== 'function') {
    fail('browser_kernel_cgroup_v2_probe_configuration_invalid', 'probe cancellation signal is invalid');
  }
  try {
    if (typeof Reflect.apply(ABORTED_GETTER, value, []) !== 'boolean') throw new Error();
  } catch {
    fail('browser_kernel_cgroup_v2_probe_configuration_invalid', 'probe cancellation signal is invalid');
  }
  return Object.freeze({
    aborted: () => Reflect.apply(ABORTED_GETTER, value, []),
  });
}

function throwIfAborted(signal) {
  if (signal !== null && signal.aborted()) {
    fail('browser_kernel_cgroup_v2_probe_cancelled', 'cgroup-v2 probe was cancelled');
  }
}

function requireDirectory(value, field) {
  const node = checkedNode(value, field);
  if (node.kind !== 'directory' || node.symbolicLink || node.uid !== 0 || node.gid !== 0
    || node.mode !== SAFE_DIRECTORY_MODE) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not the exact safe root directory`);
  }
  return node;
}

function requireControlFile(value, field, { readable = true, writable = false } = {}) {
  const node = checkedNode(value, field);
  const required = (readable ? 0o400 : 0) | (writable ? 0o200 : 0);
  if (node.kind !== 'file' || node.symbolicLink || node.uid !== 0 || node.gid !== 0
    || (node.mode & required) !== required || (node.mode & 0o022) !== 0) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not a safe cgroup control file`);
  }
  return node;
}

function parseTokens(value, field) {
  const source = text(value, field, 4_096);
  if (!source.endsWith('\n')) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not canonical controller text`);
  }
  const items = source.trim().split(/\s+/u).filter(Boolean);
  if (items.length < 1 || items.some(item => !CONTROLLER.test(item))
    || new Set(items).size !== items.length) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is invalid`);
  }
  return Object.freeze([...items].sort());
}

function requireControllers(value, field) {
  const items = parseTokens(value, field);
  if (!items.includes('memory') || !items.includes('pids')) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} lacks memory or pids`);
  }
  return items;
}

function parseCounters(value, field) {
  const source = text(value, field, 16_384);
  if (!source.endsWith('\n')) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not canonical counter text`);
  }
  const counters = new Map();
  for (const line of source.trim().split('\n')) {
    const match = /^([a-z][a-z0-9_]*) (0|[1-9][0-9]*)$/u.exec(line);
    if (!match || !COUNTER.test(match[2]) || counters.has(match[1])) {
      fail('browser_kernel_cgroup_v2_probe_unproved', `${field} contains an invalid counter`);
    }
    counters.set(match[1], match[2]);
  }
  if (counters.size < 1) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is empty`);
  }
  return counters;
}

function requireUnpopulated(value, field) {
  const counters = parseCounters(value, field);
  if (counters.get('populated') !== '0') {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} does not prove populated 0`);
  }
  return counters;
}

function requireEmptyProcs(value, field) {
  if (text(value, field, 4_096).trim() !== '') {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is populated`);
  }
}

export function parseBrowserKernelUnifiedCgroup(value) {
  const source = text(value, 'self cgroup membership', 16_384);
  const lines = source.split('\n').filter(Boolean);
  if (lines.length !== 1) {
    fail('browser_kernel_cgroup_v2_probe_unproved', 'self cgroup membership is not unified v2');
  }
  const match = /^0::(\/(?:[A-Za-z0-9_.@-]+(?:\/[A-Za-z0-9_.@-]+)*)?)$/u.exec(lines[0]);
  if (!match || match[1].includes('/../') || match[1].includes('//')) {
    fail('browser_kernel_cgroup_v2_probe_unproved', 'self cgroup membership is invalid');
  }
  return match[1] || '/';
}

/** A branded wrapper for the installed, pinned statfs mechanism. */
export function createPinnedBrowserKernelCgroupV2StatfsPort({ statfs } = {}) {
  const inspect = callable(statfs, 'statfs mechanism');
  const port = Object.freeze({
    expectation: Object.freeze({ ...STATFS_ABI, statfsAbiSha256: BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256 }),
    async inspectRoot() {
      const request = Object.freeze({
        schema: 'apc-browser-kernel-cgroup-v2-statfs-request.v1',
        path: ROOT_PATH,
        statfsAbiSha256: BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256,
        browserAuthority: false,
      });
      const value = (await settleBrowserKernelPortValue(inspect(request))).value;
      const result = exact(
        value,
        ['schema', 'path', 'filesystemMagic', 'browserAuthority'],
        'statfs result',
      );
      if (result.schema !== 'apc-browser-kernel-cgroup-v2-statfs-result.v1'
        || result.path !== ROOT_PATH || result.browserAuthority !== false
        || !Number.isSafeInteger(result.filesystemMagic)) {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'statfs evidence is detached');
      }
      return Object.freeze({
        ...result,
        statfsAbiSha256: BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256,
      });
    },
  });
  STATFS_PORTS.add(port);
  return port;
}

/** Low-level filesystem ABI used by the source-owned cgroup transaction. */
export function createBrowserKernelCgroupV2FilesystemPort({
  inspect, inspectProbeChildIdentity, listChildDirectories, readText, exists,
  createDirectory, writeText, removeDirectory,
} = {}) {
  const inspectNode = callable(inspect, 'filesystem inspect');
  const inspectIdentity = callable(inspectProbeChildIdentity, 'filesystem inspectProbeChildIdentity');
  const listDirectories = callable(listChildDirectories, 'filesystem listChildDirectories');
  const read = callable(readText, 'filesystem readText');
  const present = callable(exists, 'filesystem exists');
  const mkdir = callable(createDirectory, 'filesystem createDirectory');
  const write = callable(writeText, 'filesystem writeText');
  const rmdir = callable(removeDirectory, 'filesystem removeDirectory');
  const port = Object.freeze({
    async inspect(value) {
      const result = await settleBrowserKernelPortValue(inspectNode(inspectPath(value)));
      return checkedNode(result.value, 'filesystem node');
    },
    async inspectProbeChildIdentity(value) {
      const result = await settleBrowserKernelPortValue(
        inspectIdentity(probeChild(value, 'probe identity path')),
      );
      return checkedProbeIdentity(result.value, 'filesystem probe child identity');
    },
    async listChildDirectories(value) {
      if (value !== PARENT_PATH) {
        fail('browser_kernel_cgroup_v2_probe_invalid', 'directory census path is outside the fixed ABI');
      }
      const result = await settleBrowserKernelPortValue(listDirectories(PARENT_PATH));
      return childDirectoryNames(result.value, 'filesystem child directory census');
    },
    async readText(value) {
      const result = await settleBrowserKernelPortValue(read(readPath(value)));
      return text(result.value, 'filesystem read');
    },
    async exists(value) {
      const result = (await settleBrowserKernelPortValue(
        present(probeChild(value, 'exists path')),
      )).value;
      if (typeof result !== 'boolean') {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'filesystem existence result is invalid');
      }
      return result;
    },
    async createDirectory(value, mode) {
      probeChild(value, 'directory path');
      if (mode !== SAFE_DIRECTORY_MODE) {
        fail('browser_kernel_cgroup_v2_probe_invalid', 'probe directory mode is invalid');
      }
      await settleBrowserKernelPortValue(
        mkdir(value, Object.freeze({ mode, exclusive: true })),
      );
    },
    async writeText(value, contents) {
      const control = childControl(value, 'write path');
      const expected = new Map([
        ['memory.max', MEMORY_MAX], ['pids.max', PIDS_MAX],
      ]).get(control.name);
      if (expected === undefined || contents !== expected) {
        fail('browser_kernel_cgroup_v2_probe_invalid', 'cgroup write value is outside the fixed ABI');
      }
      await settleBrowserKernelPortValue(write(control.path, contents));
    },
    async removeDirectory(value) {
      await settleBrowserKernelPortValue(rmdir(probeChild(value, 'remove path')));
    },
  });
  FILESYSTEM_PORTS.add(port);
  return port;
}

function requireInstalledLinux(hostPlatform) {
  if (hostPlatform !== 'linux') {
    fail('browser_kernel_cgroup_v2_probe_unsupported_host', 'installed cgroup ports require Linux');
  }
}

function checkedInstalledFilesystemIo(value) {
  if (value === null) return INSTALLED_FILESYSTEM_IO;
  const io = snapshotBrowserKernelExactShallowRecord(value, [
    'lstat', 'open', 'readdir', 'mkdir', 'writeFile', 'rmdir',
  ], {
    fail,
    code: 'browser_kernel_cgroup_v2_probe_configuration_invalid',
    field: 'installed filesystem io',
  });
  for (const key of ['lstat', 'open', 'readdir', 'mkdir', 'writeFile', 'rmdir']) callable(io[key], `installed filesystem io.${key}`);
  return io;
}

function descriptorFingerprint(value, field) {
  const captured = snapshotBrowserKernelResourceRecord(value, {
    data: ['uid', 'gid', 'mode', 'dev', 'ino', 'nlink'],
    methods: ['isFile', 'isSymbolicLink'],
  }, {
    fail,
    code: 'browser_kernel_cgroup_v2_probe_unproved',
    field,
  });
  if (captured.isFile() !== true || captured.isSymbolicLink() !== false
    || !Number.isSafeInteger(captured.uid)
    || !Number.isSafeInteger(captured.gid) || !Number.isSafeInteger(captured.mode)
    || captured.uid !== 0 || captured.gid !== 0 || (captured.mode & 0o022) !== 0
    || !['number', 'bigint'].includes(typeof captured.dev)
    || !['number', 'bigint'].includes(typeof captured.ino)
    || !['number', 'bigint'].includes(typeof captured.nlink)) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} is not a safe regular descriptor`);
  }
  return Object.freeze({
    device: String(captured.dev),
    inode: String(captured.ino),
    uid: captured.uid,
    gid: captured.gid,
    mode: captured.mode,
    linkCount: String(captured.nlink),
  });
}

function sameDescriptorFingerprint(left, right) {
  return left.device === right.device && left.inode === right.inode
    && left.uid === right.uid && left.gid === right.gid && left.mode === right.mode
    && left.linkCount === right.linkCount;
}

async function readInstalledTextBounded(io, value) {
  const noFollow = fsConstants.O_NOFOLLOW;
  if (!Number.isSafeInteger(noFollow)) {
    fail('browser_kernel_cgroup_v2_probe_configuration_invalid', 'O_NOFOLLOW is unavailable');
  }
  const flags = fsConstants.O_RDONLY | fsConstants.O_CLOEXEC | noFollow;
  let openedReturned = false;
  let closeHandle = null;
  let operationError = null;
  let bytes = null;
  try {
    const openedResult = await settleBrowserKernelPortValue(io.open(value, flags));
    const opened = openedResult.value;
    openedReturned = true;
    try {
      closeHandle = snapshotBrowserKernelResourceRecord(opened, { methods: ['close'] }, {
        fail,
        code: 'browser_kernel_cgroup_v2_probe_unproved',
        field: 'opened cgroup descriptor',
      }).close;
    } catch {
      closeHandle = null;
    }
    const handle = snapshotBrowserKernelResourceRecord(
      opened,
      { methods: ['read', 'stat', 'close'] },
      {
        fail,
        code: 'browser_kernel_cgroup_v2_probe_unproved',
        field: 'opened cgroup descriptor',
      },
    );
    bytes = Buffer.alloc(MAX_INSTALLED_READ_BYTES + 1);
    const descriptorBeforeResult = await settleBrowserKernelPortValue(handle.stat());
    const descriptorBefore = descriptorFingerprint(
      descriptorBeforeResult.value,
      'opened cgroup descriptor',
    );
    const pathBeforeResult = await settleBrowserKernelPortValue(io.lstat(value));
    const pathBefore = descriptorFingerprint(pathBeforeResult.value, 'opened cgroup path');
    if (!sameDescriptorFingerprint(descriptorBefore, pathBefore)) {
      fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup path changed after no-follow open');
    }
    let total = 0;
    while (total < bytes.length) {
      const readResult = await settleBrowserKernelPortValue(
        handle.read(bytes, total, bytes.length - total, total),
      );
      const rawResult = readResult.value;
      // Node 22's FileHandle.read returns an own-data null-prototype record.
      // Normalize only that representation here, not the shared authority ABI.
      // Descriptor copying does not evaluate accessors; the inert snapshot and
      // exact key/buffer checks below still reject getters, symbols and extras.
      const result = rawResult !== null && typeof rawResult === 'object'
        && !types.isProxy(rawResult) && Object.getPrototypeOf(rawResult) === null
        ? Object.create(Object.prototype, Object.getOwnPropertyDescriptors(rawResult))
        : rawResult;
      const captured = snapshotBrowserKernelShallowRecord(result, {
        fail,
        code: 'browser_kernel_cgroup_v2_probe_unproved',
        field: 'cgroup descriptor read result',
      });
      const resultKeys = Object.keys(captured).sort();
      const bytesOnly = resultKeys.length === 1 && resultKeys[0] === 'bytesRead';
      const withBuffer = resultKeys.length === 2 && resultKeys[0] === 'buffer'
        && resultKeys[1] === 'bytesRead' && captured.buffer === bytes;
      if (!bytesOnly && !withBuffer) {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup descriptor read result is detached');
      }
      if (!Number.isSafeInteger(captured.bytesRead)
        || captured.bytesRead < 0 || captured.bytesRead > bytes.length - total) {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup descriptor read is invalid');
      }
      if (captured.bytesRead === 0) break;
      total += captured.bytesRead;
    }
    if (total > MAX_INSTALLED_READ_BYTES) {
      fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup control text exceeds its fixed read bound');
    }
    const descriptorAfterResult = await settleBrowserKernelPortValue(handle.stat());
    const descriptorAfter = descriptorFingerprint(
      descriptorAfterResult.value,
      'post-read cgroup descriptor',
    );
    const pathAfterResult = await settleBrowserKernelPortValue(io.lstat(value));
    const pathAfter = descriptorFingerprint(pathAfterResult.value, 'post-read cgroup path');
    if (!sameDescriptorFingerprint(descriptorBefore, descriptorAfter)
      || !sameDescriptorFingerprint(descriptorBefore, pathAfter)) {
      fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup descriptor identity or metadata drifted');
    }
    return bytes.toString('utf8', 0, total);
  } catch (error) {
    operationError = error;
    throw error;
  } finally {
    bytes?.fill(0);
    if (openedReturned && closeHandle === null) {
      const terminal = ownedError(
        'browser_kernel_cgroup_v2_probe_unproved',
        'opened cgroup descriptor has no provable close owner',
        { cause: operationError },
      );
      DESCRIPTOR_CLOSE_UNPROVED.set(terminal, true);
      throw terminal;
    }
    if (closeHandle !== null) {
      try {
        await settleBrowserKernelPortValue(closeHandle());
      } catch (error) {
        // Unknown descriptor closure outranks a preceding read/validation
        // failure. The caller must not mistake the original operation error
        // for evidence that all opened resources were retired.
        const terminal = ownedError(
          'browser_kernel_cgroup_v2_probe_unproved',
          'opened cgroup descriptor could not be closed',
          { cause: error },
        );
        DESCRIPTOR_CLOSE_UNPROVED.set(terminal, true);
        throw terminal;
      }
    }
  }
}

/** Source-owned Node statfs adapter. Construction is inert; inspection is Linux-only. */
export function createInstalledBrowserKernelCgroupV2StatfsPort({
  hostPlatform = process.platform,
} = {}) {
  return createPinnedBrowserKernelCgroupV2StatfsPort({
    async statfs(request) {
      requireInstalledLinux(hostPlatform);
      const result = await nodeStatfs(request.path, { bigint: true });
      const filesystemMagic = Number(result.type);
      if (!Number.isSafeInteger(filesystemMagic)) {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'installed statfs type is unbounded');
      }
      return Object.freeze({
        schema: 'apc-browser-kernel-cgroup-v2-statfs-result.v1',
        path: request.path,
        filesystemMagic,
        browserAuthority: false,
      });
    },
  });
}

/** Source-owned Node filesystem adapter, restricted to the fixed probe ABI. */
export function createInstalledBrowserKernelCgroupV2FilesystemPort({
  hostPlatform = process.platform,
  io = null,
} = {}) {
  const linux = () => requireInstalledLinux(hostPlatform);
  const filesystemIo = checkedInstalledFilesystemIo(io);
  const port = createBrowserKernelCgroupV2FilesystemPort({
    async inspect(value) {
      linux();
      const result = snapshotBrowserKernelResourceRecord(
        (await settleBrowserKernelPortValue(filesystemIo.lstat(value))).value,
        {
          data: ['uid', 'gid', 'mode'],
          methods: ['isDirectory', 'isFile', 'isSymbolicLink'],
        },
        {
          fail,
          code: 'browser_kernel_cgroup_v2_probe_unproved',
          field: 'installed cgroup path metadata',
        },
      );
      if (!Number.isSafeInteger(result.uid) || !Number.isSafeInteger(result.gid)
        || !Number.isSafeInteger(result.mode)) {
        fail('browser_kernel_cgroup_v2_probe_unproved',
          'installed cgroup path metadata is invalid');
      }
      return Object.freeze({
        kind: result.isDirectory() === true
          ? 'directory' : result.isFile() === true ? 'file' : 'other',
        uid: result.uid,
        gid: result.gid,
        mode: result.mode & 0o7777,
        symbolicLink: result.isSymbolicLink(),
      });
    },
    async inspectProbeChildIdentity(value) {
      linux();
      const result = snapshotBrowserKernelResourceRecord(
        (await settleBrowserKernelPortValue(filesystemIo.lstat(value))).value,
        {
          data: ['uid', 'gid', 'mode', 'dev', 'ino'],
          methods: ['isDirectory', 'isSymbolicLink'],
        },
        {
          fail,
          code: 'browser_kernel_cgroup_v2_probe_unproved',
          field: 'installed probe child identity',
        },
      );
      return Object.freeze({
        kind: result.isDirectory() === true ? 'directory' : 'other',
        uid: result.uid,
        gid: result.gid,
        mode: result.mode & 0o7777,
        symbolicLink: result.isSymbolicLink(),
        device: String(result.dev),
        inode: String(result.ino),
      });
    },
    async listChildDirectories(value) {
      linux();
      const entries = (await settleBrowserKernelPortValue(
        filesystemIo.readdir(value, { withFileTypes: true }),
      )).value;
      const inertEntries = inertArrayValues(entries, 'installed cgroup directory census');
      const names = [];
      for (const entry of inertEntries) {
        const captured = snapshotBrowserKernelResourceRecord(entry, {
          data: ['name'], methods: ['isDirectory', 'isSymbolicLink'],
        }, {
          fail,
          code: 'browser_kernel_cgroup_v2_probe_unproved',
          field: 'installed cgroup directory entry',
        });
        if (captured.isSymbolicLink() === true) {
          fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup child census contains a symlink');
        }
        if (captured.isDirectory() === true) names.push(captured.name);
      }
      return names;
    },
    async readText(value) {
      linux();
      return readInstalledTextBounded(filesystemIo, value);
    },
    async exists(value) {
      linux();
      try {
        await settleBrowserKernelPortValue(filesystemIo.lstat(value));
        return true;
      } catch (error) {
        let code = null;
        try {
          code = snapshotBrowserKernelResourceRecord(error, { optionalData: ['code'] }, {
            fail,
            code: 'browser_kernel_cgroup_v2_probe_unproved',
            field: 'installed cgroup lstat error',
          }).code ?? null;
        } catch {
          code = null;
        }
        if (code === 'ENOENT') return false;
        throw error;
      }
    },
    async createDirectory(value, options) {
      linux();
      await settleBrowserKernelPortValue(
        filesystemIo.mkdir(value, { mode: options.mode, recursive: false }),
      );
    },
    async writeText(value, contents) {
      linux();
      await settleBrowserKernelPortValue(filesystemIo.writeFile(value, contents, {
        encoding: 'utf8',
        flag: fsConstants.O_WRONLY | fsConstants.O_NOFOLLOW,
      }));
    },
    async removeDirectory(value) {
      linux();
      await settleBrowserKernelPortValue(filesystemIo.rmdir(value));
    },
  });
  // Only this immutable adapter calls the captured native filesystem. A
  // supplied IO object or a wrapper around this port cannot inherit its
  // provenance, even by rethrowing an error captured from a real native call.
  if (filesystemIo === INSTALLED_FILESYSTEM_IO) INSTALLED_DEFAULT_FILESYSTEM_PORTS.add(port);
  return port;
}

/** Installed production source; construction performs no filesystem operation. */
export function createInstalledBrowserKernelFirecrackerCgroupV2PreflightSource({
  hostPlatform = process.platform,
  uuid = randomUUID,
} = {}) {
  const installedDefault = arguments.length === 0;
  const source = createBrowserKernelFirecrackerCgroupV2PreflightSource({
    statfsPort: createInstalledBrowserKernelCgroupV2StatfsPort({ hostPlatform }),
    filesystemPort: createInstalledBrowserKernelCgroupV2FilesystemPort({ hostPlatform }),
    uuid,
    hostPlatform,
  });
  if (installedDefault) INSTALLED_SOURCES.add(source);
  return source;
}

function isStatfsPort(value) {
  return Boolean(value && typeof value === 'object' && STATFS_PORTS.has(value));
}

function isFilesystemPort(value) {
  return Boolean(value && typeof value === 'object' && FILESYSTEM_PORTS.has(value));
}

function checkedUuid(factory) {
  const value = factory();
  if (typeof value !== 'string' || !UUID_V4.test(value)) {
    fail('browser_kernel_cgroup_v2_probe_unproved', 'probe child identity is invalid');
  }
  return value;
}

async function proveSafeDirectory(filesystem, value, field) {
  requireDirectory(await filesystem.inspect(value), field);
}

async function proveSafeControl(filesystem, value, field, options = undefined) {
  requireControlFile(await filesystem.inspect(value), field, options);
}

async function collectParentProof(filesystem) {
  await proveSafeDirectory(filesystem, PARENT_PATH, 'cgroup parent');
  requireEmptyProcs(
    await filesystem.readText(`${PARENT_PATH}/cgroup.procs`),
    'cgroup parent cgroup.procs',
  );
  requireUnpopulated(
    await filesystem.readText(`${PARENT_PATH}/cgroup.events`),
    'cgroup parent cgroup.events',
  );
  return Object.freeze({
    controllers: requireControllers(
      await filesystem.readText(`${PARENT_PATH}/cgroup.controllers`),
      'cgroup.controllers',
    ),
    subtreeControllers: requireControllers(
      await filesystem.readText(`${PARENT_PATH}/cgroup.subtree_control`),
      'cgroup.subtree_control',
    ),
  });
}

async function censusChildDirectories(filesystem, field) {
  const children = await filesystem.listChildDirectories(PARENT_PATH);
  if (children.length !== 0) {
    fail('browser_kernel_cgroup_v2_probe_unproved', `${field} contains a child directory`);
  }
}

async function proveOwnedChild(filesystem, record, field) {
  if (record.childPath === null || record.identity === null) {
    fail('browser_kernel_cgroup_v2_probe_cleanup_failed', `${field} has no owned probe identity`);
  }
  const observed = await filesystem.inspectProbeChildIdentity(record.childPath);
  if (!sameProbeIdentity(observed, record.identity)) {
    fail('browser_kernel_cgroup_v2_probe_cleanup_failed', `${field} identity changed`);
  }
}

function privateErrorCode(error) {
  if (!error || (typeof error !== 'object' && typeof error !== 'function') || types.isProxy(error)) return null;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(error, 'code');
    return typeof descriptor?.value === 'string' ? descriptor.value : null;
  } catch {
    return null;
  }
}

function createRecoveryOwner(filesystem, record) {
  let reconciliation = null;
  const snapshot = () => Object.freeze({
    schema: 'apc-browser-kernel-firecracker-cgroup-v2-preflight-recovery.v1',
    probeChildOwned: record.identity !== null,
    childRemovalState: record.cleaned ? 'removed' : 'unproved',
    descriptorClosureState: record.descriptorUnproved ? 'unproved' : 'not_observed',
    browserAuthority: false,
  });
  return Object.freeze({
    async reconcile() {
      if (reconciliation !== null) return reconciliation;
      reconciliation = Promise.resolve().then(async () => {
        // Observation only: once removeDirectory has been attempted, a retry
        // could delete a foreign directory which reused the pathname.
        if (record.creationUnknown || !record.created || record.identity === null
          || record.descriptorUnproved) return false;
        try {
          const names = await filesystem.listChildDirectories(PARENT_PATH);
          if (names.length !== 0) return false;
          if (await filesystem.exists(record.childPath)) return false;
          record.cleaned = true;
          return true;
        } catch {
          return false;
        }
      }).finally(() => { reconciliation = null; });
      return reconciliation;
    },
    async attestClosed() {
      return !record.descriptorUnproved && ((!record.created && !record.creationUnknown)
        || record.cleaned);
    },
    snapshot,
  });
}

/** Returns the exact private recovery owner retained for a failed probe. */
export function browserKernelFirecrackerCgroupV2PreflightRecoveryOwner(error) {
  return error && (typeof error === 'object' || typeof error === 'function')
    ? RECOVERY_OWNERS.get(error) ?? null : null;
}

async function cleanupChild(filesystem, record) {
  const childPath = record.childPath;
  try {
    await proveOwnedChild(filesystem, record, 'probe child cleanup');
    if (!await filesystem.exists(childPath)) {
      fail('browser_kernel_cgroup_v2_probe_cleanup_failed', 'probe child disappeared before cleanup');
    }
    requireEmptyProcs(await filesystem.readText(`${childPath}/cgroup.procs`), 'probe child cgroup.procs');
    requireUnpopulated(await filesystem.readText(`${childPath}/cgroup.events`), 'probe child cgroup.events');
    await proveOwnedChild(filesystem, record, 'probe child immediately before removal');
    if (record.removalAttempted) {
      fail('browser_kernel_cgroup_v2_probe_cleanup_failed', 'probe child removal was already attempted');
    }
    record.removalAttempted = true;
    await filesystem.removeDirectory(childPath);
    if (await filesystem.exists(childPath)) {
      fail('browser_kernel_cgroup_v2_probe_cleanup_failed', 'probe child remains after removal');
    }
  } catch (error) {
    if (SOURCE_FAILURES.get(error)?.code === 'browser_kernel_cgroup_v2_probe_cleanup_failed') throw error;
    const terminal = ownedError(
      'browser_kernel_cgroup_v2_probe_cleanup_failed',
      'cgroup probe cleanup could not be proved',
      { cause: error },
    );
    if (DESCRIPTOR_CLOSE_UNPROVED.has(error)) DESCRIPTOR_CLOSE_UNPROVED.set(terminal, true);
    throw terminal;
  }
}

/**
 * Source-owned active cgroup-v2 preflight transaction. It creates only one
 * unpredictable, empty child below the fixed APC parent and proves its
 * absence before returning. Host admission calls this only after its static
 * host and pinned KVM-helper checks have succeeded.
 */
export function createBrowserKernelFirecrackerCgroupV2PreflightSource({
  statfsPort = null,
  filesystemPort = null,
  uuid = randomUUID,
  hostPlatform = process.platform,
} = {}) {
  const createUuid = callable(uuid, 'UUID source');
  const lifecycle = { state: 'ready', pending: false };
  const source = Object.freeze({
    expectation: Object.freeze({
      schema: 'apc-browser-kernel-firecracker-cgroup-v2-preflight-expectation.v2',
      rootPath: ROOT_PATH,
      parentPath: PARENT_PATH,
      filesystemMagic: BROWSER_KERNEL_CGROUP_V2_SUPER_MAGIC,
      statfsAbiSha256: BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256,
      memoryMax: MEMORY_MAX.trim(),
      pidsMax: PIDS_MAX.trim(),
      browserAuthority: false,
    }),
    async probe(signal = null) {
      const cancellation = checkedAbortSignal(signal);
      if (lifecycle.state !== 'ready') {
        fail('browser_kernel_cgroup_v2_probe_source_quarantined', 'cgroup-v2 probe source is quarantined');
      }
      if (lifecycle.pending) {
        fail('browser_kernel_cgroup_v2_probe_pending', 'cgroup-v2 probe source already has a pending operation');
      }
      lifecycle.pending = true;
      const record = {
        childPath: null,
        identity: null,
        created: false,
        creationUnknown: false,
        cleaned: false,
        removalAttempted: false,
        descriptorUnproved: false,
      };
      let failed = false;
      let terminalError = null;
      let evidence = null;
      try {
      if (hostPlatform !== 'linux') {
        fail('browser_kernel_cgroup_v2_probe_unsupported_host', 'cgroup-v2 preflight requires Linux');
      }
      if (!isStatfsPort(statfsPort) || !isFilesystemPort(filesystemPort)) {
        fail(
          'browser_kernel_cgroup_v2_probe_configuration_invalid',
          'installed cgroup statfs/filesystem ports are unavailable',
        );
      }
      throwIfAborted(cancellation);
      const statfs = await statfsPort.inspectRoot();
      throwIfAborted(cancellation);
      if (statfs.filesystemMagic !== BROWSER_KERNEL_CGROUP_V2_SUPER_MAGIC
        || statfs.statfsAbiSha256 !== BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256) {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup2 statfs magic is unproved');
      }
      const unifiedPath = parseBrowserKernelUnifiedCgroup(
        await filesystemPort.readText(SELF_CGROUP_PATH),
      );
      throwIfAborted(cancellation);
      await collectParentProof(filesystemPort);
      throwIfAborted(cancellation);
      await censusChildDirectories(filesystemPort, 'cgroup parent before probe');
      throwIfAborted(cancellation);

      const childPath = `${PARENT_PATH}/apc-preflight-probe-${checkedUuid(createUuid)}`;
      record.childPath = childPath;
      if (await filesystemPort.exists(childPath)) {
        fail('browser_kernel_cgroup_v2_probe_unproved', 'probe child identity is not unique');
      }
      throwIfAborted(cancellation);
        try {
          await filesystemPort.createDirectory(childPath, SAFE_DIRECTORY_MODE);
          record.created = true;
        } catch (error) {
          const code = privateErrorCode(error);
          // Only a direct call through the frozen, captured-default adapter
          // can establish that exclusive native mkdir did not create a child.
          // Never trust errno (or reusable error identity) from injected IO:
          // it may create the child and then throw the same error or code.
          record.creationUnknown = !(INSTALLED_DEFAULT_FILESYSTEM_PORTS.has(filesystemPort)
            && (code === 'EROFS' || code === 'EEXIST'));
          if (code === 'EEXIST') {
            fail(
              'browser_kernel_cgroup_v2_probe_unproved',
              'probe child collided during exclusive creation',
              { cause: error },
            );
          }
          throw error;
        }
        if (!await filesystemPort.exists(childPath)) {
          fail('browser_kernel_cgroup_v2_probe_unproved', 'probe child creation is unproved');
        }
        record.identity = await filesystemPort.inspectProbeChildIdentity(childPath);
        // Ownership is captured before honoring a concurrent cancellation.
        throwIfAborted(cancellation);
        await proveSafeDirectory(filesystemPort, childPath, 'probe child');
        throwIfAborted(cancellation);
        for (const [name, readable, writable] of [
          ['memory.max', true, true], ['pids.max', true, true],
          ['cgroup.kill', false, true], ['cgroup.events', true, false],
          ['memory.events', true, false], ['pids.events', true, false],
          ['cgroup.procs', true, false],
        ]) {
          await proveSafeControl(
            filesystemPort,
            `${childPath}/${name}`,
            `probe child ${name}`,
            { readable, writable },
          );
          throwIfAborted(cancellation);
        }
        requireEmptyProcs(
          await filesystemPort.readText(`${childPath}/cgroup.procs`),
          'probe child cgroup.procs',
        );
        throwIfAborted(cancellation);
        requireUnpopulated(
          await filesystemPort.readText(`${childPath}/cgroup.events`),
          'probe child cgroup.events',
        );
        throwIfAborted(cancellation);
        await filesystemPort.writeText(`${childPath}/memory.max`, MEMORY_MAX);
        throwIfAborted(cancellation);
        if (await filesystemPort.readText(`${childPath}/memory.max`) !== MEMORY_MAX) {
          fail('browser_kernel_cgroup_v2_probe_unproved', 'memory.max did not retain the exact limit');
        }
        throwIfAborted(cancellation);
        await filesystemPort.writeText(`${childPath}/pids.max`, PIDS_MAX);
        throwIfAborted(cancellation);
        if (await filesystemPort.readText(`${childPath}/pids.max`) !== PIDS_MAX) {
          fail('browser_kernel_cgroup_v2_probe_unproved', 'pids.max did not retain the exact limit');
        }
        throwIfAborted(cancellation);
        parseCounters(
          await filesystemPort.readText(`${childPath}/memory.events`),
          'probe child memory.events',
        );
        throwIfAborted(cancellation);
        const pidsEvents = parseCounters(
          await filesystemPort.readText(`${childPath}/pids.events`),
          'probe child pids.events',
        );
        throwIfAborted(cancellation);
        if (!pidsEvents.has('max')) {
          fail('browser_kernel_cgroup_v2_probe_unproved', 'pids.events lacks max');
        }
        await cleanupChild(filesystemPort, record);
        record.cleaned = true;
        throwIfAborted(cancellation);
      // The receipt makes current claims about the parent, so refresh all of
      // them only after the child has been proved absent.
      const parentProof = await collectParentProof(filesystemPort);
      throwIfAborted(cancellation);
      await censusChildDirectories(filesystemPort, 'cgroup parent after probe cleanup');
      throwIfAborted(cancellation);
      const core = Object.freeze({
        schema: BROWSER_KERNEL_CGROUP_V2_PREFLIGHT_EVIDENCE_SCHEMA,
        filesystemMagic: BROWSER_KERNEL_CGROUP_V2_SUPER_MAGIC,
        statfsAbiSha256: BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256,
        unifiedPath,
        parentPath: PARENT_PATH,
        parentOwnedByRoot: true,
        parentMode: '0755',
        parentEmpty: true,
        controllers: parentProof.controllers,
        subtreeControllers: parentProof.subtreeControllers,
        memoryMax: MEMORY_MAX.trim(),
        pidsMax: PIDS_MAX.trim(),
        controlFilesProved: Object.freeze([
          'cgroup.events', 'cgroup.kill', 'memory.events', 'pids.events',
        ]),
        probeChildKillNeverWritten: true,
        childRemovalProved: true,
        probeChildSha256: createHash('sha256').update(childPath).digest('hex'),
        browserAuthority: false,
      });
      evidence = validateBrowserKernelFirecrackerCgroupV2PreflightEvidence(Object.freeze({
        ...core,
        evidenceSha256: createHash('sha256').update(canonicalJson(core)).digest('hex'),
      }));
      } catch (error) {
        failed = true;
        terminalError = sourceError(error);
        record.descriptorUnproved ||= DESCRIPTOR_CLOSE_UNPROVED.has(error);
      } finally {
        if (record.created && !record.cleaned && !record.removalAttempted) {
          try {
            await cleanupChild(filesystemPort, record);
            record.cleaned = true;
          } catch (cleanupError) {
            failed = true;
            terminalError = sourceError(cleanupError);
            record.descriptorUnproved ||= DESCRIPTOR_CLOSE_UNPROVED.has(cleanupError);
          }
        }
        lifecycle.pending = false;
        if (failed) {
          lifecycle.state = 'quarantined';
          record.descriptorUnproved ||= DESCRIPTOR_CLOSE_UNPROVED.has(terminalError);
          RECOVERY_OWNERS.set(terminalError, createRecoveryOwner(filesystemPort, record));
        }
      }
      if (failed) throw terminalError;
      return evidence;
    },
  });
  SOURCES.add(source);
  return source;
}

export function isBrowserKernelFirecrackerCgroupV2PreflightSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

/** True only for the non-injectable installed adapter composition. */
export function isInstalledBrowserKernelFirecrackerCgroupV2PreflightSource(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_SOURCES.has(value));
}

export function validateBrowserKernelFirecrackerCgroupV2PreflightEvidence(value) {
  value = exact(value, [
    'schema', 'filesystemMagic', 'statfsAbiSha256', 'unifiedPath', 'parentPath',
    'parentOwnedByRoot', 'parentMode', 'parentEmpty', 'controllers',
    'subtreeControllers', 'memoryMax', 'pidsMax', 'controlFilesProved',
    'probeChildKillNeverWritten', 'childRemovalProved', 'probeChildSha256',
    'browserAuthority', 'evidenceSha256',
  ], 'cgroup-v2 preflight evidence');
  const { evidenceSha256, ...core } = value;
  const validControllerArray = items => Array.isArray(items) && items.length >= 2
    && items.every(item => typeof item === 'string' && CONTROLLER.test(item))
    && canonicalJson(items) === canonicalJson([...new Set(items)].sort())
    && items.includes('memory') && items.includes('pids');
  if (value.schema !== BROWSER_KERNEL_CGROUP_V2_PREFLIGHT_EVIDENCE_SCHEMA
    || value.filesystemMagic !== BROWSER_KERNEL_CGROUP_V2_SUPER_MAGIC
    || value.statfsAbiSha256 !== BROWSER_KERNEL_CGROUP_V2_STATFS_ABI_SHA256
    || typeof value.unifiedPath !== 'string'
    || parseBrowserKernelUnifiedCgroup(`0::${value.unifiedPath}\n`) !== value.unifiedPath
    || value.parentPath !== PARENT_PATH || value.parentOwnedByRoot !== true
    || value.parentMode !== '0755' || value.parentEmpty !== true
    || !validControllerArray(value.controllers)
    || !validControllerArray(value.subtreeControllers)
    || value.memoryMax !== MEMORY_MAX.trim() || value.pidsMax !== PIDS_MAX.trim()
    || canonicalJson(value.controlFilesProved) !== canonicalJson([
      'cgroup.events', 'cgroup.kill', 'memory.events', 'pids.events',
    ])
    || value.probeChildKillNeverWritten !== true || value.childRemovalProved !== true
    || !/^[a-f0-9]{64}$/u.test(value.probeChildSha256 ?? '')
    || value.browserAuthority !== false || !/^[a-f0-9]{64}$/u.test(evidenceSha256 ?? '')
    || createHash('sha256').update(canonicalJson(core)).digest('hex') !== evidenceSha256) {
    fail('browser_kernel_cgroup_v2_probe_unproved', 'cgroup-v2 evidence is detached');
  }
  return value;
}

/** Exact, value-free join projection for the later host-preflight integration. */
export function projectBrowserKernelFirecrackerCgroupV2HostEvidence(value) {
  const evidence = validateBrowserKernelFirecrackerCgroupV2PreflightEvidence(value);
  return Object.freeze({
    cgroupProbeEvidenceSha256: evidence.evidenceSha256,
    cgroupFsMagic: evidence.filesystemMagic,
    unifiedCgroup: true,
    parentOwnedByRoot: true,
    parentSafeMode: evidence.parentMode === '0755',
    parentEmpty: evidence.parentEmpty,
    controllers: evidence.controllers.join(' '),
    subtreeControllers: evidence.subtreeControllers.join(' '),
    cgroupKillAvailable: evidence.controlFilesProved.includes('cgroup.kill'),
    cgroupEventsAvailable: evidence.controlFilesProved.includes('cgroup.events'),
    memoryEventsAvailable: evidence.controlFilesProved.includes('memory.events'),
    pidsEventsAvailable: evidence.controlFilesProved.includes('pids.events'),
  });
}

export function browserKernelFirecrackerCgroupV2PreflightVersion() {
  return 'b4-browser-kernel-firecracker-cgroup-v2-preflight-v2';
}
