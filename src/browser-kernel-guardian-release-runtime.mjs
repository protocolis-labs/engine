import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import process from 'node:process';

import {
  BROWSER_KERNEL_GUARDIAN_RELEASE_MAX_BYTES,
  BROWSER_KERNEL_GUARDIAN_RELEASE_PATH,
  BROWSER_KERNEL_GUARDIAN_SHIM_PATH,
  createBrowserKernelGuardianLaunchIdentity,
  parseBrowserKernelGuardianRelease,
} from './browser-kernel-guardian-launch-identity.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_DEADLINE_AHEAD_MS = 90_000;
const MAX_SHIM_BYTES = 64 * 1024 * 1024;
const HASH_BLOCK_BYTES = 1024 * 1024;
const ROOTS = Object.freeze([
  '/', '/opt', '/opt/apc', '/opt/apc/browser-kernel', '/opt/apc/browser-kernel/bin',
]);

export class BrowserKernelGuardianReleaseRuntimeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelGuardianReleaseRuntimeError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelGuardianReleaseRuntimeError(code, message);
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_guardian_release_runtime_configuration_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedConfiguration(value) {
  const input = snapshotBrowserKernelExactRecord(value, [
    'guardianReleaseSha256', 'components', 'deadlineAtMs',
  ], {
    fail, code: 'browser_kernel_guardian_release_runtime_configuration_invalid',
    field: 'guardian release runtime configuration',
  });
  const components = snapshotBrowserKernelExactRecord(input.components, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], {
    fail, code: 'browser_kernel_guardian_release_runtime_configuration_invalid',
    field: 'guardian release runtime components',
  });
  return Object.freeze({
    guardianReleaseSha256: digest(input.guardianReleaseSha256, 'guardianReleaseSha256'),
    components: Object.freeze(Object.fromEntries(Object.entries(components).map(([key, item]) => [
      key, digest(item, `components.${key}`),
    ]))),
    deadlineAtMs: input.deadlineAtMs,
  });
}

function checkedDeadline(deadlineAtMs, state) {
  const nowMs = Date.now();
  if (!Number.isSafeInteger(nowMs) || !Number.isSafeInteger(deadlineAtMs)
    || nowMs < state.lastNow || deadlineAtMs <= nowMs || deadlineAtMs - nowMs > MAX_DEADLINE_AHEAD_MS) {
    fail('browser_kernel_guardian_release_runtime_deadline_invalid', 'guardian release deadline is invalid');
  }
  state.lastNow = nowMs;
}

function boundedStatNumber(value, field, { minimum = 0, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (typeof value !== 'bigint' || value < BigInt(minimum) || value > BigInt(maximum)) {
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid',
      `guardian release ${field} is invalid`);
  }
  return Number(value);
}

function statBigString(value, field, { minimum = 0n } = {}) {
  if (typeof value !== 'bigint' || value < minimum) {
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid',
      `guardian release ${field} is invalid`);
  }
  return value.toString(10);
}

function snapshotStat(stat, { directory, maximumSize = null } = {}) {
  if (!stat || typeof stat.isDirectory !== 'function' || typeof stat.isFile !== 'function'
    || typeof stat.isSymbolicLink !== 'function'
    || (directory ? !stat.isDirectory() : !stat.isFile()) || stat.isSymbolicLink()
    || boundedStatNumber(stat.uid, 'uid') !== 0 || boundedStatNumber(stat.gid, 'gid') !== 0
    || (boundedStatNumber(stat.mode, 'mode', { maximum: 0o177777 }) & 0o022) !== 0
    || boundedStatNumber(stat.nlink, 'link count', { minimum: 1 }) < 1
    || (!directory && boundedStatNumber(stat.nlink, 'link count', { minimum: 1 }) !== 1)
    || (maximumSize !== null && boundedStatNumber(stat.size, 'size') > maximumSize)) {
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid',
      'guardian release filesystem identity is invalid');
  }
  const mode = boundedStatNumber(stat.mode, 'mode', { maximum: 0o177777 });
  const uid = boundedStatNumber(stat.uid, 'uid');
  const gid = boundedStatNumber(stat.gid, 'gid');
  const nlink = boundedStatNumber(stat.nlink, 'link count', { minimum: 1 });
  const size = boundedStatNumber(stat.size, 'size');
  return Object.freeze({
    dev: statBigString(stat.dev, 'device'), ino: statBigString(stat.ino, 'inode', { minimum: 1n }),
    mode, uid, gid, nlink, size,
    mtimeNs: statBigString(stat.mtimeNs, 'mtimeNs'), ctimeNs: statBigString(stat.ctimeNs, 'ctimeNs'),
  });
}

function equalStat(left, right) {
  return Object.keys(left).every(key => left[key] === right[key]);
}

function openFlags(directory = false) {
  if (!Number.isSafeInteger(fsConstants.O_RDONLY) || !Number.isSafeInteger(fsConstants.O_NOFOLLOW)
    || directory && !Number.isSafeInteger(fsConstants.O_DIRECTORY)) {
    fail('browser_kernel_guardian_release_runtime_platform_invalid',
      'Linux no-follow directory-open support is unavailable');
  }
  // libuv creates Node file descriptors close-on-exec. Do not manufacture an
  // O_CLOEXEC fallback and do not guess kernel flag values.
  return fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW
    | (directory ? fsConstants.O_DIRECTORY : 0);
}

async function openHeld(path, options, deadlineAtMs, deadlineState) {
  let pathBefore;
  let handle;
  try {
    checkedDeadline(deadlineAtMs, deadlineState);
    pathBefore = snapshotStat(await lstat(path, { bigint: true }), options);
    checkedDeadline(deadlineAtMs, deadlineState);
    handle = await open(path, openFlags(options.directory));
    checkedDeadline(deadlineAtMs, deadlineState);
    const held = snapshotStat(await handle.stat({ bigint: true }), options);
    checkedDeadline(deadlineAtMs, deadlineState);
    if (!equalStat(pathBefore, held)) {
      fail('browser_kernel_guardian_release_runtime_drift', 'guardian release path changed while opened');
    }
    return Object.freeze({ path, handle, stat: held, options });
  } catch (error) {
    let closeError = null;
    try { await handle?.close(); } catch (closeFailure) { closeError = closeFailure; }
    if (closeError) {
      fail('browser_kernel_guardian_release_runtime_close_failed',
        'guardian release descriptor could not be closed');
    }
    if (error instanceof BrowserKernelGuardianReleaseRuntimeError) throw error;
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid',
      'guardian release path is unavailable');
  }
}

async function readExactly(held, size, maximumSize, deadlineAtMs, deadlineState) {
  if (!Number.isSafeInteger(size) || size < 1 || size > maximumSize) {
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid', 'guardian release file size is invalid');
  }
  const bytes = Buffer.allocUnsafe(size);
  try {
    let position = 0;
    while (position < size) {
      checkedDeadline(deadlineAtMs, deadlineState);
      const result = await held.handle.read(bytes, position, size - position, position);
      if (!Number.isSafeInteger(result?.bytesRead) || result.bytesRead < 1
        || result.bytesRead > size - position) {
        fail('browser_kernel_guardian_release_runtime_drift', 'guardian release file could not be read exactly');
      }
      position += result.bytesRead;
    }
    const terminal = Buffer.allocUnsafe(1);
    try {
      checkedDeadline(deadlineAtMs, deadlineState);
      const result = await held.handle.read(terminal, 0, 1, size);
      if (result?.bytesRead !== 0) {
        fail('browser_kernel_guardian_release_runtime_drift', 'guardian release file grew while read');
      }
    } finally { terminal.fill(0); }
    return bytes;
  } catch (error) {
    bytes.fill(0);
    throw error;
  }
}

async function hashShim(held, expected, deadlineAtMs, deadlineState) {
  const size = held.stat.size;
  if (size < 1 || size > MAX_SHIM_BYTES) {
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid', 'guardian shim size is invalid');
  }
  const block = Buffer.allocUnsafe(Math.min(HASH_BLOCK_BYTES, size));
  const hash = createHash('sha256');
  try {
    let position = 0;
    while (position < size) {
      checkedDeadline(deadlineAtMs, deadlineState);
      const requested = Math.min(block.length, size - position);
      const result = await held.handle.read(block, 0, requested, position);
      if (!Number.isSafeInteger(result?.bytesRead) || result.bytesRead < 1
        || result.bytesRead > requested) {
        fail('browser_kernel_guardian_release_runtime_drift', 'guardian shim could not be read exactly');
      }
      hash.update(block.subarray(0, result.bytesRead));
      block.fill(0, 0, result.bytesRead);
      position += result.bytesRead;
    }
    const terminal = Buffer.allocUnsafe(1);
    try {
      checkedDeadline(deadlineAtMs, deadlineState);
      const result = await held.handle.read(terminal, 0, 1, size);
      if (result?.bytesRead !== 0) {
        fail('browser_kernel_guardian_release_runtime_drift', 'guardian shim grew while read');
      }
    } finally { terminal.fill(0); }
    if (hash.digest('hex') !== expected) {
      fail('browser_kernel_guardian_release_runtime_drift', 'guardian shim digest differs from release');
    }
  } finally { block.fill(0); }
}

async function assertCurrent(held, deadlineAtMs, deadlineState) {
  checkedDeadline(deadlineAtMs, deadlineState);
  const currentPath = snapshotStat(await lstat(held.path, { bigint: true }), held.options);
  checkedDeadline(deadlineAtMs, deadlineState);
  const currentHeld = snapshotStat(await held.handle.stat({ bigint: true }), held.options);
  checkedDeadline(deadlineAtMs, deadlineState);
  if (!equalStat(held.stat, currentPath) || !equalStat(held.stat, currentHeld)) {
    fail('browser_kernel_guardian_release_runtime_drift', 'guardian release path changed during verification');
  }
}

async function closeAll(handles, deadlineAtMs, deadlineState) {
  let closeError = null;
  let deadlineError = null;
  for (const held of [...handles].reverse()) {
    try { checkedDeadline(deadlineAtMs, deadlineState); } catch (error) { deadlineError ??= error; }
    try { await held.handle.close(); } catch (error) { closeError ??= error; }
    try { checkedDeadline(deadlineAtMs, deadlineState); } catch (error) { deadlineError ??= error; }
  }
  if (closeError) {
    fail('browser_kernel_guardian_release_runtime_close_failed',
      'guardian release descriptors could not be closed');
  }
  if (deadlineError) throw deadlineError;
}

/**
 * Reads the fixed, locally installed guardian release record and shim identity.
 * This is a local file-identity check only; Node cannot establish a read-only
 * mount from statfs and this does not attest an outer image or root connection.
 */
export async function readBrowserKernelGuardianReleaseRuntime(configurationValue) {
  const configuration = checkedConfiguration(configurationValue);
  const deadlineState = { lastNow: null };
  checkedDeadline(configuration.deadlineAtMs, deadlineState);
  if (process.platform !== 'linux' || process.getuid?.() !== 65_532 || process.getgid?.() !== 65_532) {
    fail('browser_kernel_guardian_release_runtime_platform_invalid',
      'guardian release runtime requires the fixed Linux guardian identity');
  }
  // Refuse unsupported Node/Linux open semantics before inspecting any path.
  openFlags(true);
  openFlags(false);

  const held = [];
  let releaseBytes;
  let identity;
  try {
    for (const path of ROOTS) held.push(await openHeld(path, { directory: true }, configuration.deadlineAtMs, deadlineState));
    const release = await openHeld(BROWSER_KERNEL_GUARDIAN_RELEASE_PATH, {
      directory: false, maximumSize: BROWSER_KERNEL_GUARDIAN_RELEASE_MAX_BYTES,
    }, configuration.deadlineAtMs, deadlineState);
    held.push(release);
    releaseBytes = await readExactly(release, release.stat.size,
      BROWSER_KERNEL_GUARDIAN_RELEASE_MAX_BYTES, configuration.deadlineAtMs, deadlineState);
    checkedDeadline(configuration.deadlineAtMs, deadlineState);
    const rawDigest = createHash('sha256').update(releaseBytes).digest('hex');
    if (rawDigest !== configuration.guardianReleaseSha256) {
      fail('browser_kernel_guardian_release_runtime_drift', 'guardian release digest differs from request pin');
    }
    const parsed = parseBrowserKernelGuardianRelease(releaseBytes);
    if (parsed.chromiumSha256 !== configuration.components.browserBinarySha256
      || parsed.controllerSha256 !== configuration.components.controllerSha256
      || parsed.contractSha256 !== configuration.components.contractSha256) {
      fail('browser_kernel_guardian_release_runtime_detached',
        'guardian release is detached from browser components');
    }
    const shim = await openHeld(BROWSER_KERNEL_GUARDIAN_SHIM_PATH, {
      directory: false, maximumSize: MAX_SHIM_BYTES,
    }, configuration.deadlineAtMs, deadlineState);
    held.push(shim);
    if ((shim.stat.mode & 0o111) === 0) {
      fail('browser_kernel_guardian_release_runtime_filesystem_invalid', 'guardian shim is not executable');
    }
    await hashShim(shim, parsed.shimSha256, configuration.deadlineAtMs, deadlineState);
    for (const item of held) await assertCurrent(item, configuration.deadlineAtMs, deadlineState);
    identity = Object.freeze(createBrowserKernelGuardianLaunchIdentity(parsed));
  } catch (error) {
    if (error instanceof BrowserKernelGuardianReleaseRuntimeError) throw error;
    fail('browser_kernel_guardian_release_runtime_filesystem_invalid',
      'guardian release runtime verification failed');
  } finally {
    releaseBytes?.fill(0);
    await closeAll(held, configuration.deadlineAtMs, deadlineState);
  }
  // Publication occurs only after descriptor custody has ended and the
  // immutable caller deadline remains current.
  checkedDeadline(configuration.deadlineAtMs, deadlineState);
  return identity;
}

export function browserKernelGuardianReleaseRuntimeVersion() {
  return 'b1-browser-kernel-guardian-release-runtime-v1';
}
