import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  close as nodeClose,
  constants as fsConstants,
  fstat as nodeFstat,
  open as nodeOpen,
  read as nodeRead,
} from 'node:fs';
import { types } from 'node:util';

import {
  BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256,
  createPinnedBrowserKernelFirecrackerKvmHelperPort,
} from './browser-kernel-firecracker-host-preflight.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  settleBrowserKernelPortValue,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';

const INSTALLED_PORTS = new WeakSet();

export const BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SHA256 =
  '12ce946c43718e90b5df98c772bc01c0f600cd9bd76650a2f51285e25c77e06a';
export const BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SIZE = 4_367;
export const BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_PATH =
  '/opt/apc/firecracker/kvm-api-version-helper-v1.elf';

const KVM_PATH = '/dev/kvm';
const HELPER_MODE = 0o100555;
const HELPER_INHERITED_FD = 4;
const MAX_OUTPUT_BYTES = 8;
const DEFAULT_TIMEOUT_MS = 250;
const EXPECTED_SOURCE_SHA256 =
  '28d1201b8a765986762704c51ff2e720ca5d8bfe154f1696b9c2c0290e66c182';

export class BrowserKernelFirecrackerInstalledKvmHelperError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerInstalledKvmHelperError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerInstalledKvmHelperError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_kvm_helper_invalid',
    field,
  });
}

function exactBinaryRecord(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail,
    code: 'browser_kernel_firecracker_kvm_helper_invalid',
    field,
  });
}

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function checkedTimeout(value) {
  if (!Number.isSafeInteger(value) || value < 10 || value > 1_000) {
    fail('browser_kernel_firecracker_kvm_helper_configuration_invalid',
      'KVM helper timeout is invalid');
  }
  return value;
}

function checkedApiVersionOutput(bytes) {
  if (!Buffer.isBuffer(bytes) || types.isProxy(bytes) || bytes.length > MAX_OUTPUT_BYTES) {
    fail('browser_kernel_firecracker_kvm_helper_output_invalid',
      'KVM helper output is outside bounds');
  }
  try {
    const value = bytes.toString('ascii');
    if (value !== '12\n') {
      fail('browser_kernel_firecracker_kvm_helper_output_invalid',
        'KVM helper output is not the exact supported API version');
    }
    return 12;
  } finally {
    bytes.fill(0);
  }
}

function nodeDescriptorOpen(path, flags) {
  return new Promise((resolve, reject) => {
    nodeOpen(path, flags, (error, fd) => {
      if (error) reject(error);
      else resolve(fd);
    });
  });
}

function nodeDescriptorStat(fd, options) {
  return new Promise((resolve, reject) => {
    nodeFstat(fd, options, (error, stat) => {
      if (error) reject(error);
      else resolve(stat);
    });
  });
}

function nodeDescriptorRead(fd, buffer, offset, length, position) {
  return new Promise((resolve, reject) => {
    nodeRead(fd, buffer, offset, length, position, (error, bytesRead, returnedBuffer) => {
      if (error) reject(error);
      else resolve(Object.freeze({ bytesRead, buffer: returnedBuffer }));
    });
  });
}

function nodeDescriptorClose(fd) {
  return new Promise((resolve, reject) => {
    nodeClose(fd, error => {
      if (error) reject(error);
      else resolve();
    });
  });
}

async function openNodeDescriptor(path, flags) {
  const fd = await nodeDescriptorOpen(path, flags);
  let closePromise = null;
  const requireOpen = () => {
    if (closePromise !== null) {
      fail('browser_kernel_firecracker_kvm_helper_close_failed',
        'installed descriptor is already closing');
    }
  };
  return Object.freeze({
    fd,
    stat(options = {}) {
      requireOpen();
      return nodeDescriptorStat(fd, options);
    },
    read(buffer, offset, length, position) {
      requireOpen();
      return nodeDescriptorRead(fd, buffer, offset, length, position);
    },
    close() {
      if (closePromise === null) closePromise = nodeDescriptorClose(fd);
      return closePromise;
    },
  });
}

function defaultOpenFile(request, openFile) {
  exact(request, ['path', 'flags'], 'installed helper open request');
  if (typeof request.path !== 'string' || !Number.isSafeInteger(request.flags)) {
    fail('browser_kernel_firecracker_kvm_helper_configuration_invalid',
      'installed helper open request is invalid');
  }
  return openFile(request.path, request.flags);
}

function captureHandle(value, { read = false, code, field }) {
  return snapshotBrowserKernelResourceRecord(value, {
    data: ['fd'],
    methods: read ? ['stat', 'read', 'close'] : ['stat', 'close'],
  }, { fail, code, field });
}

function captureClose(value) {
  try {
    return snapshotBrowserKernelResourceRecord(
      value,
      { methods: ['close'] },
      {
        fail,
        code: 'browser_kernel_firecracker_kvm_helper_close_failed',
        field: 'opened descriptor',
      },
    ).close;
  } catch {
    return null;
  }
}

function checkedReadResult(value, buffer, expectedBytes, field) {
  const result = exactBinaryRecord(value, ['bytesRead', 'buffer'], field);
  if (result.buffer !== buffer || result.bytesRead !== expectedBytes) {
    fail('browser_kernel_firecracker_kvm_helper_artifact_unproved',
      `${field} is detached`);
  }
  return result;
}

async function inspectOpenedHelper(handle) {
  if (!Number.isSafeInteger(handle.fd) || handle.fd < 0) {
    fail('browser_kernel_firecracker_kvm_helper_artifact_unproved',
      'installed KVM helper handle is invalid');
  }
  const beforeResult = await settleBrowserKernelPortValue(handle.stat({ bigint: true }));
  const before = checkedHelperMetadata(beforeResult.value);
  const bytes = Buffer.alloc(BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SIZE);
  const eof = Buffer.alloc(1);
  try {
    checkedReadResult(
      (await settleBrowserKernelPortValue(
        handle.read(bytes, 0, bytes.length, 0),
      )).value,
      bytes,
      bytes.length,
      'installed KVM helper descriptor read',
    );
    checkedReadResult(
      (await settleBrowserKernelPortValue(
        handle.read(eof, 0, eof.length, bytes.length),
      )).value,
      eof,
      0,
      'installed KVM helper terminal read',
    );
    checkedHelperArtifact({
      regularFile: before.regularFile,
      ownerUid: before.ownerUid,
      ownerGid: before.ownerGid,
      mode: before.mode,
      links: before.links,
      size: before.size,
      sha256: digest(bytes),
    });
    const afterResult = await settleBrowserKernelPortValue(handle.stat({ bigint: true }));
    const after = checkedHelperMetadata(afterResult.value);
    if (!sameHelperMetadata(before, after)) {
      fail('browser_kernel_firecracker_kvm_helper_artifact_unproved',
        'installed KVM helper descriptor changed while being verified');
    }
    return before;
  } finally {
    bytes.fill(0);
    eof.fill(0);
  }
}

function checkedHelperMetadata(metadata) {
  metadata = snapshotBrowserKernelResourceRecord(metadata, {
    data: ['uid', 'gid', 'mode', 'nlink', 'size', 'dev', 'ino', 'mtimeNs', 'ctimeNs'],
    methods: ['isFile', 'isSymbolicLink'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_kvm_helper_artifact_unproved',
    field: 'installed KVM helper metadata',
  });
  const value = Object.freeze({
    regularFile: metadata.isFile() && !metadata.isSymbolicLink(),
    ownerUid: checkedDescriptorNumber(metadata.uid),
    ownerGid: checkedDescriptorNumber(metadata.gid),
    mode: checkedDescriptorNumber(metadata.mode),
    links: checkedDescriptorNumber(metadata.nlink),
    size: checkedDescriptorNumber(metadata.size),
    device: checkedDescriptorIdentity(metadata.dev),
    inode: checkedDescriptorIdentity(metadata.ino),
    modifiedNs: checkedDescriptorIdentity(metadata.mtimeNs),
    changedNs: checkedDescriptorIdentity(metadata.ctimeNs),
  });
  checkedHelperArtifact({
    regularFile: value.regularFile,
    ownerUid: value.ownerUid,
    ownerGid: value.ownerGid,
    mode: value.mode,
    links: value.links,
    size: value.size,
    sha256: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SHA256,
  });
  return value;
}

function checkedDescriptorNumber(value) {
  if ((typeof value !== 'number' && typeof value !== 'bigint')
    || !Number.isSafeInteger(Number(value))) {
    fail('browser_kernel_firecracker_kvm_helper_artifact_unproved',
      'installed KVM helper descriptor metadata is invalid');
  }
  return Number(value);
}

function checkedDescriptorIdentity(value) {
  if ((typeof value !== 'number' && typeof value !== 'bigint')
    || !/^(?:0|[1-9][0-9]*)$/u.test(String(value))) {
    fail('browser_kernel_firecracker_kvm_helper_artifact_unproved',
      'installed KVM helper descriptor identity is invalid');
  }
  return String(value);
}

function sameHelperMetadata(left, right) {
  return left.regularFile === right.regularFile
    && left.ownerUid === right.ownerUid
    && left.ownerGid === right.ownerGid
    && left.mode === right.mode
    && left.links === right.links
    && left.size === right.size
    && left.device === right.device
    && left.inode === right.inode
    && left.modifiedNs === right.modifiedNs
    && left.changedNs === right.changedNs;
}

function checkedHelperArtifact(value) {
  exact(value, [
    'regularFile', 'ownerUid', 'ownerGid', 'mode', 'links', 'size', 'sha256',
  ], 'installed KVM helper evidence');
  if (value.regularFile !== true || value.ownerUid !== 0 || value.ownerGid !== 0
    || value.mode !== HELPER_MODE || value.links !== 1
    || value.size !== BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SIZE
    || value.sha256 !== BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_BINARY_SHA256) {
    fail('browser_kernel_firecracker_kvm_helper_artifact_unproved',
      'installed KVM helper artifact is unproved');
  }
  return value;
}

async function verifyOpenedKvm(handle, expectedEvidenceSha256) {
  const statResult = await settleBrowserKernelPortValue(handle.stat());
  const metadata = snapshotBrowserKernelResourceRecord(statResult.value, {
    data: ['dev', 'ino', 'rdev', 'uid', 'gid', 'mode', 'nlink'],
    methods: ['isCharacterDevice'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_kvm_helper_kvm_unproved',
    field: 'opened KVM descriptor metadata',
  });
  if (metadata.isCharacterDevice() !== true) {
    fail('browser_kernel_firecracker_kvm_helper_kvm_unproved',
      'opened KVM descriptor is not a character device');
  }
  const evidence = {
    schema: 'apc-browser-kernel-firecracker-kvm-device-evidence.v1',
    device: checkedDescriptorIdentity(metadata.dev),
    inode: checkedDescriptorIdentity(metadata.ino),
    rawDevice: checkedDescriptorIdentity(metadata.rdev),
    ownerUid: checkedDescriptorNumber(metadata.uid),
    ownerGid: checkedDescriptorNumber(metadata.gid),
    mode: checkedDescriptorNumber(metadata.mode),
    links: checkedDescriptorNumber(metadata.nlink),
  };
  if (digest(Buffer.from(canonicalJson(evidence))) !== expectedEvidenceSha256) {
    fail('browser_kernel_firecracker_kvm_helper_kvm_unproved',
      'opened KVM descriptor does not match probed device identity');
  }
}

async function defaultRunHelper({ helperPath, helperHandle, kvmHandle, timeoutMs }) {
  const child = spawn(`/proc/self/fd/${HELPER_INHERITED_FD}`, [], {
    argv0: helperPath,
    detached: false,
    env: {},
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe', kvmHandle.fd, helperHandle.fd],
  });
  const output = [];
  const errors = [];
  let outputBytes = 0;
  let overflow = false;
  const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
  timer.unref?.();
  const collect = destination => chunk => {
    outputBytes += chunk.length;
    if (outputBytes > MAX_OUTPUT_BYTES) {
      overflow = true;
      child.kill('SIGKILL');
    } else {
      destination.push(Buffer.from(chunk));
    }
    chunk.fill(0);
  };
  child.stdout.on('data', collect(output));
  child.stderr.on('data', collect(errors));
  try {
    const termination = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => resolve({ code, signal }));
    });
    return {
      ...termination,
      stdout: Buffer.concat(output),
      stderr: Buffer.concat(errors),
      overflow,
    };
  } finally {
    clearTimeout(timer);
    for (const chunk of output) chunk.fill(0);
    for (const chunk of errors) chunk.fill(0);
  }
}

function checkedRunResult(value) {
  value = exactBinaryRecord(
    value,
    ['code', 'signal', 'stdout', 'stderr', 'overflow'],
    'KVM helper execution',
  );
  if (!Buffer.isBuffer(value.stdout) || types.isProxy(value.stdout)
    || !Buffer.isBuffer(value.stderr) || types.isProxy(value.stderr)) {
    fail('browser_kernel_firecracker_kvm_helper_execution_invalid',
      'KVM helper execution buffers are invalid');
  }
  try {
    if (value.code !== 0 || value.signal !== null || value.overflow !== false
      || value.stderr.length !== 0) {
      fail('browser_kernel_firecracker_kvm_helper_execution_failed',
        'KVM helper did not close cleanly');
    }
    return checkedApiVersionOutput(value.stdout);
  } finally {
    value.stdout.fill(0);
    value.stderr.fill(0);
  }
}

/**
 * Installed production runner for the frozen source/binary helper. The helper
 * starts with the exact APC-opened /dev/kvm descriptor as fd 3 and its verified
 * image descriptor as fd 4. Its first syscall closes fd 4 before the KVM ioctl;
 * it receives no arguments, environment, stdin, shell, or ambient output.
 */
export function createInstalledBrowserKernelFirecrackerKvmHelperPort({
  helperPath = BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_PATH,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  openFile = openNodeDescriptor,
  openHelper = null,
  openKvm = null,
  runHelper = defaultRunHelper,
} = {}) {
  const installedDefault = arguments.length === 0;
  const openInstalledHelper = openHelper ?? (value => defaultOpenFile(value, openFile));
  const openKvmDevice = openKvm ?? (value => defaultOpenFile(value, openFile));
  if (helperPath !== BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_PATH
    || typeof openFile !== 'function' || typeof openInstalledHelper !== 'function'
    || typeof openKvmDevice !== 'function' || typeof runHelper !== 'function') {
    fail('browser_kernel_firecracker_kvm_helper_configuration_invalid',
      'installed KVM helper configuration is invalid');
  }
  const boundedTimeoutMs = checkedTimeout(timeoutMs);
  if (BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256 !== EXPECTED_SOURCE_SHA256) {
    fail('browser_kernel_firecracker_kvm_helper_source_detached',
      'installed KVM helper source identity is detached');
  }
  const port = createPinnedBrowserKernelFirecrackerKvmHelperPort({
    async query(request) {
      let helperHandle = null;
      let kvmHandle = null;
      let closeHelper = null;
      let closeKvm = null;
      let operationError = null;
      try {
        const openedHelperResult = await settleBrowserKernelPortValue(openInstalledHelper({
          path: helperPath,
          flags: fsConstants.O_RDONLY | fsConstants.O_CLOEXEC | fsConstants.O_NOFOLLOW,
        }));
        const openedHelper = openedHelperResult.value;
        closeHelper = captureClose(openedHelper);
        helperHandle = captureHandle(openedHelper, {
          read: true,
          code: 'browser_kernel_firecracker_kvm_helper_artifact_unproved',
          field: 'installed KVM helper handle',
        });
        await inspectOpenedHelper(helperHandle);
        const openedKvmResult = await settleBrowserKernelPortValue(openKvmDevice({
          path: KVM_PATH,
          flags: fsConstants.O_RDWR | fsConstants.O_CLOEXEC | fsConstants.O_NOFOLLOW,
        }));
        const openedKvm = openedKvmResult.value;
        closeKvm = captureClose(openedKvm);
        kvmHandle = captureHandle(openedKvm, {
          code: 'browser_kernel_firecracker_kvm_helper_kvm_unproved',
          field: 'KVM handle',
        });
        if (!Number.isSafeInteger(kvmHandle.fd) || kvmHandle.fd < 0) {
          fail('browser_kernel_firecracker_kvm_helper_kvm_unproved',
            'KVM handle is invalid');
        }
        await verifyOpenedKvm(kvmHandle, request.kvmDeviceEvidenceSha256);
        const runResult = await settleBrowserKernelPortValue(runHelper({
          helperPath,
          helperHandle,
          argv: [],
          env: {},
          shell: false,
          inheritedKvmFd: 3,
          inheritedHelperFd: HELPER_INHERITED_FD,
          kvmHandle,
          timeoutMs: boundedTimeoutMs,
          maxOutputBytes: MAX_OUTPUT_BYTES,
        }));
        const run = runResult.value;
        const apiVersion = checkedRunResult(run);
        return {
          schema: 'apc-browser-kernel-firecracker-kvm-helper-result.v1',
          hostBindingSha256: request.hostBindingSha256,
          kvmDeviceEvidenceSha256: request.kvmDeviceEvidenceSha256,
          apiVersion,
          helperSourceSha256: BROWSER_KERNEL_FIRECRACKER_KVM_HELPER_SOURCE_SHA256,
          browserAuthority: false,
        };
      } catch (error) {
        operationError = error;
      } finally {
        const closeOne = async close => {
          if (close !== null) await settleBrowserKernelPortValue(close());
        };
        const closes = await Promise.allSettled([closeOne(closeKvm), closeOne(closeHelper)]);
        if (operationError !== null) throw operationError;
        if (closes.some(result => result.status === 'rejected')) {
          fail('browser_kernel_firecracker_kvm_helper_close_failed',
            'one or more installed descriptors could not be closed');
        }
      }
    },
  });
  if (installedDefault) INSTALLED_PORTS.add(port);
  return port;
}

/** True only for the installed descriptor-pinning helper, never an injected query port. */
export function isInstalledBrowserKernelFirecrackerKvmHelperPort(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_PORTS.has(value));
}

export function browserKernelFirecrackerInstalledKvmHelperVersion() {
  return 'b4-browser-kernel-firecracker-installed-kvm-helper-v1';
}
