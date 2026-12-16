import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { close, constants, fstat, fstatSync, open, read } from 'node:fs';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord, snapshotBrowserKernelResourceRecord, settleBrowserKernelPortValue } from './browser-kernel-plain-snapshot.mjs';

const INSTALLED = new WeakSet();
const CANDIDATES = new WeakSet();
const RECOVERY_OWNERS = new WeakMap();
const ABORTED_GETTER = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')?.get;
const NATIVE_ADD_EVENT_LISTENER = EventTarget.prototype.addEventListener;
const NATIVE_REMOVE_EVENT_LISTENER = EventTarget.prototype.removeEventListener;
const NATIVE_UINT8_FILL = Uint8Array.prototype.fill;
const NATIVE_UINT8_AT = Uint8Array.prototype.at;
const HELPER_PATH = '/opt/apc/firecracker/guardian-kvm-api-version-helper-aarch64-v1.elf';
const KVM_PATH = '/dev/kvm';
const HELPER_SHA256 = '58c9acdff264e7c1e8358f740be30da42e5e414f966da73728741ecfdd822bce';
const SOURCE_SHA256 = 'd5f986b85f99fd445360679b42c01a6bfd35a6acf025b51776fec0290a7a9b0f';
const HELPER_SIZE = 4_336;
const MAX_OUTPUT = 8;
const TIMEOUT_MS = 250;
const LINUX_O_CLOEXEC = constants.O_CLOEXEC ?? 0x80000;

export const BROWSER_KERNEL_GUARDIAN_KVM_HELPER_SOURCE_SHA256 = SOURCE_SHA256;
export const BROWSER_KERNEL_GUARDIAN_KVM_HELPER_BINARY_SHA256 = HELPER_SHA256;
export const BROWSER_KERNEL_GUARDIAN_KVM_HELPER_BINARY_SIZE = HELPER_SIZE;
export const BROWSER_KERNEL_GUARDIAN_KVM_HELPER_PATH = HELPER_PATH;

export class BrowserKernelGuardianInstalledKvmHelperError extends Error {
  constructor(code, message) { super(message); this.name = 'BrowserKernelGuardianInstalledKvmHelperError'; this.code = code; }
}
const fail = (code, message) => { throw new BrowserKernelGuardianInstalledKvmHelperError(code, message); };
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, { fail, code: 'browser_kernel_guardian_kvm_helper_invalid', field });
const numeric = (value, field) => {
  if ((typeof value !== 'number' && typeof value !== 'bigint') || !Number.isSafeInteger(Number(value))) fail('browser_kernel_guardian_kvm_helper_invalid', `${field} is invalid`);
  return Number(value);
};
const identity = (value, field) => {
  if ((typeof value !== 'number' && typeof value !== 'bigint') || !/^(?:0|[1-9][0-9]*)$/u.test(String(value))) fail('browser_kernel_guardian_kvm_helper_invalid', `${field} is invalid`);
  return String(value);
};
const callback = (fn, ...args) => new Promise((resolve, reject) => fn(...args, (error, ...value) => error ? reject(error) : resolve(value)));

function checkedAbortSignal(signal) {
  if (signal === null) return false;
  if (typeof signal !== 'object' || types.isProxy(signal)
    || Object.getPrototypeOf(signal) !== AbortSignal.prototype || typeof ABORTED_GETTER !== 'function') {
    fail('browser_kernel_guardian_kvm_helper_invalid', 'abort signal is not a native AbortSignal');
  }
  return ABORTED_GETTER.call(signal) === true;
}

function throwIfAborted(signal) {
  if (checkedAbortSignal(signal)) {
    fail('browser_kernel_guardian_kvm_helper_aborted', 'guardian KVM helper query was aborted');
  }
}

function createRecoveryOwner(records) {
  let reconciliation = null;
  const snapshot = () => Object.freeze({
    schema: 'apc-browser-kernel-guardian-kvm-helper-recovery.v1',
    records: Object.freeze(records.map(record => Object.freeze({
      kind: record.kind,
      state: record.state === 'closed' ? 'closed'
        : record.state === 'close_pending' ? 'closure_pending' : 'closure_unproved',
    }))),
    browserAuthority: false,
  });
  return Object.freeze({
    reconcile() {
      if (reconciliation !== null) return reconciliation;
      reconciliation = Promise.allSettled(records.flatMap(record => record.closePromise === null ? [] : [record.closePromise]))
        .then(() => records.every(record => record.state === 'closed'))
        .finally(() => { reconciliation = null; });
      return reconciliation;
    },
    async attestClosed() { return records.every(record => record.state === 'closed'); },
    snapshot,
  });
}

function retainRecoveryOwner(error, records) {
  // Never reuse a caller-controlled error identity: a shared error must not
  // let one port expose or overwrite another port's exact cleanup custody.
  const retained = new BrowserKernelGuardianInstalledKvmHelperError(
    records.some(record => record.state !== 'closed')
      ? 'browser_kernel_guardian_kvm_helper_close_failed'
      : 'browser_kernel_guardian_kvm_helper_operation_failed',
    'guardian KVM helper query did not settle successfully',
  );
  RECOVERY_OWNERS.set(retained, createRecoveryOwner(records));
  return retained;
}

function reserveClose(record) {
  if (record.closePromise !== null) return record.closePromise;
  if (record.owner === null) {
    record.state = 'closure_unproved';
    return Promise.resolve(false);
  }
  record.state = 'close_pending';
  record.closePromise = Promise.resolve().then(() => settleBrowserKernelPortValue(record.owner()))
    .then(() => { record.state = 'closed'; return true; }, () => {
      record.state = 'closure_unproved';
      return false;
    });
  return record.closePromise;
}

/** Returns exact private closure custody from a failed helper query. */
export function browserKernelGuardianFirecrackerKvmHelperRecoveryOwner(error) {
  return error && (typeof error === 'object' || typeof error === 'function')
    ? RECOVERY_OWNERS.get(error) ?? null : null;
}

async function nodeHandle(path, flags) {
  const [fd] = await callback(open, path, flags);
  let closing = null;
  const requireOpen = () => { if (closing !== null) fail('browser_kernel_guardian_kvm_helper_close_failed', 'descriptor is closing'); };
  return Object.freeze({ fd,
    stat: async () => { requireOpen(); const [value] = await callback(fstat, fd, { bigint: true }); return value; },
    read: async (buffer, offset, length, position) => { requireOpen(); const [bytesRead, returned] = await callback(read, fd, buffer, offset, length, position); return Object.freeze({ bytesRead, buffer: returned }); },
    close: () => { closing ??= callback(close, fd); return closing; },
  });
}

function capture(value, readRequired, field) {
  return snapshotBrowserKernelResourceRecord(value, { data: ['fd'], methods: readRequired ? ['stat', 'read', 'close'] : ['stat', 'close'] }, { fail, code: 'browser_kernel_guardian_kvm_helper_invalid', field });
}
function captureClose(value, field) {
  try {
    return snapshotBrowserKernelResourceRecord(value, { methods: ['close'] }, {
      fail, code: 'browser_kernel_guardian_kvm_helper_close_failed', field,
    }).close;
  } catch { return null; }
}
function metadata(raw, character) {
  const fields = character ? ['dev', 'ino', 'rdev', 'uid', 'gid', 'mode', 'nlink'] : ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs'];
  const methods = character ? ['isCharacterDevice'] : ['isFile', 'isSymbolicLink'];
  const stat = snapshotBrowserKernelResourceRecord(raw, { data: fields, methods }, { fail, code: 'browser_kernel_guardian_kvm_helper_invalid', field: 'descriptor metadata' });
  if (character) {
    if (stat.isCharacterDevice() !== true) fail('browser_kernel_guardian_kvm_helper_kvm_unproved', 'opened KVM descriptor is not a character device');
    const result = Object.freeze({
      device: identity(stat.dev, 'device'),
      inode: identity(stat.ino, 'inode'),
      rawDevice: identity(stat.rdev, 'raw device'),
      ownerUid: numeric(stat.uid, 'uid'),
      ownerGid: numeric(stat.gid, 'gid'),
      mode: numeric(stat.mode, 'mode'),
      links: numeric(stat.nlink, 'links'),
    });
    if (result.ownerUid !== 0 || result.ownerGid < 0 || (result.mode & 0o002) !== 0) {
      fail('browser_kernel_guardian_kvm_helper_kvm_unproved', 'opened KVM descriptor metadata is detached');
    }
    return result;
  }
  const result = Object.freeze({ device: identity(stat.dev, 'device'), inode: identity(stat.ino, 'inode'), ownerUid: numeric(stat.uid, 'uid'), ownerGid: numeric(stat.gid, 'gid'), mode: numeric(stat.mode, 'mode'), links: numeric(stat.nlink, 'links'), size: numeric(stat.size, 'size'), modified: identity(stat.mtimeNs, 'mtime'), changed: identity(stat.ctimeNs, 'ctime'), regular: stat.isFile() === true && stat.isSymbolicLink() === false });
  if (!result.regular || result.ownerUid !== 0 || result.ownerGid !== 0 || result.mode !== 0o100555 || result.links !== 1 || result.size !== HELPER_SIZE) fail('browser_kernel_guardian_kvm_helper_artifact_unproved', 'helper metadata is detached');
  return result;
}
function same(left, right) { return JSON.stringify(left) === JSON.stringify(right); }

async function verifyHelper(handle, signal) {
  const before = metadata((await settleBrowserKernelPortValue(handle.stat())).value, false);
  throwIfAborted(signal);
  const bytes = Buffer.alloc(HELPER_SIZE); const terminal = Buffer.alloc(1);
  try {
    const first = (await settleBrowserKernelPortValue(handle.read(bytes, 0, bytes.length, 0))).value;
    throwIfAborted(signal);
    const end = (await settleBrowserKernelPortValue(handle.read(terminal, 0, 1, bytes.length))).value;
    throwIfAborted(signal);
    const firstRead = snapshotBrowserKernelExactShallowRecord(first, ['bytesRead', 'buffer'], { fail, code: 'browser_kernel_guardian_kvm_helper_invalid', field: 'guardian helper read' });
    const terminalRead = snapshotBrowserKernelExactShallowRecord(end, ['bytesRead', 'buffer'], { fail, code: 'browser_kernel_guardian_kvm_helper_invalid', field: 'guardian helper terminal read' });
    if (firstRead.buffer !== bytes || firstRead.bytesRead !== bytes.length || terminalRead.buffer !== terminal || terminalRead.bytesRead !== 0 || hash(bytes) !== HELPER_SHA256) fail('browser_kernel_guardian_kvm_helper_artifact_unproved', 'helper bytes are detached');
    const after = metadata((await settleBrowserKernelPortValue(handle.stat())).value, false);
    throwIfAborted(signal);
    if (!same(before, after)) fail('browser_kernel_guardian_kvm_helper_artifact_unproved', 'helper changed while verified');
    return before;
  } finally { bytes.fill(0); terminal.fill(0); }
}
async function evidence(handle, expected, signal) {
  const result = await settleBrowserKernelPortValue(handle.stat());
  throwIfAborted(signal);
  const value = metadata(result.value, true);
  const record = { schema: 'apc-browser-kernel-guardian-kvm-device-evidence.v1', ...value };
  if (hash(Buffer.from(canonicalJson(record))) !== expected) fail('browser_kernel_guardian_kvm_helper_kvm_unproved', 'opened KVM identity differs from preflight');
}
async function runDefault({ helperHandle, kvmHandle, helperIdentity, kvmDeviceEvidenceSha256, signal }) {
  // The asynchronous checks below are useful diagnostics, but are not the
  // final handoff. Recheck both inherited descriptors without yielding between
  // their validation and spawn. Never reopen either artifact by pathname.
  const currentHelper = metadata(fstatSync(helperHandle.fd, { bigint: true }), false);
  const currentKvm = metadata(fstatSync(kvmHandle.fd, { bigint: true }), true);
  if (!same(helperIdentity, currentHelper)) {
    fail('browser_kernel_guardian_kvm_helper_artifact_unproved',
      'helper identity changed at executable handoff');
  }
  const currentKvmDigest = hash(Buffer.from(canonicalJson({
    schema: 'apc-browser-kernel-guardian-kvm-device-evidence.v1', ...currentKvm,
  })));
  if (currentKvmDigest !== kvmDeviceEvidenceSha256) {
    fail('browser_kernel_guardian_kvm_helper_kvm_unproved',
      'KVM identity changed at executable handoff');
  }
  const child = spawn('/proc/self/fd/4', [], { argv0: HELPER_PATH, env: {}, shell: false, detached: false, stdio: ['ignore', 'pipe', 'pipe', kvmHandle.fd, helperHandle.fd] });
  const stdout = []; const stderr = []; let total = 0; let overflow = false;
  let killRequested = false;
  const requestKill = () => {
    if (killRequested) return;
    killRequested = true;
    try { child.kill('SIGKILL'); } catch {}
  };
  const collect = sink => chunk => { total += chunk.length; if (total > MAX_OUTPUT) { overflow = true; requestKill(); } else sink.push(Buffer.from(chunk)); chunk.fill(0); };
  child.stdout.on('data', collect(stdout)); child.stderr.on('data', collect(stderr));
  const timer = setTimeout(requestKill, TIMEOUT_MS); timer.unref?.();
  let abortListener = null;
  if (signal !== null) {
    abortListener = requestKill;
    NATIVE_ADD_EVENT_LISTENER.call(signal, 'abort', abortListener, { once: true });
    if (checkedAbortSignal(signal)) requestKill();
  }
  try {
    // An `error` event is not resource settlement: retain it and wait for the
    // child `close` event before releasing the query's execution ownership.
    let childError = null;
    const status = await new Promise(resolve => {
      child.once('error', error => { childError ??= error; });
      child.once('close', (code, signal) => resolve({ code, signal }));
    });
    if (childError !== null) throw childError;
    return { ...status, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr), overflow };
  }
  finally {
    clearTimeout(timer);
    if (abortListener !== null) NATIVE_REMOVE_EVENT_LISTENER.call(signal, 'abort', abortListener);
    for (const value of stdout) value.fill(0);
    for (const value of stderr) value.fill(0);
  }
}
function checkRequest(raw) {
  const value = exact(raw, ['schema', 'hostBindingSha256', 'kvmDeviceEvidenceSha256', 'browserAuthority'], 'guardian KVM helper request');
  if (value.schema !== 'apc-browser-kernel-guardian-kvm-helper-request.v1' || value.browserAuthority !== false || !/^[0-9a-f]{64}$/u.test(value.hostBindingSha256) || !/^[0-9a-f]{64}$/u.test(value.kvmDeviceEvidenceSha256)) fail('browser_kernel_guardian_kvm_helper_invalid', 'guardian KVM request is invalid');
  return value;
}
function checkRun(raw, signal) {
  const value = snapshotBrowserKernelExactShallowRecord(raw, ['code', 'signal', 'stdout', 'stderr', 'overflow'], { fail, code: 'browser_kernel_guardian_kvm_helper_invalid', field: 'guardian KVM helper execution' });
  // Probe proxy identity before Buffer.isBuffer: the latter may invoke a
  // Proxy getPrototypeOf trap. A Uint8Array predicate is used only after that
  // rejection so scrubbing never runs caller-defined byte accessors.
  const isOwnedByteBuffer = output => !types.isProxy(output) && types.isUint8Array(output);
  const stdoutIsBuffer = isOwnedByteBuffer(value.stdout) && Buffer.isBuffer(value.stdout);
  const stderrIsBuffer = isOwnedByteBuffer(value.stderr) && Buffer.isBuffer(value.stderr);
  const scrub = output => {
    if (!isOwnedByteBuffer(output)) return;
    try { NATIVE_UINT8_FILL.call(output, 0); } catch {}
  };
  const hasExactBytes = (output, expected) => (
    expected.every((byte, index) => NATIVE_UINT8_AT.call(output, index) === byte)
    && NATIVE_UINT8_AT.call(output, expected.length) === undefined
  );
  try {
    if (!stdoutIsBuffer || !stderrIsBuffer) fail('browser_kernel_guardian_kvm_helper_execution_failed', 'helper output is detached');
    throwIfAborted(signal);
    if (value.code !== 0 || value.signal !== null || value.overflow !== false
      || !hasExactBytes(value.stdout, [0x31, 0x32, 0x0a])
      || !hasExactBytes(value.stderr, [])) {
      fail('browser_kernel_guardian_kvm_helper_execution_failed', 'helper did not close cleanly');
    }
  } finally { scrub(value.stdout); scrub(value.stderr); }
}
function checkCandidateResult(raw, request) {
  const value = exact(raw, [
    'schema', 'hostBindingSha256', 'kvmDeviceEvidenceSha256', 'apiVersion',
    'helperSourceSha256', 'browserAuthority',
  ], 'candidate guardian KVM helper result');
  if (value.schema !== 'apc-browser-kernel-guardian-kvm-helper-result.v1'
    || value.hostBindingSha256 !== request.hostBindingSha256
    || value.kvmDeviceEvidenceSha256 !== request.kvmDeviceEvidenceSha256
    || value.apiVersion !== 12 || value.helperSourceSha256 !== SOURCE_SHA256
    || value.browserAuthority !== false) {
    fail('browser_kernel_guardian_kvm_helper_invalid', 'candidate helper result is detached');
  }
  return Object.freeze({ ...value });
}

function createPort({
  openHelper = () => nodeHandle(HELPER_PATH,
    constants.O_RDONLY | LINUX_O_CLOEXEC | constants.O_NOFOLLOW),
  openKvm = () => nodeHandle(KVM_PATH,
    constants.O_RDWR | LINUX_O_CLOEXEC | constants.O_NOFOLLOW),
  runHelper = runDefault,
  query: queryOverride = null,
} = {}) {
  if (typeof openHelper !== 'function' || typeof openKvm !== 'function' || typeof runHelper !== 'function'
    || queryOverride !== null && typeof queryOverride !== 'function') fail('browser_kernel_guardian_kvm_helper_invalid', 'candidate helper configuration is invalid');
  let lifecycle = 'ready';
  return Object.freeze({ expectation: Object.freeze({ schema: 'apc-browser-kernel-guardian-kvm-helper-expectation.v1', helperSourceSha256: SOURCE_SHA256, helperBinarySha256: HELPER_SHA256, helperPath: HELPER_PATH, inheritedKvmFd: 3, browserAuthority: false }),
    async query(raw, signal = null) {
      if (lifecycle !== 'ready') fail('browser_kernel_guardian_kvm_helper_quarantined', 'helper port is one-use or closure is unproved');
      lifecycle = 'busy';
      let request;
      try {
        request = checkRequest(raw);
        throwIfAborted(signal);
      } catch (error) {
        lifecycle = 'closed';
        throw retainRecoveryOwner(error, []);
      }
      if (queryOverride !== null) {
        try {
          const result = checkCandidateResult(
            (await settleBrowserKernelPortValue(queryOverride(request))).value,
            request,
          );
          throwIfAborted(signal);
          lifecycle = 'closed';
          return result;
        } catch (error) {
          lifecycle = 'quarantined';
          throw retainRecoveryOwner(error, []);
        }
      }
      const records = [];
      let helper = null; let kvm = null;
      let helperIdentity = null;
      let operationFailed = false; let operationError = null; let result = null;
      try {
        const rawHelper = (await settleBrowserKernelPortValue(openHelper())).value;
        const helperRecord = { kind: 'helper', owner: null, closePromise: null, state: 'open' };
        records.push(helperRecord);
        // Capture closure before any cancellation check or shape validation:
        // even malformed returned objects may retain a real descriptor.
        helperRecord.owner = captureClose(rawHelper, 'raw guardian helper handle');
        throwIfAborted(signal);
        helper = capture(rawHelper, true, 'guardian helper handle');
        if (!Number.isSafeInteger(helper.fd) || helper.fd < 0) fail('browser_kernel_guardian_kvm_helper_artifact_unproved', 'helper fd is invalid');
        helperIdentity = await verifyHelper(helper, signal);
        const rawKvm = (await settleBrowserKernelPortValue(openKvm())).value;
        const kvmRecord = { kind: 'kvm', owner: null, closePromise: null, state: 'open' };
        records.push(kvmRecord);
        kvmRecord.owner = captureClose(rawKvm, 'raw KVM handle');
        throwIfAborted(signal);
        kvm = capture(rawKvm, false, 'KVM handle');
        if (!Number.isSafeInteger(kvm.fd) || kvm.fd < 0 || kvm.fd === helper.fd) fail('browser_kernel_guardian_kvm_helper_kvm_unproved', 'KVM fd is invalid or aliases helper fd');
        await evidence(kvm, request.kvmDeviceEvidenceSha256, signal);
        const beforeSpawnHelper = metadata((await settleBrowserKernelPortValue(helper.stat())).value, false);
        throwIfAborted(signal);
        if (!same(helperIdentity, beforeSpawnHelper)) fail('browser_kernel_guardian_kvm_helper_artifact_unproved', 'helper identity changed before spawn');
        await evidence(kvm, request.kvmDeviceEvidenceSha256, signal);
        const run = (await settleBrowserKernelPortValue(runHelper({
          helperHandle: helper, kvmHandle: kvm, helperIdentity,
          kvmDeviceEvidenceSha256: request.kvmDeviceEvidenceSha256,
          timeoutMs: TIMEOUT_MS, inheritedKvmFd: 3, inheritedHelperFd: 4,
          maxOutputBytes: MAX_OUTPUT, signal,
        }))).value;
        checkRun(run, signal);
        result = Object.freeze({ schema: 'apc-browser-kernel-guardian-kvm-helper-result.v1', hostBindingSha256: request.hostBindingSha256, kvmDeviceEvidenceSha256: request.kvmDeviceEvidenceSha256, apiVersion: 12, helperSourceSha256: SOURCE_SHA256, browserAuthority: false });
      } catch (error) { operationFailed = true; operationError = error; }
      // Reserve all known closures before awaiting any. `reserveClose` never
      // retries an owner, so a failed numeric descriptor can never be closed
      // again after possible kernel reuse.
      await Promise.allSettled(records.map(reserveClose));
      if (records.some(record => record.state !== 'closed')) {
        lifecycle = 'quarantined';
        throw retainRecoveryOwner(operationError, records);
      }
      lifecycle = 'closed';
      if (operationFailed) throw retainRecoveryOwner(operationError, records);
      return result;
    },
  });
}

/** Candidate-only test seam. It never carries the installed guardian brand. */
export function createBrowserKernelGuardianFirecrackerKvmHelperCandidatePort(options = {}) {
  const port = createPort(options); CANDIDATES.add(port); return port;
}
export function isBrowserKernelGuardianFirecrackerKvmHelperCandidatePort(value) {
  return Boolean(value && typeof value === 'object' && CANDIDATES.has(value));
}
/** Exact ARM64 installed helper; accepts no caller options, paths, or callbacks. */
export function createInstalledBrowserKernelGuardianFirecrackerKvmHelperPort(...args) {
  if (args.length !== 0) fail('browser_kernel_guardian_kvm_helper_invalid', 'installed guardian helper accepts no configuration');
  const port = createPort(); INSTALLED.add(port); return port;
}
export function isInstalledBrowserKernelGuardianFirecrackerKvmHelperPort(value) { return Boolean(value && typeof value === 'object' && INSTALLED.has(value)); }
