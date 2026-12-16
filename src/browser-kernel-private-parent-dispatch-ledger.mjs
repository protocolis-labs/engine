import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  writeSync,
} from 'node:fs';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const DIRECTORY = '/var/lib/apc/browser-kernel/parent-dispatches';
const ANCESTORS = Object.freeze(['/', '/var', '/var/lib', '/var/lib/apc', '/var/lib/apc/browser-kernel', DIRECTORY]);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const FILE_MODE = 0o600;
const DIRECTORY_MODE = 0o700;
const MAX_HISTORY = 1024;
const OPEN_FILE_FLAGS = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL
  | (fsConstants.O_NOFOLLOW ?? 0o400000) | (fsConstants.O_CLOEXEC ?? 0);
const OPEN_DIRECTORY_FLAGS = fsConstants.O_RDONLY | (fsConstants.O_DIRECTORY ?? 0)
  | (fsConstants.O_NOFOLLOW ?? 0o400000) | (fsConstants.O_CLOEXEC ?? 0);
const PHASES = Object.freeze([
  'dispatching', 'spawned', 'ready', 'command_dispatching',
  'command_acknowledged', 'closed', 'unknown',
]);
const WRITERS = new WeakMap();

export class BrowserKernelPrivateParentDispatchLedgerError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = 'BrowserKernelPrivateParentDispatchLedgerError';
    this.code = code;
    if (options.state !== undefined) this.state = options.state;
  }
}

function fail(suffix, message, options) {
  throw new BrowserKernelPrivateParentDispatchLedgerError(
    `browser_kernel_private_parent_dispatch_ledger_${suffix}`, message, options,
  );
}

function mode(stat) { return stat.mode & 0o777; }

function checkedDirectoryStat(stat, final) {
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0 || stat.gid !== 0
    || (mode(stat) & 0o022) !== 0 || final && mode(stat) !== DIRECTORY_MODE) {
    fail('path_unsafe', 'parent dispatch ledger directory is unsafe');
  }
  return Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), uid: stat.uid, gid: stat.gid, mode: mode(stat) });
}

function directorySnapshot(path, final) {
  return checkedDirectoryStat(lstatSync(path), final);
}

function fileSnapshot(stat) {
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.uid !== 0
    || stat.gid !== 0 || mode(stat) !== FILE_MODE) {
    fail('path_unsafe', 'parent dispatch ledger file is unsafe');
  }
  return Object.freeze({ dev: String(stat.dev), ino: String(stat.ino), uid: stat.uid, gid: stat.gid, mode: mode(stat), nlink: stat.nlink });
}

function same(left, right) {
  return Object.keys(left).every(key => left[key] === right[key]);
}

function checkedAncestors() {
  return Object.freeze(ANCESTORS.map((path, index) => Object.freeze({
    path, stat: directorySnapshot(path, index === ANCESTORS.length - 1),
  })));
}

function assertAncestorsCurrent(ancestors) {
  for (const ancestor of ancestors) {
    if (!same(ancestor.stat, directorySnapshot(ancestor.path, ancestor.path === DIRECTORY))) {
      fail('drift', 'parent dispatch ledger directory changed');
    }
  }
}

function checkedRequest(value) {
  const request = snapshotBrowserKernelExactRecord(value, ['requestId', 'requestSha256'], {
    fail: () => fail('invalid', 'parent dispatch ledger request is not exact'),
    code: 'browser_kernel_private_parent_dispatch_ledger_invalid',
    field: 'parent dispatch ledger request',
  });
  if (typeof request.requestId !== 'string' || !UUID.test(request.requestId)
    || typeof request.requestSha256 !== 'string' || !SHA256.test(request.requestSha256)) {
    fail('invalid', 'parent dispatch ledger request has invalid pins');
  }
  return request;
}

function checkedTransition(value) {
  const transition = snapshotBrowserKernelExactRecord(value, ['phase', 'sequence', 'childPid'], {
    fail: () => fail('invalid', 'parent dispatch transition is not exact'),
    code: 'browser_kernel_private_parent_dispatch_ledger_invalid',
    field: 'parent dispatch transition',
  });
  if (!PHASES.includes(transition.phase) || !Number.isSafeInteger(transition.sequence)
    || transition.sequence < 0 || transition.childPid !== null
      && (!Number.isSafeInteger(transition.childPid) || transition.childPid < 2)) {
    fail('invalid', 'parent dispatch transition has invalid fields');
  }
  return transition;
}

function transitionRecord(request, transition) {
  return Object.freeze({
    schema: 'apc-browser-kernel-private-parent-dispatch.v1',
    requestId: request.requestId,
    requestSha256: request.requestSha256,
    sequence: transition.sequence,
    childPid: transition.childPid,
    phase: transition.phase,
  });
}

function writeExact(fd, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const written = writeSync(fd, bytes, offset, bytes.length - offset);
    if (!Number.isSafeInteger(written) || written < 1 || written > bytes.length - offset) {
      fail('unknown', 'parent dispatch ledger write outcome is unknown', { state: 'unknown' });
    }
    offset += written;
  }
}

function fsyncDirectory() {
  let descriptor = null;
  try {
    descriptor = openSync(DIRECTORY, OPEN_DIRECTORY_FLAGS);
    checkedDirectoryStat(fstatSync(descriptor), true);
    fsyncSync(descriptor);
  } catch (error) {
    if (error instanceof BrowserKernelPrivateParentDispatchLedgerError) throw error;
    fail('unknown', 'parent dispatch ledger directory durability is unknown', { state: 'unknown' });
  } finally {
    try {
      if (descriptor !== null) closeSync(descriptor);
    } catch {
      fail('unknown', 'parent dispatch ledger directory closure is unknown', { state: 'unknown' });
    }
  }
}

function allowed(state, transition) {
  if (state.phase === 'dispatching') {
    return transition.sequence === 0 && transition.childPid === null
      && transition.phase === 'unknown'
      || transition.phase === 'spawned' && transition.sequence === 0 && transition.childPid !== null;
  }
  if (state.phase === 'spawned') {
    return transition.sequence === 0 && transition.childPid === state.childPid
      && (transition.phase === 'ready' || transition.phase === 'unknown');
  }
  if (state.phase === 'ready') {
    return transition.childPid === state.childPid && (
      transition.phase === 'command_dispatching' && transition.sequence === 1
      || transition.phase === 'closed' && transition.sequence === 0
      || transition.phase === 'unknown' && transition.sequence === 0
    );
  }
  if (state.phase === 'command_dispatching') {
    return transition.sequence === state.sequence && transition.childPid === state.childPid
      && (transition.phase === 'command_acknowledged' || transition.phase === 'unknown');
  }
  if (state.phase === 'command_acknowledged') {
    return transition.childPid === state.childPid && (
      transition.phase === 'command_dispatching' && transition.sequence === state.sequence + 1
      || transition.phase === 'closed' && transition.sequence === state.sequence
      || transition.phase === 'unknown' && transition.sequence === state.sequence
    );
  }
  return false;
}

function closeDescriptor(state) {
  if (state.closed) return;
  closeSync(state.fd);
  state.closed = true;
}

function uncertain(state) {
  state.poisoned = true;
  try { closeDescriptor(state); } catch { /* the ledger file remains a permanent retry tombstone */ }
  fail('unknown', 'parent dispatch ledger outcome is unknown; do not retry', { state: 'unknown' });
}

function append(state, transition) {
  const bytes = Buffer.from(`${canonicalJson(transitionRecord(state.request, transition))}\n`, 'utf8');
  try {
    assertAncestorsCurrent(state.ancestors);
    const pathStat = lstatSync(state.path);
    if (!same(state.file, fileSnapshot(pathStat)) || !same(state.file, fileSnapshot(fstatSync(state.fd)))) {
      fail('drift', 'parent dispatch ledger file changed');
    }
    writeExact(state.fd, bytes);
    fsyncSync(state.fd);
    fsyncDirectory();
    assertAncestorsCurrent(state.ancestors);
    if (!same(state.file, fileSnapshot(lstatSync(state.path))) || !same(state.file, fileSnapshot(fstatSync(state.fd)))) {
      fail('drift', 'parent dispatch ledger file changed after durability');
    }
  } catch {
    bytes.fill(0);
    uncertain(state);
  }
  bytes.fill(0);
}

export function createBrowserKernelPrivateParentDispatchLedger(value) {
  if (arguments.length !== 1) fail('invalid', 'parent dispatch ledger requires one request');
  const request = checkedRequest(value);
  const ancestors = checkedAncestors();
  const path = `${DIRECTORY}/${request.requestId}.jsonl`;
  let fd = null;
  try {
    fd = openSync(path, OPEN_FILE_FLAGS, FILE_MODE);
    fchmodSync(fd, FILE_MODE);
  } catch (error) {
    if (error?.code === 'EEXIST') fail('replayed', 'parent dispatch ledger request was already attempted');
    if (fd !== null) {
      try { closeSync(fd); } catch { /* Keep the permanent tombstone. */ }
      fail('unknown', 'parent dispatch ledger creation durability is unknown; do not retry', { state: 'unknown' });
    }
    fail('unavailable', 'parent dispatch ledger could not create a permanent request tombstone');
  }
  let file;
  try {
    file = fileSnapshot(fstatSync(fd));
    if (!same(file, fileSnapshot(lstatSync(path)))) fail('drift', 'parent dispatch ledger file changed at creation');
  } catch (error) {
    try { closeSync(fd); } catch {}
    if (error instanceof BrowserKernelPrivateParentDispatchLedgerError) throw error;
    fail('unknown', 'parent dispatch ledger creation outcome is unknown; do not retry', { state: 'unknown' });
  }
  const state = {
    request, ancestors, path, file, fd, closed: false, poisoned: false,
    phase: 'dispatching', sequence: 0, childPid: null, history: 0,
  };
  append(state, { phase: 'dispatching', sequence: 0, childPid: null });
  state.history = 1;
  const writer = Object.freeze({
    record(value_) {
      if (arguments.length !== 1) fail('invalid', 'parent dispatch ledger record requires one transition');
      if (state.closed || state.poisoned) fail('closed', 'parent dispatch ledger writer is closed');
      const transition = checkedTransition(value_);
      if (state.history >= MAX_HISTORY) fail('capacity', 'parent dispatch ledger history is full');
      if (!allowed(state, transition)) fail('transition_invalid', 'parent dispatch ledger transition is not monotonic');
      append(state, transition);
      state.phase = transition.phase;
      state.sequence = transition.sequence;
      state.childPid = transition.childPid;
      state.history += 1;
      return true;
    },
    destroy() {
      if (arguments.length !== 0) fail('invalid', 'parent dispatch ledger destroy accepts no arguments');
      if (state.closed) return true;
      try { closeDescriptor(state); } catch {
        state.poisoned = true;
        fail('unknown', 'parent dispatch ledger closure outcome is unknown; do not retry', { state: 'unknown' });
      }
      return true;
    },
  });
  WRITERS.set(writer, state);
  return writer;
}

export function isBrowserKernelPrivateParentDispatchLedger(value) {
  return WRITERS.has(value);
}
