// Private, single-exchange forwarding to a path selected by the trusted guest
// service. This is endpoint identity checking, not Unix-peer authentication,
// broker authentication, or a public IPC API.
import { lstat } from 'node:fs/promises';
import { connect, Socket } from 'node:net';
import { dirname, isAbsolute, resolve } from 'node:path';
import { types } from 'node:util';

import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const ROLES = Object.freeze({
  control: Object.freeze({ requestBytes: 1024 * 1024, responseBytes: 1024 * 1024, timeoutMs: 180000 }),
  factor: Object.freeze({ requestBytes: 512, responseBytes: 384, timeoutMs: 5000 }),
});
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const ABORTED = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')?.get;
const ADD_ABORT = EventTarget.prototype.addEventListener, REMOVE_ABORT = EventTarget.prototype.removeEventListener;
const failure = (suffix, unknown = false) => Object.assign(new Error('private broker local forward failed'), {
  code: `browser_kernel_private_broker_local_forward_${suffix}`,
  ...(unknown ? { state: 'unknown', automaticRedispatch: false } : {}),
});
const invalid = () => { throw failure('invalid'); };

function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || Object.getPrototypeOf(value) !== Object.prototype) invalid();
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) invalid();
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) invalid();
  }
  return value;
}

function borrowedBytes(value, maximum) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) invalid();
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  // The bounded intrinsic length check comes before enumerating byte keys: a
  // hostile giant Buffer cannot turn input validation into an own-key scan.
  if (length < 1 || length > maximum) invalid();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some((key, index) => key !== String(index))) invalid();
  return length;
}

function socketPath(value) {
  if (typeof value !== 'string' || value.includes('\0') || !isAbsolute(value) || resolve(value) !== value
    || value === '/' || value.endsWith('/') || Buffer.byteLength(value, 'utf8') > 96) invalid();
  return value;
}

function uid() {
  if (typeof process.getuid !== 'function') invalid();
  const value = process.getuid();
  if (!Number.isSafeInteger(value) || value < 0) invalid();
  return value;
}

function snapshot(stat, path, { finalParent = false, endpoint = false } = {}) {
  if (!stat || typeof stat.isDirectory !== 'function' || typeof stat.isSocket !== 'function'
    || typeof stat.isSymbolicLink !== 'function' || stat.isSymbolicLink() || !Number.isSafeInteger(stat.uid)
    || !Number.isSafeInteger(stat.gid) || !Number.isSafeInteger(stat.mode) || !Number.isSafeInteger(stat.dev)
    || !Number.isSafeInteger(stat.ino) || stat.dev < 0 || stat.ino < 1) invalid();
  const mode = stat.mode & 0o777, owner = uid();
  if (!endpoint) {
    if (!stat.isDirectory() || ![0, owner].includes(stat.uid) || (mode & 0o022) !== 0) invalid();
    if (finalParent && (stat.uid !== owner || mode !== 0o700)) invalid();
  } else if (!stat.isSocket() || stat.uid !== owner || mode !== 0o600) invalid();
  return Object.freeze({ path, dev: stat.dev, ino: stat.ino, uid: stat.uid, mode });
}

function same(left, right) {
  return left.path === right.path && left.dev === right.dev && left.ino === right.ino
    && left.uid === right.uid && left.mode === right.mode;
}

async function capture(path) {
  const directories = [];
  let current = dirname(path), final = true;
  for (;;) {
    directories.push(snapshot(await lstat(current), current, { finalParent: final }));
    if (current === '/') break;
    current = dirname(current); final = false;
  }
  directories.reverse();
  return Object.freeze({ directories: Object.freeze(directories), endpoint: snapshot(await lstat(path), path, { endpoint: true }) });
}

async function assertCurrent(captured, completedExchange = false) {
  try {
    for (const directory of captured.directories) {
      if (!same(directory, snapshot(await lstat(directory.path), directory.path, { finalParent: directory.path === captured.directories.at(-1).path }))) {
        throw failure('endpoint_changed', true);
      }
    }
    let named;
    try { named = await lstat(captured.endpoint.path); }
    catch (error) {
      // An already-connected peer may retire its listening pathname after
      // draining the final reply. That does not change this Socket's peer.
      // Only the post-response EOF+close branch may accept ENOENT; every
      // ancestor was just rechecked, and replacements remain failures. This
      // never permits another connection, retry, or pre-dispatch missing path.
      if (completedExchange && error?.code === 'ENOENT') return;
      throw error;
    }
    if (!same(captured.endpoint, snapshot(named, captured.endpoint.path, { endpoint: true }))) {
      throw failure('endpoint_changed', true);
    }
  } catch (error) {
    if (error?.code === 'browser_kernel_private_broker_local_forward_endpoint_changed') throw error;
    throw failure('endpoint_changed', true);
  }
}

function signal(value) {
  if (types.isProxy(value) || typeof ABORTED !== 'function' || typeof ADD_ABORT !== 'function' || typeof REMOVE_ABORT !== 'function') invalid();
  let aborted;
  try { aborted = Reflect.apply(ABORTED, value, []); } catch { invalid(); }
  if (typeof aborted !== 'boolean') invalid();
  return Object.freeze({ value, aborted });
}

/**
 * Capture one private endpoint after broker readiness. `request` never parses
 * or rewrites the application wire; its returned Buffer is an owned response.
 */
export async function prepareBrowserKernelPrivateBrokerLocalForward(value) {
  if (arguments.length !== 1) invalid();
  const input = exact(value, ['socketPath', 'role']);
  const path = socketPath(input.socketPath);
  const role = typeof input.role === 'string' && Object.hasOwn(ROLES, input.role) ? ROLES[input.role] : null;
  if (!role) invalid();
  let identity;
  try { identity = await capture(path); } catch { invalid(); }
  let active = null, destroyed = false, destroyFlight = null;

  const destroy = () => {
    if (destroyFlight) return destroyFlight;
    destroyed = true;
    destroyFlight = (async () => { await active?.close(); })().finally(() => { destroyFlight = null; });
    return destroyFlight;
  };
  const retained = suffix => retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(
    failure(suffix, true), Object.freeze({ destroy }),
  );

  const request = async function request(bytes, abortSignal) {
    if (arguments.length !== 2 || destroyed || active !== null) invalid();
    const size = borrowedBytes(bytes, role.requestBytes), abort = signal(abortSignal);
    if (abort.aborted) throw failure('aborted');
    let socket = null, write = Buffer.from(bytes), response = [], responseBytes = 0, wrote = false;
    let writeDone = false, closed = false, ended = false, settled = false, succeeded = false, timer = null, removeAbort = null;
    let resolveClose, rejectResult;
    const closedPromise = new Promise(resolve => { resolveClose = resolve; });
    let resolveWrite;
    const writeReleased = new Promise(resolve => { resolveWrite = resolve; });
    const release = () => {
      if (!writeDone) return;
      write?.fill(0); write = null; resolveWrite();
    };
    const wipeResponse = () => { for (const item of response) item.fill(0); response = []; responseBytes = 0; };
    const finish = (error, result = null) => {
      if (settled) return;
      settled = true; clearTimeout(timer); removeAbort?.(); removeAbort = null;
      if (error) { wipeResponse(); rejectResult(error); }
      else resolveResult(result);
    };
    let resolveResult;
    const result = new Promise((resolve, reject) => { resolveResult = resolve; rejectResult = reject; });
    void result.catch(() => {});
    const close = async () => {
      if (!socket) { closed = true; resolveClose(); return Promise.all([closedPromise, writeReleased]); }
      if (closed) return Promise.all([closedPromise, writeReleased]);
      try { socket.destroy(); } catch {}
      return Promise.all([closedPromise, writeReleased]);
    };
    active = Object.freeze({ close });
    const abortNow = () => {
      // An abort tears down the real Socket. If bytes were accepted by Node,
      // the operation remains unknown even once cleanup is observed.
      const error = wrote ? retained('aborted') : failure('aborted');
      finish(error); void close();
    };
    try {
      await assertCurrent(identity);
      if (destroyed) throw failure('closed');
      socket = connect({ path });
      socket.once('error', () => { finish(wrote ? retained('transport') : failure('transport')); });
      socket.once('connect', () => {
        void assertCurrent(identity).then(() => {
          if (settled) return;
          wrote = true;
          const callback = error => {
            writeDone = true; release();
            if (error) { finish(retained('transport')); void close(); }
          };
          try {
            // Factor's receiver acts only after EOF. Control remains writable so
            // an ordinary coordinator server cannot lose its response to FIN.
            if (input.role === 'factor') socket.end(write, callback);
            else socket.write(write, callback);
          } catch { writeDone = true; release(); finish(retained('transport')); void close(); }
        }, error => { finish(error); void close(); });
      });
      socket.on('data', chunk => {
        try {
          if (settled || !Buffer.isBuffer(chunk) || ended || responseBytes + chunk.length > role.responseBytes) {
            finish(retained('response')); void close(); return;
          }
          const copy = Buffer.from(chunk); response.push(copy); responseBytes += copy.length;
        } finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
      });
      socket.once('end', () => { ended = true; });
      socket.once('close', () => {
        closed = true; resolveClose();
        if (settled) return;
        void (async () => {
          try {
            if (!ended || !writeDone || responseBytes < 1) throw wrote ? retained('transport') : failure('transport');
            await assertCurrent(identity, true);
            const output = Buffer.concat(response, responseBytes); wipeResponse(); finish(null, output);
          } catch (error) { finish(error); }
        })();
      });
      removeAbort = () => { try { Reflect.apply(REMOVE_ABORT, abort.value, ['abort', abortNow]); } catch {} };
      Reflect.apply(ADD_ABORT, abort.value, ['abort', abortNow, { once: true }]);
      let becameAborted;
      try { becameAborted = Reflect.apply(ABORTED, abort.value, []); } catch { invalid(); }
      if (becameAborted) abortNow();
      timer = setTimeout(() => { finish(wrote ? retained('deadline') : failure('deadline')); void close(); }, role.timeoutMs);
      const output = await result;
      succeeded = true;
      return output;
    } catch (error) {
      finish(error); void close();
      throw error;
    } finally {
      // A submitted Buffer belongs to Node until its actual callback. The
      // active exchange remains reachable through its callback/socket path.
      if (!wrote) { writeDone = true; release(); }
      const cleanup = close();
      if (succeeded) {
        try { await cleanup; } finally { if (active?.close === close) active = null; }
      } else {
        // Return the unknown outcome promptly, but keep the exact exchange and
        // any native-owned write Buffer alive for explicit retained cleanup.
        void cleanup.finally(() => { if (active?.close === close) active = null; });
      }
    }
  };

  return Object.freeze({ request, destroy });
}
