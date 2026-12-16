import { createServer, createConnection } from 'node:net';
import { chmod, chown, lstat, mkdir, rm } from 'node:fs/promises';
import { dirname } from 'node:path';
import { types } from 'node:util';
import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_CONNECTIONS = 256;
const RECOVERY_OWNERS = new WeakMap();
const SOURCE_OWNED_BRIDGES = new WeakSet();
const FUNCTION_BIND = Function.prototype.bind;
const ABORTED_GETTER = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')?.get;
const ADD_EVENT_LISTENER = EventTarget.prototype.addEventListener;
const REMOVE_EVENT_LISTENER = EventTarget.prototype.removeEventListener;
const PLATFORM_DATE_NOW = Date.now;
const OPTION_KEYS = new Set(['upstreamProxyUrl', 'connect', 'createServerPort', 'publishSocket',
  'clock', 'signal', 'ensureSocketDirectory', 'inspectSocket', 'removeSocket']);
const INJECTABLE_IO_OPTIONS = Object.freeze([
  'connect', 'createServerPort', 'publishSocket', 'ensureSocketDirectory',
  'inspectSocket', 'removeSocket', 'clock',
]);

export class BrowserKernelFirecrackerProxyBridgeError extends Error {
  constructor(code, message) {
    super(message); this.name = 'BrowserKernelFirecrackerProxyBridgeError'; this.code = code;
  }
}
function fail(code, message) { throw new BrowserKernelFirecrackerProxyBridgeError(code, message); }
function cleanupFailure(message, cause = undefined) {
  const error = new BrowserKernelFirecrackerProxyBridgeError(
    'browser_kernel_firecracker_proxy_bridge_cleanup_failed',
    message,
  );
  if (cause !== undefined) Object.defineProperty(error, 'cause', { value: cause });
  return error;
}
function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_firecracker_proxy_bridge_shape_invalid', field,
  });
}
function socketPath(value) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 100
    || !value.startsWith('/') || value.includes('\0') || value.endsWith('/')) {
    fail('browser_kernel_firecracker_proxy_bridge_path_invalid', 'proxy socket path is invalid');
  }
  return value;
}
function checkedRequest(value) {
  value = exact(value, ['schema', 'socketPath', 'launchRequestSha256', 'planSha256',
    'ownerUid', 'ownerGid', 'deadlineAtMs', 'browserAuthority'], 'proxy bridge request');
  if (value.schema !== 'apc-browser-kernel-firecracker-proxy-bridge-request.v1'
    || typeof value.launchRequestSha256 !== 'string' || !SHA256.test(value.launchRequestSha256)
    || typeof value.planSha256 !== 'string' || !SHA256.test(value.planSha256)
    || !Number.isSafeInteger(value.deadlineAtMs) || value.ownerUid !== 65_532
    || value.ownerGid !== 65_532 || value.browserAuthority !== false) {
    fail('browser_kernel_firecracker_proxy_bridge_shape_invalid', 'proxy bridge request is invalid');
  }
  return Object.freeze({ ...value, socketPath: socketPath(value.socketPath) });
}
function proxyEndpoint(value) {
  if (typeof value !== 'string') fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'upstream proxy URL is invalid');
  let url; try { url = new URL(value); } catch {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'upstream proxy URL is invalid');
  }
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.username
    || url.password || url.pathname !== '/' || url.search || url.hash) {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'upstream proxy must be numeric loopback HTTP');
  }
  const port = Number(url.port);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'upstream proxy port is invalid');
  }
  return Object.freeze({ host: '127.0.0.1', port });
}
function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', `${field} is not callable`);
  }
  return Reflect.apply(FUNCTION_BIND, value, [undefined]);
}
function invoke(port, args) {
  // Keep the port value boxed: resolving a promise with a hostile thenable
  // would otherwise invoke its then property after our snapshot boundary.
  return settleBrowserKernelPortValue(Reflect.apply(port, undefined, args));
}
function checkedOptions(value) {
  if (value === undefined) return Object.freeze({});
  const output = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_firecracker_proxy_bridge_configuration_invalid', field: 'proxy bridge options',
  });
  if (Object.keys(output).some(key => !OPTION_KEYS.has(key))) {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'proxy bridge options have an unknown field');
  }
  return output;
}
function option(options, name, fallback) { return Object.hasOwn(options, name) ? options[name] : fallback; }
async function publishSocketWithPlatformIo({ path, uid, gid }) {
  // Restrict the socket while the owner can still chmod without CAP_FOWNER.
  // Transfer ownership only after private permissions have been established.
  await chmod(path, 0o600); await chown(path, uid, gid);
}
function checkedSignal(value) {
  if (value === undefined) return null;
  if (types.isProxy(value) || typeof ABORTED_GETTER !== 'function'
    || typeof ADD_EVENT_LISTENER !== 'function' || typeof REMOVE_EVENT_LISTENER !== 'function') {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'proxy bridge signal is invalid');
  }
  try { Reflect.apply(ABORTED_GETTER, value, []); } catch {
    fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'proxy bridge signal is invalid');
  }
  return Object.freeze({
    aborted() { return Reflect.apply(ABORTED_GETTER, value, []); },
    add(listener) { Reflect.apply(ADD_EVENT_LISTENER, value, ['abort', listener, { once: true }]); },
    remove(listener) { Reflect.apply(REMOVE_EVENT_LISTENER, value, ['abort', listener]); },
  });
}
function now(clock) {
  const value = Reflect.apply(clock, undefined, []);
  if (!Number.isSafeInteger(value) || value < 0) fail('browser_kernel_firecracker_proxy_bridge_configuration_invalid', 'proxy bridge clock is invalid');
  return value;
}
function inactive(request, signal, clock) {
  if (signal?.aborted()) return new BrowserKernelFirecrackerProxyBridgeError(
    'browser_kernel_firecracker_proxy_bridge_cancelled', 'private proxy bridge was cancelled');
  if (request.deadlineAtMs <= now(clock)) return new BrowserKernelFirecrackerProxyBridgeError(
    'browser_kernel_firecracker_proxy_bridge_deadline_expired', 'private proxy bridge deadline expired');
  return null;
}
function assertActive(request, signal, clock) { const error = inactive(request, signal, clock); if (error) throw error; }
function resource(value, methods, field, code = 'browser_kernel_firecracker_proxy_bridge_configuration_invalid') {
  return snapshotBrowserKernelResourceRecord(value, { methods }, { fail, code, field });
}
function cancellable(stage, request, signal, clock, cancel) {
  return new Promise((resolve, reject) => {
    let settled = false; let timer = null;
    const finish = (action, value) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      if (signal) signal.remove(onAbort);
      action(value);
    };
    const stop = () => {
      const error = inactive(request, signal, clock);
      if (!error) return;
      try { cancel(); } catch { /* retained owner retries cleanup */ }
      finish(reject, error);
    };
    const onAbort = () => stop();
    const first = inactive(request, signal, clock);
    if (first) { try { cancel(); } catch { /* retained owner retries cleanup */ } finish(reject, first); return; }
    if (signal) signal.add(onAbort);
    timer = setTimeout(() => {
      // The elapsed timer is itself the deadline. A frozen or rolled-back
      // wall clock must not leave this wait permanently unsettled.
      try { cancel(); } catch { /* retained owner retries cleanup */ }
      finish(reject, new BrowserKernelFirecrackerProxyBridgeError(
        'browser_kernel_firecracker_proxy_bridge_deadline_expired', 'private proxy bridge deadline expired',
      ));
    }, Math.max(0, request.deadlineAtMs - now(clock)));
    stage.then(value => {
      const error = inactive(request, signal, clock);
      if (error) { try { cancel(); } catch { /* retained owner retries cleanup */ } finish(reject, error); } else finish(resolve, value);
    }, error => finish(reject, error));
  });
}
function listen(server, path, request, signal, clock, onListening) {
  let stopped = false;
  const stop = () => { stopped = true; try { server.close(() => {}); } catch { /* later owner retry */ } };
  const stage = new Promise((resolve, reject) => {
    const onError = error => { server.off('listening', onListeningEvent); reject(error); };
    const onListeningEvent = () => {
      server.off('error', onError); onListening();
      if (stopped) { stop(); reject(new Error('listen settled after cancellation')); } else resolve();
    };
    server.once('error', onError); server.once('listening', onListeningEvent);
    try { server.listen(path); } catch (error) {
      server.off('error', onError); server.off('listening', onListeningEvent); reject(error);
    }
  });
  return Object.freeze({ stage, wait: cancellable(stage, request, signal, clock, stop) });
}

/** Returns the retained private cleanup owner for a failed bridge startup. */
export function browserKernelFirecrackerProxyBridgeRecoveryOwner(error) {
  return error && (typeof error === 'object' || typeof error === 'function') ? RECOVERY_OWNERS.get(error) ?? null : null;
}

/**
 * Private UDS-to-fixed-numeric-loopback bridge. It never parses traffic or owns
 * policy; all cancellation and failed-start cleanup remains with this owner.
 */
export async function createBrowserKernelFirecrackerProxyBridge(requestValue, optionsValue = undefined) {
  const request = checkedRequest(requestValue);
  const options = checkedOptions(optionsValue);
  const sourceOwned = INJECTABLE_IO_OPTIONS.every(key => !Object.hasOwn(options, key));
  const upstream = proxyEndpoint(option(options, 'upstreamProxyUrl', undefined));
  const connect = callable(option(options, 'connect', createConnection), 'proxy bridge connect port');
  const createServerPort = callable(option(options, 'createServerPort', createServer), 'proxy bridge server factory');
  const publishSocket = callable(option(options, 'publishSocket', publishSocketWithPlatformIo), 'proxy bridge publication port');
  const ensureSocketDirectory = callable(option(options, 'ensureSocketDirectory', mkdir), 'proxy bridge mkdir port');
  const inspectSocket = callable(option(options, 'inspectSocket', lstat), 'proxy bridge lstat port');
  const removeSocket = callable(option(options, 'removeSocket', rm), 'proxy bridge rm port');
  const clock = callable(option(options, 'clock', PLATFORM_DATE_NOW), 'proxy bridge clock');
  const signal = checkedSignal(option(options, 'signal', undefined));
  assertActive(request, signal, clock);
  await invoke(ensureSocketDirectory, [dirname(request.socketPath), { recursive: true, mode: 0o700 }]);
  try {
    await invoke(inspectSocket, [request.socketPath]);
    fail('browser_kernel_firecracker_proxy_bridge_path_reused', 'proxy socket path already exists');
  } catch (error) {
    if (error instanceof BrowserKernelFirecrackerProxyBridgeError) throw error;
    if (error?.code !== 'ENOENT') fail('browser_kernel_firecracker_proxy_bridge_path_invalid', 'proxy socket path cannot be inspected');
  }
  assertActive(request, signal, clock);

  const sockets = new Set();
  let accepted = 0; let rejected = 0; let serverStarted = false;
  let pathOwned = false; let pathOwnedEver = false; let ownedPathRemoved = false;
  let closing = false; let closed = false; let pendingStages = 0; let cleanupFlight = null; let server;
  const destroySockets = () => {
    let firstError = null;
    for (const socket of sockets) {
      try { socket.destroy(); } catch (error) { firstError ??= error; }
    }
    return firstError;
  };
  const removePath = async () => {
    if (!pathOwned) return;
    await invoke(removeSocket, [request.socketPath, { force: true }]);
    try {
      await invoke(inspectSocket, [request.socketPath]);
      fail('browser_kernel_firecracker_proxy_bridge_cleanup_unproved', 'proxy socket path remains after cleanup');
    } catch (error) {
      if (error instanceof BrowserKernelFirecrackerProxyBridgeError) throw error;
      if (error?.code !== 'ENOENT') throw error;
    }
    pathOwned = false;
    ownedPathRemoved = true;
  };
  const closeServer = async () => {
    if (!serverStarted) return;
    await new Promise((resolve, reject) => {
      try { server.close(error => error && error.code !== 'ERR_SERVER_NOT_RUNNING' ? reject(error) : resolve()); } catch (error) { reject(error); }
    });
    serverStarted = false;
  };
  const cleanup = async () => {
    if (closed) return;
    if (cleanupFlight) return cleanupFlight;
    cleanupFlight = (async () => {
      closing = true; let firstError = destroySockets();
      try { await closeServer(); } catch (error) { firstError ??= error; }
      // Socket close notifications are queued after destroy(); retain the
      // resources through one bounded event-loop turn before deciding whether
      // teardown is proved. A later close remains an explicit retry.
      if (!firstError && sockets.size !== 0) await new Promise(resolve => setTimeout(resolve, 0));
      if (!firstError && sockets.size !== 0) {
        firstError = new BrowserKernelFirecrackerProxyBridgeError(
          'browser_kernel_firecracker_proxy_bridge_cleanup_unproved',
          'proxy socket teardown remains unproved',
        );
      }
      if (!firstError) {
        try { await removePath(); } catch (error) { firstError ??= error; }
      }
      if (!firstError && pendingStages === 0) { closed = true; return; }
      if (firstError) throw cleanupFailure('private proxy bridge cleanup failed', firstError);
      fail('browser_kernel_firecracker_proxy_bridge_cleanup_unproved', 'proxy bridge startup remains unsettled');
    })().finally(() => { if (!closed) cleanupFlight = null; });
    return cleanupFlight;
  };
  const recoveryOwner = Object.freeze({
    async destroy() { await cleanup(); },
    async attestClosed() {
      if (!closed || !pathOwnedEver || !ownedPathRemoved || serverStarted || sockets.size !== 0) return false;
      try { await invoke(inspectSocket, [request.socketPath]); return false; } catch (error) { return error?.code === 'ENOENT'; }
    },
  });
  const track = stage => {
    pendingStages += 1;
    stage.then(() => { pendingStages -= 1; if (closing && !closed) void cleanup().catch(() => {}); },
      () => { pendingStages -= 1; if (closing && !closed) void cleanup().catch(() => {}); });
    return stage;
  };
  const rawServer = (await invoke(createServerPort, [guestValue => {
    let guest;
    try { guest = resource(guestValue, ['destroy', 'once', 'pipe'], 'guest proxy socket'); } catch { return; }
    if (closing || sockets.size >= MAX_CONNECTIONS) { rejected += 1; guest.destroy(); return; }
    let upstreamSocket; let upstreamRaw;
    try {
      upstreamRaw = Reflect.apply(connect, undefined, [{ host: upstream.host, port: upstream.port }]);
      upstreamSocket = resource(upstreamRaw,
        ['destroy', 'once', 'pipe'], 'upstream proxy socket');
    } catch { rejected += 1; guest.destroy(); return; }
    accepted += 1; sockets.add(guest); sockets.add(upstreamSocket);
    const destroyPair = () => {
      try { guest.destroy(); } catch { /* terminal socket */ }
      try { upstreamSocket.destroy(); } catch { /* terminal socket */ }
    };
    guest.once('error', destroyPair); upstreamSocket.once('error', destroyPair);
    guest.once('close', () => { sockets.delete(guest); destroyPair(); });
    upstreamSocket.once('close', () => { sockets.delete(upstreamSocket); destroyPair(); });
    // Node stream piping requires the concrete peer (it reads stream internals);
    // both peers were captured above before any method is invoked.
    guest.pipe(upstreamRaw); upstreamSocket.pipe(guestValue);
  }])).value;
  server = resource(rawServer, ['listen', 'once', 'off', 'close'], 'proxy bridge server port');
  try {
    const listening = listen(server, request.socketPath, request, signal, clock, () => {
      serverStarted = true; pathOwned = true; pathOwnedEver = true;
    });
    track(listening.stage);
    await listening.wait;
    assertActive(request, signal, clock);
    await cancellable(track(invoke(publishSocket, [{ path: request.socketPath, uid: request.ownerUid, gid: request.ownerGid }])),
      request, signal, clock, () => {});
    assertActive(request, signal, clock);
    const stat = resource((await invoke(inspectSocket, [request.socketPath])).value, ['isSocket', 'isSymbolicLink'],
      'published proxy socket metadata', 'browser_kernel_firecracker_proxy_bridge_path_invalid');
    assertActive(request, signal, clock);
    if (!Reflect.apply(stat.isSocket, undefined, []) || Reflect.apply(stat.isSymbolicLink, undefined, [])) {
      fail('browser_kernel_firecracker_proxy_bridge_path_invalid', 'published proxy path is not a socket');
    }
  } catch (cause) {
    let cleanupCause = null;
    try { await cleanup(); } catch (error) { cleanupCause = error; }
    const error = new BrowserKernelFirecrackerProxyBridgeError(
      'browser_kernel_firecracker_proxy_bridge_listen_failed', 'private proxy bridge failed to listen');
    Object.defineProperty(error, 'cause', { value: cause });
    if (cleanupCause) Object.defineProperty(error, 'cleanupCause', { value: cleanupCause });
    if (!closed) RECOVERY_OWNERS.set(error, recoveryOwner);
    throw error;
  }
  const bridge = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-proxy-bridge.v1', socketPath: request.socketPath, planSha256: request.planSha256,
    async close() { await cleanup(); },
    async attestClosed() { return recoveryOwner.attestClosed(); },
    snapshot() { return Object.freeze({ accepted, rejected, openSockets: sockets.size, closed }); },
  });
  if (sourceOwned) SOURCE_OWNED_BRIDGES.add(bridge);
  return bridge;
}
/** True only for an exact successfully-created bridge with platform I/O. */
export function isSourceOwnedBrowserKernelFirecrackerProxyBridge(value) {
  return Boolean(value && typeof value === 'object' && SOURCE_OWNED_BRIDGES.has(value));
}
export function browserKernelFirecrackerProxyBridgeVersion() { return 'b4-browser-kernel-firecracker-proxy-bridge-v1'; }
