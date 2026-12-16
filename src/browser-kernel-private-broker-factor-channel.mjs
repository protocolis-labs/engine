// Private, local-only factor handoff.  This is intentionally a one-frame
// Unix-domain protocol: no callback, browser object, broker result, or retry
// authority crosses this boundary.
import { connect, createServer } from 'node:net';
import { chmod, lstat } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';

import { BrowserKernelOneTimeFactorCustody } from './browser-kernel-custody.mjs';
import { createBrowserKernelPrivateBrokerFactorAcknowledgement,
  createBrowserKernelPrivateBrokerFactorRequest,
  readBrowserKernelPrivateBrokerFactorAcknowledgement,
  readBrowserKernelPrivateBrokerFactorRequest } from './browser-kernel-private-broker-factor-wire.mjs';
import { readBrowserKernelPrivateInstalledCoordinatorBinding,
  stageBrowserKernelPrivateInstalledCoordinatorFactor } from './browser-kernel-private-installed-coordinator.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const CODE = 'browser_kernel_private_broker_factor_channel_invalid';
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_PATH_BYTES = 96;
const MAX_FRAME_BYTES = 512;
const MAX_ACK_BYTES = 384;
const MAX_CONNECTIONS = 4;
const MAX_LIFETIME_MS = 300_000;
const CONNECTION_TIMEOUT_MS = 5_000;
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const failure = code => Object.assign(new Error('private broker factor channel failed'), { code: code || CODE });
const same = (left, right) => left.dev === right.dev && left.ino === right.ino && left.uid === right.uid && left.mode === right.mode;
const sameIdentity = (left, right) => left.dev === right.dev && left.ino === right.ino && left.uid === right.uid;

function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) throw failure();
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some(key => typeof key !== 'string' || !keys.includes(key))) throw failure();
  const output = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) throw failure();
    output[key] = descriptor.value;
  }
  return output;
}
function socketPath(value) {
  if (typeof value !== 'string' || value.includes('\0') || !isAbsolute(value) || resolve(value) !== value
    || value.endsWith('/') || Buffer.byteLength(value, 'utf8') > MAX_PATH_BYTES) throw failure();
  return value;
}
function bytes(value, minimum = 0, maximum = minimum) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) throw failure();
  const length = Reflect.apply(BYTE_LENGTH, value, []), keys = Reflect.ownKeys(value);
  if (length < minimum || length > maximum || keys.length !== length || keys.some((item, index) => item !== String(index))) throw failure();
  return Buffer.from(value);
}
function key(value) { return bytes(value, 32, 32); }
function now() { const value = Date.now(); if (!Number.isSafeInteger(value) || value < 0) throw failure(); return value; }
function binding(value) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype
    || Reflect.ownKeys(value).length !== 2 || typeof value.flowId !== 'string'
    || typeof value.ownerGenerationSha256 !== 'string' || !SHA256.test(value.ownerGenerationSha256)) throw failure();
  return Object.freeze({ flowId: value.flowId, ownerGenerationSha256: value.ownerGenerationSha256 });
}
async function privateParent(path) {
  let parent;
  try { parent = await lstat(dirname(path)); } catch { throw failure(); }
  if (!parent.isDirectory() || parent.isSymbolicLink() || parent.uid !== process.getuid() || (parent.mode & 0o077) !== 0) throw failure();
  return Object.freeze({ dev: parent.dev, ino: parent.ino, uid: parent.uid, mode: parent.mode });
}
async function absent(path) {
  try { await lstat(path); throw failure(); }
  catch (error) { if (error?.code !== 'ENOENT') { if (error?.code === CODE) throw error; throw failure(); } }
}
function closeSocket(socket) { try { socket.destroy(); } catch { /* local cleanup only */ } }
function waitClosed(socket) {
  if (!socket || socket.closed) return Promise.resolve();
  return new Promise(resolvePromise => socket.once('close', resolvePromise));
}
function listen(server, path) {
  return new Promise((resolvePromise, reject) => {
    const onError = error => { server.off('listening', onListening); reject(error); };
    const onListening = () => { server.off('error', onError); resolvePromise(); };
    server.once('error', onError); server.once('listening', onListening); server.listen(path);
  });
}
function closeServer(server) {
  return new Promise((resolvePromise, reject) => server.close(error => error ? reject(error) : resolvePromise()));
}
function endFrame(socket, frame) {
  return new Promise((resolvePromise, reject) => {
    let done = false;
    const finish = error => { if (done) return; done = true; socket.off('error', onError); socket.off('close', onClose); error ? reject(error) : resolvePromise(); };
    const onError = () => finish(failure('browser_kernel_private_broker_factor_channel_ambiguous'));
    const onClose = () => finish(failure('browser_kernel_private_broker_factor_channel_ambiguous'));
    socket.once('error', onError); socket.once('close', onClose);
    try { socket.end(frame, () => finish()); } catch { finish(failure('browser_kernel_private_broker_factor_channel_ambiguous')); }
  });
}

/** Starts a private owner-only Unix socket.  Its `close` is conservative when
 * another process has replaced the socket pathname: it refuses rather than
 * risking removal of the replacement. */
export async function startBrowserKernelPrivateBrokerFactorChannel(value) {
  if (arguments.length !== 1) throw failure();
  const input = exact(value, ['socketPath', 'key', 'coordinator']);
  const path = socketPath(input.socketPath);
  let keyBytes = null, coordinatorBinding, parent;
  try {
    keyBytes = key(input.key);
    coordinatorBinding = binding(readBrowserKernelPrivateInstalledCoordinatorBinding(input.coordinator));
    parent = await privateParent(path); await absent(path);
  } catch (error) { keyBytes?.fill(0); throw error; }
  let server = null, ownSocket = null, stopping = false, closed = false, closing = null, totalConnections = 0;
  const sockets = new Set(), burnedRequests = new Set(), burnedSlots = new Set(), inFlight = new Set();
  const lifetime = setTimeout(() => { void close().catch(() => {}); }, MAX_LIFETIME_MS);
  lifetime.unref();
  const reject = socket => { closeSocket(socket); };
  const receive = socket => {
    if (stopping || totalConnections > MAX_CONNECTIONS) return reject(socket);
    let chunks = [], size = 0, settled = false;
    const clear = () => { for (const item of chunks) item.fill(0); chunks = []; };
    const finish = async () => {
      if (settled) return; settled = true;
      let frame = null, decoded = null, custody = null, ack = null;
      try {
        frame = Buffer.concat(chunks, size); clear();
        decoded = readBrowserKernelPrivateBrokerFactorRequest(frame, { key: keyBytes });
        const current = now();
        if (decoded.flowId !== coordinatorBinding.flowId || decoded.ownerGenerationSha256 !== coordinatorBinding.ownerGenerationSha256
          || decoded.expiresAtMs <= current || decoded.expiresAtMs > current + MAX_LIFETIME_MS
          || burnedRequests.has(decoded.requestId) || burnedSlots.has(decoded.slotId)) throw failure();
        // Burn before awaiting stage admission.  A lost acknowledgement is an
        // unknown delivery outcome, never an invitation to resend the value.
        burnedRequests.add(decoded.requestId); burnedSlots.add(decoded.slotId);
        custody = new BrowserKernelOneTimeFactorCustody({ factorBytes: decoded.factorBytes,
          slot: { grantSlotId: decoded.slotId, grantClass: 'otp' }, expiresAtMs: decoded.expiresAtMs });
        decoded.factorBytes.fill(0);
        await stageBrowserKernelPrivateInstalledCoordinatorFactor(input.coordinator, {
          flowId: decoded.flowId, challengeSha256: decoded.challengeSha256, factorRef: decoded.factorRef,
          factorCustody: custody, expiresAtMs: decoded.expiresAtMs,
        });
        custody = null; // coordinator accepted one-use custody ownership.
        if (stopping) throw failure();
        ack = createBrowserKernelPrivateBrokerFactorAcknowledgement({ key: keyBytes, requestId: decoded.requestId,
          flowId: decoded.flowId, challengeSha256: decoded.challengeSha256,
          ownerGenerationSha256: decoded.ownerGenerationSha256, factorRef: decoded.factorRef,
          slotId: decoded.slotId, expiresAtMs: decoded.expiresAtMs });
        await endFrame(socket, ack);
      } catch { reject(socket); }
      finally {
        frame?.fill(0); decoded?.factorBytes?.fill(0); ack?.fill(0);
        try { custody?.destroy(); } catch { /* best-effort local value erasure */ }
      }
    };
    const deadline = performance.now() + CONNECTION_TIMEOUT_MS;
    const timeout = setTimeout(() => { settled = true; clear(); reject(socket); }, CONNECTION_TIMEOUT_MS); timeout.unref();
    socket.on('data', chunk => {
      try {
        if (settled || performance.now() >= deadline || !Buffer.isBuffer(chunk) || size + chunk.length > MAX_FRAME_BYTES) { settled = true; clear(); reject(socket); return; }
        const copy = Buffer.from(chunk); chunks.push(copy); size += copy.length;
      } finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
    });
    socket.once('end', () => { const work = finish(); inFlight.add(work); void work.finally(() => inFlight.delete(work)); });
    socket.once('error', () => { settled = true; clear(); });
    socket.once('close', () => { clearTimeout(timeout); clear(); sockets.delete(socket); });
  };
  server = createServer({ allowHalfOpen: true }, socket => {
    totalConnections += 1; sockets.add(socket);
    if (totalConnections > MAX_CONNECTIONS || closed) { reject(socket); return; }
    receive(socket);
  });
  const retainFailedStart = () => {
    const destroy = async () => {
      if (!server?.listening) { keyBytes.fill(0); return; }
      // An unknown pre-chmod/post-listen inode is never safe to unlink. Keep
      // this exact listener reachable rather than pretending it was retired.
      if (!ownSocket) throw failure('browser_kernel_private_broker_factor_channel_cleanup_pending');
      let current;
      try { current = await lstat(path); } catch { throw failure('browser_kernel_private_broker_factor_channel_cleanup_pending'); }
      if (!same(current, ownSocket)) throw failure('browser_kernel_private_broker_factor_channel_cleanup_pending');
      await closeServer(server); keyBytes.fill(0);
    };
    return retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(
      failure('browser_kernel_private_broker_factor_channel_cleanup_pending'), Object.freeze({ destroy }),
    );
  };
  try {
    await listen(server, path);
    // Capture identity immediately after listen, before any post-bind await.
    // Later validation may fail, but recovery can still distinguish this inode
    // from a replacement and safely retry only against the exact object.
    const candidate = await lstat(path);
    if (!candidate.isSocket() || candidate.isSymbolicLink() || candidate.uid !== process.getuid()) throw failure();
    ownSocket = Object.freeze({ dev: candidate.dev, ino: candidate.ino, uid: candidate.uid, mode: candidate.mode });
    await chmod(path, 0o600);
    const afterParent = await privateParent(path), afterSocket = await lstat(path);
    if (!same(parent, afterParent) || !sameIdentity(ownSocket, afterSocket)) throw failure();
    ownSocket = Object.freeze({ dev: afterSocket.dev, ino: afterSocket.ino, uid: afterSocket.uid, mode: afterSocket.mode });
  } catch (error) {
    stopping = true; clearTimeout(lifetime); for (const socket of sockets) reject(socket);
    if (inFlight.size) await Promise.allSettled([...inFlight]);
    keyBytes.fill(0);
    // A Unix Server close unlinks its configured path. Close only after the
    // pathname still names the inode we created; never erase a replacement.
    let retired = false;
    try {
      const current = ownSocket ? await lstat(path) : null;
      if (server.listening && current && same(current, ownSocket)) { await closeServer(server); retired = true; }
    } catch { /* recovery below retains the exact server closure */ }
    if (retired || !server.listening) throw failure();
    throw retainFailedStart();
  }
  const close = async () => {
    if (closed) return;
    if (closing) return closing;
    closing = (async () => {
      stopping = true; clearTimeout(lifetime); for (const socket of sockets) reject(socket);
      if (inFlight.size) await Promise.allSettled([...inFlight]);
      // `net.Server.close()` unlinks its bound pathname.  Never invoke it if
      // identity drift makes that unlink capable of deleting another object.
      let current;
      try { current = await lstat(path); } catch { throw failure('browser_kernel_private_broker_factor_channel_close_uncertain'); }
      if (!same(current, ownSocket)) throw failure('browser_kernel_private_broker_factor_channel_close_uncertain');
      await closeServer(server);
      keyBytes.fill(0); closed = true;
    })().finally(() => { closing = null; });
    return closing;
  };
  return Object.freeze({ close });
}

/** Delivers exactly once.  Any connection/write/read loss is reported as an
 * ambiguous local failure and is never retried here. */
export async function deliverBrowserKernelPrivateBrokerFactor(value) {
  if (arguments.length !== 1) throw failure();
  const input = exact(value, ['socketPath', 'key', 'requestId', 'flowId', 'challengeSha256', 'ownerGenerationSha256', 'factorRef', 'slotId', 'expiresAtMs', 'factorBytes']);
  const path = socketPath(input.socketPath);
  let keyBytes = null, factorBytes = null, frame = null, socket = null, response = [], responseBytes = 0;
  // The codec's exact record deliberately excludes the local pathname.
  const { socketPath: _socketPath, factorBytes: _factorBytes, ...request } = input;
  try { keyBytes = key(input.key); factorBytes = bytes(input.factorBytes, 4, 16); await privateParent(path); frame = createBrowserKernelPrivateBrokerFactorRequest({ ...request, key: keyBytes, factorBytes }); }
  catch (error) { keyBytes?.fill(0); factorBytes?.fill(0); throw error?.code ? error : failure('browser_kernel_private_broker_factor_channel_ambiguous'); }
  try {
    const acknowledgement = await new Promise((resolvePromise, reject) => {
      let settled = false;
      const deadline = setTimeout(() => done(failure('browser_kernel_private_broker_factor_channel_ambiguous')), CONNECTION_TIMEOUT_MS); deadline.unref();
      const done = (error, result) => { if (settled) return; settled = true; clearTimeout(deadline); if (error) reject(error); else resolvePromise(result); };
      socket = connect(path);
      socket.once('error', () => done(failure('browser_kernel_private_broker_factor_channel_ambiguous')));
      socket.once('close', () => { if (!settled) done(failure('browser_kernel_private_broker_factor_channel_ambiguous')); });
      socket.on('data', chunk => {
        try {
          if (settled || !Buffer.isBuffer(chunk) || responseBytes + chunk.length > MAX_ACK_BYTES) return done(failure('browser_kernel_private_broker_factor_channel_ambiguous'));
          const copy = Buffer.from(chunk); response.push(copy); responseBytes += copy.length;
        } finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
      });
      socket.once('end', () => {
        let joined = null;
        try { joined = Buffer.concat(response, responseBytes); done(null, readBrowserKernelPrivateBrokerFactorAcknowledgement(joined, {
          key: keyBytes, requestId: input.requestId, flowId: input.flowId, challengeSha256: input.challengeSha256,
          ownerGenerationSha256: input.ownerGenerationSha256, factorRef: input.factorRef, slotId: input.slotId,
          expiresAtMs: input.expiresAtMs,
        })); }
        catch { done(failure('browser_kernel_private_broker_factor_channel_ambiguous')); }
        finally { joined?.fill(0); }
      });
      socket.once('connect', () => { void endFrame(socket, frame).catch(error => done(error)); });
    });
    if (acknowledgement.requestId !== input.requestId || acknowledgement.flowId !== input.flowId || acknowledgement.expiresAtMs !== input.expiresAtMs) throw failure('browser_kernel_private_broker_factor_channel_ambiguous');
    return acknowledgement;
  } catch (error) { throw error?.code ? error : failure('browser_kernel_private_broker_factor_channel_ambiguous'); }
  finally { const closed = waitClosed(socket); closeSocket(socket); await closed; frame?.fill(0); keyBytes?.fill(0); factorBytes?.fill(0); for (const item of response) item.fill(0); response = []; }
}
