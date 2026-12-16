// Private, in-process host endpoint pair for an already prepared broker
// session. This binds no authority to a Unix peer: it only preserves the two
// original local wire contracts until the already-owned carrier accepts them.
// The trusted producer must exclusively own the fresh 0700 endpoint directory.
// Path checks detect observed drift; they are not atomic protection against a
// hostile same-UID actor racing chmod or Node's pathname-unlinking server.close.
// A bound listener whose inode was never observed remains quarantined in its
// retained cleanup owner, not something a retry may guess safe to unlink.
import { chmod, lstat } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { dirname } from 'node:path';
import { types } from 'node:util';

import { snapshotBrowserKernelPrivateBrokerBridgeBinding } from './browser-kernel-private-broker-bridge-binding.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const CONTROL_MAX = 1024 * 1024, FACTOR_MAX = 512, CONTROL_RESPONSE_MAX = 1024 * 1024, FACTOR_RESPONSE_MAX = 384;
const TIMEOUTS = Object.freeze({ control: 180000, factor: 5000 });
const MAX_LIVE_CONNECTIONS = 8, FRAME_TIMEOUT_MS = 5000;
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const failure = suffix => Object.assign(new Error('private broker host endpoints failed'), {
  code: `browser_kernel_private_broker_host_endpoints_${suffix}`, state: 'unknown', automaticRedispatch: false,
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

function ordinaryBytes(value, maximum) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) invalid();
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  if (!Number.isSafeInteger(length) || length < 1 || length > maximum || Reflect.ownKeys(value).length !== length) invalid();
  return length;
}

function currentUid() {
  if (typeof process.getuid !== 'function') invalid();
  const value = process.getuid();
  if (!Number.isSafeInteger(value) || value < 0) invalid();
  return value;
}

function same(left, right) {
  return left.path === right.path && left.dev === right.dev && left.ino === right.ino
    && left.uid === right.uid && left.mode === right.mode;
}

function directorySnapshot(stat, path, final) {
  const mode = stat?.mode & 0o777, uid = currentUid();
  if (!stat?.isDirectory?.() || stat.isSymbolicLink?.() || !Number.isSafeInteger(stat.dev) || !Number.isSafeInteger(stat.ino)
    || stat.dev < 0 || stat.ino < 1 || ![0, uid].includes(stat.uid) || !Number.isSafeInteger(mode)
    || (final ? stat.uid !== uid || mode !== 0o700 : (mode & 0o022) !== 0)) invalid();
  return Object.freeze({ path, dev: stat.dev, ino: stat.ino, uid: stat.uid, mode });
}

function endpointSnapshot(stat, path) {
  const mode = stat?.mode & 0o777, uid = currentUid();
  if (!stat?.isSocket?.() || stat.isSymbolicLink?.() || !Number.isSafeInteger(stat.dev) || !Number.isSafeInteger(stat.ino)
    || stat.dev < 0 || stat.ino < 1 || stat.uid !== uid || mode !== 0o600) invalid();
  return Object.freeze({ path, dev: stat.dev, ino: stat.ino, uid: stat.uid, mode });
}

function endpointCandidate(stat, path) {
  const uid = currentUid();
  if (!stat?.isSocket?.() || stat.isSymbolicLink?.() || !Number.isSafeInteger(stat.dev) || !Number.isSafeInteger(stat.ino)
    || stat.dev < 0 || stat.ino < 1 || stat.uid !== uid || !Number.isSafeInteger(stat.mode)) invalid();
  return Object.freeze({ path, dev: stat.dev, ino: stat.ino, uid: stat.uid, mode: stat.mode & 0o777 });
}

function assertMacAcl(path, { directory, allowDenyOnly = false }) {
  if (process.platform !== 'darwin') return;
  const result = spawnSync('/bin/ls', ['-ledn', '--', path], {
    encoding: 'utf8', shell: false, timeout: 3000, maxBuffer: 16 * 1024,
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (!result || result.status !== 0 || result.signal !== null || result.error !== undefined
    || typeof result.stdout !== 'string' || typeof result.stderr !== 'string' || result.stderr !== '') invalid();
  const lines = result.stdout.split('\n');
  if (lines.length < 2 || lines.at(-1) !== '' || lines[0].length < 11 || /\r/u.test(result.stdout)
    || /[\x00-\x1f\x7f]/u.test(lines[0]) || /[\x00-\x1f\x7f]/u.test(path)
    || lines[0][0] !== (directory ? 'd' : 's') || !lines[0].endsWith(` ${path}`)) invalid();
  const permission = lines[0].split(/ +/u)[0];
  if (!/^[ds][r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][@+]?$/u.test(permission)) invalid();
  const hasAcl = permission.endsWith('+');
  if (!hasAcl && lines.length === 2) return;
  // macOS can display `@` for xattrs even when ACL rows follow, so rows—not
  // only the single mode marker—decide whether the narrow deny-only rule runs.
  if (!allowDenyOnly || lines.length < 3) invalid();
  for (const line of lines.slice(1, -1)) {
    // A private user home may have the standard everyone deny-delete ACL. It
    // grants no traversal/read/write right and cannot replace the final owned
    // 0700 directory or either no-ACL socket endpoint.
    if (!/^\s*\d+:\s+[^\s]+\s+deny\s+delete$/u.test(line)) invalid();
  }
}

async function parentChain(path) {
  const records = [];
  let current = dirname(path), final = true;
  for (;;) {
    records.push(directorySnapshot(await lstat(current), current, final));
    if (current === '/') break;
    current = dirname(current); final = false;
  }
  return Object.freeze(records.reverse());
}

async function absent(path) {
  try { await lstat(path); invalid(); }
  catch (error) { if (error?.code !== 'ENOENT') { if (error?.code === 'browser_kernel_private_broker_host_endpoints_invalid') throw error; invalid(); } }
}

async function assertChain(records) {
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index], now = directorySnapshot(await lstat(record.path), record.path, index === records.length - 1);
    if (!same(record, now)) throw failure('path_changed');
    assertMacAcl(record.path, { directory: true, allowDenyOnly: index !== records.length - 1 });
  }
}

async function assertEndpoint(endpoint, identity, chain) {
  const now = endpointSnapshot(await lstat(endpoint.path), endpoint.path);
  if (!same(identity, now)) throw failure('endpoint_changed');
  assertMacAcl(endpoint.path, { directory: false }); await assertChain(chain);
}

function closeServer(server) {
  return new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
}

function writeEnd(socket, bytes) {
  let resolveWrite, rejectWrite;
  const done = new Promise((resolve, reject) => { resolveWrite = resolve; rejectWrite = reject; });
  try {
    socket.end(bytes, error => { bytes.fill(0); if (error) rejectWrite(error); else resolveWrite(); });
  } catch (error) { bytes.fill(0); rejectWrite(error); }
  return done;
}

/** Prepares two exact local endpoints. `enable()` deliberately has no input
 * and is the sole admission transition after the caller's carrier activation. */
export async function prepareBrowserKernelPrivateBrokerHostEndpoints(value) {
  if (arguments.length !== 1) invalid();
  const input = exact(value, ['binding', 'request']);
  let binding;
  try { binding = snapshotBrowserKernelPrivateBrokerBridgeBinding(input.binding); } catch { invalid(); }
  // Capture this capability before any awaited filesystem operation. `exact()`
  // proves the initial record shape, not that a caller will leave its ordinary
  // data property alone after preparation starts.
  const request = input.request;
  if (typeof request !== 'function' || types.isProxy(request)) invalid();
  const controlPath = binding.hostBootstrap.coordinatorOptions.socketPath;
  const factorPath = binding.hostBootstrap.factorSocketPath;
  if (controlPath === factorPath) invalid();
  const endpoints = Object.freeze([{ role: 'control', path: controlPath, maximum: CONTROL_MAX, responseMaximum: CONTROL_RESPONSE_MAX },
    { role: 'factor', path: factorPath, maximum: FACTOR_MAX, responseMaximum: FACTOR_RESPONSE_MAX }]);
  let enabled = false, stopped = false, closing = null, quiescing = null, active = null, terminalFailure = null;
  const servers = new Map(), identities = new Map(), parents = new Map();
  const sockets = new Set(), work = new Set(), nested = new Set();

  const closeOwned = () => {
    if (closing) return closing;
    stopped = true;
    closing = (async () => {
      for (const socket of sockets) { try { socket.destroy(); } catch {} }
      await Promise.allSettled([...work]);
      const failures = [];
      for (const endpoint of endpoints) {
        const server = servers.get(endpoint.role), identity = identities.get(endpoint.role);
        if (!server?.listening) continue;
        try {
          if (!identity) throw failure('endpoint_unobserved');
          await assertEndpoint(endpoint, identity, parents.get(endpoint.role));
          await closeServer(server);
        } catch (error) { failures.push(error); }
      }
      for (const owner of [...nested]) {
        try { await owner.destroy(); nested.delete(owner); } catch (error) { failures.push(error); }
      }
      if (failures.length) throw failure('cleanup_pending');
    })().catch(error => {
      if (browserKernelProductRuntimeBundleSourceRecoveryOwner(error)) throw error;
      throw retained('cleanup_pending');
    }).finally(() => { closing = null; });
    return closing;
  };
  const retained = suffix => {
    return retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(failure(suffix), Object.freeze({ destroy: closeOwned }));
  };
  const close = function close() {
    if (arguments.length !== 0) return Promise.reject(failure('invalid'));
    // All observers await the same owned cleanup, including when automatic
    // cleanup started first. Operation failure is distinct from releasing its
    // resources; recovery.destroy does not republish that operation forever.
    return closeOwned().then(() => { if (terminalFailure) throw terminalFailure; });
  };

  const handle = endpoint => socket => {
    sockets.add(socket); socket.once('close', () => sockets.delete(socket)); socket.on('error', () => {});
    if (!enabled || stopped || quiescing !== null || active !== null || sockets.size > MAX_LIVE_CONNECTIONS) { socket.destroy(); return; }
    let chunks = [], size = 0, ended = false, dispatched = false, settled = false;
    let frameTimer = null;
    const clear = () => { for (const item of chunks) item.fill(0); chunks = []; size = 0; };
    const reject = () => {
      if (settled) return; settled = true; clearTimeout(frameTimer); frameTimer = null; clear(); socket.destroy();
    };
    const dispatch = async bytes => {
      if (dispatched || stopped || quiescing !== null || active !== null) { bytes.fill(0); socket.destroy(); return; }
      dispatched = true;
      clearTimeout(frameTimer); frameTimer = null;
      const item = { socket, role: endpoint.role };
      active = item;
      const pending = (async () => {
        let response = null;
        try {
          await assertEndpoint(endpoint, identities.get(endpoint.role), parents.get(endpoint.role));
          if (stopped || socket.destroyed) throw failure('response');
          response = await request({ kind: endpoint.role, bytes, timeoutMs: TIMEOUTS[endpoint.role] });
          bytes.fill(0); bytes = null;
          ordinaryBytes(response, endpoint.responseMaximum);
          if (stopped || socket.destroyed) throw failure('response');
          await assertEndpoint(endpoint, identities.get(endpoint.role), parents.get(endpoint.role));
          await writeEnd(socket, response); response = null;
        } catch (error) {
          bytes?.fill(0); response?.fill(0);
          const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error); if (owner) nested.add(owner);
          stopped = true; socket.destroy();
          // Do not add this endpoint pair's own recovery owner to `nested`:
          // its destroy method is `close`, so doing that would make close wait
          // on itself. A later explicit close publishes this durable owner.
          terminalFailure ??= retained('transport'); throw terminalFailure;
        } finally {
          if (active === item) active = null;
        }
      })();
      work.add(pending);
      void pending.then(
        () => { work.delete(pending); },
        () => {
          // Remove this promise before invoking cleanup: close waits for the
          // outstanding-work set, and waiting for this rejected promise would
          // otherwise create a self-wait. The explicit terminal owner remains
          // stored for a caller; this only stops admission and releases owned
          // resources promptly.
          work.delete(pending); void closeOwned().catch(() => {});
        },
      );
    };
    frameTimer = setTimeout(reject, FRAME_TIMEOUT_MS);
    socket.on('data', chunk => {
      try {
        if (!Buffer.isBuffer(chunk)) { reject(); return; }
        if (dispatched) {
          if (chunk.some(byte => ![9, 10, 13, 32].includes(byte))) socket.destroy();
          return;
        }
        if (settled || size + chunk.length > endpoint.maximum) { reject(); return; }
        if (endpoint.role === 'control' && !dispatched) {
          const newline = chunk.indexOf(10);
          if (newline >= 0) {
            const tail = chunk.subarray(newline + 1);
            if (tail.some(byte => ![9, 10, 13, 32].includes(byte))) { reject(); return; }
            const copy = Buffer.from(chunk.subarray(0, newline + 1)); chunks.push(copy); size += copy.length;
            const frame = Buffer.concat(chunks, size); clear(); void dispatch(frame);
          } else {
            const copy = Buffer.from(chunk); chunks.push(copy); size += copy.length;
          }
        } else { const copy = Buffer.from(chunk); chunks.push(copy); size += copy.length; }
      } finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
    });
    socket.once('end', () => {
      ended = true;
      if (endpoint.role === 'factor' && !dispatched && !settled) {
        if (size < 1) { reject(); return; }
        const frame = Buffer.concat(chunks, size); clear(); void dispatch(frame);
      } else if (endpoint.role === 'control' && !dispatched) reject();
    });
    socket.once('close', () => { clearTimeout(frameTimer); if (!dispatched) clear(); });
  };

  try {
    for (const endpoint of endpoints) {
      const chain = await parentChain(endpoint.path); await assertChain(chain); await absent(endpoint.path);
      // Only factor needs half-open server-side output after its EOF-framed
      // request. Control deliberately keeps its ordinary writable side until
      // the response, then uses Node's normal reciprocal close behavior.
      const server = createServer({ allowHalfOpen: endpoint.role === 'factor' }, handle(endpoint));
      servers.set(endpoint.role, server);
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(endpoint.path, resolve); });
      const before = endpointCandidate(await lstat(endpoint.path), endpoint.path);
      await chmod(endpoint.path, 0o600);
      const after = endpointSnapshot(await lstat(endpoint.path), endpoint.path);
      if (before.dev !== after.dev || before.ino !== after.ino) throw failure('endpoint_changed');
      identities.set(endpoint.role, after); parents.set(endpoint.role, chain);
      await assertChain(chain); assertMacAcl(endpoint.path, { directory: false });
    }
  } catch (error) {
    try { await closeOwned(); } catch {}
    const owner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error); if (owner) nested.add(owner);
    throw retained('prepare');
  }
  return Object.freeze({
    paths: Object.freeze({ coordinatorSocketPath: controlPath, factorSocketPath: factorPath }),
    async enable() {
      if (arguments.length !== 0 || stopped || quiescing !== null || enabled) throw failure('enable');
      try { for (const endpoint of endpoints) await assertEndpoint(endpoint, identities.get(endpoint.role), parents.get(endpoint.role)); }
      catch (error) { stopped = true; throw retained('enable'); }
      if (stopped || quiescing !== null || enabled) throw retained('enable');
      enabled = true;
    },
    quiesce: function quiesce() {
      if (arguments.length !== 0) return Promise.reject(failure('invalid'));
      if (quiescing) return quiescing;
      if (stopped) return Promise.reject(retained('quiesce'));
      // This transition blocks admission immediately, but deliberately leaves
      // the single already-dispatched request intact. Its response bytes stay
      // under `writeEnd` ownership until Node calls the native write callback.
      quiescing = (async () => {
        for (const socket of sockets) {
          if (active?.socket !== socket) { try { socket.destroy(); } catch {} }
        }
        await Promise.allSettled([...work]);
        // A concurrent close (or an active transport fault) wins over a
        // graceful drain. It has already cancelled the active socket and owns
        // listener settlement through closeOwned.
        if (stopped) throw retained('quiesce');
        await closeOwned();
        if (terminalFailure) throw terminalFailure;
      })();
      return quiescing;
    },
    close,
  });
}
