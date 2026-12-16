// Fixed inherited broker descriptor custody. This establishes local descriptor
// generation ownership only; it does not authenticate a broker or upstream user.
import { closeSync, fstatSync } from 'node:fs';
import { Socket } from 'node:net';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';

import { readBrowserKernelPrivateFixedFormCredential } from './browser-kernel-private-credential-transport.mjs';
import { validateBrokerCredentialDescriptor } from './credential-packet.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const MAX_READ_MS = 5_000;
const MAX_BOOTSTRAP_BYTES = 96 * 1024;
const MAX_READY_BYTES = 4 * 1024;
const CLAIMED = new Set();
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;

export class BrowserKernelPrivateBrokerDescriptorsError extends Error {
  constructor(code = 'browser_kernel_private_broker_descriptors_invalid') {
    super('private broker descriptor custody is invalid');
    this.name = 'BrowserKernelPrivateBrokerDescriptorsError';
    this.code = code;
  }
}
const fail = code => { throw new BrowserKernelPrivateBrokerDescriptorsError(code); };
const now = () => performance.now();

function descriptor(fd) {
  let stat;
  try { stat = fstatSync(fd, { bigint: true }); } catch { fail('browser_kernel_private_broker_descriptors_invalid'); }
  if (!stat.isFIFO() && !stat.isSocket()) fail('browser_kernel_private_broker_descriptors_type_invalid');
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid !== null && Number(stat.uid) !== uid) fail('browser_kernel_private_broker_descriptors_owner_invalid');
  return Object.freeze({ fd, dev: String(stat.dev), ino: String(stat.ino), type: stat.isSocket() ? 'socket' : 'fifo', uid });
}

function sameGeneration(item) {
  try {
    const stat = fstatSync(item.fd, { bigint: true });
    return (stat.isFIFO() || stat.isSocket()) && String(stat.dev) === item.dev && String(stat.ino) === item.ino
      && (item.uid === null || Number(stat.uid) === item.uid);
  } catch { return false; }
}

function ordinaryBuffer(value, maximum) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) {
    fail('browser_kernel_private_broker_descriptors_bytes_invalid');
  }
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some((key, index) => key !== String(index)) || length > maximum) {
    fail('browser_kernel_private_broker_descriptors_bytes_invalid');
  }
  return value;
}

function ownedSocket(item) {
  if (!sameGeneration(item)) fail('browser_kernel_private_broker_descriptors_detached');
  try { return new Socket({ fd: item.fd, readable: true, writable: false }); }
  catch { fail('browser_kernel_private_broker_descriptors_adoption_failed'); }
}

function readEof(socket, maximum, active) {
  const bytes = Buffer.alloc(maximum);
  const deadline = now() + MAX_READ_MS;
  let length = 0, timer = null;
  const pending = new Promise((resolve, reject) => {
    let outcome = null, ended = false;
    const stop = error => { outcome ??= error; socket.destroy(); };
    socket.on('data', chunk => {
      try {
        if (outcome !== null) return;
        if (now() >= deadline) return stop(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_timeout'));
        if (length + chunk.length > maximum) return stop(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_size_invalid'));
        chunk.copy(bytes, length); length += chunk.length;
      } finally { chunk.fill(0); }
    });
    socket.once('error', () => stop(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_read_failed')));
    socket.once('end', () => { ended = true; socket.destroy(); });
    socket.once('close', () => {
      clearTimeout(timer);
      if (outcome) reject(outcome);
      else if (now() >= deadline) reject(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_timeout'));
      else if (!ended) reject(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_read_failed'));
      else resolve();
    });
    timer = setTimeout(() => stop(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_timeout')),
      Math.max(0, deadline - now()));
    socket.resume();
  }).then(() => Buffer.from(bytes.subarray(0, length))).finally(() => bytes.fill(0));
  active.add(pending);
  void pending.then(() => active.delete(pending), () => active.delete(pending));
  return pending;
}

export function claimBrowserKernelPrivateBrokerDescriptors() {
  if (arguments.length !== 0) fail();
  if (CLAIMED.has(process.pid)) fail('browser_kernel_private_broker_descriptors_replayed');
  // This is deliberately fully synchronous: every inherited generation is
  // recorded before any stream adoption, timer, or other await boundary.
  const items = [3, 4, 5, 6].map(descriptor);
  if (new Set(items.map(item => `${item.dev}:${item.ino}`)).size !== items.length) {
    fail('browser_kernel_private_broker_descriptors_alias_invalid');
  }
  CLAIMED.add(process.pid);
  const [credential, key, bootstrap, ready] = items;
  const active = new Set();
  const state = new Map(items.map(item => [item.fd, 'unadopted']));
  let closed = false, closing = null;
  const assertOpen = () => { if (closed || closing !== null) fail('browser_kernel_private_broker_descriptors_closed'); };
  const adoptRead = item => {
    assertOpen();
    if (state.get(item.fd) !== 'unadopted') fail('browser_kernel_private_broker_descriptors_replayed');
    let socket;
    try { socket = ownedSocket(item); }
    catch (error) {
      // Adoption never succeeded, so this helper still owns only the original
      // generation and may close it if it remains exactly that generation.
      if (sameGeneration(item)) { try { closeSync(item.fd); state.set(item.fd, 'released'); } catch {} }
      throw error;
    }
    state.set(item.fd, 'adopted');
    active.add(socket);
    socket.once('close', () => active.delete(socket));
    return socket;
  };
  const close = () => {
    if (closed) return Promise.resolve(Object.freeze({ closed: true }));
    if (closing) return closing;
    closing = (async () => {
      const waits = [...active].map(resource => typeof resource.then === 'function'
        ? resource : new Promise(resolve => resource.once('close', resolve)));
      for (const resource of [...active]) {
        try { resource.destroy?.(); } catch {}
      }
      const deadline = now() + MAX_READ_MS;
      let timer;
      try { if (waits.length) await Promise.race([Promise.allSettled(waits),
        new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, deadline - now())); })]); }
      finally { clearTimeout(timer); }
      if (active.size) fail('browser_kernel_private_broker_descriptors_cleanup_pending');
      for (const item of items) {
        if (state.get(item.fd) !== 'unadopted') continue;
        if (!sameGeneration(item)) fail('browser_kernel_private_broker_descriptors_cleanup_pending');
        try { closeSync(item.fd); } catch (error) {
          if (error?.code !== 'EBADF') fail('browser_kernel_private_broker_descriptors_cleanup_pending');
        }
        state.set(item.fd, 'released');
      }
      closed = true;
      return Object.freeze({ closed: true });
    })().finally(() => { closing = null; });
    return closing;
  };
  const readFixed = (item, maximum) => {
    const socket = adoptRead(item);
    return readEof(socket, maximum, active);
  };
  return Object.freeze({
    readBootstrap() { return readFixed(bootstrap, MAX_BOOTSTRAP_BYTES); },
    readKey() {
      return readFixed(key, 32).then(bytes => {
        if (bytes.length !== 32) { bytes.fill(0); fail('browser_kernel_private_broker_descriptors_key_invalid'); }
        return bytes;
      });
    },
    async readForm(value) {
      assertOpen();
      if (state.get(credential.fd) !== 'unadopted' || !sameGeneration(credential)) fail('browser_kernel_private_broker_descriptors_detached');
      let selected;
      try {
        selected = snapshotBrowserKernelExactRecord(value, ['credentialRef', 'expiresAtMs'], {
          fail, code: 'browser_kernel_private_broker_descriptors_form_invalid', field: 'private broker form',
        });
        if (!Number.isSafeInteger(selected.expiresAtMs) || selected.expiresAtMs <= Date.now()) fail();
        validateBrokerCredentialDescriptor(selected.credentialRef, { UWC_CREDENTIAL_REF: selected.credentialRef, UWC_CREDENTIAL_FD: '3' });
      } catch {
        try { closeSync(credential.fd); state.set(credential.fd, 'released'); } catch {}
        fail('browser_kernel_private_broker_descriptors_form_invalid');
      }
      // The fixed reader adopts/closes FD3 synchronously before its first await.
      state.set(credential.fd, 'adopted');
      const pending = readBrowserKernelPrivateFixedFormCredential(selected);
      active.add(pending);
      try { return await pending; } finally { active.delete(pending); }
    },
    async writeReady(value) {
      assertOpen();
      if (state.get(ready.fd) !== 'unadopted') fail('browser_kernel_private_broker_descriptors_replayed');
      const source = ordinaryBuffer(value, MAX_READY_BYTES);
      const copy = Buffer.from(source);
      let socket;
      try {
        if (!sameGeneration(ready)) fail('browser_kernel_private_broker_descriptors_detached');
        socket = new Socket({ fd: ready.fd, readable: false, writable: true });
        state.set(ready.fd, 'adopted');
        active.add(socket);
        await new Promise((resolve, reject) => {
          let callback = false, terminal = null;
          const timer = setTimeout(() => {
            terminal ??= new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_timeout');
            socket.destroy();
          }, MAX_READ_MS);
          socket.once('error', () => {
            terminal ??= new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_write_failed');
            socket.destroy();
          });
          socket.once('close', () => {
            clearTimeout(timer);
            if (terminal) reject(terminal);
            else if (callback) resolve();
            else reject(new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_write_failed'));
          });
          try { socket.end(copy, () => { callback = true; }); }
          catch {
            terminal ??= new BrowserKernelPrivateBrokerDescriptorsError('browser_kernel_private_broker_descriptors_write_failed');
            socket.destroy();
          }
        });
      } finally { copy.fill(0); socket?.destroy(); active.delete(socket); }
    },
    close,
  });
}
