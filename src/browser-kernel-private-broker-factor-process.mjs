// Fixed-FD private factor client.  This process has no environment-selected
// descriptors, callbacks, broker authority, or retry behaviour.
import { closeSync, fstatSync } from 'node:fs';
import { Socket } from 'node:net';
import { performance } from 'node:perf_hooks';
import { isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';

import { deliverBrowserKernelPrivateBrokerFactor } from './browser-kernel-private-broker-factor-channel.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA = /^[a-f0-9]{64}$/u;
const REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const OTP = byte => byte === 45 || byte >= 48 && byte <= 57 || byte >= 65 && byte <= 90 || byte >= 97 && byte <= 122;
const MAX_PATH = 96, READ_MS = 5000;
const claimed = new Set();
const error = () => Object.assign(new Error('private broker factor process failed'), { code: 'browser_kernel_private_broker_factor_process_invalid' });
const fail = () => { throw error(); };

function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) fail();
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some(key => typeof key !== 'string' || !keys.includes(key))) fail();
  const output = {};
  for (const name of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) fail();
    output[name] = descriptor.value;
  }
  return output;
}
function id(value) { if (typeof value !== 'string' || !UUID.test(value)) fail(); return value; }
function sha(value) { if (typeof value !== 'string' || !SHA.test(value)) fail(); return value; }
function path(value) { if (typeof value !== 'string' || value.includes('\0') || !isAbsolute(value) || resolve(value) !== value || Buffer.byteLength(value, 'utf8') > MAX_PATH) fail(); return value; }
function expiry(value) { const now = Date.now(); if (!Number.isSafeInteger(value) || value <= now || value > now + 300000) fail(); return value; }
function metadata(value) {
  const input = exact(value, ['socketPath', 'requestId', 'flowId', 'challengeSha256', 'ownerGenerationSha256', 'factorRef', 'factorSlotId', 'expiresAtMs']);
  if (typeof input.factorRef !== 'string' || !REF.test(input.factorRef)) fail();
  return Object.freeze({ socketPath: path(input.socketPath), requestId: id(input.requestId), flowId: id(input.flowId),
    challengeSha256: sha(input.challengeSha256), ownerGenerationSha256: sha(input.ownerGenerationSha256),
    factorRef: input.factorRef, factorSlotId: id(input.factorSlotId), expiresAtMs: expiry(input.expiresAtMs) });
}
function descriptor(fd) {
  let stat;
  try { stat = fstatSync(fd, { bigint: true }); } catch { fail(); }
  if (!stat.isFIFO() && !stat.isSocket() || Number(stat.uid) !== process.getuid()) fail();
  return Object.freeze({ fd, dev: String(stat.dev), ino: String(stat.ino) });
}
function same(item) {
  try { const stat = fstatSync(item.fd, { bigint: true }); return (stat.isFIFO() || stat.isSocket()) && String(stat.dev) === item.dev && String(stat.ino) === item.ino && Number(stat.uid) === process.getuid(); }
  catch { return false; }
}
function retire(item) { if (item && same(item)) { try { closeSync(item.fd); } catch {} } }
function readEof(item, maximum, deadline) {
  let socket;
  return new Promise((resolvePromise, reject) => {
    let size = 0, ended = false, outcome = null, timer = null;
    const bytes = Buffer.alloc(maximum);
    const stop = value => {
      if (outcome !== null) return; outcome = value; socket?.destroy();
    };
    const finish = () => {
      clearTimeout(timer);
      if (outcome !== null) { bytes.fill(0); reject(outcome); }
      else if (!ended || performance.now() >= deadline) { bytes.fill(0); reject(error()); }
      else { const result = Buffer.from(bytes.subarray(0, size)); bytes.fill(0); resolvePromise(result); }
    };
    try {
      if (!same(item)) fail();
      socket = new Socket({ fd: item.fd, readable: true, writable: false });
      socket.on('data', chunk => {
        try {
          if (outcome !== null || performance.now() >= deadline || !Buffer.isBuffer(chunk) || size + chunk.length > maximum) return stop(error());
          chunk.copy(bytes, size); size += chunk.length;
        } finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
      });
      socket.once('error', () => stop(error()));
      socket.once('end', () => { ended = true; socket.destroy(); });
      socket.once('close', finish);
      timer = setTimeout(() => stop(error()), Math.max(1, deadline - performance.now())); timer.unref(); socket.resume();
    } catch {
      outcome = error();
      if (socket) socket.destroy();
      else { retire(item); finish(); }
    }
  });
}

export async function runBrowserKernelPrivateBrokerFactorProcess(value) {
  if (arguments.length !== 1) fail();
  const input = metadata(value); // no descriptor adoption before inert metadata validation
  if (claimed.has(process.pid)) fail(); claimed.add(process.pid);
  let factorFd = null, keyFd = null;
  try {
    factorFd = descriptor(3); keyFd = descriptor(4);
    if (`${factorFd.dev}:${factorFd.ino}` === `${keyFd.dev}:${keyFd.ino}`) fail();
  } catch { retire(factorFd); retire(keyFd); fail(); }
  const deadline = performance.now() + Math.min(READ_MS, Math.max(1, input.expiresAtMs - Date.now()));
  let factorBytes = null, key = null;
  let dispatched = false;
  try {
    const [factorRead, keyRead] = await Promise.allSettled([readEof(factorFd, 16, deadline), readEof(keyFd, 32, deadline)]);
    if (factorRead.status === 'fulfilled') factorBytes = factorRead.value;
    if (keyRead.status === 'fulfilled') key = keyRead.value;
    if (factorRead.status !== 'fulfilled' || keyRead.status !== 'fulfilled') fail();
    if (factorBytes.length < 4 || !factorBytes.every(OTP) || key.length !== 32 || Date.now() >= input.expiresAtMs) fail();
    dispatched = true;
    return await deliverBrowserKernelPrivateBrokerFactor({ socketPath: input.socketPath, key, requestId: input.requestId,
      flowId: input.flowId, challengeSha256: input.challengeSha256, ownerGenerationSha256: input.ownerGenerationSha256,
      factorRef: input.factorRef, slotId: input.factorSlotId, expiresAtMs: input.expiresAtMs, factorBytes });
  } catch {
    if (dispatched) throw Object.assign(new Error('private broker factor delivery is ambiguous'), {
      code: 'browser_kernel_private_broker_factor_process_ambiguous', state: 'unknown', automaticRedispatch: false,
    });
    fail();
  } finally {
    // Failed adoption may leave an original inherited generation unwrapped.
    // Recheck identity; never close a later reuse of either descriptor number.
    retire(factorFd); retire(keyFd); factorBytes?.fill(0); key?.fill(0);
  }
}

function cliMetadata(argv) {
  const flags = new Map([['--socket', 'socketPath'], ['--request', 'requestId'], ['--flow', 'flowId'], ['--challenge', 'challengeSha256'], ['--owner-generation', 'ownerGenerationSha256'], ['--factor', 'factorRef'], ['--slot', 'factorSlotId'], ['--expires', 'expiresAtMs']]);
  if (argv.length !== flags.size * 2) fail();
  const output = {};
  for (let index = 0; index < argv.length; index += 2) {
    const name = flags.get(argv[index]); const raw = argv[index + 1];
    if (!name || Object.hasOwn(output, name) || typeof raw !== 'string') fail();
    if (name === 'expiresAtMs' && (!/^[0-9]+$/u.test(raw) || !Number.isSafeInteger(Number(raw)))) fail();
    output[name] = name === 'expiresAtMs' ? Number(raw) : raw;
  }
  return output;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  Promise.resolve().then(() => runBrowserKernelPrivateBrokerFactorProcess(cliMetadata(process.argv.slice(2)))).then(result => {
    process.stdout.write(`${JSON.stringify(result)}\n`);
  }).catch(() => { process.exitCode = 70; });
}
