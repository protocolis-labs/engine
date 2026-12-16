// KeeVault Blind Fill native protocol on APC. Native stdout is a private transport, never a log.
import { createServer, createConnection } from 'node:net';
import { randomUUID } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ensureExtensionHostState } from './apc-extension-state.mjs';
import { EXTENSION_ID, NATIVE_HOST_NAME } from './apc-extension-manifest.mjs';
import { cachedExtensionVault } from './apc-extension-vault.mjs';
import { HumanAutofillService } from './apc-extension-human.mjs';
import { startPrivateTransferServer } from './apc-private-transfer-service.mjs';
export { writeNativeHostManifest, writeNativeHostLauncher } from './apc-extension-manifest.mjs';
export const EXTENSION_SCHEMA = 'keevault-managed-paste-extension.v1';
export const CLIENT_SCHEMA = 'keevault-managed-paste-client.v1';
export const MAX_NATIVE_BYTES = 1024 * 1024;
const MAX_CLIENT_BYTES = 192 * 1024, MAX_SECRET_BYTES = 64 * 1024;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const TARGET = /^keevault-target:\/\/v1\/[A-Za-z0-9_-]{43}$/u;
const failure = error => ({ ok: false, error, credentialValueExposed: false, systemClipboardUsed: false });
// Never forward arbitrary peer strings, including otherwise identifier-shaped secret values.
const EXTENSION_ERRORS = new Set(['invalid_request', 'target_unavailable', 'target_injection_failed', 'target_ambiguous',
  'target_changed', 'target_expired', 'target_mismatch', 'target_origin_mismatch', 'target_not_found', 'origin_mismatch',
  'no_focused_field', 'field_unavailable', 'field_not_editable', 'fill_failed', 'managed_paste_failed']);
const peerError = value => EXTENSION_ERRORS.has(value) ? value : 'managed_paste_failed';
export function canonicalExtensionOrigin(value) {
  if (typeof value !== 'string' || value.length > 512) throw Error('invalid_origin');
  const url = new URL(value);
  if (url.origin !== value || url.username || url.password || (url.protocol !== 'https:'
    && !(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)))) throw Error('invalid_origin');
  return value;
}
export function nativeFrame(value) {
  const body = Buffer.from(JSON.stringify(value));
  if (body.length < 2 || body.length > MAX_NATIVE_BYTES) throw Error('invalid_native_message');
  const frame = Buffer.alloc(4 + body.length);
  frame.writeUInt32LE(body.length); body.copy(frame, 4); body.fill(0);
  return frame;
}
function alive(pid) { try { process.kill(pid, 0); return true; } catch (error) { return error.code !== 'ESRCH'; } }
function claimInstance(lockPath) {
  const ownerPath = path.join(lockPath, 'owner.json'), token = randomUUID();
  try { mkdirSync(lockPath, { mode: 0o700 }); }
  catch (error) {
    if (error.code !== 'EEXIST' || !lstatSync(lockPath).isDirectory() || lstatSync(lockPath).isSymbolicLink()) throw Error('host_already_running');
    let owner;
    try { owner = JSON.parse(readFileSync(ownerPath, 'utf8')); } catch { throw Error('host_already_running'); }
    if (!Number.isSafeInteger(owner.pid) || owner.pid < 1 || alive(owner.pid)) throw Error('host_already_running');
    unlinkSync(ownerPath); rmdirSync(lockPath); mkdirSync(lockPath, { mode: 0o700 });
  }
  writeFileSync(ownerPath, JSON.stringify({ pid: process.pid, token }), { mode: 0o600, flag: 'wx' });
  return () => { try { if (JSON.parse(readFileSync(ownerPath, 'utf8')).token === token) { unlinkSync(ownerPath); rmdirSync(lockPath); } } catch {} };
}
async function socketLive(socketPath) {
  return await new Promise(resolve => {
    const socket = createConnection(socketPath);
    const finish = live => { socket.destroy(); resolve(live); };
    socket.once('connect', () => finish(true)); socket.once('error', () => finish(false)); socket.setTimeout(500, () => finish(true));
  });
}
async function clearStaleSocket(socketPath) {
  if (!existsSync(socketPath)) return;
  const stat = lstatSync(socketPath);
  if (stat.isSymbolicLink() || !stat.isSocket() || await socketLive(socketPath)) throw Error('host_already_running');
  unlinkSync(socketPath);
}
// Missing or malformed evidence is preserved as unknown, never guessed from
// targetOrigin. A locked release must positively establish every destination.
function safeDestinationEvidence(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const origin = input => {
    try { return canonicalExtensionOrigin(input); } catch { return null; }
  };
  const forms = Array.isArray(value.forms) && value.forms.length <= 128
    ? value.forms.map(row => ({ origin: origin(row?.origin) })) : null;
  return { pageOrigin: origin(value.pageOrigin), topOrigin: origin(value.topOrigin),
    frameOrigin: origin(value.frameOrigin), forms,
    ...(value.formless === true && forms?.length === 0 ? { formless: true } : {}) };
}
function safeResult(value, pending) {
  if (value.ok !== true && value.targetMatched !== true) return failure(peerError(value.error));
  if (pending.action === 'capture-target') {
    const targetOrigin = canonicalExtensionOrigin(value.targetOrigin);
    if (targetOrigin !== pending.targetOrigin || !TARGET.test(value.targetHandle)
      || !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs < Date.now() || value.expiresAtMs > Date.now() + 60_000
      || !['input', 'textarea'].includes(value.fieldKind) || !/^[a-z][a-z0-9-]{0,31}$/u.test(value.inputType)) throw Error('invalid_result');
    return { ok: true, action: pending.action, operationId: value.operationId, targetOrigin, targetHandle: value.targetHandle,
      expiresAtMs: value.expiresAtMs, fieldKind: value.fieldKind, inputType: value.inputType,
      ...(value.destinationEvidence === undefined ? {} : { destinationEvidence: safeDestinationEvidence(value.destinationEvidence) }), credentialValueExposed: false };
  }
  if (value.targetHandle !== pending.targetHandle || value.expectedCharacters !== pending.expectedCharacters
    || !Number.isSafeInteger(value.observedCharacters) || value.observedCharacters < 0 || value.observedCharacters > MAX_SECRET_BYTES
    || typeof value.exactValueMatch !== 'boolean' || typeof value.targetMatched !== 'boolean'
    || value.credentialValueExposed !== false || value.systemClipboardUsed !== false) throw Error('invalid_result');
  const ok = value.ok === true && value.targetMatched && value.exactValueMatch && value.observedCharacters === pending.expectedCharacters;
  return { ok, action: pending.action, operationId: value.operationId, targetHandle: value.targetHandle,
    expectedCharacters: pending.expectedCharacters, observedCharacters: value.observedCharacters,
    exactValueMatch: value.exactValueMatch, targetMatched: value.targetMatched,
    credentialValueExposed: false, systemClipboardUsed: false, ...(ok ? {} : { error: 'managed_paste_mismatch' }) };
}
export async function startExtensionHost({ origin, stateRoot, input = process.stdin, output = process.stdout,
  openVault, humanService, timeoutMs = 20_000 } = {}) {
  if (origin !== `chrome-extension://${EXTENSION_ID}/`) throw Error('invalid_extension_origin');
  const paths = ensureExtensionHostState(stateRoot), releaseInstance = claimInstance(paths.lockPath);
  // A value-free row for every human request, beside the terminal and browser releases.
  const auditHuman = (request, result) => {
    const inner = request?.request && typeof request.request === 'object' ? request.request : request ?? {};
    const row = { time: new Date().toISOString(), action: `human-${`${request?.action ?? 'unknown'}`.slice(0, 32)}`,
      ...(typeof inner.operation === 'string' ? { operation: inner.operation.slice(0, 32) } : {}),
      ...(typeof request?.origin === 'string' ? { origin: request.origin.slice(0, 512) } : {}),
      ...(typeof inner.ref === 'string' ? { ref: inner.ref.slice(0, 64) } : typeof request?.ref === 'string' ? { ref: request.ref.slice(0, 64) } : {}),
      outcome: result?.ok === false ? `${result.error ?? 'refused'}`.slice(0, 64) : 'success' };
    try { appendFileSync(path.join(path.dirname(paths.directory), 'credential-audit.jsonl'), `${JSON.stringify(row)}\n`, { mode: 0o600 }); } catch { /* the audit never blocks a fill */ }
  };
  const humanVault = cachedExtensionVault(openVault), privateVault = cachedExtensionVault(openVault);
  const human = humanService ?? new HumanAutofillService({ openVault: humanVault });
  const pending = new Map(), privatePending = new Map(), humanPending = new Map(), clients = new Set();
  let nativeInput = Buffer.alloc(0), ready = false, privateReady = false, closed = false, server, privateServer, bridgeInode;
  let resolveClosed;
  const done = new Promise(resolve => { resolveClosed = resolve; });
  const send = value => {
    if (closed) return;
    const frame = nativeFrame(value);
    // Writable owns this buffer until its callback; wipe only after it consumed the bytes.
    output.write(frame, () => frame.fill(0));
  };
  const finishClient = (id, result) => {
    const item = pending.get(id); if (!item) return;
    pending.delete(id); clearTimeout(item.timer);
    item.socket.end(`${JSON.stringify(result)}\n`);
  };
  const close = async () => {
    if (closed) return done;
    closed = true; ready = false; privateReady = false;
    input.off('data', onData); input.off('end', onEnd); input.off('error', onEnd); output.off('error', onEnd);
    input.pause(); nativeInput.fill(0); nativeInput = Buffer.alloc(0);
    const humanDone = human.shutdown();
    for (const timer of humanPending.values()) clearTimeout(timer); humanPending.clear();
    for (const [id] of pending) finishClient(id, failure('managed_paste_unavailable'));
    for (const item of privatePending.values()) { clearTimeout(item.timer); item.resolve(failure('extension_disconnected')); }
    privatePending.clear();
    for (const client of clients) client.destroy(); clients.clear();
    await privateServer?.shutdown();
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    try { if (bridgeInode && lstatSync(paths.bridgeSocketPath).ino === bridgeInode) unlinkSync(paths.bridgeSocketPath); } catch {}
    await humanDone;
    humanVault.close(); privateVault.close(); releaseInstance(); resolveClosed();
    return done;
  };
  function onEnd() { void close(); }
  function bridgeClient(socket) {
    clients.add(socket); let buffer = Buffer.alloc(0), dispatched = false;
    socket.setTimeout(timeoutMs, () => socket.destroy());
    socket.on('error', () => {});
    socket.on('close', () => {
      clients.delete(socket); buffer.fill(0);
      for (const [id, item] of pending) if (item.socket === socket) { clearTimeout(item.timer); pending.delete(id); }
    });
    socket.on('data', chunk => {
      if (dispatched) return;
      if (buffer.length + chunk.length > MAX_CLIENT_BYTES) { dispatched = true; buffer.fill(0); socket.end(`${JSON.stringify(failure('invalid_argument'))}\n`); return; }
      const next = Buffer.concat([buffer, chunk]); buffer.fill(0); buffer = next;
      const newline = buffer.indexOf(10); if (newline < 0) return;
      dispatched = true;
      let request;
      try {
        request = JSON.parse(buffer.subarray(0, newline).toString('utf8'));
        if (!ready) { socket.end(`${JSON.stringify(failure('managed_paste_unavailable'))}\n`); return; }
        if (!request || request.schema !== CLIENT_SCHEMA || !UUID.test(request.operationId)
          || !['capture-target', 'fill-target', 'human-deliver'].includes(request.action)) throw Error();
        // The old child-process reservation is intentionally unavailable: all human work is in-process.
        if (request.action === 'human-deliver') { socket.end(`${JSON.stringify(failure('private_delivery_required'))}\n`); return; }
        if (Object.keys(request).some(key => !['schema', 'action', 'operationId', 'targetOrigin', 'targetHandle', 'secretB64', 'siteLocked'].includes(key))
          || pending.has(request.operationId) || pending.size >= 64) throw Error();
        const outbound = { schema: EXTENSION_SCHEMA, action: request.action, operationId: request.operationId };
        let expectedCharacters;
        if (request.action === 'capture-target') {
          outbound.targetOrigin = canonicalExtensionOrigin(request.targetOrigin);
          if (request.secretB64 !== undefined || request.targetHandle !== undefined || request.siteLocked !== undefined) throw Error();
        } else {
          if (!TARGET.test(request.targetHandle) || request.targetOrigin !== undefined || typeof request.secretB64 !== 'string'
            || request.secretB64.length > 88 * 1024 || (request.siteLocked !== undefined && typeof request.siteLocked !== 'boolean')) throw Error();
          const bytes = Buffer.from(request.secretB64, 'base64');
          try {
            if (!bytes.length || bytes.length > MAX_SECRET_BYTES || bytes.toString('base64') !== request.secretB64) throw Error();
            expectedCharacters = Array.from(new TextDecoder('utf-8', { fatal: true }).decode(bytes)).length;
          } finally { bytes.fill(0); }
          outbound.targetHandle = request.targetHandle; outbound.secretB64 = request.secretB64;
          if (request.siteLocked === true) outbound.siteLocked = true;
        }
        const timer = setTimeout(() => finishClient(request.operationId, failure('managed_paste_timeout')), timeoutMs);
        pending.set(request.operationId, { socket, action: request.action, targetOrigin: outbound.targetOrigin,
          targetHandle: outbound.targetHandle, expectedCharacters, timer });
        send(outbound); outbound.secretB64 = '';
      } catch { socket.end(`${JSON.stringify(failure('invalid_argument'))}\n`); }
      finally { if (request) request.secretB64 = ''; buffer.fill(0); buffer = Buffer.alloc(0); }
    });
  }
  function onMessage(message) {
    if (!message || message.schema !== EXTENSION_SCHEMA) return;
    if (message.action === 'hello') {
      if (!UUID.test(message.browserSessionId) || ready) return;
      ready = true; privateReady = message.privateTransferVersion === 1;
      send({ schema: EXTENSION_SCHEMA, action: 'hello-ack', humanAutofillVersion: 1,
        humanAuthoringVersion: 1, host: NATIVE_HOST_NAME, credentialValueExposed: false }); return;
    }
    if (!ready || !UUID.test(message.operationId)) return;
    const id = message.operationId;
    if (message.action === 'human-request') {
      if (humanPending.has(id)) return;
      if (humanPending.size >= 8) { send({ schema: EXTENSION_SCHEMA, action: 'human-result', operationId: id, result: failure('capacity_exceeded') }); return; }
      const timer = setTimeout(() => {
        if (humanPending.delete(id)) send({ schema: EXTENSION_SCHEMA, action: 'human-result', operationId: id,
          result: failure((message.request?.operation ?? message.request?.request?.operation)?.startsWith('save-') ? 'save_result_unknown' : 'human_autofill_unavailable') });
      }, timeoutMs);
      humanPending.set(id, timer);
      void human.handle(message.request).then(result => {
        auditHuman(message.request, result);
        if (humanPending.delete(id)) { clearTimeout(timer); send({ schema: EXTENSION_SCHEMA, action: 'human-result', operationId: id, result }); }
        result.payloadB64 = '';
      }).catch(() => {
        auditHuman(message.request, { ok: false, error: 'human_autofill_unavailable' });
        if (humanPending.delete(id)) { clearTimeout(timer); send({ schema: EXTENSION_SCHEMA, action: 'human-result', operationId: id, result: failure('human_autofill_unavailable') }); }
      }); return;
    }
    if (message.action === 'private-transfer-result') {
      const item = privatePending.get(id); if (!item) return;
      privatePending.delete(id); clearTimeout(item.timer);
      item.resolve(message.result && typeof message.result === 'object' ? message.result : failure('invalid_extension_result')); return;
    }
    const item = pending.get(id); if (!item) return;
    if (message.action !== (item.action === 'capture-target' ? 'capture-result' : 'fill-result')) return;
    try { finishClient(id, safeResult(message, item)); } catch { finishClient(id, failure('managed_paste_failed')); }
  }
  function onData(chunk) {
    // Parse incrementally, accepting coalesced valid messages while bounding an incomplete frame.
    let offset = 0;
    while (offset < chunk.length && !closed) {
      const needed = nativeInput.length < 4 ? 4 - nativeInput.length : 4 + nativeInput.readUInt32LE(0) - nativeInput.length;
      const count = Math.min(needed, chunk.length - offset);
      const next = Buffer.concat([nativeInput, chunk.subarray(offset, offset + count)]); nativeInput.fill(0); nativeInput = next; offset += count;
      if (nativeInput.length < 4) continue;
      const length = nativeInput.readUInt32LE(0);
      if (length < 2 || length > MAX_NATIVE_BYTES) { void close(); return; }
      if (nativeInput.length !== 4 + length) continue;
      try { onMessage(JSON.parse(nativeInput.subarray(4).toString('utf8'))); } catch { /* No peer text becomes output. */ }
      nativeInput.fill(0); nativeInput = Buffer.alloc(0);
    }
  }
  try {
    await clearStaleSocket(paths.bridgeSocketPath); await clearStaleSocket(paths.privateSocketPath);
    server = createServer(bridgeClient);
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(paths.bridgeSocketPath, resolve); });
    bridgeInode = lstatSync(paths.bridgeSocketPath).ino;
    chmodSync(paths.bridgeSocketPath, 0o600);
    privateServer = await startPrivateTransferServer(async transfer => {
      if (!privateReady || closed) throw Error('extension_upgrade_required');
      if (privatePending.size >= 64) throw Error('capacity_exceeded');
      const operationId = randomUUID();
      return await new Promise(resolve => {
        const timer = setTimeout(() => { privatePending.delete(operationId); resolve(failure('extension_timeout')); }, timeoutMs);
        privatePending.set(operationId, { resolve, timer });
        send({ schema: EXTENSION_SCHEMA, action: 'private-transfer', operationId, transfer });
      });
    }, { socketPath: paths.privateSocketPath, openVault: privateVault });
    input.on('data', onData); input.on('end', onEnd); input.on('error', onEnd); output.on('error', onEnd);
    input.resume();
    return { close, done, paths };
  } catch (error) { await close(); throw Error(error?.message === 'host_already_running' ? 'host_already_running' : 'host_unavailable'); }
}
