import net from 'node:net';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { realpathSync } from 'node:fs';

export const PRIVATE_TRANSFER_SCHEMA = 'keevault-private-transfer.v1';
import { brokerStateRoot } from './apc-broker-binding.mjs';
import { extensionHostPaths } from './apc-extension-state.mjs';
export const DEFAULT_SOCKET = extensionHostPaths(brokerStateRoot()).privateSocketPath;
const MAX_LINE = 64 * 1024;
const MAX_STDIN = 64 * 1024;
const DEFAULT_TIMEOUT = 30_000;
const SAFE_KEYS = new Set(['ok', 'session', 'slot', 'operationId', 'status', 'expiresAtMs', 'remainingSeconds', 'mode', 'observedCharacters', 'exactValueMatch', 'credentialValueExposed', 'systemClipboardUsed', 'targetSucceeded', 'childOutputExposed', 'stored', 'fieldCreated', 'fieldReplaced', 'receipt', 'error', 'revision']);
const SAFE_ERRORS = new Set(['unavailable', 'invalid_argument', 'invalid_target', 'invalid_payload', 'session_unavailable', 'slot_unavailable', 'tab_owned_by_another_session', 'target_busy', 'capacity_exceeded', 'capture_failed', 'paste_failed', 'operation_already_used', 'target_failed', 'target_timeout', 'result_unavailable', 'field_exists', 'revision_conflict', 'import_failed', 'private_transfer_failed', 'failed', 'extension_upgrade_required', 'extension_timeout', 'extension_disconnected', 'target_document_changed', 'target_origin_changed', 'target_not_found', 'target_ambiguous', 'copy_timeout', 'copy_unsupported', 'copy_ambiguous', 'payload_too_large']);

function fail(code = 'unavailable') { return { ok: false, error: SAFE_ERRORS.has(code) ? code : 'unavailable' }; }
function socketPath() {
  const candidate = process.env.KEEVAULT_PRIVATE_TRANSFER_SOCKET;
  if (process.env.KEEVAULT_PRIVATE_TRANSFER_TEST === '1' && candidate && path.isAbsolute(candidate)) return candidate;
  return DEFAULT_SOCKET;
}
const SESSION_HANDLE = /^keevault-private-session:\/\/v1\/[A-Za-z0-9_-]{43}$/;
const SLOT_HANDLE = /^keevault-private-slot:\/\/v1\/[A-Za-z0-9_-]{43}$/;
const OPERATION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
function sessionHandle(value) { return typeof value === 'string' && SESSION_HANDLE.test(value); }
function slotHandle(value) { return typeof value === 'string' && SLOT_HANDLE.test(value); }
function operationId(value) { return typeof value === 'string' && OPERATION_ID.test(value); }
function origin(value) {
  if (typeof value !== 'string' || value.length > 512) throw new Error('invalid_request');
  const u = new URL(value);
  const loopback = u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if ((!loopback && u.protocol !== 'https:') || u.origin !== value || u.username || u.password) throw new Error('invalid_request');
  return value;
}
function target(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !Number.isSafeInteger(value.tabId) || value.tabId < 1) throw new Error('invalid_target');
  const out = { tabId: value.tabId, frameId: value.frameId === undefined ? 0 : value.frameId, origin: origin(value.origin) };
  if (!Number.isSafeInteger(out.frameId) || out.frameId < 0) throw new Error('invalid_target');
  if (value.selector !== undefined) {
    if (typeof value.selector !== 'string' || value.selector.length < 1 || value.selector.length > 2048) throw new Error('invalid_request');
    out.selector = value.selector;
  }
  if (Object.keys(value).some(k => !['tabId', 'frameId', 'origin', 'selector'].includes(k))) throw new Error('invalid_target');
  return out;
}
function ttl(value) { if (value === undefined) return undefined; if (!Number.isInteger(value) || value < 5 || value > 300) throw new Error('invalid_request'); return value; }
function command(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 64 || typeof value[0] !== 'string' || !path.isAbsolute(value[0]) || value[0].length > 1024 || value.some(v => typeof v !== 'string' || v.length > 4096)) throw new Error('invalid_request');
  return [...value];
}
function sanitize(value, depth = 0) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || depth > 2) return fail('unavailable');
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (key === 'pageClipboardIsolation' && ['best-effort', 'direct'].includes(item)) { out[key] = item; continue; }
    if (key === 'systemClipboardUsed' && item === null) { out[key] = null; continue; }
    if (!SAFE_KEYS.has(key)) continue;
    if (['ok', 'exactValueMatch', 'credentialValueExposed', 'systemClipboardUsed', 'targetSucceeded', 'childOutputExposed', 'stored', 'fieldCreated', 'fieldReplaced'].includes(key)) { if (typeof item === 'boolean') out[key] = item; }
    else if (key === 'observedCharacters' || key === 'remainingSeconds') { if (Number.isInteger(item) && item >= 0 && item <= MAX_STDIN) out[key] = item; }
    else if (key === 'session') { if (sessionHandle(item)) out[key] = item; }
    else if (key === 'slot') { if (slotHandle(item)) out[key] = item; }
    else if (key === 'operationId') { if (operationId(item)) out[key] = item; }
    else if (key === 'expiresAtMs') { if (Number.isSafeInteger(item) && item >= 0) out[key] = item; }
    else if (key === 'mode' && ['selection', 'field', 'copy-button'].includes(item)) out[key] = item;
    else if (key === 'status' && ['closed'].includes(item)) out[key] = item;
    else if (key === 'revision' && typeof item === 'string' && /^keevault-entry-revision:\/\/[A-Za-z0-9_-]{43}$/.test(item)) out[key] = item;
    else if (key === 'error') { if (typeof item === 'string' && SAFE_ERRORS.has(item)) out[key] = item; }
    else if (key === 'receipt') out[key] = sanitize(item, depth + 1);
  }
  return typeof out.ok === 'boolean' ? out : fail('unavailable');
}
function request(socket, message, timeoutMs = DEFAULT_TIMEOUT) {
  return new Promise(resolve => {
    let done = false; let bytes = 0; let text = '';
    const finish = result => { if (!done) { done = true; clearTimeout(timer); client.destroy(); resolve(sanitize(result)); } };
    const timer = setTimeout(() => finish(fail('timeout')), Math.max(250, Math.min(timeoutMs, 30_000)));
    const client = net.createConnection(socket);
    client.setEncoding('utf8');
    client.once('connect', () => client.write(`${JSON.stringify(message)}\n`));
    client.on('data', chunk => {
      bytes += Buffer.byteLength(chunk); text += chunk;
      const i = text.indexOf('\n');
      if (bytes > MAX_LINE || i < 0) { if (bytes > MAX_LINE) finish(fail('unavailable')); return; }
      try { finish(JSON.parse(text.slice(0, i))); } catch { finish(fail('unavailable')); }
    });
    client.once('error', () => finish(fail('unavailable')));
    client.once('close', () => { if (!done) finish(fail('unavailable')); });
  });
}
function runLocalFill(args) {
  return new Promise(resolve => {
    let settled = false; let timedOut = false; let child; let killTimer;
    const finish = ok => { if (!settled) { settled = true; clearTimeout(timer); clearTimeout(killTimer); resolve(ok); } };
    const timer = setTimeout(() => {
      timedOut = true; child?.kill('SIGTERM');
      killTimer = setTimeout(() => { child?.kill('SIGKILL'); finish(false); }, 1_000);
    }, 30_000);
    try {
      child = spawn(process.execPath, [fileURLToPath(new URL('./apc.mjs', import.meta.url)), ...args], { stdio: ['ignore', 'ignore', 'ignore'] });
      child.once('error', () => finish(false));
      child.once('exit', (code, signal) => finish(!timedOut && code === 0 && signal === null));
    } catch { finish(false); }
  });
}

export class PrivateTransferClient {
  #session; #opening; #closed = false;
  constructor({ timeoutMs = DEFAULT_TIMEOUT, socketPath: socket = socketPath(), runFill = runLocalFill } = {}) { this.timeoutMs = timeoutMs; this.socket = socket; this.runFill = runFill; }
  async #open() {
    if (sessionHandle(this.#session)) return { ok: true, session: this.#session };
    if (!this.#opening) this.#opening = request(this.socket, { schema: PRIVATE_TRANSFER_SCHEMA, action: 'session-open' }, this.timeoutMs)
      .then(async opened => { if (opened.ok && sessionHandle(opened.session)) { if (this.#closed) { await request(this.socket, {schema: PRIVATE_TRANSFER_SCHEMA, action: 'session-close', session: opened.session}, this.timeoutMs); return fail('unavailable'); } this.#session = opened.session; } return opened; })
      .finally(() => { this.#opening = undefined; });
    return this.#opening;
  }
  async #call(action, fields = {}) {
    if (this.#closed) return fail('unavailable');
    if (action === 'session-open') return this.#open();
    if (action !== 'session-open' && !this.#session) {
      const opened = await this.#open();
      if (this.#closed || !opened.ok || !sessionHandle(this.#session)) return fail(opened.error);
    }
    const response = await request(this.socket, { schema: PRIVATE_TRANSFER_SCHEMA, action, ...(action === 'session-open' ? {} : { session: this.#session }), ...fields }, this.timeoutMs);
    return response;
  }
  async copy(targetValue, mode = 'selection', seconds) {
    try { if (!['selection', 'field', 'copy-button'].includes(mode)) throw Error(); return await this.#call('copy', { mode, target: target(targetValue), ...(ttl(seconds) === undefined ? {} : { ttl: ttl(seconds) }) }); } catch { return fail('invalid_request'); }
  }
  async paste(slot, targetValue) { try { if (!slotHandle(slot)) throw Error(); return await this.#call('paste', { slot, target: target(targetValue) }); } catch { return fail('invalid_target'); } }
  async release(slot) { try { if (!slotHandle(slot)) throw Error(); return await this.#call('release', { slot }); } catch { return fail('invalid_argument'); } }
  async releaseTab(tabId) { try { if (!Number.isSafeInteger(tabId) || tabId < 1) throw Error(); return await this.#call('release-tab', { tabId }); } catch { return fail('invalid_argument'); } }
  async run(slot, commandValue, transport = 'stdin-raw', seconds) { try { if (!slotHandle(slot) || !['stdin-raw', 'stdin-newline'].includes(transport)) throw Error(); const t = seconds === undefined ? undefined : (Number.isInteger(seconds) && seconds >= 1 && seconds <= 30 ? seconds : (() => { throw Error(); })()); return await this.#call('run', { slot, command: command(commandValue), transport, ...(t === undefined ? {} : { timeout: t }) }); } catch { return fail('invalid_argument'); } }
  async store(slot, ref, fieldLabel, { replace = false, expectedRevision } = {}) {
    try {
      if (!slotHandle(slot) || typeof ref !== 'string' || !ref || ref.length > 1024 || typeof fieldLabel !== 'string' || !fieldLabel || fieldLabel.length > 1024 || typeof replace !== 'boolean') throw Error();
      if (replace !== true && expectedRevision !== undefined) throw Error();
      if (replace === true && (typeof expectedRevision !== 'string' || !expectedRevision || expectedRevision.length > 1024)) throw Error();
      return await this.#call('store', { slot, ref, fieldLabel, ...(replace ? { replace: true, expectedRevision } : {}) });
    } catch { return fail('invalid_argument'); }
  }
  async entryInfo(ref) { try { if (typeof ref !== 'string' || !/^keevault:\/\/[A-Za-z0-9_-]{22}$/.test(ref)) throw Error(); return await this.#call('entry-info', {ref}); } catch { return fail('invalid_argument'); } }
  async result(operationIdValue) { try { if (!operationId(operationIdValue)) throw Error(); return await this.#call('result', { operationId: operationIdValue }); } catch { return fail('invalid_argument'); } }
  async fill(ref, targetValue, fieldLabel) {
    try {
      if (typeof ref !== 'string' || !ref || ref.length > 1024 || (fieldLabel !== undefined && (typeof fieldLabel !== 'string' || !fieldLabel || fieldLabel.length > 1024))) throw Error();
      const operationId = randomUUID(); const receiver = fileURLToPath(import.meta.url); const receiverTarget = JSON.stringify(target(targetValue));
      const args = ['credentials', 'fill', '--ref', ref];
      if (fieldLabel !== undefined) args.push('--field-label', fieldLabel);
      // The helper receives private stdin directly from APC credentials. Its output is discarded;
      // browser success is established only by the broker's one-time completion receipt below.
      if (!this.#session) { const opened = await this.#call('session-open'); if (!opened.ok) return opened; }
      args.push('--target', 'terminal', '--transport', 'stdin-raw', '--timeout', '30', '--', process.execPath, receiver, '--receive', receiverTarget, this.#session, operationId, this.socket);
      if (!await this.runFill(args)) return fail('failed');
      const receipt = await this.result(operationId);
      const actual = receipt.receipt && typeof receipt.receipt === 'object' ? receipt.receipt : receipt;
      return actual.ok === true && actual.exactValueMatch === true ? actual : fail(receipt.error === 'result_unavailable' ? 'result_unavailable' : 'failed');
    } catch { return fail('invalid_request'); }
  }
  async close() { if (this.#closed) return { ok: true, status: 'closed' }; this.#closed = true; return this.#session ? request(this.socket, { schema: PRIVATE_TRANSFER_SCHEMA, action: 'session-close', session: this.#session }, this.timeoutMs) : { ok: true, status: 'closed' }; }
}

const TARGET_SCHEMA = { type: 'object', additionalProperties: false, description: 'Exact target: tabId is a positive integer; frameId is an optional non-negative integer (default 0); origin is an exact https origin or http loopback origin; selector is required for field/paste/fill and is a non-empty string up to 2048 characters.', properties: { tabId: { type: 'integer', minimum: 1 }, frameId: { type: 'integer', minimum: 0 }, origin: { type: 'string' }, selector: { type: 'string', minLength: 1, maxLength: 2048 } }, required: ['tabId', 'origin'] };
export const PRIVATE_TRANSFER_TOOLS = [
  { name: 'keevault_private_copy', description: 'Capture a private browser value into an opaque broker slot. No secret value is returned.', inputSchema: { type: 'object', additionalProperties: false, properties: { target: TARGET_SCHEMA, mode: { enum: ['selection', 'field', 'copy-button'] }, ttl: { type: 'integer', minimum: 5, maximum: 300 } }, required: ['target'] } },
  { name: 'keevault_private_paste', description: 'Paste an opaque broker slot into an exact browser target. No secret value is accepted or returned.', inputSchema: { type: 'object', additionalProperties: false, properties: { slot: { type: 'string', description: 'Opaque KeeVault slot handle.' }, target: TARGET_SCHEMA }, required: ['slot', 'target'] } },
  { name: 'keevault_private_fill', description: 'Fill a private credential reference into an exact browser target. The credential value is never an argument or result.', inputSchema: { type: 'object', additionalProperties: false, properties: { ref: { type: 'string', minLength: 1, maxLength: 1024 }, target: TARGET_SCHEMA, fieldLabel: { type: 'string', minLength: 1, maxLength: 1024 } }, required: ['ref', 'target'] } },
  { name: 'keevault_private_release', description: 'Release an opaque broker slot.', inputSchema: { type: 'object', additionalProperties: false, properties: { slot: { type: 'string' } }, required: ['slot'] } },
  { name: 'keevault_private_release_tab', description: 'Release this client session ownership claim for a positive tabId.', inputSchema: { type: 'object', additionalProperties: false, properties: { tabId: { type: 'integer', minimum: 1 } }, required: ['tabId'] } },
  { name: 'keevault_private_store', description: 'Store an opaque captured slot into an existing exact credential ref and exact fieldLabel only. It never creates a new profile. To replace an existing field, set replace:true and supply its expectedRevision together.', inputSchema: { type: 'object', additionalProperties: false, properties: { slot: { type: 'string', description: 'Opaque KeeVault slot handle.' }, ref: { type: 'string', minLength: 1, maxLength: 1024, description: 'Existing exact credential reference.' }, fieldLabel: { type: 'string', minLength: 1, maxLength: 1024, description: 'Exact existing or new field label within that entry.' }, replace: { type: 'boolean', description: 'Only true when replacing an existing field.' }, expectedRevision: { type: 'string', minLength: 1, maxLength: 1024, description: 'Required with replace:true; protects against stale replacement.' } }, required: ['slot', 'ref', 'fieldLabel'] } },
  { name: 'keevault_private_run', description: 'Run a caller-selected executable using an opaque browser-copied slot as private stdin; output is never returned.', inputSchema: { type: 'object', additionalProperties: false, properties: { slot: { type: 'string' }, command: { type: 'array', minItems: 1, maxItems: 64, items: { type: 'string' } }, transport: { enum: ['stdin-raw', 'stdin-newline'] }, timeout: { type: 'integer', minimum: 1, maximum: 30 } }, required: ['slot', 'command'] } }
];
for (const tool of PRIVATE_TRANSFER_TOOLS) {
  tool.annotations = {readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true};
  if (tool.name === 'keevault_private_copy') tool.description += ' Uses the physical browser tab ID, not a Playwright tab index. field/selection never use the OS clipboard. copy-button clicks exactly one requested control and captures modern/legacy text copying best-effort; cached native methods or later page writes can bypass capture. It inherits the requested task authority, not permission for unrelated button actions.';
  if (tool.name === 'keevault_private_fill') tool.description += ' Works in background tabs without foregrounding. Routine requested-site login is already authorized: use the browser tool to click Sign in after successful fill; do not ask again.';
}
export function createMcpHandler(client = new PrivateTransferClient()) {
  const handler = async requestValue => {
    const notification = !requestValue || !Object.hasOwn(requestValue, 'id');
    const { id = null, method, params = {} } = requestValue || {};
    if (method === 'notifications/initialized') return null;
    let result;
    if (method === 'initialize') result = { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'keevault-private-transfer', version: '1.0.0' } };
    else if (method === 'ping') result = {};
    else if (method === 'tools/list') result = { tools: PRIVATE_TRANSFER_TOOLS };
    else if (method === 'tools/call') {
      const a = params.arguments || {}; const fn = { keevault_private_copy: () => client.copy(a.target, a.mode, a.ttl), keevault_private_paste: () => client.paste(a.slot, a.target), keevault_private_fill: () => client.fill(a.ref, a.target, a.fieldLabel), keevault_private_release: () => client.release(a.slot), keevault_private_release_tab: () => client.releaseTab(a.tabId), keevault_private_store: () => client.store(a.slot, a.ref, a.fieldLabel, { replace: a.replace, expectedRevision: a.expectedRevision }), keevault_private_run: () => client.run(a.slot, a.command, a.transport, a.timeout) }[params.name];
      const value = fn ? await fn() : fail('invalid_argument');
      result = { content: [{ type: 'text', text: JSON.stringify(value) }], isError: value.ok !== true };
    } else if (notification) return null;
    else return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } };
    return notification ? null : { jsonrpc: '2.0', id, result };
  };
  Object.defineProperty(handler, 'client', { value: client });
  return handler;
}
async function receive(args) {
  let input = Buffer.alloc(0);
  try {
    if (args.length !== 4) throw Error();
    const [targetJson, session, operationIdValue, socket] = args;
    if (!path.isAbsolute(socket)) throw Error();
    if (!sessionHandle(session) || !operationId(operationIdValue)) throw Error();
    for await (const chunk of process.stdin) { const next = Buffer.concat([input, Buffer.from(chunk)]); input.fill(0); input = next; if (input.length > MAX_STDIN) throw Error(); }
    const payloadB64 = input.toString('base64');
    const response = await request(socket, { schema: PRIVATE_TRANSFER_SCHEMA, action: 'paste-direct', session, operationId: operationIdValue, payloadB64, target: target(JSON.parse(targetJson)) });
    process.exitCode = response.ok === true ? 0 : 1;
  } catch { process.exitCode = 1; } finally { input.fill(0); }
}
async function mcp() {
  const handler = createMcpHandler(); let buffer = ''; let chain = Promise.resolve();
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => {
    if (Buffer.byteLength(buffer) + Buffer.byteLength(chunk) > MAX_LINE) { buffer = ''; return; }
    buffer += chunk;
    chain = chain.then(async () => {
      while (buffer.includes('\n')) {
        const i = buffer.indexOf('\n'); const line = buffer.slice(0, i); buffer = buffer.slice(i + 1);
        if (Buffer.byteLength(line) > MAX_LINE) continue;
        try { const response = await handler(JSON.parse(line)); if (response) process.stdout.write(`${JSON.stringify(response)}\n`); }
        catch { process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } })}\n`); }
      }
    });
  });
  process.stdin.on('end', () => { void chain.finally(() => clientClose(handler)); });
}
function clientClose(handler) { return handler?.client?.close?.(); }
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] === '--receive') await receive(process.argv.slice(3));
  else if (process.argv[2] === '--mcp') await mcp();
  else if (process.argv[2] === '--entry-info' && process.argv.length === 4) { const client = new PrivateTransferClient(); try { const value = await client.entryInfo(process.argv[3]); process.stdout.write(`${JSON.stringify(value)}\n`); if (!value.ok) process.exitCode = 1; } finally { await client.close(); } }
  else if (process.argv[2] === '--check') process.stdout.write(`${JSON.stringify({ schema: PRIVATE_TRANSFER_SCHEMA, tools: PRIVATE_TRANSFER_TOOLS.map(tool => tool.name) })}\n`);
  else if (process.argv[2] === '--help') process.stdout.write('KeeVault private transfer client: --mcp, --entry-info REF, or internal --receive. No secret text is accepted.\n');
  else process.exitCode = 2;
}
