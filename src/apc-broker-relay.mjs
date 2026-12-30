// The relay is deliberately a very small, local protocol.  It lets the
// terminal approve one already-pinned transfer without giving the terminal
// (or a chat client) a session capability or a private value.
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { brokerDenialDetails, withBrokerDenial } from './apc-broker-denial.mjs';
import { chmodSync, closeSync, constants, fstatSync, openSync, writeFileSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { createConnection, createServer } from 'node:net';

const MAX_FRAME_BYTES = 8 * 1024;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 5_000;
const TRANSFER_ID = /^[a-z0-9][a-z0-9_-]{0,127}$/iu;
const PIN = /^\d{4}$/u;
const PROOF = /^[a-f0-9]{64}$/u;
const capabilityFile = socketPath => process.platform === 'win32'
  ? path.join(tmpdir(), path.win32.basename(socketPath) + '.relay-capability') : socketPath + '.relay-capability';
const confirmationMac = (key, transferId) => createHmac('sha256', key).update(transferId).digest();

// Only the TUI or authenticated viewer backend reads this per-boot secret.
// Each proof authorizes one opaque transfer and is never returned to an agent.
export function paymentConfirmationProof(socketPath, transferId) {
  if (!isBrokerRelaySocketPath(socketPath) || !TRANSFER_ID.test(transferId)) fail('relay_request_invalid');
  const fd = openSync(capabilityFile(socketPath), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size !== 32
      || (process.platform !== 'win32' && ((stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid())))
      fail('relay_unavailable');
    const key = readFileSync(fd);
    try { return confirmationMac(key, transferId).toString('hex'); }
    finally { key.fill(0); }
  } finally { closeSync(fd); }
}

const ESCALATIONS = new Set(['payment_destination', 'action_requires_review', 'target_evidence_unavailable', 'saved_site_unknown',
  'agent_provided_origin', 'internationalized_domain', 'lookalike_domain', 'site_unknown', 'different_saved_site',
  'cross_site_frame', 'non_credential_field', 'saved_field_unconfirmed', 'credential_kind_mismatch', 'form_unavailable',
  'insecure_form_action', 'cross_site_form_action', 'form_method_requires_review', 'form_target_requires_review']);
function publicOrigin(value) {
  try { const parsed = new URL(value); return ['http:', 'https:'].includes(parsed.protocol)
    && parsed.origin === value ? parsed.origin : null; } catch { return null; }
}
// Formatting marks, bidi overrides, and Unicode line separators can make a
// terminal show a different destination from the bytes it receives.
const TERMINAL_UNSAFE = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
const TERMINAL_UNSAFE_GLOBAL = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;

export class ApcBrokerRelayError extends Error {
  constructor(code, message = 'Broker relay request was refused.') {
    super(message);
    this.name = 'ApcBrokerRelayError';
    this.code = code;
    Object.assign(this, brokerDenialDetails(code), { message });
  }
}

function fail(code, message) {
  throw new ApcBrokerRelayError(code, message);
}

function boundedString(value, maximum = 1024) {
  return typeof value === 'string' && value.length > 0 && value.length <= maximum
    && !TERMINAL_UNSAFE.test(value) ? value : null;
}

function plainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.getPrototypeOf(value) === Object.prototype;
}

function hasOnlyKeys(value, keys) {
  return Object.keys(value).every(key => keys.includes(key));
}

// Windows named pipes retain the OS user access boundary; Unix sockets use
// mode 0600 below. Neither endpoint is a TCP listener.
export function isBrokerRelaySocketPath(value, platform = process.platform) {
  if (typeof value !== 'string' || TERMINAL_UNSAFE.test(value)) return false;
  if (platform === 'win32') return /^\\\\\.\\pipe\\apc-relay-[a-z0-9-]{1,64}$/iu.test(value);
  return path.isAbsolute(value) && Buffer.byteLength(value, 'utf8') <= 104;
}

// A fresh relay endpoint for one owner boot. The OS temp directory holds the
// socket when its path fits sun_path; a long TMPDIR does not, and then a new
// private directory under /tmp holds it: mkdtemp makes it with mode 0700 and a
// name nobody held before, so no other relay's socket or directory is reused.
// Null when no valid path exists: the owner then starts without its relay.
export function chooseBrokerRelayEndpoint({ platform = process.platform, temporaryDirectory = tmpdir(),
  id = randomUUID(), shortRoot = '/tmp', makeDirectory = mkdtempSync, inspect = lstatSync,
  removeDirectory = rmdirSync, uid = process.getuid?.() } = {}) {
  if (platform === 'win32') {
    const pipe = `\\\\.\\pipe\\apc-relay-${id}`;
    return isBrokerRelaySocketPath(pipe, platform) ? Object.freeze({ socketPath: pipe, directory: null }) : null;
  }
  const preferred = path.join(temporaryDirectory, `apc-relay-${id}.sock`);
  if (isBrokerRelaySocketPath(preferred, platform)) return Object.freeze({ socketPath: preferred, directory: null });
  let directory = null;
  try {
    directory = makeDirectory(path.join(shortRoot, 'apc-relay-'));
    const stats = inspect(directory);
    if (!stats.isDirectory() || stats.isSymbolicLink() || (stats.mode & 0o077) !== 0
      || (Number.isSafeInteger(uid) && stats.uid !== uid)) throw new Error('relay directory is not private');
    const socketPath = path.join(directory, 'relay.sock');
    if (isBrokerRelaySocketPath(socketPath, platform)) return Object.freeze({ socketPath, directory });
  } catch { /* no private short directory: no relay */ }
  if (directory !== null) { try { removeDirectory(directory); } catch { /* best effort */ } }
  return null;
}

/**
 * Start the owner's relay without ever failing the owner: an endpoint that
 * cannot be chosen or served leaves the session without its terminal relay,
 * and the reason (a relay_* code) is returned for status and the relay command.
 */
export async function startOwnerBrokerRelay({ list, listen, approve, tidy, choose = chooseBrokerRelayEndpoint,
  start = startBrokerRelayServer, removeDirectory = rmdirSync } = {}) {
  let endpoint = null;
  try { endpoint = choose(); } catch { endpoint = null; }
  if (endpoint === null) return Object.freeze({ relay: null, socketPath: null, unavailable: 'relay_socket_path_unavailable' });
  const removeOwned = () => { if (endpoint.directory) { try { removeDirectory(endpoint.directory); } catch { /* best effort */ } } };
  try {
    const relay = await start({ socketPath: endpoint.socketPath, list, listen, approve, ...(tidy ? { tidy } : {}) });
    const close = async () => { try { await relay.close(); } finally { removeOwned(); } };
    return Object.freeze({ relay: Object.freeze({ server: relay.server, socketPath: relay.socketPath, close }),
      socketPath: relay.socketPath, unavailable: null });
  } catch (error) {
    removeOwned();
    const code = typeof error?.code === 'string' && /^relay_[a-z_]{1,64}$/u.test(error.code) ? error.code : 'relay_unavailable';
    return Object.freeze({ relay: null, socketPath: null, unavailable: code });
  }
}

function normalizeRequest(value) {
  if (!plainObject(value) || typeof value.op !== 'string') fail('relay_request_invalid');
  if (['list', 'listen'].includes(value.op) && hasOnlyKeys(value, ['op'])) return { op: value.op };
  // PET0912: the owner's own surface proves itself (the per-boot capability) to read a pending entry change in full, to
  // decline it, and to read or undo applied changes. Nothing here carries a PIN.
  const proof = typeof value.ownerProof === 'string' && PROOF.test(value.ownerProof);
  if (['list', 'listen'].includes(value.op) && hasOnlyKeys(value, ['op', 'ownerProof']) && proof) return { op: value.op, ownerProof: value.ownerProof };
  if (value.op === 'decline' && hasOnlyKeys(value, ['op', 'transferId', 'ownerProof']) && proof
    && typeof value.transferId === 'string' && TRANSFER_ID.test(value.transferId)) return { op: 'decline', transferId: value.transferId, ownerProof: value.ownerProof };
  if (value.op === 'tidy-history' && hasOnlyKeys(value, ['op', 'ownerProof']) && proof) return { op: 'tidy-history', ownerProof: value.ownerProof };
  if (value.op === 'tidy-undo' && hasOnlyKeys(value, ['op', 'id', 'ownerProof']) && proof
    && typeof value.id === 'string' && PROOF.test(value.id)) return { op: 'tidy-undo', id: value.id, ownerProof: value.ownerProof };
  if (value.op === 'approve' && hasOnlyKeys(value, ['op', 'transferId', 'pin', 'confirmationProof', 'rememberOrigin'])
    && typeof value.transferId === 'string' && TRANSFER_ID.test(value.transferId)
    && ((typeof value.pin === 'string' && PIN.test(value.pin) && value.confirmationProof === undefined)
      || (value.pin === undefined && typeof value.confirmationProof === 'string' && PROOF.test(value.confirmationProof)
        && value.rememberOrigin === undefined))
    && (value.rememberOrigin === undefined || typeof value.rememberOrigin === 'boolean')) {
    return { op: 'approve', transferId: value.transferId,
      ...(value.pin === undefined ? { confirmationProof: value.confirmationProof } : { pin: value.pin }),
      ...(value.rememberOrigin === undefined ? {} : { rememberOrigin: value.rememberOrigin }) };
  }
  fail('relay_request_invalid');
}

function cleanSource(value) {
  if (!plainObject(value) || !['vault', 'page'].includes(value.kind)) return null;
  const source = { kind: value.kind };
  for (const key of ['origin', 'entryId', 'field']) {
    if (value[key] === undefined) continue;
    const text = boundedString(value[key]);
    if (text === null) return null;
    source[key] = text;
  }
  return Object.freeze(source);
}

// PET0912: a pending change to a saved entry. Display lines arrive already escaped by the owner; one line per change and
// the site disclosure as its own line. Anything out of shape drops the whole reply.
function cleanTidyLines(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 12) return null;
  const lines = value.map(line => plainObject(line) && ['edit', 'origin', 'credential'].includes(line.kind) && boundedString(line.text, 120_000) !== null
    && hasOnlyKeys(line, ['kind', 'text']) ? Object.freeze({ kind: line.kind, text: line.text }) : null);
  return lines.some(line => line === null) ? null : Object.freeze(lines);
}
function cleanTidy(value) {
  if (!plainObject(value) || typeof value.pin !== 'boolean' || !Number.isInteger(value.changeCount) || value.changeCount < 1 || value.changeCount > 5
    || !hasOnlyKeys(value, ['pin', 'changeCount', 'requester', 'entryId', 'title', 'vault', 'lines'])) return null;
  const tidy = { pin: value.pin, changeCount: value.changeCount };
  for (const key of ['requester', 'entryId', 'title', 'vault']) {
    if (value[key] === undefined) continue;
    const text = boundedString(value[key], 4_096);
    if (text === null) return null;
    tidy[key] = text;
  }
  if (value.lines !== undefined) { const lines = cleanTidyLines(value.lines); if (lines === null) return null; tidy.lines = lines; }
  return Object.freeze(tidy);
}
function cleanDeclineReply(value, transferId) {
  if (plainObject(value) && value.ok === true && value.declined === true && value.transferId === transferId) return Object.freeze({ ok: true, declined: true, transferId });
  return cleanApproveReply(value, transferId);
}
function cleanTidyHistoryReply(value) {
  if (!plainObject(value) || value.ok !== true || !Array.isArray(value.changes) || value.changes.length > 256) return cleanApproveReply(value, '');
  const changes = [];
  for (const row of value.changes) {
    const lines = cleanTidyLines(row?.lines), requester = boundedString(row?.requester, 4_096), changedAt = boundedString(row?.changedAt, 64);
    if (!plainObject(row) || typeof row.id !== 'string' || !PROOF.test(row.id) || boundedString(row.entryId, 64) === null || lines === null
      || requester === null || changedAt === null || typeof row.undone !== 'boolean' || typeof row.undoableHere !== 'boolean') return fixedError('relay_unavailable');
    changes.push(Object.freeze({ id: row.id, entryId: row.entryId, requester, changedAt, undone: row.undone, undoableHere: row.undoableHere, lines }));
  }
  return Object.freeze({ ok: true, changes: Object.freeze(changes) });
}
function cleanTidyUndoReply(value, id) {
  if (plainObject(value) && value.ok === true && value.undone === true) return Object.freeze({ ok: true, undone: true, id });
  return cleanApproveReply(value, '');
}

function cleanDestination(value) {
  if (!plainObject(value) || !boundedString(value.action)) return null;
  const importing = value.importApproval === true;
  if (!importing && !boundedString(value.origin)) return null;
  if (importing && value.action !== 'password-import') return null;
  const destination = {};
  if (importing) {
    const file = boundedString(value.file, 256), sites = value.sites, existing = value.existing, counts = value.counts;
    if (!file || !plainObject(counts) || Object.keys(counts).some(key => !['new', 'same', 'different', 'unread', 'noSite', 'noPassword'].includes(key))
      || Object.values(counts).some(count => !Number.isSafeInteger(count) || count < 0 || count > 1_000_000)
      || !Array.isArray(sites) || sites.length > 64 || sites.some(site => !boundedString(site, 2048))
      || !Array.isArray(existing) || existing.length > 128 || existing.some(row => !plainObject(row) || !boundedString(row.title, 256)
        || !Array.isArray(row.sites) || row.sites.length > 16 || row.sites.some(site => !boundedString(site, 2048)))) return null;
    destination.importApproval = true; destination.file = file; destination.counts = Object.freeze({ ...counts });
    destination.sites = Object.freeze([...sites]); destination.existing = Object.freeze(existing.map(row => Object.freeze({ title: row.title, sites: Object.freeze([...row.sites]) })));
    if (Number.isSafeInteger(value.siteMore) && value.siteMore > 0 && value.siteMore <= 1_000_000) destination.siteMore = value.siteMore;
  }
  if (value.tidy !== undefined) {
    const tidy = cleanTidy(value.tidy);
    if (tidy === null || value.action !== 'entry-tidy') return null;
    destination.tidy = tidy;
  }
  for (const key of ['action', 'origin', 'selector', 'entryId', 'field', 'dispatchClass', 'humanSources']) {
    if (value[key] === undefined) continue;
    const text = boundedString(value[key], ['selector', 'humanSources'].includes(key) ? 4_096 : 1_024);
    if (text === null) return null;
    destination[key] = text;
  }
  if (value.paymentApproval === 'confirm') {
    destination.paymentApproval = 'confirm';
    if (value.paymentRememberReceivers !== undefined) {
      if (!Array.isArray(value.paymentRememberReceivers) || value.paymentRememberReceivers.length > 64) return null;
      const receivers = value.paymentRememberReceivers.map(publicOrigin);
      if (receivers.some(origin => !origin?.startsWith('https://'))) return null;
      destination.paymentRememberReceivers = Object.freeze(receivers);
    }
  }
  if (value.paymentRemember === true) destination.paymentRemember = true;
  if (ESCALATIONS.has(value.escalationReason)) destination.escalationReason = value.escalationReason;
  if (value.observedFormOrigins !== undefined) {
    if (!Array.isArray(value.observedFormOrigins) || value.observedFormOrigins.length > 33) return null;
    const origins = value.observedFormOrigins.map(publicOrigin);
    if (origins.some(origin => origin === null)) return null;
    destination.observedFormOrigins = Object.freeze(origins);
  }
  if (value.remember !== undefined) {
    const item = value.remember;
    if (!plainObject(item) || !hasOnlyKeys(item, ['origin', 'entryId', 'relationships', 'adoption', 'defaultSelected', 'passkey'])
      || !boundedString(item.origin, 2048) || !boundedString(item.entryId, 128)
      || (item.passkey !== undefined && item.passkey !== true)) return null;
    try {
      const url = new URL(item.origin);
      if (!['http:', 'https:'].includes(url.protocol) || url.origin !== item.origin) return null;
    } catch { return null; }
    let relationships;
    if (item.relationships !== undefined) {
      if (!Array.isArray(item.relationships) || item.relationships.length < 1 || item.relationships.length > 32) return null;
      relationships = item.relationships.map(pair => {
        if (!plainObject(pair) || !hasOnlyKeys(pair, ['pageOrigin', 'frameOrigin', 'formOrigins'])
          || publicOrigin(pair.pageOrigin) === null || publicOrigin(pair.frameOrigin) === null
          || !Array.isArray(pair.formOrigins) || pair.formOrigins.length > 33
          || pair.formOrigins.some(origin => publicOrigin(origin) === null)) return null;
        return Object.freeze({ pageOrigin: pair.pageOrigin, frameOrigin: pair.frameOrigin, formOrigins: Object.freeze([...pair.formOrigins]) });
      });
      if (relationships.some(pair => pair === null)) return null;
    }
    destination.remember = Object.freeze({ origin: item.origin, entryId: item.entryId,
      ...(relationships ? { relationships: Object.freeze(relationships) } : {}),
      ...(item.adoption === true ? { adoption: true } : {}), ...(item.defaultSelected === true ? { defaultSelected: true } : {}),
      ...(item.passkey === true ? { passkey: true } : {}) });
  }
  if (value.frameOrigins !== undefined) {
    if (!Array.isArray(value.frameOrigins) || !value.frameOrigins.length || value.frameOrigins.length > 8) return null;
    const origins = value.frameOrigins.map(origin => boundedString(origin, 2048));
    if (origins.some(origin => {
      if (origin === null) return true;
      try {
        const parsed = new URL(origin);
        return parsed.origin !== origin || (parsed.protocol !== 'https:'
          && !(parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)));
      } catch { return true; }
    })) return null;
    destination.frameOrigins = Object.freeze(origins);
  }
  if (value.source !== undefined) {
    const source = cleanSource(value.source);
    if (source === null) return null;
    destination.source = source;
  }
  for (const key of ['sources']) {
    if (value[key] === undefined) continue;
    if (!Array.isArray(value[key]) || value[key].length > 32) return null;
    const sources = value[key].map(cleanSource);
    if (sources.some(source => source === null)) return null;
    destination[key] = Object.freeze(sources);
  }
  if (value.fields !== undefined) {
    if (!Array.isArray(value.fields) || value.fields.length > 64) return null;
    const fields = value.fields.map(field => boundedString(field));
    if (fields.some(field => field === null)) return null;
    destination.fields = Object.freeze(fields);
  }
  return Object.freeze(destination);
}

function cleanListReply(value) {
  if (!plainObject(value) || value.ok !== true || !Array.isArray(value.transfers)
    || value.transfers.length > 512) return fixedError('relay_unavailable');
  const transfers = [];
  for (const transfer of value.transfers) {
    if (!plainObject(transfer) || typeof transfer.transferId !== 'string'
      || !TRANSFER_ID.test(transfer.transferId) || typeof transfer.approved !== 'boolean') {
      return fixedError('relay_unavailable');
    }
    const destination = cleanDestination(transfer.destination);
    const expiresAt = boundedString(transfer.expiresAt, 128);
    if (destination === null || expiresAt === null) return fixedError('relay_unavailable');
    transfers.push(Object.freeze({ transferId: transfer.transferId, destination, expiresAt,
      approved: transfer.approved }));
  }
  return Object.freeze({ ok: true, transfers: Object.freeze(transfers) });
}

function cleanApproveReply(value, transferId) {
  if (plainObject(value) && value.ok === true && value.approved === true
    && value.transferId === transferId && hasOnlyKeys(value, ['ok', 'approved', 'transferId'])) {
    return Object.freeze({ ok: true, approved: true, transferId });
  }
  if (plainObject(value) && value.ok === false && typeof value.code === 'string'
    && /^[a-z][a-z0-9_]{1,63}$/u.test(value.code) && hasOnlyKeys(value, ['ok', 'code', 'reason', 'message', 'ruleCode', 'action'])) {
    return fixedError(value.code);
  }
  return fixedError('relay_unavailable');
}

function fixedError(code) {
  return Object.freeze(withBrokerDenial({ ok: false, code }));
}

function writeReply(socket, reply) {
  // Only protocol-owned objects reach the wire.  In particular, never expose
  // callback errors, request frames, or the PIN a client supplied.
  const frame = `${JSON.stringify(reply)}\n`;
  socket.end(Buffer.byteLength(frame, 'utf8') <= MAX_RESPONSE_BYTES
    ? frame : `${JSON.stringify(fixedError('relay_response_too_large'))}\n`);
}

/**
 * Start the private Unix-socket relay.  Every connection can make exactly one
 * newline-delimited request.  `list` and `approve` may be synchronous or
 * return promises.  The returned close function also removes the socket path.
 */
export async function startBrokerRelayServer({
  socketPath,
  list,
  listen,
  approve,
  tidy = null,
  maxFrameBytes = MAX_FRAME_BYTES,
  requestTimeoutMs = DEFAULT_TIMEOUT_MS,
  serverFactory = createServer,
  chmod = chmodSync,
  rateLimitCount = 16,
  rateLimitWindowMs = 60_000,
} = {}) {
  if (!isBrokerRelaySocketPath(socketPath) || typeof list !== 'function' || typeof approve !== 'function'
    || !Number.isSafeInteger(maxFrameBytes) || maxFrameBytes < 128 || maxFrameBytes > MAX_FRAME_BYTES
    || !Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 100 || requestTimeoutMs > 60_000
    || !Number.isSafeInteger(rateLimitCount) || rateLimitCount < 1 || rateLimitCount > 128
    || !Number.isSafeInteger(rateLimitWindowMs) || rateLimitWindowMs < 1_000 || rateLimitWindowMs > 300_000) {
    fail('relay_configuration_invalid', 'Broker relay configuration is invalid.');
  }
  let closed = false;
  const connections = new Set();
  const confirmationKey = randomBytes(32);
  let capabilityIdentity;
  let confirmationReady = false;
  let requestsInWindow = 0;
  let windowStartedAt = Date.now();
  const server = serverFactory(socket => {
    connections.add(socket);
    const approval = new AbortController();
    socket.once('close', () => approval.abort());
    socket.once('close', () => connections.delete(socket));
    let received = 0;
    let frame = '';
    let processing = false;
    let replied = false;
    socket.setEncoding('utf8');
    socket.setTimeout(requestTimeoutMs, () => {
      if (!replied) { approval.abort(); replied = true; writeReply(socket, fixedError('relay_timeout')); }
    });
    socket.on('error', () => {});
    socket.on('data', async chunk => {
      if (processing || replied) return;
      received += Buffer.byteLength(chunk, 'utf8');
      if (received > maxFrameBytes) {
        replied = true; writeReply(socket, fixedError('relay_request_invalid')); return;
      }
      frame += chunk;
      const end = frame.indexOf('\n');
      if (end < 0) return;
      processing = true;
      if (frame.slice(end + 1).trim().length > 0) {
        replied = true; writeReply(socket, fixedError('relay_request_invalid')); return;
      }
      if (Date.now() - windowStartedAt >= rateLimitWindowMs) {
        windowStartedAt = Date.now(); requestsInWindow = 0;
      }
      let request;
      try { request = normalizeRequest(JSON.parse(frame.slice(0, end))); } catch {
        replied = true; writeReply(socket, fixedError('relay_request_invalid')); return;
      }
      // Presence heartbeats do not spend the PIN/list abuse budget.
      if (request.op !== 'listen' && request.op !== 'tidy-history') {
        if (requestsInWindow >= rateLimitCount) {
          replied = true; writeReply(socket, fixedError('relay_rate_limited')); return;
        }
        requestsInWindow += 1;
      }
      // PET0912: the owner's surface proved by this boot's capability, for one named purpose.
      const owned = subject => confirmationReady && typeof request.ownerProof === 'string'
        && timingSafeEqual(confirmationMac(confirmationKey, subject), Buffer.from(request.ownerProof, 'hex'));
      try {
        if (request.op === 'list' || request.op === 'listen') {
          const reply = cleanListReply(await (request.op === 'listen' ? (listen ?? list) : list)({ owner: owned('tidy-review') }));
          if (!replied) { replied = true; writeReply(socket, reply); }
        } else if (['decline', 'tidy-history', 'tidy-undo'].includes(request.op)) {
          const subject = request.op === 'decline' ? `tidy-decline-${request.transferId}` : request.op === 'tidy-undo' ? `tidy-undo-${request.id}` : 'tidy-history';
          if (!owned(subject) || typeof tidy?.[request.op === 'decline' ? 'decline' : request.op === 'tidy-undo' ? 'undo' : 'history'] !== 'function') {
            replied = true; writeReply(socket, fixedError('relay_request_invalid')); return;
          }
          const reply = request.op === 'decline' ? cleanDeclineReply(await tidy.decline({ transferId: request.transferId, confirmationVerified: true }), request.transferId)
            : request.op === 'tidy-undo' ? cleanTidyUndoReply(await tidy.undo(request.id), request.id)
              : cleanTidyHistoryReply(await tidy.history());
          if (!replied) { replied = true; writeReply(socket, reply); }
        } else {
          // Pin remains only in this stack frame long enough to reach the
          // owner.  Nothing below serializes, logs, or returns it.
          if (request.confirmationProof && (!confirmationReady || !timingSafeEqual(confirmationMac(confirmationKey, request.transferId),
            Buffer.from(request.confirmationProof, 'hex')))) {
            replied = true; writeReply(socket, fixedError('relay_request_invalid')); return;
          }
          const reply = cleanApproveReply(await approve({ transferId: request.transferId,
            ...(request.confirmationProof ? {confirmationVerified: true} : {pin: request.pin}), signal: approval.signal, ...(request.rememberOrigin === undefined ? {} : { rememberOrigin: request.rememberOrigin }) }), request.transferId);
          if (!replied) { replied = true; writeReply(socket, reply); }
        }
      } catch {
        if (!replied) { replied = true; writeReply(socket, fixedError('relay_unavailable')); }
      }
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => {
      server.off('error', reject);
      resolve();
    });
  }).catch(error => {
    throw new ApcBrokerRelayError('relay_socket_unavailable', 'Broker relay socket is unavailable.');
  });
  const keyFile = capabilityFile(socketPath);
  const cleanupCapability = () => {
    confirmationKey.fill(0);
    if (!capabilityIdentity) return;
    try {
      const current = lstatSync(keyFile, {throwIfNoEntry: false});
      if (current?.isFile() && current.ino === capabilityIdentity.ino && current.dev === capabilityIdentity.dev) unlinkSync(keyFile);
    } catch { /* The boot key is already erased from memory. */ }
    capabilityIdentity = undefined;
    confirmationReady = false;
  };
  try {
    if (process.platform !== 'win32') chmod(socketPath, 0o600);
  } catch {
    await new Promise(resolve => server.close(resolve));
    throw new ApcBrokerRelayError('relay_socket_unavailable', 'Broker relay socket is unavailable.');
  }
  try {
    const fd = openSync(keyFile, 'wx', 0o600);
    try { capabilityIdentity = fstatSync(fd); writeFileSync(fd, confirmationKey); }
    finally { closeSync(fd); }
    confirmationReady = true;
  } catch {
    // A missing confirmation capability cannot disable PIN-protected Relay.
    cleanupCapability();
  }
  return Object.freeze({
    server,
    socketPath,
    async close() {
      if (closed) return;
      closed = true;
      cleanupCapability();
      for (const connection of connections) connection.destroy();
      await new Promise(resolve => server.close(() => resolve()));
      try { if (process.platform !== 'win32') unlinkSync(socketPath); } catch { /* already removed during owner shutdown */ }
    },
  });
}

export async function requestBrokerRelay({ socketPath, request, timeoutMs = DEFAULT_TIMEOUT_MS,
  connect = createConnection } = {}) {
  if (!isBrokerRelaySocketPath(socketPath)
    || !Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
    fail('relay_configuration_invalid', 'Broker relay configuration is invalid.');
  }
  const normalized = normalizeRequest(request);
  return await new Promise((resolve, reject) => {
    let settled = false;
    let frame = '';
    const complete = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      error ? reject(error) : resolve(value);
    };
    let socket;
    const timer = setTimeout(() => complete(new ApcBrokerRelayError('relay_timeout', 'Broker relay did not answer in time.')), timeoutMs);
    try { socket = connect(socketPath); } catch { complete(new ApcBrokerRelayError('relay_unavailable', 'Broker relay is unavailable.')); return; }
    socket.setEncoding?.('utf8');
    socket.once('connect', () => socket.write(`${JSON.stringify(normalized)}\n`));
    socket.on('error', () => complete(new ApcBrokerRelayError('relay_unavailable', 'Broker relay is unavailable.')));
    socket.once('close', () => complete(new ApcBrokerRelayError('relay_unavailable', 'Broker relay is unavailable.')));
    socket.on('data', chunk => {
      frame += String(chunk);
      if (Buffer.byteLength(frame, 'utf8') > MAX_RESPONSE_BYTES) {
        complete(new ApcBrokerRelayError('relay_response_invalid', 'Broker relay response is invalid.')); return;
      }
      const end = frame.indexOf('\n');
      if (end < 0) return;
      if (frame.slice(end + 1).trim().length > 0) {
        complete(new ApcBrokerRelayError('relay_response_invalid', 'Broker relay response is invalid.')); return;
      }
      try {
        const response = JSON.parse(frame.slice(0, end));
        complete(null, ['list', 'listen'].includes(normalized.op) ? cleanListReply(response)
          : normalized.op === 'decline' ? cleanDeclineReply(response, normalized.transferId)
            : normalized.op === 'tidy-history' ? cleanTidyHistoryReply(response)
              : normalized.op === 'tidy-undo' ? cleanTidyUndoReply(response, normalized.id)
                : cleanApproveReply(response, normalized.transferId));
      } catch { complete(new ApcBrokerRelayError('relay_response_invalid', 'Broker relay response is invalid.')); }
    });
  });
}

export function defaultBrokerRelaySessionsRoot() {
  return resolveLegacyApcPaths({ packageRoot: path.join(import.meta.dirname, '..') }).sessionsRoot;
}

export function safeRelayTerminalText(value, fallback = '-') {
  if (typeof value !== 'string' || value.length === 0) return fallback;
  return value.replace(TERMINAL_UNSAFE_GLOBAL, '?') || fallback;
}

function sessionLabel(value) {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{0,63}$/iu.test(value) ? value : null;
}

const RELAY_UNAVAILABLE = /^relay_[a-z_]{1,64}$/u;
// A registry's relay: its socket, or (for an owner that started without one)
// the reason it has none. Anything else is no relay at all.
function registryFor(root, label, { withUnavailable = false } = {}) {
  const validLabel = sessionLabel(label);
  if (validLabel === null) return null;
  try {
    const registry = JSON.parse(readFileSync(path.join(root, `${validLabel}.session.json`), 'utf8'));
    if (!plainObject(registry) || registry.label !== validLabel) return null;
    if (isBrokerRelaySocketPath(registry.relaySocketPath)) return Object.freeze({ label: validLabel, socketPath: registry.relaySocketPath });
    if (withUnavailable && registry.relaySocketPath === null && typeof registry.relayUnavailable === 'string'
      && RELAY_UNAVAILABLE.test(registry.relayUnavailable)) {
      return Object.freeze({ label: validLabel, socketPath: null, unavailable: registry.relayUnavailable });
    }
    return null;
  } catch { return null; }
}

function unavailableRelayText(registries) {
  return registries.map(row => `Session ${safeRelayTerminalText(row.label)} started without its terminal relay (${row.unavailable}); `
    + 'restart it with a shorter TMPDIR, then start apc relay in your terminal.\n').join('');
}

function unavailableRelaySessions(sessionsRoot) {
  let names;
  try { names = readdirSync(sessionsRoot).filter(name => name.endsWith('.session.json')).slice(0, 64); } catch { return []; }
  return names.map(name => registryFor(sessionsRoot, name.slice(0, -'.session.json'.length), { withUnavailable: true }))
    .filter(row => row?.socketPath === null);
}

export async function discoverBrokerRelaySessions({ sessionsRoot = defaultBrokerRelaySessionsRoot(), request = requestBrokerRelay, listen = false } = {}) {
  let names;
  try { names = readdirSync(sessionsRoot).filter(name => name.endsWith('.session.json')).slice(0, 64); } catch { return []; }
  const registries = names.map(name => registryFor(sessionsRoot, name.slice(0, -'.session.json'.length)))
    .filter(Boolean);
  const found = [];
  let next = 0;
  const worker = async () => {
    while (next < registries.length) {
      const registry = registries[next++];
      try {
        // Discovery never waits at the normal owner deadline: a stale socket
        // is not a reason for a person at a terminal to wait minutes.
        const listing = await request({ socketPath: registry.socketPath, request: { op: listen === true ? 'listen' : 'list' }, timeoutMs: 1_000 });
        if (listing.ok === true) found.push(Object.freeze({ ...registry, transfers: listing.transfers }));
      } catch { /* stale registry endpoints are deliberately invisible */ }
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, registries.length) }, worker));
  return Object.freeze(found.sort((left, right) => left.label.localeCompare(right.label)));
}

function defaultTerminal() {
  return { input: process.stdin, output: process.stdout, error: process.stderr };
}

function write(terminal, text) { terminal.output.write(text); }
function writeError(terminal, text) { (terminal.error ?? terminal.output).write(text); }

async function readTerminalLine(terminal, prompt, { hidden = false, timeoutMs = 90_000, signal } = {}) {
  const { input, output } = terminal;
  write(terminal, prompt);
  return await new Promise((resolve, reject) => {
    let value = '';
    let finished = false;
    const hadRaw = input.isRaw === true;
    const cleanup = () => {
      clearTimeout(timer); signal?.removeEventListener('abort', onEnd);
      input.off?.('data', onData); input.off?.('error', onError);
      input.off?.('end', onEnd); input.off?.('close', onEnd);
      process.off?.('SIGINT', onSignal); process.off?.('SIGTERM', onSignal); process.off?.('SIGHUP', onSignal);
      if (typeof input.setRawMode === 'function') input.setRawMode(hadRaw);
      input.pause?.();
    };
    const finish = result => {
      if (finished) return;
      finished = true; cleanup(); write(terminal, '\n'); resolve(result);
    };
    const onSignal = () => finish(null);
    const onEnd = () => finish(null);
    const onError = () => { if (!finished) { finished = true; cleanup(); reject(new ApcBrokerRelayError('relay_terminal_unavailable', 'Interactive terminal input is unavailable.')); } };
    const onData = chunk => {
      for (const char of String(chunk)) {
        if (char === '\u0003' || char === '\u0004') { finish(null); return; }
        if (char === '\r' || char === '\n') { finish(value); return; }
        if (char === '\b' || char === '\u007f') {
          if (value.length > 0) { value = value.slice(0, -1); if (!hidden) output.write('\b \b'); }
        } else if (char >= ' ' && char !== '\u007f' && value.length < 128) {
          value += char; if (!hidden) output.write(char);
        }
      }
    };
    const timer = setTimeout(onEnd, Math.max(1, timeoutMs));
    signal?.addEventListener('abort', onEnd, { once: true });
    if (signal?.aborted) { onEnd(); return; }
    input.on('data', onData); input.once?.('error', onError);
    input.once?.('end', onEnd); input.once?.('close', onEnd);
    process.once?.('SIGINT', onSignal); process.once?.('SIGTERM', onSignal); process.once?.('SIGHUP', onSignal);
    try { if (typeof input.setRawMode === 'function') input.setRawMode(true); input.resume?.(); } catch { onError(); }
  });
}

// The actions a person must tell apart, in the relay's own fixed words (the
// action string itself is never printed): a registration adds a credential to
// their account; a sign-in uses the broker's one once.
const RELAY_ACTION_WORDS = Object.freeze({
  'passkey-register': 'add a new passkey of the broker\'s to your account at',
  'passkey-sign-in': 'sign in once with the broker\'s passkey at',
});

function printTransfer(terminal, transfer, index) {
  const destination = transfer.destination ?? {};
  const sources = [destination.source, ...(destination.sources ?? [])].filter(Boolean);
  const actionWords = Object.hasOwn(RELAY_ACTION_WORDS, destination.action ?? '') ? RELAY_ACTION_WORDS[destination.action] : null;
  // The owner supplies saved metadata through the human approval projection.
  // Preserve its field labels; escape terminal controls at the display boundary.
  // Arbitrary selectors and action strings are never printed.
  write(terminal, `${index + 1}. Private transfer\n`
    + `${actionWords ? `   action: ${actionWords} ${safeRelayTerminalText(publicOrigin(destination.origin))}\n` : ''}`
    + `${destination.humanSources ? `   saved entry: ${safeRelayTerminalText(destination.humanSources)}\n` : ''}`
    + `   origin: ${safeRelayTerminalText(publicOrigin(destination.origin))}\n`
    + `${(destination.frameOrigins ?? []).map(origin => `   embedded origin: ${safeRelayTerminalText(publicOrigin(origin))}\n`).join('')}`
    + `${ESCALATIONS.has(destination.escalationReason) ? `   risk: ${destination.escalationReason}\n` : ''}`
    + `${(destination.observedFormOrigins ?? []).map(origin => `   form destination: ${safeRelayTerminalText(publicOrigin(origin))}\n`).join('')}`
    + `${sources.map(source => `   source: ${['vault', 'page'].includes(source.kind) ? source.kind : 'unknown'}; origin: ${safeRelayTerminalText(publicOrigin(source.origin))}; field: ${safeRelayTerminalText(source.field ?? 'unknown')}\n`).join('')}`
    + `   expires: ${safeRelayTerminalText(transfer.expiresAt)}\n`);
}

function chooseIndex(value, length) {
  if (!/^[1-9][0-9]*$/u.test(value ?? '')) return null;
  const index = Number(value) - 1;
  return Number.isSafeInteger(index) && index >= 0 && index < length ? index : null;
}

/** Terminal-only human approval.  It never starts an owner or sends a value. */
export async function runBrokerRelayCli(argv = [], {
  terminal = defaultTerminal(), sessionsRoot = defaultBrokerRelaySessionsRoot(),
  request = requestBrokerRelay, waitTimeoutMs = 180_000,
  sleep = ms => new Promise(resolve => setTimeout(resolve, ms)), clock = Date.now,
  keepServing = true, promptTimeoutMs = 90_000, heartbeatMs = 750, env = process.env,
} = {}) {
  if (!Array.isArray(argv) || argv.length > 1 || argv.some(value => typeof value !== 'string')
    || (argv.length === 1 && (sessionLabel(argv[0]) === null || PIN.test(argv[0])))) {
    writeError(terminal, 'usage: apc relay [session-label]\n'); return 2;
  }
  if ((env.CI && env.CI !== 'false' && env.CI !== '0') || terminal.input?.isTTY !== true || terminal.output?.isTTY !== true) {
    writeError(terminal, 'apc relay requires an interactive terminal.\n'); return 2;
  }
  if (!Number.isSafeInteger(promptTimeoutMs) || promptTimeoutMs < 1 || promptTimeoutMs > 90_000
    || !Number.isSafeInteger(heartbeatMs) || heartbeatMs < 10 || heartbeatMs > 1000) return 2;
  let session;
  if (argv.length === 1) {
    const registry = registryFor(sessionsRoot, argv[0], { withUnavailable: true });
    if (registry === null) { writeError(terminal, 'No live relay is registered for that session.\n'); return 1; }
    if (registry.socketPath === null) { writeError(terminal, unavailableRelayText([registry])); return 1; }
    try {
      const listing = await request({ socketPath: registry.socketPath, request: { op: 'list' }, timeoutMs: 1_000 });
      if (listing.ok !== true) { writeError(terminal, 'The selected relay is unavailable.\n'); return 1; }
      session = { ...registry, transfers: listing.transfers };
    } catch { writeError(terminal, 'The selected relay is unavailable.\n'); return 1; }
  } else {
    const sessions = await discoverBrokerRelaySessions({ sessionsRoot, request });
    if (sessions.length === 0) {
      writeError(terminal, `No live terminal relay is registered.\n${unavailableRelayText(unavailableRelaySessions(sessionsRoot))}`);
      return 1;
    }
    if (sessions.length === 1) session = sessions[0];
    else {
      write(terminal, 'Choose a relay session:\n');
      sessions.forEach((entry, index) => write(terminal, `${index + 1}. ${safeRelayTerminalText(entry.label)}\n`));
      const selection = chooseIndex(await readTerminalLine(terminal, 'Session number: ', { timeoutMs: promptTimeoutMs }), sessions.length);
      if (selection === null) { writeError(terminal, 'Relay selection cancelled.\n'); return 1; }
      session = sessions[selection];
    }
  }
  const presence = new AbortController();
  let beating = false;
  const heartbeat = setInterval(async () => {
    if (beating) return; beating = true;
    try { const result = await request({ socketPath: session.socketPath, request: { op: 'listen' }, timeoutMs: 1_000 });
      if (result.ok !== true) presence.abort();
    } catch { presence.abort(); } finally { beating = false; }
  }, heartbeatMs);
  try {
  const approvedHere = new Set();
  let successes = 0;
  for (;;) {
  let pending = session.transfers.filter(transfer => transfer.approved !== true && !approvedHere.has(transfer.transferId));
  if (pending.length === 0) {
    if (!Number.isSafeInteger(waitTimeoutMs) || waitTimeoutMs < 1 || waitTimeoutMs > 180_000) return 2;
    write(terminal, 'Waiting for a private transfer (up to three minutes). Request the transfer in APC.\n');
    const deadline = clock() + waitTimeoutMs;
    while (clock() < deadline && pending.length === 0) {
      try {
        const listing = await request({ socketPath: session.socketPath, request: { op: 'listen' }, timeoutMs: 1_000 });
        if (listing.ok !== true) throw new Error();
        pending = listing.transfers.filter(transfer => transfer.approved !== true && !approvedHere.has(transfer.transferId));
      } catch { writeError(terminal, 'The selected relay is unavailable.\n'); return 1; }
      if (pending.length === 0) await sleep(Math.min(750, Math.max(0, deadline - clock())));
    }
    if (pending.length === 0) {
      if (keepServing) continue;
      if (successes) return 0;
      writeError(terminal, 'No transfer arrived; run apc relay to listen again.\n'); return 1;
    }
  }
  let transfer;
  if (pending.length === 1) transfer = pending[0];
  else {
    write(terminal, 'Pending private transfers:\n');
    pending.forEach((entry, index) => printTransfer(terminal, entry, index));
    const selection = chooseIndex(await readTerminalLine(terminal, 'Transfer number: ', { timeoutMs: promptTimeoutMs, signal: presence.signal }), pending.length);
    if (selection === null) { writeError(terminal, 'Transfer selection cancelled.\n'); return 1; }
    transfer = pending[selection];
  }
  const promptOptions = { timeoutMs: Math.min(promptTimeoutMs, Math.max(1, Date.parse(transfer.expiresAt) - clock())), signal: presence.signal };
  write(terminal, 'Review this one private transfer:\n'); printTransfer(terminal, transfer, 0);
  let rememberOrigin;
  if (transfer.destination?.remember) {
    const { origin, entryId, relationships = [] } = transfer.destination.remember;
    for (const pair of relationships) write(terminal, `   remember relationship: page ${safeRelayTerminalText(pair.pageOrigin)}; frame ${safeRelayTerminalText(pair.frameOrigin)}; form destinations ${(pair.formOrigins ?? []).map(origin => safeRelayTerminalText(origin)).join(', ') || '(formless)'}\n`);
    // The broker's passkey: remembering lets its later sign-ins at this origin go without asking.
    const question = transfer.destination.remember.passkey === true
      ? `Always let the broker's passkey sign in at ${safeRelayTerminalText(origin)} without asking?`
      : `Always allow ${safeRelayTerminalText(origin)} for ${safeRelayTerminalText(entryId)}?`;
    const answer = await readTerminalLine(terminal, `${question} ${transfer.destination.remember.defaultSelected ? 'Enter to remember, type no for this time only' : 'Type yes to remember, Enter for this time only'}: `, promptOptions);
    if (answer === null) { writeError(terminal, 'Approval cancelled.\n'); return 1; }
    rememberOrigin = answer === 'yes' || (answer === '' && transfer.destination.remember.defaultSelected === true);
  }
  const confirm = transfer.destination?.paymentApproval === 'confirm';
  if (transfer.destination?.paymentRemember)
    write(terminal, 'Approval remembers this site for the wallet items shown. You can forget this permission in Relay.\n');
  for (const receiver of transfer.destination?.paymentRememberReceivers ?? [])
    write(terminal, `Approval remembers embedded receiver ${safeRelayTerminalText(receiver)} for this site in release-without-asking mode.\n`);
  for (;;) {
  const answer = await readTerminalLine(terminal, confirm ? 'Type yes to approve this payment release: ' : 'Enter PIN to approve this transfer (Ctrl-C to cancel): ',
    { ...promptOptions, hidden: !confirm, timeoutMs: Math.min(promptTimeoutMs, Math.max(1, Date.parse(transfer.expiresAt) - clock())) });
  if (answer === null || (confirm && answer !== 'yes')) {
    writeError(terminal, confirm ? 'Approval cancelled.\n' : 'PIN entry cancelled.\n'); return 1;
  }
  if (!confirm && !PIN.test(answer)) { writeError(terminal, 'PIN must be exactly four digits.\n'); if (keepServing) continue; return 1; }
  let result;
  try {
    const authorization = confirm ? { confirmationProof: paymentConfirmationProof(session.socketPath, transfer.transferId) } : { pin: answer };
    result = await request({ socketPath: session.socketPath, request: { op: 'approve', transferId: transfer.transferId,
      ...authorization, ...(rememberOrigin === undefined ? {} : { rememberOrigin }) } });
  } catch { writeError(terminal, 'The selected relay is unavailable.\n'); return 1; }
  if (result.ok === true && result.approved === true && result.transferId === transfer.transferId) {
    write(terminal, 'Private transfer approved. Return to the requesting agent to continue it.\n');
    successes++; approvedHere.add(transfer.transferId);
    if (!keepServing) return 0;
    session.transfers = []; break;
  }
  const refusal = {
    broker_pin_incorrect: 'Incorrect PIN. The transfer is still pending; try again.',
    broker_pin_locked: 'Too many incorrect PIN attempts. PIN approval is locked for up to five minutes.',
    broker_transfer_invalid: 'This transfer expired or was cancelled. Ask the agent to prepare a new transfer.',
    broker_transfer_policy_changed: 'Transfer settings changed. Ask the agent to prepare a new transfer.',
    broker_pin_unavailable: 'PIN verification is unavailable. Check the Terminal PIN settings.',
  }[result.code] ?? 'Private transfer was not approved.';
  writeError(terminal, `${refusal}\n`);
  if (result.code === 'broker_pin_incorrect') continue;
  return 1;
  }
  }
  } finally { clearInterval(heartbeat); presence.abort(); }
}
