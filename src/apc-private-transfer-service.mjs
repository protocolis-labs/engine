import { chmodSync, existsSync, lstatSync, mkdirSync, realpathSync, unlinkSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import { entryIdOfRef } from './apc-credentials-cli.mjs';
import { spawn } from 'node:child_process';
import path from 'node:path';
export const PRIVATE_SCHEMA = 'keevault-private-transfer.v1';
const MAX_BYTES = 64 * 1024;
const MAX_SLOTS = 64;
const MAX_SESSIONS = 128;
const SESSION_TTL = 30 * 60_000;
const safe = (extra = {}) => ({
    ok: true, credentialValueExposed: false, systemClipboardUsed: false, ...extra
});
const fail = (error) => safe({ ok: false, error });
const extensionError = (error, fallback) => typeof error === 'string' && [
    'extension_upgrade_required', 'extension_timeout', 'extension_disconnected', 'target_document_changed',
    'target_origin_changed', 'target_not_found', 'target_ambiguous', 'copy_timeout', 'copy_unsupported',
    'copy_ambiguous', 'payload_too_large'
].includes(error) ? error : fallback;
const opaque = (kind) => `keevault-private-${kind}://v1/${randomBytes(32).toString('base64url')}`;
const validUUID = (value) => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
function targetOf(raw, selectorRequired) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)
        || Object.keys(raw).some(k => !['tabId', 'frameId', 'origin', 'selector'].includes(k))
        || !Number.isSafeInteger(raw.tabId) || raw.tabId < 1
        || (raw.frameId !== undefined && (!Number.isSafeInteger(raw.frameId) || raw.frameId < 0)))
        throw Error('invalid_target');
    const url = new URL(raw.origin);
    if (typeof raw.origin !== 'string' || url.origin !== raw.origin
        || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))))
        throw Error('invalid_target');
    if ((selectorRequired || raw.selector !== undefined)
        && (typeof raw.selector !== 'string' || !raw.selector.trim() || raw.selector.length > 2048))
        throw Error('invalid_target');
    return { tabId: raw.tabId, frameId: raw.frameId ?? 0, origin: raw.origin, ...(raw.selector === undefined ? {} : { selector: raw.selector }) };
}
function payloadOf(raw) {
    if (typeof raw !== 'string' || raw.length > 88 * 1024)
        throw Error('invalid_payload');
    const bytes = Buffer.from(raw, 'base64');
    try {
        if (!bytes.length || bytes.length > MAX_BYTES || bytes.toString('base64') !== raw)
            throw Error('invalid_payload');
        new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        return bytes;
    }
    catch {
        bytes.fill(0);
        throw Error('invalid_payload');
    }
}
function boundedInteger(value, fallback, low, high) {
    const n = value === undefined ? fallback : value;
    if (!Number.isSafeInteger(n) || n < low || n > high)
        throw Error('invalid_argument');
    return n;
}
// All payload state is RAM-only. Session capabilities prevent accidental cross-client use;
// this is not isolation from hostile code with the same macOS user privileges.
export class PrivateTransferService {
    sendExtension;
    now;
    sessions = new Map();
    slots = new Map();
    claims = new Map();
    busy = new Set();
    outcomes = new Map();
    reservations = 0;
    stopped = false;
    active = new Set();
    constructor(sendExtension, now = () => Date.now(), deps = {}) {
        this.openVault = deps.openVault;
        this.sendExtension = sendExtension;
        this.now = now;
    }
    dropSlot(handle) {
        const slot = this.slots.get(handle);
        slot?.payload.fill(0);
        this.slots.delete(handle);
    }
    close(session) {
        this.sessions.delete(session);
        for (const [id, slot] of this.slots)
            if (slot.session === session)
                this.dropSlot(id);
        for (const [tab, owner] of this.claims)
            if (owner === session)
                this.claims.delete(tab);
        for (const key of this.outcomes.keys())
            if (key.startsWith(session + ':'))
                this.outcomes.delete(key);
    }
    sweep() {
        for (const [id, session] of this.sessions)
            if (session.expires <= this.now())
                this.close(id);
        for (const [id, slot] of this.slots)
            if (slot.expires <= this.now())
                this.dropSlot(id);
        for (const [key, outcome] of this.outcomes)
            if (outcome.expires <= this.now())
                this.outcomes.delete(key);
    }
    async shutdown() {
        this.stopped = true;
        for (const session of this.sessions.keys())
            this.close(session);
        await Promise.allSettled([...this.active]);
    }
    session(raw) {
        if (typeof raw !== 'string' || !this.sessions.has(raw))
            throw Error('session_unavailable');
        this.sessions.get(raw).expires = this.now() + SESSION_TTL;
        return raw;
    }
    slot(handle, session) {
        if (typeof handle !== 'string')
            throw Error('slot_unavailable');
        const slot = this.slots.get(handle);
        if (!slot || slot.session !== session)
            throw Error('slot_unavailable');
        return slot;
    }
    async atTarget(session, target, fn) {
        const owner = this.claims.get(target.tabId);
        if (owner && owner !== session)
            throw Error('tab_owned_by_another_session');
        if (this.busy.has(target.tabId))
            throw Error('target_busy');
        this.claims.set(target.tabId, session);
        this.busy.add(target.tabId);
        try {
            return await fn();
        }
        finally {
            this.busy.delete(target.tabId);
        }
    }
    put(session, payload, ttl) {
        if (!this.sessions.has(session)) {
            payload.fill(0);
            throw Error('session_unavailable');
        }
        const slot = opaque('slot');
        const expiresAtMs = this.now() + ttl * 1000;
        this.slots.set(slot, { session, payload, expires: expiresAtMs });
        return safe({ slot, expiresAtMs, observedCharacters: Array.from(payload.toString('utf8')).length });
    }
    async paste(session, target, payload) {
        const count = Array.from(payload.toString('utf8')).length;
        const request = { action: 'paste', target, payloadB64: payload.toString('base64') };
        try {
            const result = await this.atTarget(session, target, () => this.sendExtension(request));
            if (!this.sessions.has(session)) throw Error('session_unavailable');
            if (result.ok !== true)
                throw Error(extensionError(result.error, 'paste_failed'));
            if (result.exactValueMatch !== true || result.observedCharacters !== count
                || result.systemClipboardUsed !== false)
                throw Error('paste_failed');
            return safe({ exactValueMatch: true, observedCharacters: count });
        }
        finally {
            request.payloadB64 = '';
        }
    }
    async handle(request) {
        if (this.stopped) return fail('session_unavailable');
        const operation = this.handleOperation(request);
        this.active.add(operation);
        try { return await operation; } finally { this.active.delete(operation); }
    }
    async handleOperation(request) {
        this.sweep();
        try {
            if (this.stopped) throw Error('session_unavailable');
            if (!request || request.schema !== PRIVATE_SCHEMA || typeof request.action !== 'string')
                throw Error('invalid_argument');
            const allowed = {
                'session-open': [], 'session-close': ['session'], copy: ['session', 'mode', 'target', 'ttl'],
                paste: ['session', 'slot', 'target'], release: ['session', 'slot'],
                run: ['session', 'slot', 'command', 'transport', 'timeout'],
                store: ['session', 'slot', 'ref', 'fieldLabel', 'replace', 'expectedRevision'], 'entry-info': ['session', 'ref'],
                ingest: ['session', 'payloadB64', 'ttl'], 'paste-direct': ['session', 'payloadB64', 'target', 'operationId'],
                result: ['session', 'operationId'], 'release-tab': ['session', 'tabId']
            };
            if (!allowed[request.action] || Object.keys(request).some(k => !['schema', 'action', ...allowed[request.action]].includes(k)))
                throw Error('invalid_argument');
            if (request.action === 'session-open') {
                if (this.sessions.size >= MAX_SESSIONS)
                    throw Error('capacity_exceeded');
                const session = opaque('session');
                this.sessions.set(session, { expires: this.now() + SESSION_TTL });
                return safe({ session });
            }
            const session = this.session(request.session);
            switch (request.action) {
                case 'session-close':
                    this.close(session);
                    return safe();
                case 'release-tab':
                    if (!Number.isSafeInteger(request.tabId) || this.busy.has(request.tabId))
                        throw Error('target_busy');
                    if (this.claims.get(request.tabId) === session)
                        this.claims.delete(request.tabId);
                    return safe();
                case 'result': {
                    if (!validUUID(request.operationId))
                        throw Error('invalid_argument');
                    const key = session + ':' + request.operationId;
                    const result = this.outcomes.get(key);
                    this.outcomes.delete(key);
                    return result?.value ?? fail('result_unavailable');
                }
                case 'release':
                    this.slot(request.slot, session);
                    this.dropSlot(request.slot);
                    return safe();
                case 'copy':
                case 'ingest': {
                    const ttl = boundedInteger(request.ttl, 120, 5, 300);
                    if (this.slots.size + this.reservations >= MAX_SLOTS)
                        throw Error('capacity_exceeded');
                    this.reservations++;
                    let payload;
                    try {
                        if (request.action === 'ingest') {
                            payload = payloadOf(request.payloadB64);
                        }
                        else {
                            if (!['selection', 'field', 'copy-button'].includes(request.mode))
                                throw Error('invalid_argument');
                            const target = targetOf(request.target, request.mode !== 'selection');
                            const result = await this.atTarget(session, target, () => this.sendExtension({ action: 'capture', mode: request.mode, target }));
                            try {
                                if (result.ok !== true)
                                    throw Error(extensionError(result.error, 'capture_failed'));
                                if (!(result.systemClipboardUsed === false
                                    || (request.mode === 'copy-button' && result.systemClipboardUsed === null && result.pageClipboardIsolation === 'best-effort')))
                                    throw Error('capture_failed');
                                payload = payloadOf(result.payloadB64);
                            }
                            finally {
                                result.payloadB64 = '';
                            }
                        }
                        const result = this.put(session, payload, ttl);
                        payload = undefined;
                        return request.mode === 'copy-button'
                            ? { ...result, systemClipboardUsed: null, pageClipboardIsolation: 'best-effort' } : result;
                    }
                    finally {
                        payload?.fill(0);
                        request.payloadB64 = '';
                        this.reservations--;
                    }
                }
                case 'paste-direct': {
                    if (!validUUID(request.operationId))
                        throw Error('invalid_argument');
                    const key = session + ':' + request.operationId;
                    if (this.outcomes.has(key))
                        throw Error('operation_already_used');
                    if (this.outcomes.size >= 128)
                        throw Error('capacity_exceeded');
                    this.outcomes.set(key, { expires: this.now() + 60_000, value: fail('operation_pending') });
                    let payload;
                    let result;
                    try {
                        const target = targetOf(request.target, true);
                        payload = payloadOf(request.payloadB64);
                        result = await this.paste(session, target, payload);
                    }
                    catch {
                        result = fail('paste_failed');
                    }
                    finally {
                        payload?.fill(0);
                        request.payloadB64 = '';
                    }
                    if (this.sessions.has(session))
                        this.outcomes.set(key, { expires: this.now() + 60_000, value: result });
                    return result;
                }
                case 'paste': {
                    const target = targetOf(request.target, true);
                    const slot = this.slot(request.slot, session);
                    this.slots.delete(request.slot); // claim before asynchronous dispatch; never retry ambiguous delivery
                    try {
                        return await this.paste(session, target, slot.payload);
                    }
                    finally {
                        slot.payload.fill(0);
                    }
                }
                case 'entry-info': {
                    const id = entryIdOfRef(request.ref);
                    if (!id) throw Error('invalid_argument');
                    try {
                        if (typeof this.openVault !== 'function') throw Error();
                        const vault = await this.openVault();
                        const revision = await vault.privateTransferEntryInfo(id);
                        if (!this.sessions.has(session)) throw Error();
                        return safe({revision});
                    } catch { return fail('import_failed'); }
                }
                case 'store': {
                    if (typeof request.ref !== 'string' || !/^keevault:\/\/[A-Za-z0-9_-]{22}$/.test(request.ref)
                        || typeof request.fieldLabel !== 'string' || !request.fieldLabel.trim() || request.fieldLabel.length > 1024
                        || !((request.replace === undefined && request.expectedRevision === undefined)
                            || (request.replace === true && typeof request.expectedRevision === 'string'
                                && /^keevault-entry-revision:\/\/[A-Za-z0-9_-]+$/.test(request.expectedRevision))))
                        throw Error('invalid_argument');
                    const slot = this.slot(request.slot, session);
                    this.slots.delete(request.slot);
                    try {
                        if (typeof this.openVault !== 'function') throw Error('import_failed');
                        const vault = await this.openVault();
                        if (!this.sessions.has(session)) throw Error('session_unavailable');
                        const id = entryIdOfRef(request.ref);
                        const result = await vault.privateTransferStore({entryId: id, fieldLabel: request.fieldLabel,
                            value: slot.payload.toString('utf8'), replace: request.replace === true,
                            expectedRevision: request.expectedRevision});
                        return safe({stored: true, fieldCreated: result.fieldCreated === true, fieldReplaced: result.fieldReplaced === true});
                    } catch (error) { return fail(['field_exists', 'revision_conflict'].includes(error?.message) ? error.message : 'import_failed'); }
                    finally { slot.payload.fill(0); }
                }
                case 'run': {
                    const timeout = boundedInteger(request.timeout, 15, 1, 30);
                    if (!Array.isArray(request.command) || request.command.length < 1 || request.command.length > 64
                        || request.command.some((x) => typeof x !== 'string' || x.length > 8192 || x.includes('\0'))
                        || !path.isAbsolute(request.command[0])
                        || !['stdin-raw', 'stdin-newline'].includes(request.transport ?? 'stdin-raw'))
                        throw Error('invalid_argument');
                    const slot = this.slot(request.slot, session);
                    this.slots.delete(request.slot);
                    try {
                        return await runPrivate(slot.payload, request.command, request.transport ?? 'stdin-raw', timeout);
                    }
                    finally {
                        slot.payload.fill(0);
                    }
                }
            }
            return fail('invalid_argument');
        }
        catch (error) {
            const code = error instanceof Error ? error.message : '';
            return fail(['invalid_argument', 'invalid_target', 'invalid_payload', 'session_unavailable', 'slot_unavailable',
                'tab_owned_by_another_session', 'target_busy', 'capacity_exceeded', 'capture_failed', 'paste_failed',
                'operation_already_used', 'extension_upgrade_required', 'extension_timeout', 'extension_disconnected',
                'target_document_changed', 'target_origin_changed', 'target_not_found', 'target_ambiguous',
                'copy_timeout', 'copy_unsupported', 'copy_ambiguous', 'payload_too_large'].includes(code) ? code : 'private_transfer_failed');
        }
    }
}
function runPrivate(payload, command, transport, seconds, importReceipt = false) {
    return new Promise(resolve => {
        const child = spawn(command[0], command.slice(1), { shell: false, detached: true,
            stdio: ['pipe', importReceipt ? 'pipe' : 'ignore', 'ignore'], env: { PATH: '/opt/homebrew/bin:/usr/bin:/bin', LANG: 'en_US.UTF-8' } });
        let timedOut = false, inputFailed = false;
        let output = Buffer.alloc(0), tooLarge = false;
        child.stdout?.on('data', bytes => {
            if (tooLarge)
                return;
            if (output.length + bytes.length > 16 * 1024) {
                tooLarge = true;
                output.fill(0);
                return;
            }
            const combined = Buffer.concat([output, bytes]);
            output.fill(0);
            output = combined;
        });
        const timer = setTimeout(() => {
            timedOut = true;
            try {
                process.kill(-child.pid, 'SIGKILL');
            }
            catch {
                child.kill('SIGKILL');
            }
        }, seconds * 1000);
        child.stdin.on('error', () => { inputFailed = true; });
        child.on('error', () => { clearTimeout(timer); resolve(fail('target_failed')); });
        child.on('close', code => {
            clearTimeout(timer);
            if (importReceipt) {
                try {
                    if (timedOut || inputFailed || tooLarge)
                        throw Error();
                    const receipt = JSON.parse(output.toString('utf8'));
                    if (code === 0 && receipt.ok === true && receipt.stored === true
                        && receipt.credentialValueExposed === false && receipt.systemClipboardUsed === false) {
                        resolve(safe({ stored: true, fieldCreated: receipt.fieldCreated === true, fieldReplaced: receipt.fieldReplaced === true }));
                    }
                    else {
                        resolve(fail(['field_exists', 'revision_conflict'].includes(receipt.error) ? receipt.error : 'import_failed'));
                    }
                }
                catch {
                    resolve(fail(timedOut ? 'target_timeout' : 'import_failed'));
                }
                finally {
                    output.fill(0);
                }
                return;
            }
            resolve(code === 0 && !timedOut && !inputFailed ? safe({ targetSucceeded: true, childOutputExposed: false })
                : fail(timedOut ? 'target_timeout' : 'target_failed'));
        });
        if (transport === 'stdin-newline') {
            child.stdin.write(payload);
            child.stdin.end('\n');
        }
        else
            child.stdin.end(payload);
    });
}

export async function startPrivateTransferServer(sendExtension, {socketPath, openVault, now} = {}) {
 if (!socketPath || !path.isAbsolute(socketPath)) throw Error('private_socket_invalid');
 const directory = path.dirname(socketPath);
 mkdirSync(directory, {recursive:true, mode:0o700});
 if (realpathSync(directory) !== directory || lstatSync(directory).uid !== process.getuid()) throw Error('private_directory_invalid');
 chmodSync(directory, 0o700);
 if (existsSync(socketPath)) {
  if (!lstatSync(socketPath).isSocket()) throw Error('private_socket_invalid');
  const live = await new Promise(resolve => { const c = net.createConnection(socketPath); c.once('connect', () => {c.destroy(); resolve(true);}); c.once('error', () => resolve(false)); });
  if (live) throw Error('private_socket_busy'); unlinkSync(socketPath);
 }
 const service = new PrivateTransferService(sendExtension, now, {openVault});
 const connections = new Set();
 const server = net.createServer(socket => {
  connections.add(socket); let buffer = Buffer.alloc(0), processing = false;
  socket.setTimeout(35000, () => socket.destroy());
  socket.on('data', async bytes => {
   if (processing) {socket.destroy(); return;}
   const old = buffer; buffer = Buffer.concat([old, bytes]); old.fill(0);
   if (buffer.length > 100 * 1024) {buffer.fill(0); socket.end(JSON.stringify(fail('invalid_argument')) + '\n'); return;}
   const newline = buffer.indexOf(10); if (newline < 0) return; processing = true;
   try { if (newline !== buffer.length - 1) throw Error(); const req = JSON.parse(buffer.subarray(0,newline).toString('utf8')); buffer.fill(0); socket.end(JSON.stringify(await service.handle(req)) + '\n'); }
   catch {socket.end(JSON.stringify(fail('invalid_argument')) + '\n');} finally {buffer.fill(0);}
  });
  socket.on('error', () => socket.destroy()); socket.on('close', () => {buffer.fill(0); connections.delete(socket);});
 });
 await new Promise((resolve,reject) => {server.once('error',reject); server.listen(socketPath,resolve);}); chmodSync(socketPath,0o600);
 const ownedSocket = lstatSync(socketPath);
 const sweep = setInterval(() => service.sweep(),1000); sweep.unref();
 return {service, async shutdown() {clearInterval(sweep); for (const socket of connections) socket.destroy(); await service.shutdown(); await new Promise(resolve => server.close(resolve)); if (existsSync(socketPath)) { const current = lstatSync(socketPath); if (current.isSocket() && current.dev === ownedSocket.dev && current.ino === ownedSocket.ino) unlinkSync(socketPath); }}};
}
