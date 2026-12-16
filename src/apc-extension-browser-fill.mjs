import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { siteLockDecision } from './apc-broker-site-lock.mjs';
import net from 'node:net';
import { randomUUID } from 'node:crypto';
import { appendFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { assertBrokerEntrySite, brokerReservedField, brokerSavedOrigin } from './apc-broker-site.mjs';
import { entryIdOfRef, releaseModeGate, terminalReleaseGate } from './apc-credentials-cli.mjs';

const schema = 'keevault-managed-paste-client.v1';
const targetPattern = /^keevault-target:\/\/v1\/[A-Za-z0-9_-]{43}$/u;
// SIGNIN0104 (sentence only): this route fills the PERSON'S OWN browser through the KeeVault extension. With no bridge
// socket there is no such browser connected, and the refusal says that and names the op an APC session uses.
const SAID = Object.freeze({ extension_not_connected: 'The KeeVault extension is the person\'s own browser path and is not connected. In an APC session use {"op":"signIn"}.' });
const failure = error => ({ ok: false, error, ...(Object.hasOwn(SAID, error) ? { message: SAID[error] } : {}), credentialValueExposed: false });
function validOrigin(value) {
  try {
    if (typeof value !== 'string' || value.length > 512) return false;
    const u = new URL(value);
    return u.origin === value && !u.username && !u.password && (u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)));
  } catch { return false; }
}
function matches(value, origin) {
  try { if (typeof value !== 'string' || value.length > 4096) return false; let url = value.trim(); if (!url.includes('://')) url = `https://${url}`; const u = new URL(url); return !u.username && !u.password && u.origin === origin; } catch { return false; }
}
async function defaultOpenVault() {
  const [{ loadBinding }, { keychainPassphrase }, { ApCBrokerVault }] = await Promise.all([
    import('./apc-broker-binding.mjs'), import('./apc-broker-confirm.mjs'), import('./apc-broker-vault.mjs')]);
  const binding = loadBinding();
  if (!binding?.vaultPath) throw new Error('vault_not_bound');
  let passphrase = process.env.APC_BROKER_PASSPHRASE || null;
  try { passphrase ??= keychainPassphrase({ vaultPath: binding.vaultPath }); } catch { passphrase = null; }
  if (!passphrase) throw new Error('vault_locked');
  try { return await ApCBrokerVault.open(binding.vaultPath, { passphrase, ...(binding.keyFile ? { keyFile: binding.keyFile } : {}), readOnly: true }); }
  finally { passphrase = null; }
}
async function defaultSettings() { const { loadApcSettings } = await import('./apc-settings.mjs'); return loadApcSettings().broker; }
async function defaultState() { const { brokerStateRoot } = await import('./apc-broker-binding.mjs'); return brokerStateRoot(); }

// The native host's socket accepts one newline-delimited JSON request and returns one bounded JSON receipt.
export function bridgeRequest(socketPath, request) {
  return new Promise(resolve => {
    let socket, chunks = [], size = 0, done = false;
    const finish = result => { if (done) return; done = true; clearTimeout(timer); socket?.destroy(); resolve(result); };
    const timer = setTimeout(() => finish(null), 17000);
    try {
      socket = net.createConnection(socketPath);
      socket.on('connect', () => socket.write(`${JSON.stringify(request)}\n`));
      socket.on('data', chunk => {
        size += chunk.length;
        if (size > 192 * 1024) return finish(null);
        chunks.push(chunk);
        const data = Buffer.concat(chunks);
        const end = data.indexOf(10);
        if (end < 0) return;
        try { finish(JSON.parse(data.subarray(0, end).toString('utf8'))); } catch { finish(null); }
      });
      socket.on('error', () => finish(null));
      socket.on('end', () => finish(null));
    } catch { finish(null); }
  });
}

export async function fillBrowserTarget({ ref, origin, fieldLabel = 'Password' } = {}, deps = {}) {
  const audit = record => { try { if (deps.audit) deps.audit(record); else if (state) appendFileSync(path.join(state, 'credential-audit.jsonl'), `${JSON.stringify({ time: new Date().toISOString(), ...record })}\n`, { mode: 0o600 }); } catch {} };
  let state = null, vault = null;
  const ownedVault = !deps.openVault;
  // Every outcome is audited, refusals included, with what was asked: never the value.
  const asked = { ref: typeof ref === 'string' ? ref.slice(0, 64) : null, field: typeof fieldLabel === 'string' ? fieldLabel.slice(0, 64) : null,
    origin: typeof origin === 'string' ? origin.slice(0, 512) : null };
  const finish = error => { audit({ action: 'browser-fill', ...asked, outcome: error || 'success' }); return error ? failure(error) : { ok: true, target: 'browser', targetSucceeded: true, credentialValueExposed: false, systemClipboardUsed: false }; };
  try {
    if (!deps.audit) { try { state = typeof deps.stateRoot === 'function' ? await deps.stateRoot() : deps.stateRoot ?? await defaultState(); } catch { state = null; } }
    const id = entryIdOfRef(ref);
    if (!id) return finish('ref_invalid');
    if (!validOrigin(origin) || typeof fieldLabel !== 'string' || !fieldLabel.length || Buffer.byteLength(fieldLabel) > 256) return finish('invalid_argument');
    // CARDTYPECASE: APC's own fields (the broker's passkey among them) are never released to a page.
    if (brokerReservedField(fieldLabel)) return finish('broker_field_reserved');
    let settings;
    try { const source = deps.brokerSettings ?? defaultSettings; settings = typeof source === 'function' ? await source() : source; } catch { settings = null; }
    const mode = releaseModeGate(settings);
    if (mode) return finish(mode.error);
    vault = await (deps.openVault ?? defaultOpenVault)();
    const checkEntry = async () => {
      if (typeof vault.refresh === 'function' && (await vault.refresh())?.unreadable) return 'vault_unavailable';
      const entry = vault.list().entries.find(item => item.id === id);
      if (!entry) return 'entry_absent';
      try { assertBrokerEntrySite(entry, origin); } catch (error) { return error.code === 'broker_site_locked' ? error.code : 'site_binding_required'; }
      if (!entry.fields.some(item => item.label === fieldLabel)) return 'field_absent';
      const gate = terminalReleaseGate(settings, entry, origin);
      if (!gate.allowed) return gate.error;
      // This surface keeps its saved-URL-only delivery rule unless Site binding is explicitly OFF. Provenance is
      // informational with binding OFF; binding ON keeps its existing refusal.
      if (settings.siteBinding === true && entry.agentOrigin) return 'site_binding_required';
      // Site binding explicitly OFF means off (owner, 17 Nov 2026): a named entry fills on the asked page, saved site or
      // not. The site lock and the personal-type gate above still hold; ON, a missing or a malformed setting keep the
      // saved-URL rule below.
      if (settings.siteBinding === false) return null;
      if (matches(entry.origin, origin)) return null;
      // A no-site refusal that binding ON did not cause names the entry, as the http gate does.
      return settings.siteBinding !== true && !brokerSavedOrigin(entry.origin ?? '') ? 'entry_has_no_site' : 'site_binding_required';
    };
    let refusal = await checkEntry();
    if (refusal) return finish(refusal);
    state ??= typeof deps.stateRoot === 'function' ? await deps.stateRoot() : deps.stateRoot ?? await defaultState();
    const { extensionHostPaths } = await import('./apc-extension-state.mjs');
    const socket = extensionHostPaths(state).bridgeSocketPath;
    const request = deps.socketRequest ?? bridgeRequest;
    const captureId = randomUUID();
    const capture = await request(socket, { schema, action: 'capture-target', operationId: captureId, targetOrigin: origin });
    // READER REMEDY (17 Nov): asked first, exactly as before. A socket whose path is past the platform's length limit is
    // still reached by the ask, while an existence check on that path says no. Only an ask that failed where no socket
    // exists is said as "not connected", naming signIn. A caller's own transport is asked as before.
    if (capture === null && !deps.socketRequest && !existsSync(socket)) return finish('extension_not_connected');
    if (!capture || capture.ok !== true || capture.credentialValueExposed !== false || capture.action !== 'capture-target' || capture.operationId !== captureId || capture.targetOrigin !== origin || !targetPattern.test(capture.targetHandle ?? '') || !Number.isSafeInteger(capture.expiresAtMs) || capture.expiresAtMs < Date.now() || capture.expiresAtMs > Date.now() + 60000) return finish('target_capture_failed');
    try { const source = deps.brokerSettings ?? defaultSettings; settings = typeof source === 'function' ? await source() : source; } catch { settings = null; }
    const latestMode = releaseModeGate(settings);
    if (latestMode) return finish(latestMode.error);
    refusal = await checkEntry();
    if (refusal) return finish(refusal);
    const entry = vault.list().entries.find(item => item.id === id);
    try { siteLockDecision(entry, capture.destinationEvidence); }
    catch (error) { if (error.code === 'broker_site_locked') return finish(error.code); throw error; }
    let value = releaseBrokerValue(vault, id, fieldLabel, capture.destinationEvidence);
    if (typeof value !== 'string' || Buffer.byteLength(value) < 1 || Buffer.byteLength(value) > 65536) return finish('field_invalid');
    const expectedCharacters = Array.from(value).length;
    const fillId = randomUUID();
    // Only locked entries opt into the extension's additional evidence lease.
    // Unlocked requests keep main's fill protocol and destination behavior.
    const fillRequest = { schema, action: 'fill-target', operationId: fillId, targetHandle: capture.targetHandle, secretB64: Buffer.from(value, 'utf8').toString('base64'), ...(entry.siteLocked === true ? { siteLocked: true } : {}) };
    value = null;
    let result;
    try { result = await request(socket, fillRequest); } finally { fillRequest.secretB64 = ''; }
    if (!result || result.ok !== true || result.action !== 'fill-target' || result.operationId !== fillId || result.targetHandle !== capture.targetHandle || result.targetMatched !== true || result.exactValueMatch !== true || result.credentialValueExposed !== false || result.systemClipboardUsed !== false || result.expectedCharacters !== expectedCharacters || result.observedCharacters !== expectedCharacters) return finish('target_fill_failed');
    return finish(null);
  } catch (error) { return finish(error?.code === 'broker_site_locked' ? error.code : 'browser_fill_failed'); }
  finally { if (ownedVault && vault?.isOpen) { try { vault.lock(); } catch {} } }
}
