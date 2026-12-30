// PET0912: an agent may propose one exact, non-secret patch to a login the person created or adopted.
// Owner rule (10 Dec 2026): "PIN should only be required if it's also required for release." The patch needs exactly
// the gate this entry's password release has on the pre-edit state, never more; a first or replaced site the owner has
// not already authorized for this entry adds ONE owner confirmation of the exact patch (no PIN unless release needs one).
// PETOFF1112 (owner, 11 Dec 2026): not with the transfer gate off and Site binding off, where the password already goes
// wherever its fill is asked: there the whole patch, the site included, is written at once (effectiveTidyGate).
// No saved password is read, filled or released. LOGINUPDATE1812 replacements use a separate vault port, not tidy diffs.
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { statSync } from 'node:fs';
import { assessBrokerTierOne, brokerHumanOnlyReason, HUMAN_ONLY_ESCALATIONS, validSobrietySettings } from './apc-broker-sobriety.mjs';
import { siteLockDecision, siteLockPageDestination } from './apc-broker-site-lock.mjs';
import { brokerVaultSource } from './apc-broker-site.mjs';
import { validateTidyChanges, tidyEntryId, exactOwnerDestination, effectiveTidyGate } from './apc-person-entry-tidy-policy.mjs';
import { exactTidyOrigin, tidyEditLine, tidyOriginDisclosure } from './apc-person-entry-tidy-display.mjs';

const sha = value => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');
const refusal = (code, extra = {}) => Object.assign(new Error('This tidy was not applied.'), { code, ...extra });
const NO_SITE = 'https://no-saved-site.invalid';
// PETOFF1112 (ruling 220): the one confirmation that remains with the transfer gate off says why it is asked, to the
// owner in the review and to the agent in the reply, so it never reads as a Relay requirement of the off setting.
export const TIDY_SITE_BINDING_WHY = 'Site binding is on, so this change decides where the password may be filled.';
// PETOFF1112 (Leader, 11 Dec 2026): with the gate off, a saved address that was more than its site (a path, a query, a
// fragment) can be replaced by a site address with nobody asked. The reply then says so, with no value: the old address
// is kept whole in the entry's history and Undo restores it.
export const TIDY_PATH_REPLACED = 'The saved address had a path; it was replaced by the site address. The old address is in the entry\'s history.';
const savedHadPath = value => {
  if (typeof value !== 'string' || !value) return false;
  try { const url = new URL(value); return ['https:', 'http:'].includes(url.protocol) && (!['', '/'].includes(url.pathname) || url.search !== '' || url.hash !== ''); }
  catch { return false; }
};

/** The saved site as a release destination: the exact origin of an https or http URL, or null. Nothing is repaired. */
export function savedTidyOrigin(value) {
  if (typeof value !== 'string' || !value) return null;
  try { const url = new URL(value); return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.origin : null; }
  catch { return null; }
}

const folderWords = segments => Array.isArray(segments) && segments.length ? segments.join(' / ') : '(top level)';
const shown = (value, limit = 256) => String(value ?? '').replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '?').slice(0, limit);

/**
 * What the owner reads, in the review and in the change history: one escaped line per requested change, in the order
 * sent, absent told apart from empty, folders by their full path; and a site change's disclosure as a line of its own.
 * Throws when any part cannot be shown in full: nothing is asked or written on an incomplete display.
 */
export function tidyReviewLines(diff) {
  const lines = [];
  for (const row of diff) {
    if (row.field === 'Folder') { lines.push(tidyEditLine('Folder', folderWords(row.fromPath), folderWords(row.toPath))); continue; }
    lines.push(tidyEditLine(row.field, row.before, row.after));
    if (row.field !== 'URL') continue;
    const first = row.before === null || row.before === '';
    const disclosure = tidyOriginDisclosure(first ? null : savedTidyOrigin(row.before) ?? row.before, row.after);
    if (disclosure !== null) lines.push(disclosure);
  }
  return lines.map(line => ({ kind: line.kind, text: line.text }));
}

const TIDY_WORDS = Object.freeze({
  broker_tidy_ineligible: ['This change is not eligible for a metadata edit.', 'Propose only title, folder, site, notes or username as a list of {field, value} changes. For a saved login password use brokerUpdateField instead. Codes, keys, attachments and deletions are for the person in Broker.'],
  broker_tidy_folder_invalid: ['The folder is not an existing folder of this vault.', 'Send the id of an existing folder (brokerList shows folders); an agent cannot create one or use the Recycle Bin here.'],
  broker_tidy_origin_invalid: ['The site must be one exact https origin.', 'Send only https://host or https://host:port, with no path, query, user name, wildcard, IP address or localhost. If the saved site is not an https origin, the person changes it in the Broker app.'],
  broker_tidy_diff_invalid: ['This change cannot be shown to the person in full, so it was not asked or applied.', 'Shorten the values, or ask the person to change this entry in the Broker app.'],
  broker_tidy_stale: ['The entry, the vault or the release settings changed while this change waited. Nothing was changed.', 'Send the same brokerProposeEntryTidy again to start a new review.'],
  broker_tidy_binding_changed: ['The vault was locked, moved or bound again while this change waited. Nothing was changed.', 'Send the same brokerProposeEntryTidy again once the vault is unlocked.'],
  broker_tidy_replay_conflict: ['This change was already recorded with different contents. Nothing was changed.', 'Send the change you mean as a new brokerProposeEntryTidy.'],
  broker_tidy_record_invalid: ['The record of this change cannot be read. Nothing was changed.', 'Ask the person to check the entry in the Broker app.'],
  broker_tidy_not_undoable_here: ['This change was made on another computer or before the vault moved, so it cannot be undone here.', 'The person can change the entry back in the Broker app.'],
});
/** An agent-facing refusal for a tidy code; any other error goes to the broker's own reply builder. Never a value. */
export function tidyErrorReply(error, fallback) {
  const code = error?.code;
  if (typeof code === 'string' && Object.hasOwn(TIDY_WORDS, code)) return { ok: false, code, reason: code, status: 'refused',
    message: `${TIDY_WORDS[code][0]}${code === 'broker_tidy_stale' || code === 'broker_tidy_binding_changed' ? '' : ' Nothing was changed.'}`.replace('Nothing was changed. Nothing was changed.', 'Nothing was changed.'),
    action: TIDY_WORDS[code][1], secretExposed: false };
  return fallback(error);
}

/**
 * What this entry's password release to `destination` needs on the facts given, as the private transfer gate decides it
 * (apc-broker-private-transfer.mjs: prepare() for PIN mode, run() for the rest), for a password box on a same-origin
 * form: 'none' (released with no approval), 'pin' (the owner's Relay PIN), or 'deny' with the gate's own code. A release
 * that needs the model reviewer is reported unavailable: no model is called and nothing falls back to off or PIN.
 */
export function classifyPasswordRelease({ facts, destination, mode, pin, sobriety, siteBinding }) {
  if (!['approval', 'sobriety', 'pin', 'off'].includes(mode) || typeof pin?.required !== 'boolean' || pin.required !== (mode === 'pin')
    || !validSobrietySettings(sobriety) || typeof siteBinding !== 'boolean') return { gate: 'deny', code: 'broker_settings_unavailable' };
  const origin = destination ?? NO_SITE;
  const target = { origin, topOrigin: origin, kind: 'password', writable: true, forms: [{ origin, method: 'post', target: '' }] };
  const evidence = { targets: [target] };
  let source = brokerVaultSource(facts, 'Password', origin);
  try { siteLockDecision(facts, siteLockPageDestination(origin, target)); }
  catch (error) { return { gate: 'deny', code: error?.code === 'broker_site_locked' ? 'broker_site_locked' : 'broker_settings_unavailable' }; }
  // Binding OFF: an adopted entry gets the release a person-created entry gets (releaseDestination).
  if (!siteBinding && source.adoptedOrigin !== undefined) { const { adoptedOrigin, ...rest } = source; source = { ...rest, agentOrigin: false }; }
  const projected = { action: 'fill', origin, source };
  const needsPin = () => pin.configured === false ? { gate: 'deny', code: 'broker_pin_setup_required' } : { gate: 'pin' };
  if (mode === 'pin') return needsPin();
  if (mode === 'off') return { gate: 'none' };
  const humanReason = brokerHumanOnlyReason(projected, evidence);
  const rules = humanReason ? { status: 'escalate', reason: humanReason } : assessBrokerTierOne(projected, evidence);
  const reviewer = reason => ({ gate: 'deny', code: 'broker_sobriety_unavailable', reason: 'reviewer_required', ...(reason ? { escalationReason: reason } : {}) });
  const policy = mode === 'approval' ? 'model' : sobriety.sobrietyPolicy;
  if (policy === 'human') return needsPin();
  if (policy === 'model') {
    if (!HUMAN_ONLY_ESCALATIONS.has(rules.reason)) return reviewer(null);
    return mode === 'approval' ? needsPin() : { gate: 'deny', code: 'broker_sobriety_unavailable', reason: 'human_required', escalationReason: rules.reason };
  }
  // tiered
  if (rules.status === 'pass') return { gate: 'none' };
  const route = sobriety.sobrietyEscalation;
  if (route === 'none') return { gate: 'deny', code: 'broker_sobriety_unavailable', reason: 'no_escalation_configured', escalationReason: rules.reason };
  if (HUMAN_ONLY_ESCALATIONS.has(rules.reason)) return ['human', 'model-or-human'].includes(route) ? needsPin()
    : { gate: 'deny', code: 'broker_sobriety_unavailable', reason: 'human_required', escalationReason: rules.reason };
  return route === 'human' ? needsPin() : reviewer(rules.reason);
}

export function createPersonEntryTidy({ getVault, transferMode, siteBinding, sobrietySettings, pins, verifyRelayPin,
  requester = () => 'agent', vaultLabel = () => null, vaultPath = () => null, clock = Date.now, reviewMs = 180_000, notify = () => {},
  afterWrite = async () => {}, env = process.env } = {}) {
  let historyCache = null; // { stamp, rows }: the vault file is read again only after it changed
  const pending = new Map(); // transferId -> row
  // Session-only deduplication. Neither the value nor a guessable digest is used as a public request id.
  const sessionKey = randomBytes(32), applied = new Map();
  let generation = 0;
  const denied = new Set(); // operation keys the owner declined, until the vault is locked or rebound
  const sweep = () => { for (const [id, row] of pending) if (row.expiresAt <= clock()) pending.delete(id); };
  const settings = () => {
    try { return { mode: transferMode(), pin: pins(), sobriety: sobrietySettings(), siteBinding: siteBinding() }; }
    catch { return { mode: null }; }
  };
  const classify = (facts, destination) => {
    const now = settings();
    const sobriety = validSobrietySettings(now.sobriety) ? { sobrietyPolicy: now.sobriety.sobrietyPolicy, sobrietyEscalation: now.sobriety.sobrietyEscalation } : null;
    const release = classifyPasswordRelease({ facts, destination, mode: now.mode, pin: now.pin, sobriety, siteBinding: now.siteBinding });
    return { release, mode: now.mode, siteBinding: now.siteBinding ?? null, pinConfigured: now.pin?.configured,
      signature: sha([release, now.mode, now.pin?.required ?? null, now.pin?.revision ?? null, sobriety, now.siteBinding ?? null]) };
  };
  const store = () => {
    const vault = getVault();
    if (!vault || vault.isOpen !== true) throw refusal('broker_vault_locked');
    return { vault, port: vault.personTidyStore({ env }) };
  };
  const publicRows = diff => diff.map(row => row.field === 'Folder'
    ? { field: 'Folder', before: row.before, after: row.after, fromPath: [...row.fromPath], toPath: [...row.toPath] }
    : { field: row.field, before: row.before, after: row.after });
  const pendingReply = row => ({ ok: false, code: 'broker_relay_required', status: 'pending', requestId: row.id, entryId: row.entryId,
    changeCount: row.changeCount, expiresAt: new Date(row.expiresAt).toISOString(), secretExposed: false,
    ...(row.bound ? { why: 'site_binding' } : {}), // not `reason`: the owner's failure wording sets that one to the code
    message: (row.bound ? `${TIDY_SITE_BINDING_WHY} ` : '') + (row.gate === 'pin'
      ? 'Ask your user to open Relay (the app, or apc relay in their own terminal) and approve this change with their PIN. Never ask for the PIN and never approve it yourself. After approval, send the same brokerProposeEntryTidy again.'
      : 'Ask your user to open Relay (the app, or apc relay in their own terminal) and confirm this change. Never approve it yourself. After approval, send the same brokerProposeEntryTidy again.') });
  async function write(row) {
    const { vault, port } = store();
    if (row.login) {
      const revision = await row.snapshot.publish(() => {
        if (generation !== row.generation || row.vaultHandle !== getVault() || row.expiresAt <= clock() || row.signal?.aborted
          || requester() !== row.who || classify(row.snapshot.facts, row.destination).signature !== row.signature) throw refusal('broker_tidy_stale');
      });
      applied.set(row.entryId, { key: row.key, revision, binding: row.snapshot.binding });
      if (applied.size > 64) applied.delete(applied.keys().next().value);
      try { await vault.refresh(); } catch { /* the next vault read refreshes */ }
      try { await afterWrite(); } catch { /* best effort */ }
      return;
    }
    const result = await port.commit(row.snapshot, row.changes, { id: row.id, requestHash: row.requestHash, requester: row.who }, () => {
      // Write time: the same requester, and the same release answer under the settings as they are now.
      if (requester() !== row.who || classify(row.snapshot.facts, row.destination).signature !== row.signature) throw refusal('broker_tidy_stale');
    });
    try { await vault.refresh(); } catch { /* the next vault read refreshes */ }
    try { await afterWrite(); } catch { /* best effort */ }
    return result;
  }
  const api = {
    // Only brokerUpdateField on a person login. Never accept a password through the metadata patch API.
    async updateLogin({ entryId, label, value, secret, expectedUsername } = {}, ownerSignal = null) {
      // The trusted operation lifetime is never a command field. A published Relay request outlives this call.
      const checkOwner = () => { if (ownerSignal?.aborted) throw refusal('broker_tidy_stale'); };
      checkOwner();
      sweep();
      const who = requester(), started = generation;
      if (!tidyEntryId(entryId) || typeof who !== 'string' || !who || !['Password', 'UserName'].includes(label)
        || (secret !== undefined && secret !== true) || typeof value !== 'string' || !value.trim() || value.length > 8192
        || !value.isWellFormed() || /[\0\r\n]/u.test(value) || (expectedUsername !== undefined
          && (typeof expectedUsername !== 'string' || expectedUsername.length > 8192 || !expectedUsername.isWellFormed()))) {
        return { ok: false, code: 'broker_input_invalid', secretExposed: false,
          error: 'Use an exact login entryId, label Password or UserName, and a nonempty replacement value. Omit secret; login fields stay protected.' };
      }
      if (label === 'UserName') validateTidyChanges([{ field: label, value }]);
      const { port, vault } = store();
      const key = createHmac('sha256', sessionKey).update(JSON.stringify([who, entryId, label, value, expectedUsername])).digest('hex');
      const snapshot = await port.prepareLogin(entryId, label, value, expectedUsername);
      checkOwner();
      if (started !== generation || requester() !== who || vault !== getVault()) throw refusal('broker_tidy_stale');
      const receipt = { ok: true, field: label, updated: true, status: 'applied', secretExposed: false };
      const prior = applied.get(entryId);
      if (prior?.key === key && prior.revision === snapshot.revision && prior.binding === snapshot.binding) return { ...receipt, replayed: true };
      const destination = savedTidyOrigin(snapshot.origin);
      const { release, signature, mode, pinConfigured } = classify(snapshot.facts, destination);
      if (release.gate === 'deny') return { ok: false, code: release.code, secretExposed: false,
        message: 'The saved login cannot be changed under the current release rules. Ask the person to check it in Broker.' };
      const gate = mode === 'off' ? 'none' : release.gate === 'pin' ? 'pin' : 'confirm';
      if (gate === 'pin' && pinConfigured !== true) throw refusal('broker_pin_setup_required');
      if (denied.has(key)) return { ok: false, code: 'broker_approval_denied', secretExposed: false, message: 'Declined. Do not retry.' };
      const waiting = row => ({ ok: false, code: 'broker_relay_required', status: 'pending', requestId: row.id,
        expiresAt: new Date(row.expiresAt).toISOString(), secretExposed: false,
        message: 'Ask the person to review this login change in Relay. Approval saves it. Never ask for their PIN or send brokerTransferComplete.' });
      for (const [id, row] of pending) if (row.who === who && row.entryId === entryId) {
        if (row.key === key && row.signature === signature && row.snapshot.revision === snapshot.revision) return waiting(row);
        if (row.verifying) throw refusal('broker_relay_busy');
        pending.delete(id);
      }
      const row = { login: true, key, id: randomUUID(), transferId: randomUUID(), who, entryId, snapshot, destination,
        generation: started, vaultHandle: vault, signature, gate, changeCount: 1, expiresAt: clock() + reviewMs, vault: vaultLabel(),
        lines: [{ kind: 'credential', text: `Replace the saved ${label === 'Password' ? 'password' : 'username'} for ${shown(destination) || 'this login'}. Values hidden. This does not change the website.` }] };
      checkOwner();
      if (gate === 'none') {
        row.signal = ownerSignal;
        await write(row);
        return receipt;
      }
      if (pending.size >= 16) throw refusal('broker_transfer_capacity');
      pending.set(row.transferId, row);
      try { notify({ applied: false, pin: gate === 'pin' }); } catch { /* best effort */ }
      return waiting(row);
    },
    /** The agent's command. Replies carry a status, ids and a count: never a value, a PIN or a grant. */
    async propose(command) {
      sweep();
      const changes = validateTidyChanges(command?.changes);
      if (!tidyEntryId(command?.entryId)) throw refusal('broker_tidy_ineligible');
      const entryId = command.entryId, who = requester();
      if (typeof who !== 'string' || !who) throw refusal('broker_tidy_ineligible');
      const { port } = store();
      const requestHash = sha(changes), key = sha([who, entryId, changes]);
      for (const row of pending.values()) if (row.key === key) return pendingReply(row);
      // A changed patch or order for the same entry ends the review of the earlier one: one entry, one pending patch.
      for (const [id, row] of pending) if (row.who === who && row.entryId === entryId && !row.verifying) pending.delete(id);
      if (denied.has(key)) return { ok: false, code: 'broker_approval_denied', status: 'denied', entryId, secretExposed: false,
        message: 'Your user declined this change. Nothing was changed. Do not send it again unless they ask for it.' };
      let id, snapshot;
      for (let attempt = 0; ; attempt += 1) {
        if (attempt === 16) throw refusal('broker_tidy_replay_conflict');
        id = sha([key, attempt]);
        snapshot = await port.inspect(entryId, changes, id);
        if (!snapshot.prior) break;
        // A lost reply: the same operation, already applied and still in place, answers as it did. No prompt, no write.
        if (!snapshot.prior.undone && !snapshot.prior.foreign && snapshot.prior.requestHash === requestHash
          && snapshot.diff.every(row => row.before === row.after))
          return { ok: true, status: 'applied', replayed: true, requestId: id, entryId, changeCount: snapshot.prior.changeCount };
      }
      const changed = snapshot.diff.filter(row => row.before !== row.after);
      if (!changed.length) return { ok: true, status: 'unchanged', entryId, changeCount: 0 };
      const savedOrigin = savedTidyOrigin(snapshot.origin);
      const url = changed.find(row => row.field === 'URL') ?? null;
      // A site change is a change of the origin a release is checked against; the same origin written exactly is descriptive.
      const site = url && url.after !== savedOrigin ? url : null;
      // A replaced site is disclosed by its full origin: a saved value that has none cannot be disclosed, so nothing is asked.
      if (site && site.before !== null && site.before !== '') { try { exactTidyOrigin(savedOrigin); } catch { throw refusal('broker_tidy_origin_invalid'); } }
      let lines;
      try { lines = tidyReviewLines(publicRows(snapshot.diff)); } catch (error) { throw refusal(error?.code === 'broker_tidy_origin_invalid' ? error.code : 'broker_tidy_diff_invalid'); }
      const destination = site ? site.after : savedOrigin;
      const { release, signature, mode, siteBinding: binding } = classify(snapshot.facts, destination);
      if (release.gate === 'deny') return { ok: false, code: release.code, status: 'denied', entryId, secretExposed: false,
        ...(release.reason ? { reason: release.reason } : {}),
        message: 'This entry\'s password could not be released to this site under your user\'s settings, so this change is refused too. Nothing was changed.' };
      const authorized = site ? exactOwnerDestination(snapshot.records, site.after) : false;
      // PETOFF1112: the mode and the binding are the ones this very release answer was classified under (one read).
      const gate = effectiveTidyGate(release.gate, Boolean(site), authorized, { mode, siteBinding: binding });
      // Ruling 220: with the gate off, the only confirmation left is Site binding's, and its review says so right under
      // the line that names the site.
      const bound = mode === 'off' && binding === true && gate === 'confirm';
      if (bound) { const at = lines.findLastIndex(line => line.kind === 'origin'); lines.splice(at < 0 ? lines.length : at + 1, 0, { kind: 'origin', text: TIDY_SITE_BINDING_WHY }); }
      const row = { transferId: randomUUID(), key, id, requestHash, who, entryId, changes, snapshot, destination, signature, gate, lines, bound,
        changeCount: changed.length, expiresAt: clock() + reviewMs, vault: vaultLabel() };
      if (gate === 'deny') throw refusal('broker_settings_unavailable');
      if (gate === 'none') {
        const result = await write(row);
        if (result.unchanged) return { ok: true, status: 'unchanged', entryId, changeCount: 0 };
        try { notify({ applied: true, changeCount: row.changeCount }); } catch { /* best effort */ }
        return { ok: true, status: 'applied', requestId: id, entryId, changeCount: result.changeCount,
          ...(result.replayed ? { replayed: true } : {}),
          ...(mode === 'off' && url !== null && savedHadPath(url.before) ? { replacedPath: true, message: TIDY_PATH_REPLACED } : {}) };
      }
      if (pending.size >= 16) throw refusal('broker_transfer_capacity');
      pending.set(row.transferId, row);
      try { notify({ applied: false, pin: gate === 'pin' }); } catch { /* best effort */ }
      return pendingReply(row);
    },
    has(transferId) { sweep(); return pending.has(transferId); },
    /** Pending reviews for the owner's Relay. Exact values only for a caller the Relay proved to be the owner's own surface. */
    relayList({ owner = false } = {}) {
      sweep();
      return [...pending.values()].map(row => ({ transferId: row.transferId, approved: false, expiresAt: new Date(row.expiresAt).toISOString(),
        destination: { action: 'entry-tidy', origin: 'apc-vault://entry', tidy: { pin: row.gate === 'pin', changeCount: row.changeCount,
          ...(owner ? { requester: shown(row.who), entryId: row.entryId, ...(shown(row.snapshot.title) ? { title: shown(row.snapshot.title) } : {}),
            ...(row.vault && shown(row.vault) ? { vault: shown(row.vault) } : {}), lines: row.lines } : {}) } } }));
    },
    /** Only the owner approves: the Relay PIN where release needs it, else the Relay's own proof that its owner pressed Confirm. */
    async relayApprove(command) {
      sweep();
      const row = pending.get(command?.transferId);
      if (!row) return { ok: false, code: 'broker_transfer_invalid' };
      if (row.verifying) return { ok: false, code: 'broker_relay_busy' };
      // No standing grant: a request to remember is refused. The terminal's own approval says `false`; absent means the same.
      if (command.rememberOrigin !== undefined && command.rememberOrigin !== false) return { ok: false, code: 'broker_transfer_invalid' };
      row.verifying = true;
      try {
        if (row.gate === 'pin') {
          if (command.confirmationVerified === true || typeof command.pin !== 'string') return { ok: false, code: 'broker_pin_unavailable' };
          const result = await verifyRelayPin(command.pin, 'login');
          if (!result?.allowed) return { ok: false, code: ['broker_pin_incorrect', 'broker_pin_locked'].includes(result?.code) ? result.code : 'broker_pin_unavailable' };
        } else if (command.confirmationVerified !== true || command.pin !== undefined) return { ok: false, code: 'broker_pin_unavailable' };
        if (command.signal?.aborted || pending.get(row.transferId) !== row || row.expiresAt <= clock()) { pending.delete(row.transferId); return { ok: false, code: 'broker_transfer_policy_changed' }; }
        // One decision, one use: the approval is spent before the write, whatever the write answers.
        pending.delete(row.transferId);
        if (row.login) row.signal = command.signal;
        try { await write(row); } catch { return { ok: false, code: 'broker_transfer_policy_changed' }; }
        return { ok: true, approved: true, transferId: row.transferId };
      } catch { return { ok: false, code: 'broker_pin_unavailable' }; }
      finally { row.verifying = false; }
    },
    relayDecline(command) {
      sweep();
      const row = pending.get(command?.transferId);
      if (!row || row.verifying || command?.confirmationVerified !== true) return { ok: false, code: 'broker_transfer_invalid' };
      pending.delete(row.transferId); denied.add(row.key);
      return { ok: true, declined: true, transferId: row.transferId };
    },
    /** The owner's change history: the exact diff of each tidy and whether it can be undone here. Never an agent reply. */
    async history() {
      const { port } = store();
      let stamp = null;
      try { const stat = statSync(vaultPath(), { bigint: true }); stamp = `${stat.ino}:${stat.size}:${stat.mtimeNs}`; } catch { stamp = null; }
      if (stamp !== null && historyCache?.stamp === stamp) return historyCache.rows;
      const rows = (await port.history()).map(row => ({ ...row, diff: publicRows(row.diff) }));
      historyCache = stamp === null ? null : { stamp, rows };
      return rows;
    },
    /** The same history as the owner's Relay reads it: newest first, each change as its display lines. */
    async relayHistory() {
      try {
        const rows = (await api.history()).slice(-64).reverse();
        return { ok: true, changes: rows.map(row => {
          let lines;
          try { lines = tidyReviewLines(row.diff); } catch { lines = [{ kind: 'edit', text: 'This change cannot be shown in full here.' }]; }
          return { id: row.id, entryId: row.entryId, requester: shown(row.requester) || 'unknown', changedAt: shown(row.changedAt, 64) || 'unknown',
            undone: row.undone === true, undoableHere: row.undoableHere === true, lines };
        }) };
      } catch { return { ok: false, code: 'broker_vault_locked' }; }
    },
    async relayUndo(id) {
      try { const result = await api.undo(id); return result?.undone === true ? { ok: true, undone: true } : { ok: false, code: 'broker_transfer_invalid' }; }
      catch { return { ok: false, code: 'broker_transfer_policy_changed' }; }
    },
    async undo(id) {
      const { vault, port } = store();
      historyCache = null;
      const result = await port.undo(id);
      try { await vault.refresh(); } catch { /* the next vault read refreshes */ }
      try { await afterWrite(); } catch { /* best effort */ }
      return result;
    },
    /** A lock or a rebind ends every pending review and forgets the session's declines. */
    reset() { generation++; applied.clear(); pending.clear(); denied.clear(); historyCache = null; },
  };
  return Object.freeze(api);
}

/**
 * The owner's Relay with entry changes beside private transfers: one queue, one approval path. `transfers` is the
 * private transfer gate's relay (relayList, relayListen, relayApprove); only a caller the Relay proved to be the owner's
 * own surface reads a change in full, declines it, or reads and undoes applied changes.
 */
export function tidyRelayHandlers(tidy, transfers, { onApprove = () => {} } = {}) {
  const merged = (listing, options) => listing?.ok === true && Array.isArray(listing.transfers)
    ? { ok: true, transfers: [...listing.transfers, ...tidy.relayList({ owner: options?.owner === true })] } : listing;
  return {
    list: options => merged(transfers.relayList(), options),
    listen: options => merged(transfers.relayListen(), options),
    approve: command => { onApprove(); return tidy.has(command.transferId) ? tidy.relayApprove(command) : transfers.relayApprove(command); },
    decline: command => tidy.has(command.transferId) ? tidy.relayDecline(command) : transfers.relayDecline(command),
    tidy: { decline: command => tidy.relayDecline(command), history: () => tidy.relayHistory(), undo: id => tidy.relayUndo(id) },
  };
}
