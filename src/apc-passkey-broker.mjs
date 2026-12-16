import { guardRawFirefoxRelease } from './apc-passkey-firefox-context.mjs';
import { siteLockDecision } from './apc-broker-site-lock.mjs';
import { releasePasskeyRecord } from './apc-broker-value-release.mjs';
import { PASSKEY_FIELD } from './apc-passkey-custody.mjs';
// The broker's own passkey (D-526 piece 3; design: Project Support/
// delivery-2026-10-02/PASSKEY-DESIGN-MEMO-2026-10-13.md).
//
// A site's vault entry may hold `APC Passkey`: a protected field with the
// credential the broker registered there — {rpId, credentialId, privateKey
// (PKCS#8), userHandle, signCount, approvedOrigins}. The reserved `APC ` prefix
// means no agent op writes it and no release path sends it to a page; only this
// module reads it, to hand the credential to the browser's virtual
// authenticator (apc-passkey-chrome.mjs) for one ceremony.
//
// brokerPasskey {action: "status" | "sign-in" | "register", entryId?, identityId?, transferSession?}
//   - the page is the runtime's (Chrome) or, with identityId, that account's in
//     the identity kernel (Firefox); its origin is the pinned document (owner-
//     derived, never an agent's word); WebAuthn's own rpId binding confines the
//     credential to the site, and the entry must be saved for the page's site;
//   - the Firefox lane's authenticator signs ES256 only: a passkey of another
//     algorithm (the record says, else its key does) is refused there;
//   - release follows the broker's policy: a sign-in on an origin the person
//     told the relay to remember ("Always let the broker's passkey sign in at
//     <origin> without asking?", this time only unless they type yes) is
//     released at once under tiered sobriety; anything else goes through the
//     private transfer gate (`off` releases; tiered, approval and pin ask the
//     person through `apc relay`). Only the person's own answer at the relay
//     adds an origin to the protected record: never the settings, never a
//     model's clearance, never a registration. A registration always goes
//     through the gate — it adds a credential to the person's account;
//   - the authenticator is armed for one ceremony (at most 60 s) and disarmed
//     by the ceremony's own event, which also stores a registration's key and
//     a sign-in's new sign count in the vault.
//   - every record the broker writes is signed (HMAC-SHA256 over its fields)
//     with a per-install key outside the vault (apc-passkey-record-key.mjs); a
//     record without a matching signature — anything but the broker could have
//     written it (a KeeVault store into the field, an edit by hand) — is never
//     used: `broker_passkey_record_untrusted`, and status names it.
//   - (PASSKEYTRUST, 2 Dec 2026) a record also carries `vaultTag`: the same HMAC
//     under a key derived from the vault's own composite key (the passphrase and
//     key file), Argon2id-stretched at least as hard as opening the vault, once
//     per open (ApCBrokerVault.prepareRecordKeys / recordSigningKey), so a tag is
//     no cheaper a passphrase check than the vault. It travels with the vault: a
//     record the broker wrote on one machine is trusted on another that opens
//     the same vault. A field written into the vault (KeeVault, a hand edit, any
//     value-store path) still cannot produce either tag. When the vault opens, a
//     record this install already trusts and that lacks a valid vaultTag is given
//     one (adopt()); nothing untrusted is ever re-signed. The record's field is
//     read only here (releasePasskeyRecord): every value route refuses it
//     (src/apc-passkey-custody.mjs, `broker_passkey_field_unreleasable`).
// Nothing here returns key material, a credential id or a user handle.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { brokerSavedOrigin, brokerSite, brokerVaultSource, assertBrokerEntrySite } from './apc-broker-site.mjs';
import { passkeyKeyAlgorithm } from './apc-passkey-firefox.mjs';

export { PASSKEY_FIELD };
// What the transfer gate and the person see: a registration (a new credential
// on the person's account) and a sign-in are different requests, never one.
export const PASSKEY_ACTIONS = Object.freeze({ register: 'passkey-register', 'sign-in': 'passkey-sign-in' });
export const PASSKEY_RECORD_SCHEMA = 'apc-passkey.v1';
export const PASSKEY_ARM_MS = 60_000;
// PASSKEYREG01015 (a reviewer's ruling of 2 Dec 2026; 0.10.15 item 2 B): a REGISTRATION stays armed until its first key or five
// minutes, as a person finds a site's "add a passkey" page in their own time; a sign-in keeps PASSKEY_ARM_MS (60 s). A named
// default change, read by Opus, with its 90 s row.
export const PASSKEY_REGISTER_ARM_MS = 300_000;

const B64 = /^[A-Za-z0-9+/_-]+={0,2}$/u;
const plainB64 = (value, max) => typeof value === 'string' && value.length > 0 && value.length <= max && B64.test(value);

const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };

// A page origin a WebAuthn credential can answer: https, or loopback http.
export function passkeyOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) return url.origin;
  } catch { /* not an origin */ }
  return null;
}

// WebAuthn's rule: the relying party id is the page's host or a registrable
// suffix of it.
export function rpIdMatches(rpId, origin) {
  const host = (() => { try { return new URL(origin).hostname; } catch { return null; } })();
  if (typeof rpId !== 'string' || !rpId || host === null) return false;
  return host === rpId || host.endsWith(`.${rpId}`);
}

export function parsePasskeyRecord(text) {
  let value;
  try { value = JSON.parse(text); } catch { return null; }
  if (!value || typeof value !== 'object' || value.schema !== PASSKEY_RECORD_SCHEMA
    || typeof value.rpId !== 'string' || !/^[a-z0-9.-]{1,253}$/u.test(value.rpId)
    || !plainB64(value.credentialId, 2048) || !plainB64(value.privateKey, 4096)
    || (value.userHandle != null && !plainB64(value.userHandle, 128))
    || !Number.isSafeInteger(value.signCount) || value.signCount < 0
    || !Array.isArray(value.approvedOrigins) || value.approvedOrigins.length > 32
    || value.approvedOrigins.some(origin => passkeyOrigin(origin) !== origin)
    || (value.algorithm != null && (typeof value.algorithm !== 'string' || !/^[A-Za-z0-9]{2,16}$/u.test(value.algorithm)))
    || (value.tag != null && (typeof value.tag !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(value.tag)))
    || (value.vaultTag != null && (typeof value.vaultTag !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(value.vaultTag)))) return null;
  return value;
}

// The signed fields, in a fixed order; the tag is HMAC-SHA256 over them.
const SIGNED_FIELDS = Object.freeze(['schema', 'rpId', 'credentialId', 'privateKey', 'userHandle', 'signCount',
  'approvedOrigins', 'algorithm', 'registeredOn', 'createdAt']);
export function passkeyRecordTag(value, key) {
  return createHmac('sha256', key).update(JSON.stringify(SIGNED_FIELDS.map(name => [name, value?.[name] ?? null]))).digest('base64url');
}
// The purpose name of the vault-derived key (ApCBrokerVault.recordSigningKey).
export const PASSKEY_VAULT_KEY_PURPOSE = 'apc-passkey-record.v1';
const tagMatches = (record, given, key) => {
  if (!key || typeof given !== 'string') return false;
  const expected = Buffer.from(passkeyRecordTag(record, key));
  const actual = Buffer.from(given);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
};
// The record and whether the broker wrote it: its tag matches this install's key, or its vaultTag the vault's own key.
export function verifiedPasskeyRecord(text, key, vaultKey = null) {
  const record = parsePasskeyRecord(text);
  if (!record) return { record: null, trusted: false, byInstall: false, byVault: false };
  const byInstall = tagMatches(record, record.tag, key);
  const byVault = tagMatches(record, record.vaultTag, vaultKey);
  return { record, trusted: byInstall || byVault, byInstall, byVault };
}

// The key's algorithm: the record's word, else read from the key itself.
export const passkeyRecordAlgorithm = record => record?.algorithm ?? passkeyKeyAlgorithm(record?.privateKey);

// `key`: this install's record key; `vaultKey`: the vault's own; the record is signed with each one given.
export function serializePasskeyRecord(record, key = null, vaultKey = null) {
  const body = { schema: PASSKEY_RECORD_SCHEMA, rpId: record.rpId, credentialId: record.credentialId,
    privateKey: record.privateKey, userHandle: record.userHandle ?? null, signCount: record.signCount ?? 0,
    approvedOrigins: [...new Set(record.approvedOrigins ?? [])].slice(-32),
    ...(record.algorithm ? { algorithm: record.algorithm } : {}),
    ...(record.registeredOn ? { registeredOn: record.registeredOn } : {}),
    ...(record.createdAt ? { createdAt: record.createdAt } : {}) };
  return JSON.stringify({ ...body, ...(key ? { tag: passkeyRecordTag(body, key) } : {}),
    ...(vaultKey ? { vaultTag: passkeyRecordTag(body, vaultKey) } : {}) });
}

// `recordKey()`: this install's record key (apc-passkey-record-key.mjs).
export function createPasskeyBroker({ getVault, refreshVault = async () => {}, environment, pinDocument, settings,
  prepare, recordKey = () => null, clock = Date.now, log = () => {}, journal = () => {}, armMs = PASSKEY_ARM_MS, registerArmMs = PASSKEY_REGISTER_ARM_MS,
  // PASSKEYCAPTURE0108: told, value-free, of every passkey the broker made and kept ({ entryId, title, origin, rpId, at }).
  onAdded = () => {} } = {}) {
  let armed = null; // { env, entryId, rpId, origin, kind, timer, unlisten, remember }
  // A record the vault did not keep after its ceremony (a save that failed): held
  // in memory for one retry (brokerPasskey {action:"save"}), never longer.
  let unsaved = null; // { entryId, text, kind, origin }

  const vaultOpen = () => {
    const vault = getVault();
    if (!vault?.isOpen) fail('broker_locked', 'the broker vault is locked');
    return vault;
  };
  const key = () => { try { return recordKey() ?? null; } catch { return null; } };
  // The vault's own key (null for a vault that cannot derive one).
  const vaultKeyOf = vault => { try { return vault?.recordSigningKey?.(PASSKEY_VAULT_KEY_PURPOSE) ?? null; } catch { return null; } };
  // The vault's key is stretched once per open (as costly as opening it): awaited before any record is read or signed.
  const vaultKeysReady = async vault => { try { await vault?.prepareRecordKeys?.(); } catch { /* the install tag still answers */ } };
  // An entry's record and whether the broker wrote it (null: none, or not a record).
  const recordOf = (vault, entryId) => {
    siteLockDecision(vault.list().entries.find(entry => entry.id === entryId), undefined);
    let text;
    try { text = releasePasskeyRecord(vault, entryId); } catch { return null; }
    const { record, trusted, byInstall, byVault } = verifiedPasskeyRecord(text, key(), vaultKeyOf(vault));
    return record ? { record, trusted, byInstall, byVault } : null;
  };
  // The site's entries holding a record for the page's site, trusted or not.
  const passkeysFor = (vault, candidates, origin) => candidates.filter(holdsPasskey)
    .map(entry => ({ entry, found: recordOf(vault, entry.id) }))
    .filter(row => row.found && rpIdMatches(row.found.record.rpId, origin))
    .map(row => ({ entry: row.entry, record: row.found.record, trusted: row.found.trusted }));
  // The record's text signed with every key this install and this vault give (at least one).
  const signing = (vault = getVault()) => {
    const signingKey = key();
    const vaultKey = vault?.isOpen ? vaultKeyOf(vault) : null;
    if (!signingKey && !vaultKey) fail('broker_passkey_record_key_unavailable', 'the broker cannot sign a passkey record here');
    return { signingKey, vaultKey };
  };
  const signed = (record, vault) => { const { signingKey, vaultKey } = signing(vault); return serializePasskeyRecord(record, signingKey, vaultKey); };
  const holdsPasskey = entry => entry.fields.some(field => field.label === PASSKEY_FIELD);
  // The entries saved for the page's site (site binding on, always, for a passkey).
  const siteEntries = (vault, origin) => vault.list().entries.filter(entry => {
    const saved = brokerSavedOrigin(entry.origin);
    return saved !== null && brokerSite(saved) !== null && brokerSite(saved) === brokerSite(origin);
  });

  // Disarm one window (the current one unless named): its credential leaves
  // the browser and the page is declined again.
  async function disarm(reason, which = armed) {
    const current = which;
    if (!current || armed !== current) return;
    armed = null;
    clearTimeout(current.timer);
    current.unlisten?.();
    // (PASSKEYREG01015: a window its timer ended is said by the press that comes after it, with when and for what: the
    // environment keeps that, one value-free note, until the next arm.)
    // (Round 2, the verify's M1: the note carries the site it was armed for, so it is said only for a step of that site.)
    if (reason === 'window ended') {
      let rpId = current.rpIdHint;
      try { if (current.kind === 'register') rpId = new URL(current.origin).hostname; } catch { rpId = null; }
      try { current.env.ended = Object.freeze({ at: clock(), kind: current.kind, rpId: typeof rpId === 'string' ? rpId : null }); } catch { /* the note only */ }
    }
    const removed = await current.env.disarm().catch(() => false);
    log(`passkey disarmed (${reason})${removed === false ? ': the key could not be shown removed; the environment stopped' : ''}`);
    if (removed === false) journal('disarm_unverified', { origin: current.origin });
  }

  // The record into its entry and the vault saved. A NEW registration never lands on a field that is already there
  // (PASSKEYCAPTURE0108): an entry has one APC Passkey field, and writing over it would orphan the credential its record
  // names on the site. Looked at again here, at save time, as the vault stands now: two registrations armed for two
  // documents both pass an arm-time look. Only a registration asked for with `replace`, or a sign-in updating its own
  // record, writes over it.
  async function keep(vault, entryId, text, { overwrite = false } = {}) {
    // (the vault as its file stands now: a field added there, in KeeVault, during the window is seen)
    await refreshVault();
    vault = vaultOpen();
    const entry = vault.list().entries.find(row => row.id === entryId);
    if (!entry) fail('broker_entry_absent', 'the entry is gone');
    if (!holdsPasskey(entry)) {
      vault.addFieldToEntry(entryId, { label: PASSKEY_FIELD, value: text, secret: true });
    } else if (overwrite) {
      vault.updateField(entryId, PASSKEY_FIELD, text, { secret: true });
    } else {
      // PASSKEYCAPTURE0108 (final fix): a failed save leaves its exact record in memory. Retry the save without editing it.
      let existing;
      try { existing = releasePasskeyRecord(vault, entryId); } catch { /* an unreadable field stays occupied */ }
      if (existing !== text) fail('broker_passkey_present', 'this entry already holds an APC Passkey field: nothing was written over it');
    }
    await vault.save();
  }
  // A save that failed after the ceremony: the window still ends; the record is
  // held for one retry and the failure is said (status, the next reply, the journal).
  function notKept(current, text, error) {
    unsaved = { entryId: current.entryId, text, kind: current.kind, origin: current.origin, overwrite: current.kind !== 'register' || current.replace === true };
    current.done = 'unsaved';
    journal('unsaved', { origin: current.origin });
    log(`passkey ${current.kind} not kept: ${String(error?.code ?? 'error').slice(0, 60)}`);
  }

  // The ceremony's own event: a registration's key into the vault, a
  // sign-in's sign count back to it. Values never leave this function.
  async function onCredential(kind, payload) {
    const current = armed;
    if (!current) return;
    const credential = payload?.credential ?? {};
    if (credential.rpId !== current.rpIdHint && !rpIdMatches(credential.rpId, current.origin)) return;
    try {
      const vault = vaultOpen();
      await vaultKeysReady(vault);
      if (kind === 'added' && current.kind === 'register') {
        if (!rpIdMatches(credential.rpId, current.origin) || !plainB64(credential.privateKey, 4096)
          || !plainB64(credential.credentialId, 2048)) return;
        const record = { rpId: credential.rpId, credentialId: credential.credentialId, privateKey: credential.privateKey,
          userHandle: credential.userHandle ?? null, signCount: Number.isSafeInteger(credential.signCount) ? credential.signCount : 0,
          approvedOrigins: [], algorithm: passkeyKeyAlgorithm(credential.privateKey),
          registeredOn: current.origin, createdAt: new Date(clock()).toISOString() };
        const text = signed(record, vault);
        try {
          await keep(vault, current.entryId, text, { overwrite: current.replace === true });
          current.done = 'registered';
          try { onAdded({ entryId: current.entryId, title: vault.list().entries.find(row => row.id === current.entryId)?.title ?? null,
            origin: current.origin, rpId: credential.rpId, at: new Date(clock()).toISOString() }); } catch { /* a report never fails the save */ }
        }
        catch (error) {
          // (The entry gained a passkey field since this window was armed: the new credential is not kept, and it is said:
          // the site now lists one more passkey than the vault holds, which the person removes on the site.)
          if (error?.code === 'broker_passkey_present') {
            current.done = 'occupied';
            journal('passkey_not_kept_occupied', { origin: current.origin, entryId: current.entryId, rpId: credential.rpId,
              said: 'the site made a passkey, but this entry already holds an APC Passkey field, so it was not kept; remove the extra passkey on the site\'s own security page' });
          } else notKept(current, text, error);
        }
      } else if (kind === 'added' && current.kind === 'sign-in') {
        // The page made a credential while the broker's passkey stood armed for a
        // sign-in: never kept; the window ends at once and the step says failed.
        current.done = 'unexpected_registration';
        journal('unexpected_registration', { origin: current.origin });
      } else if (kind === 'asserted' && current.kind === 'sign-in') {
        const found = recordOf(vault, current.entryId);
        const record = found?.trusted === true ? found.record : null;
        if (!record || record.credentialId.replace(/=+$/u, '') !== `${credential.credentialId ?? ''}`.replace(/=+$/u, '')) return;
        const signCount = Number.isSafeInteger(credential.signCount) ? Math.max(record.signCount, credential.signCount) : record.signCount;
        const approvedOrigins = current.remember ? [...record.approvedOrigins, current.origin] : record.approvedOrigins;
        const text = signed({ ...record, signCount, approvedOrigins }, vault);
        try { await keep(vault, current.entryId, text, { overwrite: true }); current.done = 'signed-in'; }
        catch (error) { notKept(current, text, error); }
      } else return;
    } catch (error) {
      // Fail closed: the window ends whatever went wrong here.
      log(`passkey ${kind} not stored: ${String(error?.code ?? 'error').slice(0, 60)}`);
      current.done ??= 'not_stored';
      return;
    } finally {
      if (current.done) await disarm(current.done, current);
    }
  }

  async function arm({ env, entryId, origin, kind, pinned, record = null, remember = false, replace = false }) {
    await disarm('replaced');
    await refreshVault();
    let destination;
    if (vaultOpen().list().entries.find(row => row.id === entryId)?.siteLocked === true) {
      // Only a locked entry needs the additional destination facts. Preserve
      // main's unlocked path, including its lack of an extra page capture.
      let review;
      try { review = await pinned?.captureReview?.({ redactValues: [] }); }
      catch { /* Unknown evidence refuses at the shared final check. */ }
      const target = review?.ruleEvidence?.targets?.[0];
      destination = { kind: 'passkey', pageOrigin: pinned?.origin,
        topOrigin: target?.topOrigin, frameOrigin: target?.origin,
        relyingPartyOrigin: new URL(`${new URL(origin).protocol}//${kind === 'register' ? new URL(origin).hostname : record.rpId}`).origin };
      await refreshVault();
    }
    // No await may intervene between this fresh authority check and the key's
    // handoff. A lock enabled during validation, capture, disarm or refresh
    // therefore refuses unless every actual recipient is positively on site.
    const beforeRelease = () => {
      const entry = vaultOpen().list().entries.find(row => row.id === entryId);
      if (!entry) fail('broker_entry_absent', 'the entry is gone');
      assertBrokerEntrySite(entry, origin);
      siteLockDecision(entry, destination);
    };
    beforeRelease();
    guardRawFirefoxRelease(env);
    const ok = await env.arm(kind === 'register'
      ? { rpId: new URL(origin).hostname, register: true }
      : { rpId: record.rpId, credentialId: record.credentialId, privateKey: record.privateKey,
        userHandle: record.userHandle ?? undefined, signCount: record.signCount, register: false }, { beforeRelease });
    if (!ok) fail('broker_passkey_page_changed', 'the page changed before the passkey was ready');
    const state = { env, entryId, origin, kind, rpIdHint: record?.rpId ?? null, remember, replace: kind === 'register' && replace === true, done: null };
    state.unlisten = env.onCredential((eventKind, payload) => { void onCredential(eventKind, payload); });
    const windowMs = kind === 'register' ? registerArmMs : armMs;
    try { env.ended = null; } catch { /* the note only */ }
    state.timer = setTimeout(() => { void disarm('window ended', state); }, windowMs);
    state.timer.unref?.();
    armed = state;
    return { ok: true, armed: kind, origin, expiresInMs: windowMs, secretExposed: false,
      next: kind === 'register' ? "press the page's own button that adds a passkey"
        : "press the page's own passkey sign-in button (or load the sign-in page again)" };
  }

  // The page's environment and pinned document: the owner's own lane when it
  // names one (the broker's Firefox sign-in page), else the runtime's page or,
  // with identityId, that account's page.
  const environmentFor = (command, lane) => (lane?.environment ? lane.environment() : environment(command));
  const pinFor = (command, lane) => (lane?.pinDocument ? lane.pinDocument() : pinDocument(command));

  // The page, its pinned origin and the entry this op may use.
  async function context(command, lane) {
    await refreshVault();
    const vault = vaultOpen();
    await vaultKeysReady(vault);
    const env = await environmentFor(command, lane);
    if (!env) fail('broker_passkey_engine_unavailable', 'this page has no virtual authenticator (a headed window, or none could be opened)');
    const pinned = await pinFor(command, lane);
    const origin = passkeyOrigin(pinned.origin);
    if (origin === null) { await pinned.dispose?.(); fail('broker_destination_invalid', 'a passkey needs an https page'); }
    try {
      if (command.entryId !== undefined) siteLockDecision(vault.list().entries.find(entry => entry.id === command.entryId), undefined);
    } catch (error) { await pinned.dispose?.(); throw error; }
    const candidates = siteEntries(vault, origin);
    const chosen = command.entryId === undefined ? candidates : candidates.filter(entry => entry.id === command.entryId);
    return { vault, env, pinned, origin, candidates: chosen };
  }

  async function status(command, lane) {
    const { vault, env, pinned, origin, candidates } = await context(command, lane);
    try {
      const found = passkeysFor(vault, candidates, origin);
      const holding = found.filter(row => row.trusted);
      const untrusted = found.filter(row => !row.trusted).map(row => ({ entryId: row.entry.id, title: row.entry.title })).slice(0, 10);
      const mode = settings().transferMode;
      const algorithm = holding.length === 0 ? null : passkeyRecordAlgorithm(holding[0].record);
      const notKeptYet = unsaved ? { unsaved: true, code: 'broker_passkey_unsaved',
        next: 'brokerPasskey {action:"save"} tries once more to keep what the last ceremony made' } : {};
      return { ok: true, origin, engine: env.kernel, armed: armed?.kind ?? null,
        entries: candidates.map(entry => ({ id: entry.id, title: entry.title })).slice(0, 10),
        passkey: holding.length === 0 ? null : { entryId: holding[0].entry.id, title: holding[0].entry.title,
          rpId: holding[0].record.rpId, approvedHere: holding[0].record.approvedOrigins.includes(origin),
          algorithm, usableHere: env.kernel !== 'firefox' || algorithm === 'ES256' },
        ...(holding.length === 0 ? { next: candidates.length ? 'brokerPasskey {action:"register"} on the page that adds a passkey'
          : 'create the entry for this site first (brokerCreateEntry), then register' } : {}),
        ...(untrusted.length ? { untrusted, untrustedCode: 'broker_passkey_record_untrusted' } : {}),
        transferMode: mode, ...notKeptYet, secretExposed: false };
    } finally { await pinned.dispose?.(); }
  }

  // The one retry of a record the vault did not keep; after it the record is gone
  // from memory either way.
  async function save() {
    if (!unsaved) return { ok: true, unsaved: false, secretExposed: false };
    const pending = unsaved;
    unsaved = null;
    try {
      await refreshVault();
      const vault = vaultOpen();
      if (vault.readOnly === true) fail('broker_read_only', 'this vault is bound read-only');
      await vaultKeysReady(vault);
      await keep(vault, pending.entryId, pending.text, { overwrite: pending.overwrite === true });
      return { ok: true, saved: true, kind: pending.kind, origin: pending.origin, secretExposed: false };
    } catch (error) {
      journal('unsaved_dropped', { origin: pending.origin });
      return { ok: false, code: 'broker_passkey_unsaved', dropped: true, kind: pending.kind, origin: pending.origin,
        error: `the vault did not keep it (${String(error?.code ?? 'error').slice(0, 40)}); it is no longer held`, secretExposed: false };
    }
  }

  // Through the broker's transfer gate: owner-derived destination and
  // evidence only; perform() arms the authenticator.
  async function throughGate({ command, lane, pinned, origin, entry, kind, record, replace = false, abandoned = () => false }) {
    assertBrokerEntrySite(entry, origin);
    const source = brokerVaultSource(entry, PASSKEY_FIELD, origin);
    const destination = { action: PASSKEY_ACTIONS[kind], origin, source };
    return prepare({
      transferSession: command.transferSession,
      destination,
      dispose: () => pinned.dispose?.(),
      captureReview: async () => {
        const review = await pinned.captureReview({ redactValues: [] });
        return { ...review, ruleEvidence: { targets: [{ origin, topOrigin: origin, forms: [], formless: true,
          writable: true, kind: 'passkey' }] } };
      },
      perform: async (check, validateReview, options = {}) => {
        await validateReview();
        check();
        // Remembered only when the person said so at the relay ("Always let the
        // broker's passkey sign in here?"): never from settings, never from a
        // model's clearance.
        const remember = kind === 'sign-in' && options?.rememberOrigin === true;
        // (PASSKEYCAPTURE0108: a registration its starter gave up waiting for is never armed afterwards, nor kept armed)
        if (abandoned()) return { ok: false, code: 'broker_passkey_abandoned', secretExposed: false };
        const env = await environmentFor(command, lane);
        if (!env) return { ok: false, code: 'broker_passkey_engine_unavailable', secretExposed: false };
        const result = await arm({ env, entryId: entry.id, origin, kind, pinned, record, remember, replace });
        // (only the window this call armed: another that came after it is not this call's to end)
        const mine = armed;
        if (abandoned()) { await disarm('abandoned', mine); return { ok: false, code: 'broker_passkey_abandoned', secretExposed: false }; }
        return result;
      },
    });
  }

  async function signIn(command, lane) {
    const { vault, env, pinned, origin, candidates } = await context(command, lane);
    let handedToGate = false;
    try {
      const found = passkeysFor(vault, candidates, origin);
      const holding = found.filter(row => row.trusted);
      // (ROUTEORDER01015 round 3: whether a login with a password is saved for this site, read here where the vault is open,
      // so the reply puts that way in first only where it exists; labels only, nothing read.)
      const withWay = (code, message) => {
        let passwordSaved = false;
        // (Round 4, the verify's R3-1: a Password that is not empty, by the vault's length check; no value is read.)
        try { passwordSaved = siteEntries(vault, origin).some(row => row.type === 'login' && vault.fieldIsEmpty(row.id, 'Password') === false); }
        catch { passwordSaved = false; }
        throw Object.assign(new Error(message), { code, passwordSaved });
      };
      if (holding.length === 0 && found.length > 0) {
        withWay('broker_passkey_record_untrusted', 'the passkey record here was not written by the broker (its signature does not match): it is not used');
      }
      if (holding.length === 0) withWay('broker_passkey_absent', 'the vault holds no passkey for this site');
      if (holding.length > 1) fail('broker_reference_ambiguous', 'several entries hold a passkey for this site: name one with entryId');
      const [{ entry, record }] = holding;
      if (env.kernel === 'firefox' && passkeyRecordAlgorithm(record) !== 'ES256') {
        fail('broker_passkey_algorithm_unsupported', "this passkey's key type is one the Firefox lane cannot sign with (ES256 only); use it on a Chrome page");
      }
      const broker = settings();
      // Remembered: a person approved this origin before (owner-derived
      // record, protected field). Binding OFF gives agent provenance the same
      // shortcut as a person entry; binding ON keeps its existing restriction.
      if (broker.transferMode === 'sobriety' && broker.sobrietyPolicy === 'tiered'
        && (broker.siteBinding !== true || entry.agentOrigin !== true)
        && record.approvedOrigins.includes(origin)) {
        // As the gated path does: the page must still be the pinned document.
        if (typeof pinned.validate !== 'function') fail('broker_review_context_unavailable', 'the page cannot be pinned for this release');
        try { await pinned.validate(); }
        catch { fail('broker_passkey_page_changed', 'the page changed before the passkey was ready'); }
        return await arm({ env, entryId: entry.id, origin, kind: 'sign-in', pinned, record });
      }
      handedToGate = true;
      return await throughGate({ command, lane, pinned, origin, entry, kind: 'sign-in', record });
    } finally { if (!handedToGate) await pinned.dispose?.(); }
  }

  async function register(command, lane, { abandoned, origin: expected = null } = {}) {
    const { vault, pinned, origin, candidates } = await context(command, lane);
    let handedToGate = false;
    try {
      // (PASSKEYCAPTURE0108: an automatic start names the origin it checked; the page pinned now must still be that one)
      if (expected !== null && origin !== expected) fail('broker_passkey_page_changed', 'the page is no longer the one that offered the passkey');
      // A registration whose key the vault could never keep (or the broker could
      // not sign) is refused before anyone approves it and before the site adds a
      // credential.
      if (vault.readOnly === true) fail('broker_read_only', 'this vault is bound read-only: a new passkey could not be kept');
      signing();
      if (candidates.length === 0) fail('broker_entry_absent', 'no entry is saved for this site: create it first (brokerCreateEntry), then register');
      if (candidates.length > 1) fail('broker_reference_ambiguous', 'several entries are saved for this site: name one with entryId');
      // (PASSKEYCAPTURE0108) An entry that already holds an APC Passkey field (any: for another host of the site, or one that
      // cannot be read) is not registered over unless the caller says so with replace: true; nothing is armed.
      if (command.replace !== undefined && typeof command.replace !== 'boolean') fail('broker_reference_invalid', 'replace takes true or false');
      if (holdsPasskey(candidates[0]) && command.replace !== true) {
        fail('broker_passkey_present', 'this entry already holds an APC Passkey field: register with replace: true to make a new passkey in its place (the old one then stays listed on the site until it is removed there)');
      }
      handedToGate = true;
      return await throughGate({ command, lane, pinned, origin, entry: candidates[0], kind: 'register', replace: command.replace === true, ...(abandoned ? { abandoned } : {}) });
    } finally { if (!handedToGate) await pinned.dispose?.(); }
  }

  // PASSKEYTRUST: every record this install's key trusts and whose vaultTag is missing or stale is signed again with
  // both keys, so it travels with the vault (run when the vault opens). Only trusted records: an untrusted one (planted,
  // or another machine's that this vault's key never signed) is left exactly as it is. Value-free answer: counts.
  async function adopt() {
    const vault = getVault();
    if (!vault?.isOpen || vault.readOnly === true || !key()) return { adopted: 0, untrusted: 0 };
    await vaultKeysReady(vault);
    if (!vault.isOpen || !vaultKeyOf(vault)) return { adopted: 0, untrusted: 0 };
    let adopted = 0, untrusted = 0;
    for (const entry of vault.list().entries.filter(holdsPasskey)) {
      let found = null;
      try { found = recordOf(vault, entry.id); } catch { continue; }
      if (!found) continue;
      if (!found.trusted) { untrusted += 1; continue; }
      // (a vaultTag that matches is enough: re-tagging for this install would make two machines rewrite it in turn)
      if (found.byVault) continue;
      try { await keep(vault, entry.id, signed(found.record, vault), { overwrite: true }); adopted += 1; }
      catch (error) { log(`passkey record not adopted: ${String(error?.code ?? 'error').slice(0, 60)}`); }
    }
    return { adopted, untrusted };
  }

  return {
    adopt,
    // `lane` is the owner's (never part of an agent's command): a page of its
    // own, {environment(), pinDocument()}.
    // (`abandoned`: PASSKEYCAPTURE0108, the automatic capture's word that it stopped waiting: a registration is then not armed)
    async handle(command, { lane = null, abandoned = null, origin = null } = {}) {
      const action = command?.action ?? 'status';
      if (action === 'status') return status(command, lane);
      if (action === 'save') return save();
      // A record the vault did not keep is said on every reply until it is saved or dropped.
      const said = reply => (unsaved && reply && typeof reply === 'object' ? { ...reply, unsaved: true } : reply);
      if (action === 'sign-in') return said(await signIn(command, lane));
      if (action === 'register') return said(await register(command, lane, { ...(abandoned ? { abandoned } : {}), ...(origin ? { origin } : {}) }));
      if (action === 'cancel') { await disarm('cancelled'); return said({ ok: true, armed: null }); }
      fail('broker_passkey_action_invalid', 'brokerPasskey takes action status, sign-in, register, save or cancel');
    },
    disarm,
  };
}
