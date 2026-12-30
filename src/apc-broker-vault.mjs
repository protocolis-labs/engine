import { isHosted } from './apc-hosted.mjs'; // HOSTEDSWITCH 10.4: no vault object in hosted mode
import { guardVaultDatabaseReads, guardVaultEntryReads, installVaultReadGuard, withVaultCustodyRead, withVaultMetadataRead } from './apc-broker-read-guard.mjs';
import { siteLockDecision } from './apc-broker-site-lock.mjs';
// APC Credential Broker — vault core (Phase 1 of the broker sequence).
// KDBX-backed store (kdbxweb, MIT; argon2 native): folders are KDBX
// groups (arbitrarily nested, renamable by human or agent), custom
// labeled fields are native protected fields, entry types ride tags.
// The vault never logs or returns secret values through its listing
// surface — descriptors carry labels and protection flags only; values
// leave exclusively through the custody-integrated reveal accessor.
import { createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, randomInt } from 'node:crypto';
import { PASSKEY_RECORD_READ, refusePasskeyKeyField } from './apc-passkey-custody.mjs';
import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync,
  copyFileSync, readdirSync, unlinkSync, openSync, writeSync, closeSync, fsyncSync, statSync, lstatSync, constants as fsConstants } from 'node:fs';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { createRequire } from 'node:module';
import { domainToUnicode } from 'node:url';
import { CARD_EXPIRY, PERSONAL_ENTRY_SCHEMAS, PERSONAL_ENTRY_TYPES, parseCardExpiry, personalEntryType, personalFieldChoices, personalFieldMeaning } from './apc-broker-personal.mjs';
import { AGENT_HIDE_TYPES, AGENT_VALUE_MAX, agentReadableLabels } from './apc-broker-personal-policy.mjs';
import { brokerDisplaySite, brokerLockSite, brokerReservedField } from './apc-broker-site.mjs';
import { acquireBindingLock, boundVaultId, brokerStateRoot, loadBinding } from './apc-broker-binding.mjs';
import { insideVaultKeyStore } from './apc-protected-paths.mjs';
import { VaultKey } from './apc-vault-key.mjs';
import { ADDRESS_PLACE_PARTS, planCardBillingAddresses } from './pure/address-suggestions.mjs';
import { acquireVaultWriteLock, assertVaultFence, vaultFenceTarget } from './apc-vault-fence.mjs';
import { TOTP_SEED_DERIVE } from './apc-totp-custody.mjs';
import { DOCUMENTATION, DOCUMENT_KIND_FIELD, documentImageName, documentKind, isDocumentType, PROFILE_FOLDER,
  MAX_PROFILE_DOCUMENT_BYTES, PROFILE_PURGED_FIELD, PROFILE_TYPE, latestProfileEvents, nextProfileEventAt, parseProfileMarker, profileEntryFloor, isProfileType, profileDocument,
  profileDocumentKey, profileDocumentName, profileDocumentOf, profileMarkerText, profileMimeOf, pruneProfileEvents, removedProfileKeys } from './pure/profile-schema.mjs';

const require = createRequire(import.meta.url);
const kdbxweb = require('kdbxweb');
const argon2 = require('argon2');
// SIGNINR2 F3 (6 Dec 2026): a file beside the vault is written through a fresh temporary file that is never a link
// (O_CREAT|O_EXCL|O_NOFOLLOW, a random name), then renamed over its name; one planted at the temporary name refuses the
// write and is never followed. Read through O_NOFOLLOW: a side file that is a link reads as absent.
const SIDE_WRITE_FLAGS = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0);
function writeSideFile(file, text) {
  const temporary = `${file}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
  const handle = openSync(temporary, SIDE_WRITE_FLAGS, 0o600);
  try { writeSync(handle, text); fsyncSync(handle); } finally { closeSync(handle); }
  try { renameSync(temporary, file); } catch (error) { try { unlinkSync(temporary); } catch { /* gone */ } throw error; }
}
function readSideFile(file) {
  const handle = openSync(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  try { return readFileSync(handle, 'utf8'); } finally { closeSync(handle); }
}
// PASSKEYTRUST (H1): the record root's stretch. Fixed, so the root is the same on every machine; set to the owner's own
// vault KDF (Argon2 64 MiB, 133 passes, 4 lanes: ~1.1 s here), far above kdbxweb's default (1 MiB, 2 passes) that
// engine-made vaults use. Never lower it: records signed under one setting are untrusted under another.
export const RECORD_ROOT_KDF = Object.freeze({ memoryKiB: 65_536, iterations: 133, parallelism: 4 });
const RECORD_ROOT_SALT = createHash('sha256').update('apc-broker-vault-record-root.v1 argon2id salt').digest();

export const APC_BROKER_VAULT_SCHEMA = 'apc-broker.v1';

export class ApCBrokerVaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApCBrokerVaultError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApCBrokerVaultError(code, message);
}

const vaultBusy = () => new ApCBrokerVaultError('broker_write_locked', 'another APC process is writing this vault');

// Rotation record readers stay inside vault custody and are shared with the terminal writer.
export const rotationOperationPattern = /^[a-z0-9][a-z0-9-]{2,63}$/u;
const rotationRecordKey = label => 'apc.key-rotation.v1.' + Buffer.from(label).toString('base64url');
const ENROLLMENT_MAC_KEY = 'apc.enrollment-mac.v1';
const enrollmentOperationKey = operation => 'apc.key-enrollment.v1.' + operation;
const enrolledFieldKey = label => 'apc.enrolled-field.v1.' + Buffer.from(label).toString('base64url');
const enrollmentConflict = () => fail('enrollment_conflict', 'The stored enrollment conflicts with this request.');
export const rotationEncodings = Object.freeze(['base64url', 'base64', 'raw32']);
const rotationPhases = ['staged', 'promoted', 'reversed', 'retired'];
export const rotationFieldEncoding = encoding => encoding === 'base64' ? 'base64' : 'base64url';
const invalidRotationRecord = () => fail('rotation_conflict', 'The stored rotation record is invalid.');

export function decodeRotationField(value, encoding) {
  const format = rotationFieldEncoding(encoding);
  if (value.length === (format === 'base64' ? 44 : 43)) {
    const decoded = Buffer.from(value, format);
    if (decoded.length === 32 && decoded.toString(format) === value) return decoded;
    decoded.fill(0);
  }
  fail('rotation_field_invalid', 'The protected field must contain a canonical encoding of a 32-byte key.');
}

const validRotationVersion = v => v && typeof v.scopeDigest === 'string' && /^sha256:[a-f0-9]{64}$/u.test(v.scopeDigest)
  && typeof v.timestamp === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(v.timestamp)
  && Object.keys(v).length === 2;

export function readRotationOperations(text) {
  if (text === null) return [];
  let records;
  try { records = JSON.parse(text); } catch { invalidRotationRecord(); }
  if (!Array.isArray(records)) invalidRotationRecord();
  const ids = new Set();
  for (const [index, row] of records.entries()) {
    if (!row || typeof row.id !== 'string' || !rotationOperationPattern.test(row.id) || ids.has(row.id)
      || !rotationPhases.includes(row.phase) || !rotationEncodings.includes(row.encoding)
      || !validRotationVersion(row.original) || !validRotationVersion(row.replacement)) invalidRotationRecord();
    const active = row.phase === 'staged' || row.phase === 'promoted';
    if (row.currentTag !== undefined && (typeof row.currentTag !== 'string' || !/^[0-9a-f]{64}$/u.test(row.currentTag))) invalidRotationRecord();
    if (active && (index !== records.length - 1 || typeof row.sealed !== 'string'
      || !/^[A-Za-z0-9_-]{80}$/u.test(row.sealed))) invalidRotationRecord();
    if (!active && (row.sealed !== undefined || row.currentTag === undefined)) invalidRotationRecord();
    ids.add(row.id);
  }
  return records;
}

export function rotationVersionState(row) {
  const phase = row?.phase ?? 'absent';
  const versions = {current:null, staged:null, rollback:null, retired:null};
  if (row) {
    versions.current = ['staged', 'reversed'].includes(phase) ? row.original : row.replacement;
    if (phase === 'staged') versions.staged = row.replacement;
    if (phase === 'promoted') versions.rollback = row.original;
    if (phase === 'retired') versions.retired = row.original;
  }
  return {phase, versions};
}

export function withRotationCipherKey(current, entryId, label, row, work) {
  const context = Buffer.from(JSON.stringify(['apc.rotation.v1', entryId, label, row.id, row.encoding, row.phase,
    row.original.scopeDigest, row.replacement.scopeDigest]));
  const key = Buffer.from(hkdfSync('sha256', current, Buffer.alloc(0), context, 32));
  try { return work(key, context); } finally { key.fill(0); }
}

export function unsealRotationVersion(current, entryId, label, row) {
  return withRotationCipherKey(current, entryId, label, row, (key, context) => {
    const frame = Buffer.from(row.sealed, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', key, frame.subarray(0, 12));
    decipher.setAAD(context);
    decipher.setAuthTag(frame.subarray(-16));
    const other = decipher.update(frame.subarray(12, -16));
    try { decipher.final(); } catch { other.fill(0); fail('rotation_conflict', 'The field or rotation changed. Check rotation-status before retrying.'); }
    return other;
  });
}

// Private continuity check for a root edited by another vault client between operations.
// It is never used as the public version identifier or included in a receipt.
export function rotationContinuityTag(key, scope) {
  return createHmac('sha256', key).update('apc.rotation.continuity.v1\0').update(scope.scopeDigest).digest('hex');
}

// A status query verifies only the version already recorded by the vault. Active records
// written before they carried a continuity tag can still authenticate their sealed envelope.
export function recordedRotationFieldMatches(text, entryId, label, row) {
  let current;
  try {
    current = decodeRotationField(text, row.encoding);
    if (row.currentTag !== undefined) return rotationContinuityTag(current, rotationVersionState(row).versions.current) === row.currentTag;
    unsealRotationVersion(current, entryId, label, row).fill(0);
    return true;
  } catch (error) {
    if (['rotation_field_invalid', 'rotation_conflict'].includes(error?.code)) return false;
    throw error;
  } finally { current?.fill(0); }
}

// ---------------------------------------------------------------------------
// argon2 wiring — native implementation injected into kdbxweb's engine.
// ---------------------------------------------------------------------------
kdbxweb.CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type) => {
  const hash = await argon2.hash(Buffer.from(password), {
    salt: Buffer.from(salt), memoryCost: memory, timeCost: iterations, parallelism,
    type: type === 0 ? argon2.argon2d : argon2.argon2id,
    raw: true, hashLength: length,
  });
  return hash.buffer.slice(hash.byteOffset, hash.byteOffset + hash.byteLength);
});

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------
// Canonical https origins, plus loopback http for the self-hosted
// read-lane targets (the engine's own local services).
const ORIGIN_RE = /^(?:https:\/\/[a-z0-9.-]+|http:\/\/(?:127\.0\.0\.1|localhost))(?::[0-9]+)?$/u;
// CARDREAD (a reviewer 1 Dec 2026): a label needs a visible character; one of only spaces had no name to show.
const FIELD_LABEL_RE = /^(?=[^]*[\w.-])[\w \-.]{1,64}$/u;
// What a saved label may already be (read side only): existing labels of only spaces stay readable.
const SAVED_FIELD_LABEL_RE = /^[\w \-.]{1,64}$/u;
// Plain reserved field: 'agent' when an agent operation chose the origin.
export const ALLOWED_ORIGINS_FIELD = 'APC Allowed Origins';
export const SITE_LOCK_FIELD = 'APC Site Lock';
export const ORIGIN_PROVENANCE_FIELD = 'APC Origin Source';
export const CAPTURED_FROM_FIELD = 'APC Captured From';
// CARDFIX1212 (the Advisor's ruling of 12 Dec, point 2): the meanings the person confirmed once for a card's fields, in the
// Personal tab, kept as a reserved bookkeeping record: { "<field label>": { meaning, stamp } }. The stamp binds the
// confirmation to the value it confirmed (a hash of the field's logical value, made and compared inside the vault process):
// a replaced value no longer matches, and the confirmation no longer stands.
export const CONFIRMED_FIELDS_FIELD = 'APC Confirmed Fields';
const confirmableCardMeaning = meaning => meaning === CARD_EXPIRY || (meaning !== 'billing address' && PERSONAL_ENTRY_SCHEMAS.card.fields.includes(meaning));

// Old capture records don't identify the author of the label. Compatibility is for
// the saved card's own selected parts, not a secondary alias. Veto incompatible
// content inside custody; shape is never proof of origin or authority to release.
function compatibleSavedCardPart(card, label, text) {
  const part = personalFieldMeaning('card', label);
  if (personalFieldChoices('card', card.fields, card.confirmedFields).get(part) !== label) return false;
  const value = text.trim();
  switch (part) {
    case 'card number': return /^\d(?:[ -]?\d){11,18}$/u.test(value);
    case 'security code': return /^\d{3,4}$/u.test(value);
    case 'expiry month': return /^(?:0?[1-9]|1[0-2])$/u.test(value);
    case 'expiry year': return /^(?:\d{2}|\d{4})$/u.test(value);
    case CARD_EXPIRY: return parseCardExpiry(value) !== null;
    case 'cardholder': return /\p{L}/u.test(value) && !/[\r\n]/u.test(value);
    default: return false;
  }
}
function confirmedFieldsRecord(value) {
  try {
    const parsed = JSON.parse(value ?? '{}');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return Object.fromEntries(Object.entries(parsed).filter(([field, row]) => typeof field === 'string' && field.length > 0 && field.length <= 256
      && row && typeof row === 'object' && confirmableCardMeaning(row.meaning) && typeof row.stamp === 'string'));
  } catch { return {}; }
}
// ADDRESSSAVE (owner, 16 Nov 2026): an address, email or phone the broker saved from a submitted form under broker.addressSave
// "ask" carries this plain mark until the person keeps it. Agent field ops refuse it (every APC field is reserved).
export const PENDING_FIELD = 'APC Pending';
const PENDING_ADDRESS_SAVE = 'address-save';
const ADDRESS_SAVE_TYPES = new Set(['address', 'email', 'phone']);
// AGENTADDR01431 (owner, 4 Dec 2026): "Hide from agent", the person's one switch on an address, an email, a phone number or
// a profile's addresses. Written as plain 'on' by setHideFromAgent (the Broker app's own screen) and by the Protocolis app
// in the file itself: every generic field write refuses the label, whoever asks (a private store writes a field without
// the agent mark, so the agent-reserved check alone is not enough).
// It is READ closed (the routing seat's ruling 2, 4 Dec 22:20Z), as the site lock's mirror is: the label in any case and
// with any spaces around it, and the entry is hidden unless no such field is there or every copy of it says exactly "off"
// (trimmed, any case). So 'ON', 'yes', an empty value, or a second copy another tool wrote all hide.
export const HIDE_FROM_AGENT_FIELD = 'APC Hide From Agent';
export const isHideFromAgentLabel = label => typeof label === 'string' && label.trim().toLowerCase() === HIDE_FROM_AGENT_FIELD.toLowerCase();
// Plain reserved fields ("APC Agent URL", "APC Agent URL 2", ...) holding the sites an agent PROPOSED for a person's
// entry. No KeePass tool, autofill or release gate reads them as URLs, and agents cannot write APC fields directly:
// a proposed site anchors nothing until a person makes it the entry's own.
export const AGENT_PROPOSED_URL_FIELD = 'APC Agent URL';
export const isAgentProposedUrlField = label => label === AGENT_PROPOSED_URL_FIELD || /^APC Agent URL \d+$/u.test(label);
// Labels only a person (TUI) or an import may write: the entry's origin and
// title, KeePass's extra-URL fields (autofill treats a KP2A_URL as the entry's
// site), and APC's own reserved fields. Compared case-insensitively.
export const agentReservedFieldLabel = label => typeof label === 'string'
  && (/^(?:url|title)$/iu.test(label.trim()) || /^kp2a_url/iu.test(label.trim()) || /^apc /iu.test(label.trim()));
function refuseAllowedOriginsField(label) {
  if (typeof label !== 'string') return;
  if (label.trim().toLowerCase() === CONFIRMED_FIELDS_FIELD.toLowerCase()) {
    fail('broker_field_reserved', 'APC Confirmed Fields changes only through the Personal tab confirmation');
  }
  if (label.trim().toLowerCase() === ALLOWED_ORIGINS_FIELD.toLowerCase()) {
    fail('broker_field_reserved', 'APC Allowed Origins changes only through recorded person approval');
  }
  if (label.trim().toLowerCase() === SITE_LOCK_FIELD.toLowerCase()) {
    fail('broker_field_reserved', 'APC Site Lock changes only through recorded person approval');
  }
  if (isHideFromAgentLabel(label)) {
    fail('broker_field_reserved', 'APC Hide From Agent changes only in the Broker app, by the person');
  }
}
function refuseAgentReserved(label) {
  if (agentReservedFieldLabel(label)) {
    fail('broker_field_reserved', 'the website (URL and KP2A_URL fields), title and APC fields change only in the Broker app or by an import, never by an agent');
  }
}
// PROFILES35 (owner's Profiles and Banks & Wallets pages, 12 Nov): an email and a phone number are typed items, as an
// address is; a crypto wallet is one as a card is.
// TABS15 (owner, 15 Nov): a private key, an access token and a client secret are an API key's kind of entry (the Keys tab),
// named as the engine's sensitive kinds name them (src/apc-sensitive-kinds.mjs).
const ENTRY_TYPES = new Set(['login', 'signup-pending', 'email-identity', 'card', 'address', 'bank-account', 'oauth-profile', 'api-key', 'totp-seed', PROFILE_TYPE, 'email', 'phone', 'crypto-wallet',
  'private-key', 'access-token', 'client-secret']);
// A key's one secret field. Stored protected whatever a caller asks, as a personal value is: an empty protected value
// reloads from KDBX as plain, so no editor may take its stored flag as the answer for this field.
export const KEY_SECRET_FIELDS = Object.freeze({ 'api-key': 'API Key', 'private-key': 'Private Key',
  'access-token': 'Access Token', 'client-secret': 'Client Secret' });
// OAuth provider conventions: what a Google/Microsoft/GitHub sign-in
// profile carries. Plain: provider, account, client id, scopes.
// Protected: client secret, refresh token, recovery codes.
export const OAUTH_PROVIDERS = new Set(['google', 'microsoft', 'github', 'apple']);
const OAUTH_PLAIN = ['provider', 'account', 'client id', 'scopes'];
const OAUTH_PROTECTED = ['client secret', 'refresh token'];
const FOLDER_SEGMENT_RE = /^[^/]{1,64}$/u;

function boundedString(value, limit, field) {
  if (typeof value !== 'string' || value.length === 0 || value.length > limit) {
    fail('broker_input_invalid', `${field} must be a bounded non-empty string`);
  }
  return value;
}

function protectedValue(text) {
  return kdbxweb.ProtectedValue.fromString(boundedString(text, 8_192, 'value'));
}

// OAuth scaffold fields start empty until the owner supplies real secrets.
function protectedOrEmpty(text) {
  return kdbxweb.ProtectedValue.fromString(`${text ?? ''}`);
}

function isProtectedField(value) {
  return typeof value?.getText === 'function';
}

// Ruling 206. Standard KDBX history is oldest first. Only the last run of
// plain values can be a downgrade. A direct protected-to-plain transition,
// a deleted field or a later protected version interrupts the footprint.
function hadEmptyProtectionLoss(entry, label) {
  let sawEmpty = false;
  for (let i = entry.history.length - 1; i >= 0; i--) {
    const prior = entry.history[i].fields.get(label);
    if (prior instanceof kdbxweb.ProtectedValue) return sawEmpty && prior.byteLength > 0;
    if (typeof prior !== 'string') return false;
    if (prior === '') sawEmpty = true;
    else if (sawEmpty) return false;
  }
  return false;
}

async function loadBrokerDatabase(bytes, credentials) {
  const db = await kdbxweb.Kdbx.load(bytes, credentials);
  for (const entry of db.getDefaultGroup().allEntries()) {
    if (!entry.history.length) continue;
    for (const [label, current] of entry.fields) {
      if (typeof current === 'string' && current !== '' && hadEmptyProtectionLoss(entry, label)) {
        // Descriptor, custody checks and the next normal save see the same
        // object. Opening a file neither publishes it nor edits its history.
        entry.fields.set(label, protectedOrEmpty(current));
      }
    }
  }
  return db;
}

// ---------------------------------------------------------------------------
// The vault handle
// ---------------------------------------------------------------------------
// The private store pushes the entry to history itself (it moves the revision even for an equal value); updateField then
// does not push it again. A module-private key: no caller outside this module can name it.
const HISTORY_PUSHED = Symbol('history pushed by the caller');
const ROTATION_WRITE = Symbol('preserve enrollment during a rotation');
const TIDY_PUBLISH = Symbol('private typed tidy publication check');

// kdbxweb.copyFrom omits custom data when it pushes history. Keep the expiry
// generation beside the pair in each prior version.
function pushEntryHistory(entry) {
  entry.pushHistory();
  const key = 'apc.entry-expiry-generation.v1';
  const generation = entry.customData?.get(key);
  if (generation) (entry.history.at(-1).customData ??= new Map()).set(key, { value: generation.value });
}

// Compare logical KDBX values, never their randomized protected representation or
// the writers' wall clocks. These fingerprints stay inside the locked vault process.
function logicalValue(value) {
  if (value instanceof kdbxweb.ProtectedValue) {
    const bytes = value.getBinary();
    try { return ['protected', createHash('sha256').update(bytes).digest('hex')]; } finally { bytes.fill(0); }
  }
  if (value instanceof Date) return ['date', value.getTime()];
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return ['bytes', createHash('sha256').update(bytes).digest('hex')];
  }
  if (value instanceof Map) return ['map', [...value.keys()].sort().map(key => [key, logicalValue(value.get(key))])];
  if (Array.isArray(value)) return ['array', value.map(logicalValue)];
  if (value && typeof value === 'object') return ['record', Object.keys(value).sort().filter(key => key !== 'parentGroup' && key !== '_editState')
    .map(key => [key, logicalValue(value[key])])];
  return [typeof value, value];
}
const sameVaultValue = (a, b) => a === b || JSON.stringify(logicalValue(a)) === JSON.stringify(logicalValue(b));
const clash = field => {
  const error = new ApCBrokerVaultError('broker_revision_conflict', 'Vault changed on disk; pending edit was not saved.');
  // Only bounded field labels, never a value, are safe conflict metadata.
  if (typeof field === 'string' && FIELD_LABEL_RE.test(field)) error.field = field;
  throw error;
};
const withoutKeys = (record, omitted) => Object.fromEntries(Object.entries(record).filter(([key]) => !omitted.includes(key)));
function vaultObjects(db) {
  const groups = new Map(), entries = new Map();
  const visit = group => {
    groups.set(group.uuid.id, group);
    for (const entry of group.entries) entries.set(entry.uuid.id, entry);
    for (const child of group.groups) visit(child);
  };
  for (const group of db.groups) visit(group);
  return { groups, entries };
}
// Start from authenticated current disk data. Only a proven local change may
// replace it. Non-field mutations without an unambiguous replay are refused.
function rebaseVaultEdits(before, local, remote) {
  const a = vaultObjects(before), b = vaultObjects(local), c = vaultObjects(remote);
  const ids = map => [...map.keys()].sort();
  const shape = group => ({ name: group.name, parent: group.parentGroup?.uuid.id, groups: group.groups.map(g => g.uuid.id), entries: group.entries.filter(e => a.entries.has(e.uuid.id)).map(e => e.uuid.id),
    meta: withoutKeys(group, ['name', 'parentGroup', 'groups', 'entries', 'times', '_editState']) });
  if (!sameVaultValue(ids(a.groups), ids(b.groups)) || ids(a.entries).some(id => !b.entries.has(id))
    || !sameVaultValue(before.deletedObjects, local.deletedObjects) || !sameVaultValue(before.meta, local.meta)) clash();
  // Add blobs needed by replayed references and new history. Never copy a
  // stale blob back just because the old vault once contained it.
  const includeBlobs = entry => {
    for (const copy of [entry, ...entry.history]) for (const ref of copy.binaries.values()) {
      if (ref.hash && !remote.binaries.getValueByHash(ref.hash)) remote.binaries.addWithHash(ref);
    }
  };
  for (const [id,g] of b.groups) if (!sameVaultValue(shape(a.groups.get(id)),shape(g))) clash();
  for (const [id, mine] of b.entries) {
    const was = a.entries.get(id), disk = c.entries.get(id);
    if (!was) {
      const destination = c.groups.get(mine.parentGroup?.uuid.id);
      if (!destination || disk || c.groups.has(id) || remote.deletedObjects.some(row => row.uuid.id === id)) clash();
      // `local` is a throw-away canonical database; detaching its private copy
      // cannot alter the live handle if a later conflict aborts this save.
      includeBlobs(mine); mine.parentGroup = destination; destination.entries.push(mine); continue;
    }
    const rest = e => withoutKeys(e, ['fields', 'history', 'binaries', 'times', 'parentGroup', 'customData', '_editState']);
    if (!sameVaultValue(rest(was), rest(mine)) || !sameVaultValue(was.times.expiryTime, mine.times.expiryTime) || was.times.expires !== mine.times.expires) clash();
    const changes = (prior, next) => [...new Set([...prior.keys(), ...next.keys()])].filter(key => !sameVaultValue(prior.get(key), next.get(key)));
    const fields = changes(was.fields, mine.fields), data = changes(was.customData ?? new Map(), mine.customData ?? new Map());
    const attachments = changes(was.binaries, mine.binaries);
    if (!fields.length && !data.length && !attachments.length) {
      if (!sameVaultValue(was.history, mine.history)) clash();
      continue;
    }
    if (!disk || disk.parentGroup?.uuid.id !== was.parentGroup?.uuid.id) clash(fields[0]);
    const apply = (prior, next, current, keys) => {
      for (const key of keys) {
        if (sameVaultValue(current.get(key),next.get(key))) continue;
        if (!sameVaultValue(current.get(key),prior.get(key))) clash(key);
        if (!next.has(key)) current.delete(key);
        else { const v = next.get(key); current.set(key,v instanceof kdbxweb.ProtectedValue ? v.clone() : v); }
      }
    };
    // Preserve the current disk revision and any new intermediate local history.
    const priorHistory = new Set(was.history.map(h => JSON.stringify(logicalValue(h))));
    const diskHistory = new Set(disk.history.map(h => JSON.stringify(logicalValue(h))));
    for (const h of mine.history) { const key = JSON.stringify(logicalValue(h)); if (!priorHistory.has(key) && !diskHistory.has(key)) { disk.history.push(h); diskHistory.add(key); } }
    pushEntryHistory(disk);
    apply(was.binaries, mine.binaries, disk.binaries, attachments);
    apply(was.fields, mine.fields, disk.fields, fields);
    if (data.length) apply(was.customData ?? new Map(), mine.customData ?? new Map(), disk.customData ??= new Map(), data);
    const last = Math.max(Date.now(), ...disk.history.map(h => h.times.lastModTime?.getTime() ?? 0), disk.times.lastModTime?.getTime() ?? 0);
    disk.times.update(); disk.times.lastModTime = new Date(Math.floor(last / 1000) * 1000 + 1000);
    const keep = remote.meta.historyMaxItems;
    if (Number.isInteger(keep) && keep >= 0 && disk.history.length > Math.max(1,keep)) disk.removeHistory(0,disk.history.length-Math.max(1,keep));
    includeBlobs(disk);
  }
  return remote;
}

// URLSEARCH1112 closure (11 Dec 2026; Advisor rulings 141-143). The owner's login-site logic (the address parser, the use
// record's format and rules, the reader of earlier sign-in links) is NOT imported by this file: it is on the desktop
// server's closed list, whose inputs may not grow, and owner-only data stays out of Teams. The LOCAL owner paths hand
// the logic in, once (src/apc-owner-login-site-logic.mjs, loaded by the viewer API on its first LOCAL owner route and by
// the LOCAL owner on its first delivered fill; never at start, never hosted). Where nothing handed it in, nothing here
// reads or writes a record: recordLoginSiteUse answers false and ownerLoginSites refuses.
// RULING 175 (Advisor, 11 Dec 2026): the person's save waits; the machine's bookkeeping yields. A save through the
// viewer's vault routes waits for the vault's write lock, then fails exactly as before. And when the file changed
// under the request (the use record written while it waited), the route does once what the person's own retry would
// do: it opens the file as it now stands and applies the same request, with the same per-field checks.
// ONE bound (Leader, 11 Dec 10:28Z-10:36Z, row A20) covers the whole request, from its arrival at the route: 4.5
// times the request's measured open (the same key derivation as a save), floor 0.5 s, cap 5 s. 4.5 is what the
// worst-timed collision costs and must still be SAVED: the request's open (1), a whole record save waited out (1),
// the second open as predicted (1.5), and the save itself (1) finishing inside the bound.
//   - Uncontended, nothing changes: a save that met no held lock and no changed file is not bounded and not timed.
//   - From the first contention on (a held lock, or a second pass), the request answers by the bound: at the bound,
//     unless its save has already passed the last check before the file is written, it is refused as before, whether
//     it is still waiting, still opening or still deriving its key; and what it left running can no longer write.
//   - The lock wait ends one predicted save (one open) before the bound. A second open is started only if the time
//     already spent plus 1.5 opens still fits (a key derivation cannot be interrupted, so it is predicted).
const PERSON_SAVE = Symbol('person save pass');
export const personSaveBoundMs = openMs => Math.min(5_000, Math.max(500, 4.5 * openMs));
const PERSON_SECOND_OPEN_MARGIN = 1.5;
// What the next open or save of this vault is predicted to cost: this request's own measured open, or the slowest of
// the last few opens of the same file if that is longer, so a busy machine is not predicted from one fast sample.
// The bound itself stays on this request's own measured open.
const RECENT_OPENS = 5, RECENT_OPEN_AGE_MS = 60_000;
const recentOpens = new Map();
function noteOpen(file, ms) {
  const now = performance.now();
  const kept = (recentOpens.get(file) ?? []).filter(open => now - open.at < RECENT_OPEN_AGE_MS).slice(1 - RECENT_OPENS);
  kept.push({ at: now, ms });
  recentOpens.delete(file); recentOpens.set(file, kept);
  if (recentOpens.size > 16) recentOpens.delete(recentOpens.keys().next().value);
}
function predictedOpenMs(pass) {
  const now = performance.now();
  return Math.max(pass.openMs, ...(recentOpens.get(pass.file) ?? []).filter(open => now - open.at < RECENT_OPEN_AGE_MS).map(open => open.ms));
}
function personSaveOptions(pass) {
  const now = performance.now(), predicted = predictedOpenMs(pass);
  pass.deadline ??= pass.started + personSaveBoundMs(pass.openMs);
  if (pass.abandoned || (pass.second && now + predicted > pass.deadline)) clash();
  return { lockWaitMs: Math.max(0, pass.deadline - predicted - now), [PERSON_SAVE]: pass };
}
// busy: the route's own refusal for a vault that stayed busy, used when the bound falls before any other refusal.
async function personSave(run, busy) {
  const pass = { started: performance.now(), openMs: 0, file: null, deadline: null, second: false, changed: false,
    contended: false, abandoned: false, committed: false, contention: null };
  let timer = null, refuseAtTheBound;
  const atTheBound = new Promise((_, reject) => { refuseAtTheBound = reject; });
  atTheBound.catch(() => {});
  pass.contention = earned => {
    pass.contended = true;
    if (timer !== null || pass.deadline === null) return;
    timer = setTimeout(() => {
      if (pass.committed) return; // past the last check: the file is being written, its own answer stands
      pass.abandoned = true;
      refuseAtTheBound(earned ?? busy());
    }, Math.max(0, pass.deadline - performance.now()));
  };
  const attempt = () => { const running = run(pass); running.catch(() => {}); return Promise.race([running, atTheBound]); };
  try {
    try { return await attempt(); }
    catch (error) {
      if (pass.abandoned || !pass.changed || pass.deadline === null
          || performance.now() + PERSON_SECOND_OPEN_MARGIN * predictedOpenMs(pass) > pass.deadline) throw error;
      pass.second = true; pass.changed = false;
      pass.contention(error); // the refusal this request has already earned, should the bound fall first
      return await attempt();
    }
  } finally { clearTimeout(timer); }
}
const timedOpen = async (pass, file, open) => {
  const started = performance.now();
  pass.file = file;
  try { return await open(); }
  finally { const took = performance.now() - started; pass.openMs = Math.max(pass.openMs, took); noteOpen(file, took); }
};

const OWNER_SITE_LOGIC = Object.freeze(['loginSite', 'viewerSignInHistory', 'canonicalOrigin', 'canPromote', 'historyPromotion',
  'officialField', 'proposalField', 'readSiteData', 'recordDay', 'writeSiteData']);
let ownerSiteLogic = null;
export function installOwnerLoginSiteLogic(logic) {
  if (ownerSiteLogic !== null) return false; // the first hand-in stands
  if (!logic || OWNER_SITE_LOGIC.some(name => typeof logic[name] !== 'function') || !Number.isSafeInteger(logic.SITE_LIMIT)) {
    throw new TypeError('owner login-site logic is incomplete');
  }
  ownerSiteLogic = Object.freeze(Object.fromEntries([...OWNER_SITE_LOGIC.map(name => [name, logic[name]]), ['SITE_LIMIT', logic.SITE_LIMIT]]));
  return true;
}

export class ApCBrokerVault {
  #db = null;
  #credentials = null;
  // The root of keys that travel with the vault (passkey record tags): derived one way from the vault's composite key,
  // stretched by Argon2id at least as hard as opening the vault (RECORD_ROOT_KDF), once per open on first use, in
  // memory only; zeroed at lock. Whoever can open this vault can recompute it; nothing that only reads or writes fields
  // can, and a tag is no cheaper a passphrase check than the vault itself.
  #recordRoot = null;
  #recordRootPending = null;
  #filePath = null;
  #backupStateRoot = null;
  #fenceTokenDigest;
  #open = false;
  #readOnly = false;
  #loadedDigest = null;
  #loadedBytes = null; // encrypted common ancestor, never a plaintext snapshot
  // The file's size and modification time when this handle last read or wrote
  // it: refresh() reads it again only when they moved.
  #loadedStamp = null;
  #originDecisions = {};
  #changedOriginDecisions = new Set();
  #siteLockDecisions = {};
  #changedSiteLockDecisions = new Set();
  #siteLockDecisionsStamp = null;
  #extensionTail = Promise.resolve();
  #siteWriteTail = Promise.resolve();
  #lastSiteUse = null;
  #siteSaving = null; // the use record's save while it holds the vault's write lock

  static get supportsEntryMetadata() { return !isHosted(); }
  static get supportsDocumentation() { return !isHosted(); }
  static get supportsLoginAttachments() { return !isHosted(); }

  static get supportsOwnerLoginSites() { return !isHosted(); }

  get isOpen() { return this.#open; }
  get filePath() { return this.#filePath; }
  get readOnly() { return this.#readOnly; }

  #loginSiteFields(entry) {
    const { officialField, proposalField, canonicalOrigin } = ownerSiteLogic;
    const official = new Set(), proposed = new Set();
    for (const name of entry.fields.keys()) {
      if (!officialField(name) && !proposalField(name)) continue;
      const origin = canonicalOrigin(this.#plainField(entry, name));
      if (origin) (officialField(name) ? official : proposed).add(origin);
    }
    return { official, proposed };
  }

  #isSiteLogin(entry) {
    const type = entry.fields.get('APC Type');
    return (!type || type === 'login') && entry.fields.has('Password');
  }

  /** Persist an already observed origin. A private snapshot and expected-digest save keep this
   * metadata out of pending user edits. Reapply to fresh disk state on a competing write, so
   * observation-only saves never enter the history-producing field rebase. */
  async recordLoginSiteUse(entryId, receivingOrigin) {
    if (ownerSiteLogic === null) return false;
    const { canonicalOrigin, readSiteData, recordDay, writeSiteData } = ownerSiteLogic;
    if (!this.#open || this.#readOnly || typeof receivingOrigin !== 'string'
        || canonicalOrigin(receivingOrigin) !== receivingOrigin) return false;
    const credentials = this.#credentials;
    const day = new Date().toISOString().slice(0, 10);
    const run = async () => {
      // Yield before any filesystem read or KDBX work. A filled page never waits for this task.
      await new Promise(resolve => setImmediate(resolve));
      const active = () => this.#open && credentials === this.#credentials && !this.#readOnly;
      if (!active()) return false;
      const stamp = this.#stampOf();
      const recent = this.#lastSiteUse;
      if (stamp && recent?.stamp === stamp && recent.day === day && recent.entryId === entryId && recent.origin === receivingOrigin) return false;
      if (stamp && stamp === this.#loadedStamp) {
        const entry = this.#allEntries().find(row => row.uuid.id === entryId);
        if (!entry || !this.#isSiteLogin(entry) || this.#loginSiteFields(entry).official.has(receivingOrigin)) return false;
        const data = readSiteData(entry);
        if (data.dismissed.includes(receivingOrigin) || data.uses.some(use => use.origin === receivingOrigin && use.lastDay >= day)) return false;
      }
      const copy = new ApCBrokerVault();
      copy.#open = true;
      copy.#credentials = credentials;
      copy.#filePath = this.#filePath;
      copy.#backupStateRoot = this.#backupStateRoot;
      copy.#fenceTokenDigest = this.#fenceTokenDigest;
      try {
        for (let attempt = 0; attempt < 4 && active(); attempt++) {
          if ((await copy.refresh({ requireReadable: true, discardPending: true })).unreadable || !active()) return false;
          const entry = copy.#entryById(entryId);
          if (!copy.#isSiteLogin(entry) || copy.#loginSiteFields(entry).official.has(receivingOrigin)) return false;
          const record = readSiteData(entry);
          if (!recordDay(record, receivingOrigin, day)) return false;
          const read = { digest: copy.#loadedDigest, tidy: copy.#profileTidyState(),
            custom: new Map([...(entry.customData ?? [])].map(([key, item]) => [key, item?.value])) };
          writeSiteData(entry, record);
          try {
            const saving = copy.save({ expectedDigest: copy.#loadedDigest, [TIDY_PUBLISH]: () => {
              if (!active()) fail('broker_locked', 'The vault locked.');
            } });
            const held = saving.then(() => {}, () => {});
            this.#siteSaving = held;
            try { await saving; } finally { if (this.#siteSaving === held) this.#siteSaving = null; }
            this.#lastSiteUse = { stamp: copy.#loadedStamp, day, entryId, origin: receivingOrigin };
            this.#takeOwnSiteWrite(copy, entryId, read);
            return true;
          } catch (error) {
            // RULING 175: the record tries the lock once. Held: nothing is recorded this time; a later use records.
            if (error?.code !== 'broker_revision_conflict') return false;
            await new Promise(resolve => setTimeout(resolve, 30 * (attempt + 1)));
          }
        }
      } catch { /* best effort; the delivery outcome is already final */ }
      return false;
    };
    const result = this.#siteWriteTail.then(run).catch(() => false);
    this.#siteWriteTail = result;
    return result;
  }

  // What a save may tidy besides the caller's own edit: each profile's time, purge marker and held documents.
  #profileTidyState() {
    const rows = [];
    for (const entry of this.#allEntries()) {
      if (!isProfileType(this.#plainField(entry, 'APC Type'))) continue;
      rows.push([entry.uuid.id, entry.times.lastModTime?.getTime?.() ?? 0, entry.fields.has(PROFILE_PURGED_FIELD),
        profileMarkerText(this.#profileMarker(entry)),
        [entry, ...(entry.history ?? [])].map(held => [...held.binaries].map(([label, value]) => `${label}\n${value?.hash ?? ''}`))]);
    }
    return JSON.stringify(rows);
  }

  /** RULING 140 (11 Dec 2026): the use record the private copy just saved is this handle's own write. Left alone, this
   * handle would find the file changed at its next refresh (every broker command starts with one) and read and decrypt
   * the whole vault again: the vault's unlock time, on a command an agent is waiting for. So when this handle stood at
   * the very disk state the copy read, that save changed nothing but the one record on the one entry (no profile was
   * tidied), this handle's entry still holds what the copy read there, and the file is still exactly what the copy
   * wrote, this handle takes the record into its own entry and the copy's disk state as its own: what a save of its own
   * would have left. Its database object and anything pending in it are kept. In every other case nothing is taken,
   * and refresh reads the file again as before, so another writer's change is always picked up. No await in here. */
  #takeOwnSiteWrite(copy, entryId, read) {
    try {
      if (!this.#open || this.#readOnly || this.#loadedDigest !== read.digest) return false;
      const stamp = this.#stampOf();
      if (stamp === null || stamp !== copy.#loadedStamp || copy.#profileTidyState() !== read.tidy) return false;
      const mine = this.#allEntries().find(row => row.uuid.id === entryId);
      const theirs = copy.#allEntries().find(row => row.uuid.id === entryId);
      if (!mine || !theirs) return false;
      const now = [...(theirs.customData ?? [])];
      if ([...read.custom.keys()].some(key => !theirs.customData.has(key))) return false;
      const changed = now.filter(([key, item]) => !read.custom.has(key) || read.custom.get(key) !== item?.value);
      if (changed.length !== 1 || typeof changed[0][1]?.value !== 'string') return false;
      const [key, item] = changed[0];
      if ((mine.customData?.has(key) ?? false) !== read.custom.has(key) || mine.customData?.get(key)?.value !== read.custom.get(key)) return false;
      (mine.customData ??= new Map()).set(key, { value: item.value,
        lastModified: item.lastModified instanceof Date ? new Date(item.lastModified.getTime()) : item.lastModified });
      this.#loadedBytes = copy.#loadedBytes;
      this.#loadedDigest = copy.#loadedDigest;
      this.#loadedStamp = stamp;
      return true;
    } catch { return false; }
  }

  #ownerSuggestions(entry, legacy, bindingId) {
    const { loginSite, canonicalOrigin, canPromote, readSiteData } = ownerSiteLogic;
    const { official, proposed } = this.#loginSiteFields(entry);
    const data = readSiteData(entry);
    const rows = new Map();
    const knownSites = new Set([...official].map(value => loginSite(value)?.domain).filter(Boolean));
    const rowFor = origin => {
      if (!origin || official.has(origin) || data.dismissed.includes(origin)) return null;
      if (!rows.has(origin)) {
        const url = new URL(origin);
        const unicode = domainToUnicode(url.hostname);
        const first = [...official][0];
        const domain = loginSite(origin)?.domain;
        rows.set(origin, { origin, display: unicode && unicode !== url.hostname
          ? origin.replace(url.hostname, unicode) + ' (' + origin + ')' : origin,
          differentFrom: first && !knownSites.has(domain) ? first : null, canPromote: canPromote(origin) });
      }
      return rows.get(origin);
    };
    for (const origin of proposed) { const row = rowFor(origin); if (row) row.proposed = true; }
    for (const use of data.uses) { const row = rowFor(use.origin); if (row) Object.assign(row, { days: use.days, lastDay: use.lastDay }); }
    for (const prior of legacy) {
      const row = rowFor(canonicalOrigin('https://' + prior.host));
      if (row) row.legacy = { host: prior.host, count: prior.count, lastAt: prior.lastAt };
    }
    const identity = [bindingId, this.#db.getDefaultGroup().uuid.id, entry.uuid.id, [...official], entry.times.lastModTime, data.lastAction];
    return [...rows.values()].map(row => ({ ...row, token: this.#digestOf(JSON.stringify([identity, row])) }));
  }

  /** The local owner viewer submits its existing unlock proof and current bound-vault ID.
   * No client-supplied file or source list is accepted. */
  static async ownerLoginSites(input, options = {}) {
    const refuse = (status, code) => { throw Object.assign(new Error(code), { status, code }); };
    if (ownerSiteLogic === null || isHosted()) refuse(404, 'not_found');
    if (options?.[PERSON_SAVE] === undefined) return personSave(pass => ApCBrokerVault.ownerLoginSites(input, { ...options, [PERSON_SAVE]: pass }), vaultBusy);
    const pass = options[PERSON_SAVE];
    const { viewerSignInHistory, canonicalOrigin, historyPromotion, officialField, proposalField, readSiteData, writeSiteData, SITE_LIMIT } = ownerSiteLogic;
    if (!input || typeof input !== 'object' || !['list','promote','dismiss','revertPromotion'].includes(input.action)
        || !/^[a-f0-9]{64}$/u.test(input.boundVaultId) || typeof input.passwordHash !== 'string'
        || !/^[A-Za-z0-9+/]{43}=$/u.test(input.passwordHash)) refuse(400, 'invalid_request');
    const edit = input.action !== 'list';
    const keys = edit ? ['action','boundVaultId','passwordHash','entryId','origin','token'] : ['action','boundVaultId','passwordHash'];
    if (Object.keys(input).length !== keys.length || !keys.every(name => Object.hasOwn(input, name))
        || (edit && (typeof input.origin !== 'string' || canonicalOrigin(input.origin) !== input.origin
          || typeof input.entryId !== 'string' || !/^[a-f0-9]{64}$/u.test(input.token)))) refuse(400, 'invalid_request');
    const proof = Buffer.from(input.passwordHash, 'base64');
    if (proof.toString('base64') !== input.passwordHash) refuse(400, 'invalid_request');
    let release, key, vault;
    try {
      if (edit) {
        for (const wait of [0,25,50,100,200,400]) {
          if (wait) await new Promise(resolve => setTimeout(resolve, wait));
          try { release = acquireBindingLock(options); break; }
          catch (error) { if (error.code !== 'vault_exists') throw error; }
        }
        if (!release) refuse(409, 'vault_busy');
      }
      const binding = loadBinding(options);
      if (!binding.vaultPath || boundVaultId(binding) !== input.boundVaultId
          || insideVaultKeyStore(binding.vaultPath, options) || (binding.keyFile && insideVaultKeyStore(binding.keyFile, options))
          || !lstatSync(binding.vaultPath).isFile()) refuse(409, 'vault_changed');
      if (edit && !binding.writable) refuse(403, 'vault_read_only');
      key = new VaultKey(proof);
      try { vault = await timedOpen(pass, binding.vaultPath, () => ApCBrokerVault.open(binding.vaultPath, { passphrase: key, keyFile: binding.keyFile ?? undefined, readOnly: !edit })); }
      catch { refuse(403, 'vault_unlock_failed'); }
      vault.#backupStateRoot = brokerStateRoot(options);
      const history = new Map();
      for (const row of viewerSignInHistory(binding.vaultPath)) {
        if (!history.has(row.entryId)) history.set(row.entryId, []);
        history.get(row.entryId).push(row);
      }
      const suggestions = entry => vault.#ownerSuggestions(entry, history.get(entry.uuid.id) ?? [], input.boundVaultId);
      if (!edit) {
        const rows = [];
        for (const entry of vault.#allEntries()) {
          if (!vault.#isSiteLogin(entry)) continue;
          const sites = suggestions(entry);
          if (sites.length) rows.push({ entryId: entry.uuid.id, sites });
        }
        // The list is a read-only snapshot. Recheck its identity after the asynchronous
        // unlock without holding the binding lock while the entry site-lock indicator loads.
        const current = loadBinding(options);
        if (boundVaultId(current) !== input.boundVaultId || current.keyFile !== binding.keyFile) refuse(409, 'vault_changed');
        return { rows };
      }
      const entry = vault.#allEntries().find(e => e.uuid.id === input.entryId);
      if (!entry || !vault.#isSiteLogin(entry)) refuse(409, 'suggestion_changed');
      const data = readSiteData(entry);
      const receipt = vault.#digestOf(JSON.stringify([input.action,input.entryId,input.origin,input.token,input.boundVaultId]));
      const fields = vault.#loginSiteFields(entry);
      if (data.lastAction === receipt && (input.action === 'dismiss' ? data.dismissed.includes(input.origin)
        : fields.official.has(input.origin) === (input.action === 'promote'))) return { ok: true, changed: false };
      if (input.action === 'revertPromotion') {
        // History Revert only undoes the recorded URL edit. All other changes stay on disk.
        const prior = entry.history.at(-1);
        const marker = prior && historyPromotion(prior);
        if (!marker || marker.token !== input.token || marker.origin !== input.origin || marker.boundVaultId !== input.boundVaultId
            || !officialField(marker.field) || entry.fields.get(marker.field) !== input.origin
            || vault.#plainField(prior, marker.field)) refuse(409, 'promotion_changed');
        const proposals = [...prior.fields].filter(([name]) =>
          proposalField(name) && canonicalOrigin(vault.#plainField(prior, name)) === input.origin);
        if (proposals.some(([name]) => entry.fields.has(name))) refuse(409, 'promotion_changed');
        vault.#pushHistory(entry);
        if (prior.fields.has(marker.field)) entry.fields.set(marker.field, prior.fields.get(marker.field));
        else entry.fields.delete(marker.field);
        for (const [name, value] of proposals) entry.fields.set(name, value);
        const use = readSiteData(prior).uses.find(use => use.origin === input.origin);
        if (use && !data.dismissed.includes(input.origin) && !data.uses.some(row => row.origin === input.origin)) {
          data.uses = [use, ...data.uses].sort((a, b) => a.lastDay.localeCompare(b.lastDay)).slice(-SITE_LIMIT);
        }
        entry.times.update();
      } else {
        const row = suggestions(entry).find(r => r.origin === input.origin && r.token === input.token);
        if (!row) refuse(409, 'suggestion_changed');
        if (input.action === 'promote') {
          if (!row.canPromote) refuse(403, 'origin_ineligible');
          let field = 'URL';
          if (vault.#plainField(entry, 'URL')) {
            field = 'KP2A_URL';
            for (let n = 1; entry.fields.has(field); n++) field = 'KP2A_URL_' + n;
          }
          vault.#pushHistory(entry);
          writeSiteData(entry.history.at(-1), {
            promotion: { field, origin: input.origin, boundVaultId: input.boundVaultId, token: receipt },
            uses: data.uses.filter(use => use.origin === input.origin)
          });
          entry.fields.set(field, input.origin);
          entry.times.update();
          for (const name of [...entry.fields.keys()]) {
            if (proposalField(name) && canonicalOrigin(vault.#plainField(entry, name)) === input.origin) entry.fields.delete(name);
          }
        } else {
          data.dismissed = [...data.dismissed.filter(value => value !== input.origin), input.origin].slice(-SITE_LIMIT);
        }
        data.uses = data.uses.filter(use => use.origin !== input.origin);
      }
      data.lastAction = receipt;
      writeSiteData(entry, data);
      await vault.save({ expectedDigest: vault.#loadedDigest, syncDirectory: true, ...personSaveOptions(pass) });
      return { ok: true, changed: true };
    } catch (error) {
      if (error?.code === 'broker_revision_conflict' && vault?.#movedOnDisk()) pass.changed = true;
      throw error;
    } finally { vault?.lock(); key?.destroy(); proof.fill(0); release?.(); }
  }

  /** Local, authenticated viewer only. Never return values, even on a conflict.
   * The browser can display the other version only by unlocking the bound file. */
  static async commitViewerFields(input, options = {}) {
    if (options?.[PERSON_SAVE] === undefined) return personSave(pass => ApCBrokerVault.commitViewerFields(input, { ...options, [PERSON_SAVE]: pass }),
      () => Object.assign(new Error('Vault changed or is busy. Your edits are not saved; try again.'), { status: 409, code: 'vault_busy' }));
    const pass = options[PERSON_SAVE];
    const refuse = (status, code, message) => { throw Object.assign(new Error(message), { status, code }); };
    const objectKeys = (obj, keys) => obj && typeof obj === 'object' && !Array.isArray(obj)
      && Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj,k));
    const cell = v => v === null || (objectKeys(v, ['value','protected']) && typeof v.protected === 'boolean'
      && typeof v.value === 'string' && v.value.length <= 8192);
    const extras = ['creates','placements','rekey','importCardAddresses'].filter(k => input && Object.hasOwn(input,k));
    if (typeof options.prepareLoginAttachment === 'function' && ApCBrokerVault.supportsLoginAttachments
        && input && Object.hasOwn(input, 'attachment')) extras.push('attachment');
    if (typeof options.planEntryMetadata === 'function' && ApCBrokerVault.supportsEntryMetadata
        && input && Object.hasOwn(input, 'metadata')) extras.push('metadata');
    if (input && Object.hasOwn(input, 'linkAccount')) extras.push('linkAccount');
    if (typeof options.importLogins === 'function' && input && Object.hasOwn(input, 'importLogins')) extras.push('importLogins');
    if (options.localDocument === true && ApCBrokerVault.supportsDocumentation && input && Object.hasOwn(input, 'document'))
      extras.push('document');
    const has = k => extras.includes(k);
    const proofShape = s => typeof s === 'string' && /^[A-Za-z0-9+/]{43}=$/u.test(s);
    const opId = s => typeof s === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(s);
    if (!objectKeys(input,['boundVaultId','passwordHash','edits',...extras]) || !/^[a-f0-9]{64}$/u.test(input.boundVaultId)
        || !proofShape(input.passwordHash) || !Array.isArray(input.edits) || input.edits.length > 128
        || (!input.edits.length && !extras.length)
        || (has('creates') && (!Array.isArray(input.creates) || !input.creates.length || input.creates.length > 32))
        || (has('placements') && (!Array.isArray(input.placements) || !input.placements.length || input.placements.length > 128))
        || ((has('document') || has('attachment') || has('metadata') || has('importCardAddresses') || has('importLogins')) && (extras.length !== 1 || input.edits.length))
        || (has('importCardAddresses') && input.importCardAddresses !== true)
        || (has('importLogins') && input.importLogins !== true)
        || (has('rekey') && (extras.length !== 1 || input.edits.length || !objectKeys(input.rekey,['operation','nextHash'])
          || !opId(input.rekey.operation) || !proofShape(input.rekey.nextHash) || input.rekey.nextHash === input.passwordHash)))
      refuse(400,'invalid_request','Invalid vault edit request.');
    const seen = new Set();
    for (const e of input.edits) {
      const explicitlyPlain = e?.makePlain === true;
      if (!objectKeys(e, explicitlyPlain ? ['entry','field','before','after','makePlain'] : ['entry','field','before','after'])
          || (explicitlyPlain && e.after?.protected !== false) || typeof e.entry !== 'string' || !/^[A-Za-z0-9+/]{22}==$/u.test(e.entry)
          || typeof e.field !== 'string' || !FIELD_LABEL_RE.test(e.field) || !cell(e.before) || !cell(e.after)
          || seen.has(`${e.entry}:${e.field}`)) refuse(400,'invalid_request','Invalid field edit.');
      seen.add(`${e.entry}:${e.field}`);
      // Trust decisions and credential custody have their own person-only routes.
      if (/^apc[ .]/iu.test(e.field.trim())) refuse(403,'reserved_field','Use the dedicated editor for this field.');
      refuseAllowedOriginsField(e.field); refusePasskeyKeyField(e.field);
    }
    const creates = input.creates ?? [];
    const ids = new Set(), operations = new Set();
    const uuid = id => typeof id === 'string' && /^[A-Za-z0-9+/]{22}==$/u.test(id)
      && Buffer.from(id,'base64').toString('base64') === id && id !== 'AAAAAAAAAAAAAAAAAAAAAA==';
    if (has('linkAccount')) {
      const link = input.linkAccount;
      if (extras.length !== 1 || input.edits.length || !objectKeys(link, ['provider','credentialEntryId','rev'])
          || !['google','microsoft','github'].includes(link.provider) || !uuid(link.credentialEntryId)
          || typeof link.rev !== 'string' || !/^[a-f0-9]{64}$/u.test(link.rev))
        refuse(400,'invalid_request','Invalid account link.');
    }
    for (const c of creates) {
      if (!objectKeys(c,['entry','parent','operation','fields','tags','icon']) || !uuid(c.entry) || !uuid(c.parent)
          || !opId(c.operation)
          || ids.has(c.entry) || operations.has(c.operation) || !Number.isInteger(c.icon) || c.icon < 0 || c.icon > 68
          || !Array.isArray(c.tags) || c.tags.length > 64 || c.tags.some(t => typeof t !== 'string' || !t.length || t.length > 64 || /[;,:\x00-\x1f]/u.test(t) || t.trim() !== t || t.toLowerCase() === 'agent-managed')
          || !Array.isArray(c.fields) || !c.fields.length || c.fields.length > 128)
        refuse(400,'invalid_request','Invalid entry creation request.');
      ids.add(c.entry); operations.add(c.operation);
      const labels = new Set();
      for (const f of c.fields) {
        if (!objectKeys(f,['field','after']) || typeof f.field !== 'string' || !FIELD_LABEL_RE.test(f.field)
            || labels.has(f.field) || !f.after || !cell(f.after)) refuse(400,'invalid_request','Invalid new entry field.');
        labels.add(f.field);
        if (f.field === 'APC Type' && ENTRY_TYPES.has(f.after.value) && !f.after.protected) continue;
        if (/^apc[ .]/iu.test(f.field.trim())) refuse(403,'reserved_field','Use the dedicated editor for this field.');
        refuseAllowedOriginsField(f.field); refusePasskeyKeyField(f.field);
      }
    }
    if (input.edits.some(e => ids.has(e.entry))) refuse(400,'invalid_request','Submit new entry fields in the creation operation.');
    const placements = input.placements ?? [];
    for (const p of placements) {
      if (!objectKeys(p,['kind','entry','from','to']) || !['move','trash'].includes(p.kind)
          || !uuid(p.entry) || !uuid(p.from) || !uuid(p.to) || p.from === p.to || ids.has(p.entry))
        refuse(400,'invalid_request','Invalid entry placement.');
      ids.add(p.entry);
    }
    const proof = Buffer.from(input.passwordHash,'base64');
    const next = has('rekey') ? Buffer.from(input.rekey.nextHash,'base64') : null;
    const rekeyReceipt = 'apc.viewer-last-rekey.v1';
    let key, nextKey, vault, release;
    try {
      if (proof.length !== 32 || proof.toString('base64') !== input.passwordHash) refuse(400,'invalid_request','Invalid unlock proof.');
      if (next && (next.length !== 32 || next.toString('base64') !== input.rekey.nextHash)) refuse(400,'invalid_request','Invalid password change.');
      // Reading the site-lock indicator also takes the binding lock. A queued
      // save may follow that short read, but never bypass it or retry a fence.
      for (const wait of [0, 25, 50, 100, 200, 400]) {
        if (wait) await new Promise(done => setTimeout(done, wait));
        try { release = acquireBindingLock(options); break; }
        catch (error) { if (error.code !== 'vault_exists') throw error; }
      }
      if (!release) refuse(409,'vault_busy','The binding is busy. Your edits were not saved.');
      const binding = loadBinding(options);
      if (!binding.vaultPath || boundVaultId(binding) !== input.boundVaultId) refuse(409,'vault_changed','The bound vault changed.');
      if (!binding.writable) refuse(403,'vault_read_only','The bound vault is read-only.');
      if (insideVaultKeyStore(binding.vaultPath,options) || (binding.keyFile && insideVaultKeyStore(binding.keyFile,options))
          || !lstatSync(binding.vaultPath).isFile()) refuse(409,'vault_changed','Bind the regular vault file before editing.');
      key = new VaultKey(proof);
      const open = passphrase => timedOpen(pass, binding.vaultPath, () => ApCBrokerVault.open(binding.vaultPath,{passphrase,keyFile:binding.keyFile ?? undefined}));
      const acknowledge = async () => {
        const { lockWaitMs } = personSaveOptions(pass);
        const unlock = vault.#tryWriteLock(undefined, lockWaitMs) ?? (pass.contention(), await vault.#waitWriteLock(undefined, lockWaitMs));
        try { if (vault.#digestOf(readFileSync(vault.#filePath)) !== vault.#loadedDigest) clash(); }
        finally { unlock(); }
      };
      try { vault = await open(key); }
      catch {
        // A lost reply after a password change: the old proof must fail. Only
        // acknowledge (never mutate) if the proposed key opens the file AND
        // the matching operation marker was committed with that very change.
        if (next) {
          nextKey = new VaultKey(next);
          try { vault = await open(nextKey); } catch { /* no authority */ }
          if (vault && vault.#db.meta.customData.get(rekeyReceipt)?.value === input.rekey.operation) {
            await acknowledge(); return {ok:true,rev:vault.#loadedDigest};
          }
        }
        refuse(403,'vault_unlock_failed','Vault edit refused: this session cannot unlock the current vault. Your edits remain unsaved. Reopen it before saving.');
      }
      vault.#backupStateRoot = brokerStateRoot(options);
      if (has('linkAccount')) {
        // Only link the saved login the person saw. No caller-supplied fields, secrets, origins or folders.
        const { provider, credentialEntryId, rev } = input.linkAccount;
        if (rev !== vault.#loadedDigest) refuse(409,'vault_changed','The saved login may have changed.');
        const matches = vault.#allEntries().filter(entry => entry.uuid.id === credentialEntryId);
        const login = matches.length === 1 ? vault.#descriptor(matches[0]) : null;
        if (!login || ![null,'login'].includes(login.type) || login.pending || login.siteLocked
            || login.hiddenFromAgent || vault.#agentOwned(matches[0]) || login.capturedFields.length
            || vault.fieldIsEmpty(credentialEntryId, 'Password')
            || login.fields.some(({label}) => ['client id','client secret','refresh token'].includes(label.trim().toLowerCase())))
          refuse(400,'vault_edit_refused','Choose an active saved login.');
        const { createBrokerOAuthFlow } = await import('./apc-broker-oauth-flow.mjs');
        const latest = loadBinding(options);
        if (boundVaultId(latest) !== input.boundVaultId || !latest.writable)
          refuse(409,'vault_changed','The writable binding changed.');
        // saveAccount validates provider/site binding, checks duplicates, and owns the fixed OAuth path.
        const flow = createBrokerOAuthFlow({ getVault: () => vault, settingsOptions: { env: options.env },
          accountSaveOptions: { expectedDigest: rev, syncDirectory: true, ...personSaveOptions(pass) } });
        const { accountId, identityId } = await flow.saveAccount({ provider, credentialEntryId });
        return { ok:true, rev:vault.#loadedDigest, accountId, identityId, provider };
      }
      if (has('document')) {
        // One create-only operation: no caller-supplied entry, folder, binary
        // name or profile slot. A stale snapshot (including a replay) cannot
        // create a second copy. The ordinary viewer writer owns the fence.
        const doc = input.document;
        const invalid = () => refuse(400, 'invalid_request', 'Choose a document type, name and supported image.');
        if (!objectKeys(doc, ['kind', 'title', 'bytes', 'rev', 'hash']) || !documentKind(doc.kind)
            || typeof doc.title !== 'string' || !doc.title || doc.title !== doc.title.trim() || doc.title.length > 128
            || /[\p{Cc}\p{Cs}]/u.test(doc.title) || typeof doc.bytes !== 'string'
            || doc.bytes.length > 4 * Math.ceil(MAX_PROFILE_DOCUMENT_BYTES / 3)) invalid();
        if (doc.rev !== vault.#loadedDigest) refuse(409, 'vault_changed', 'Refresh the vault before adding a document.');
        const bytes = Buffer.from(doc.bytes, 'base64');
        try {
          const name = documentImageName(bytes);
          if (!name || bytes.toString('base64') !== doc.bytes || createHash('sha256').update(bytes).digest('hex') !== doc.hash) invalid();
          const folder = vault.ensureFolder(`${PROFILE_FOLDER}/${DOCUMENTATION.title}`);
          // Never create inside a recycled group with a colliding name.
          vault.#folderById(folder.uuid.id);
          const entry = vault.#db.createEntry(folder);
          entry.fields.clear();
          entry.fields.set('APC Type', DOCUMENTATION.type);
          entry.fields.set('Title', protectedValue(doc.title));
          entry.fields.set(DOCUMENT_KIND_FIELD, protectedValue(doc.kind));
          entry.binaries.set(name, await vault.#protectedDocumentBinary(bytes));
          await vault.save({ expectedDigest: doc.rev, syncDirectory: true, ...personSaveOptions(pass) });
          return { ok: true, entry: entry.uuid.id, rev: vault.#loadedDigest };
        } finally { bytes.fill(0); }
      }
      if (has('metadata')) {
        if (!uuid(input.metadata?.entry)) refuse(400, 'invalid_request', 'Invalid entry metadata.');
        const entry = vault.#allEntries().find(candidate => candidate.uuid.id === input.metadata.entry);
        if (!entry) refuse(409, 'metadata_conflict', 'The entry metadata changed.');
        const writes = options.planEntryMetadata(input.metadata, entry, {
          entryType: () => vault.#plainField(entry, 'APC Type'),
          text: cell => typeof cell === 'string' ? cell : withVaultCustodyRead('viewer card expiry comparison', () => cell.getText()),
          protect: value => kdbxweb.ProtectedValue.fromString(value)
        });
        if (writes.length) {
          vault.#pushHistory(entry);
          for (const write of writes) write();
          entry.times.update();
          await vault.save({ expectedDigest: vault.#loadedDigest, syncDirectory: true, ...personSaveOptions(pass) });
        } else await acknowledge();
        return { ok: true, index: 0, rev: vault.#loadedDigest };
      }
      if (has('attachment')) {
        // Only the LOCAL viewer provides this parser. It checks the operation identity,
        // validates the decoded bytes and returns them already protected.
        const {entry:id, name, before, after, value} = options.prepareLoginAttachment(
          input, bytes => kdbxweb.ProtectedValue.fromBinary(bytes));
        const entry = vault.#allEntries().find(e => e.uuid.id === id);
        if (!entry || !vault.#isSiteLogin(entry)) refuse(400,'vault_edit_refused','Select an active login.');
        const prior = entry.binaries.get(name);
        const current = prior ? prior.hash : null;
        if (current === after && (!prior || prior.value instanceof kdbxweb.ProtectedValue)) {
          await acknowledge();
        } else {
          if (current !== before) refuse(409,'attachment_conflict','The login attachment changed.');
          vault.#pushHistory(entry);
          if (value) entry.binaries.set(name, await vault.#db.createBinary(value));
          else entry.binaries.delete(name);
          entry.times.update();
          await vault.save({expectedDigest:vault.#loadedDigest, syncDirectory:true, ...personSaveOptions(pass)});
        }
        return {ok:true, index:0, rev:vault.#loadedDigest};
      }
      if (has('importCardAddresses')) {
        const made = await vault.#saveCardBillingAddresses(() => {
          const latest = loadBinding(options);
          if (boundVaultId(latest) !== input.boundVaultId || !latest.writable)
            refuse(409,'vault_changed','The writable binding changed.');
        }, personSaveOptions(pass));
        if (made) return made;
        await acknowledge();
        return {ok:true,made:0,rev:vault.#loadedDigest};
      }
      if (has('importLogins')) {
        // A person's file of logins. What to make of it is the caller's; it is handed what it may know of this vault
        // and answers either a reply (nothing to write) or new entries, which are then one save or none.
        const made = await options.importLogins(vault.#importPort());
        if (made.write !== true) return made.reply;
        const latest = loadBinding(options);
        if (boundVaultId(latest) !== input.boundVaultId || !latest.writable)
          refuse(409,'vault_changed','The writable binding changed.');
        await vault.save({expectedDigest:vault.#loadedDigest,syncDirectory:true,...personSaveOptions(pass)});
        return {...made.reply,rev:vault.#loadedDigest};
      }
      if (next) {
        // Keep the authenticated key-file factor and existing KDF settings. No
        // plaintext master password, new key file, or caller-chosen path here.
        if (vault.#db.meta.customData.get(rekeyReceipt)?.value === input.rekey.operation)
          refuse(409,'vault_changed','Vault changed: that password-change operation was already used.');
        vault.#credentials.passwordHash = kdbxweb.ProtectedValue.fromBinary(next);
        const lastModified = new Date();
        vault.#db.meta.keyChanged = lastModified;
        vault.#db.meta.customData.set(rekeyReceipt,{value:input.rekey.operation,lastModified});
        // A new, non-secret generation in the authenticated KDBX4 header. It
        // travels with this file on normal saves; it is not a key or verifier.
        // The recovery reader must not use a backup from an older generation.
        if (vault.#db.header.versionMajor === 4) {
          const header = vault.#db.header;
          (header.publicCustomData ??= new kdbxweb.VarDictionary()).set('apc.viewer-key-generation.v1',
            kdbxweb.VarDictionary.ValueType.String, randomBytes(16).toString('hex'));
        }
        await vault.save({expectedDigest:vault.#loadedDigest,syncDirectory:true,...personSaveOptions(pass)});
        return {ok:true,rev:vault.#loadedDigest};
      }
      const stored = v => v === null ? undefined : v.protected ? kdbxweb.ProtectedValue.fromString(v.value) : v.value;
      let created = false;
      for (const c of creates) {
        // This receipt is encrypted in the same KDBX publication as its entry.
        // Never infer a successful retry from equal field text or an existing UUID.
        const receipt = 'apc.viewer-create.v1.' + c.operation;
        const fingerprint = createHash('sha256').update(JSON.stringify([c.entry,c.parent,c.icon,c.tags,
          c.fields.map(f => [f.field,f.after.protected,f.after.value]).sort((a,b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)])).digest('hex');
        const prior = vault.#db.meta.customData.get(receipt);
        const objects = vaultObjects(vault.#db);
        if (prior) {
          const live = vault.#allEntries().find(e => e.uuid.id === c.entry);
          if (prior.value !== fingerprint || live?.customData?.get('apc.viewer-create.v1')?.value !== c.operation)
            refuse(409,'vault_create_conflict','Vault changed: this entry creation no longer matches.');
          continue; // Even if its fields have since changed, never write the draft again.
        }
        if (objects.entries.has(c.entry) || objects.groups.has(c.entry) || vault.#db.deletedObjects.some(d => d.uuid.id === c.entry))
          refuse(409,'vault_create_conflict','Vault changed: that entry identity is already in use.');
        const group = vault.#folderById(c.parent);
        const entry = vault.#db.createEntry(group);
        entry.uuid = new kdbxweb.KdbxUuid(c.entry); entry.icon = c.icon; entry.tags = [...c.tags];
        entry.fields.clear();
        const type = c.fields.find(f => f.field === 'APC Type')?.after.value;
        for (const {field,after} of c.fields) {
          const protect = after.protected || field === 'Password' || (type && KEY_SECRET_FIELDS[type] === field)
            || (personalEntryType(type) !== null && !['Title','URL','APC Type'].includes(field));
          entry.fields.set(field,protect ? protectedOrEmpty(after.value) : after.value);
        }
        const lastModified = new Date();
        (entry.customData ??= new Map()).set('apc.viewer-create.v1',{value:c.operation,lastModified});
        vault.#db.meta.customData.set(receipt,{value:fingerprint,lastModified});
        created = true;
      }
      const touched = new Set();
      for (const [index, e] of input.edits.entries()) {
        // The person may rename a document, never change its type or add
        // login fields. Keep its title protected through generic edits.
        const rename = e.field === 'Title' && e.after !== null && !e.makePlain;
        const entry = vault.#entryById(e.entry, { includeDocuments: rename }), current = entry.fields.get(e.field);
        const same = v => withVaultCustodyRead('viewer field comparison', () => sameVaultValue(current,stored(v)));
        const protectedNow = current instanceof kdbxweb.ProtectedValue;
        const before = e.before;
        // Old readers could describe an empty protected field as plain, and
        // a UI reading pre-repair bytes can similarly see the footprint plain.
        const inherited = protectedNow && before?.protected === false && !e.makePlain
          && (before.value === '' || hadEmptyProtectionLoss(entry, e.field));
        const protect = e.after && (e.after.protected || e.field === 'Password' || vault.#keySecretField(entry,e.field)
          || vault.#personalType(entry) && !['Title','URL'].includes(e.field) || protectedNow && !e.makePlain);
        const after = e.after && {value:e.after.value, protected:!!protect};
        if (same(after)) continue;
        if (!same(inherited ? {...before,protected:true} : before)) return {ok:false, conflict:index};
        if (!touched.has(entry)) { vault.#pushHistory(entry); touched.add(entry); }
        if (e.after === null) entry.fields.delete(e.field);
        else {
          entry.fields.set(e.field, protect ? protectedOrEmpty(e.after.value) : e.after.value);
        }
        entry.customData?.delete(enrolledFieldKey(e.field)); entry.times.update();
      }
      let relocated = false;
      for (const p of placements) {
        const db = vault.#db;
        const bin = vault.#recycleBinGroup();
        const unavailable = () => refuse(409,'vault_changed','Vault changed: the entry or its folder no longer matches. Your edits remain unsaved.');
        const active = vault.#allEntries({ includeDocuments: p.kind === 'trash' }).find(e => e.uuid.id === p.entry);
        if (p.kind === 'trash') {
          if (!vault.hasRecycleBin() || !bin || bin === db.getDefaultGroup() || bin.uuid.id !== p.to) unavailable();
          if (!active && bin.entries.some(e => e.uuid.id === p.entry)) continue;
          if (!active || active.parentGroup?.uuid.id !== p.from) unavailable();
          db.remove(active, true);
        } else {
          // Both the destination and the entry must still be active. Never
          // recreate a deleted group or move an entry back out of the bin.
          vault.#folderById(p.to);
          if (!active) unavailable();
          if (active.parentGroup?.uuid.id === p.to) continue;
          if (active.parentGroup?.uuid.id !== p.from) unavailable();
          vault.moveEntryToFolder(p.entry,p.to);
        }
        relocated = true;
      }
      if ((creates.length || placements.length) && !created && !touched.size && !relocated) await acknowledge();
      else await vault.save({expectedDigest:vault.#loadedDigest,syncDirectory:true,...personSaveOptions(pass)});
      return {ok:true,rev:vault.#loadedDigest};
    } catch (error) {
      if (error.status) {
        if (has('metadata') && vault && ['metadata_conflict','invalid_request'].includes(error.code)) {
          error.metadataIndex ??= 0;
          error.metadataRevision = vault.#loadedDigest;
        }
        throw error;
      }
      // RULING 175: the file changed under this request and nothing of the person's was refused for itself (a field
      // that changed carries its label): the caller applies the same request once to the file as it now stands.
      if (error.code === 'broker_revision_conflict' && error.field === undefined && vault?.#movedOnDisk()) pass.changed = true;
      if (['broker_revision_conflict','broker_write_locked','broker_write_contended','vault_fenced'].includes(error.code))
        refuse(409,'vault_busy','Vault changed or is busy. Your edits are not saved; try again.');
      refuse(400,'vault_edit_refused','Vault edit refused. Your changes were not saved.');
    } finally { vault?.lock(); key?.destroy(); nextKey?.destroy(); proof.fill(0); next?.fill(0); release?.(); }
  }

  /** Create a fresh vault file (refuses to overwrite an existing one). */
  static async create(filePath, { passphrase, keyFile } = {}) {
    if (isHosted()) fail('hosted_refused', 'a hosted copy has no vault in this release');
    if (arguments.length !== 2) fail('broker_input_invalid', 'create requires a path and options');
    boundedString(filePath, 512, 'filePath');
    if (!(passphrase instanceof VaultKey) && (typeof passphrase !== 'string' || passphrase.length < 8)) {
      fail('broker_passphrase_invalid', 'passphrase must be at least 8 characters');
    }
    if (existsSync(filePath)) fail('broker_vault_exists', 'refusing to overwrite an existing vault');
    const vault = new ApCBrokerVault();
    vault.#credentials = vault.#credentialsFrom(passphrase, keyFile);
    vault.#db = kdbxweb.Kdbx.create(vault.#credentials, 'APC Broker');
    vault.#filePath = path.resolve(filePath);
    vault.#open = true;
    const release = acquireVaultWriteLock(vault.#filePath, { busy: vaultBusy });
    try {
      const firstSave = await vault.#db.save();
      try { writeFileSync(filePath, new Uint8Array(firstSave), { mode: 0o600, flag: 'wx' }); }
      catch (error) { if (error.code === 'EEXIST') fail('broker_vault_exists', 'refusing to overwrite an existing vault'); throw error; }
      vault.#loadedBytes = firstSave;
      vault.#loadedDigest = vault.#digestOf(firstSave);
      vault.#loadedStamp = vault.#stampOf();
      return vault;
    } finally { release(); }
  }

  /** Open and unlock an existing vault. Wrong passphrase refuses.
   *  readOnly is the required posture for EXTERNAL vaults (files another
   *  system owns, e.g. KeeVault's live database): browsing, revealing,
   *  and yanking are safe; a save() would rewrite the whole file out
   *  from under its other writer, so it refuses until the single-writer
   *  protocol exists. */
  static async open(filePath, { passphrase, keyFile, readOnly = false, fenceTokenDigest } = {}) {
    if (isHosted()) fail('hosted_refused', 'a hosted copy has no vault in this release');
    if (arguments.length !== 2) fail('broker_input_invalid', 'open requires a path and options');
    boundedString(filePath, 512, 'filePath');
    if (!(passphrase instanceof VaultKey) && (typeof passphrase !== 'string' || passphrase.length === 0)) {
      fail('broker_passphrase_invalid', 'a passphrase is required');
    }
    let bytes;
    try {
      bytes = readFileSync(filePath);
    } catch {
      fail('broker_vault_absent', `no vault at ${filePath}`);
    }
    const vault = new ApCBrokerVault();
    vault.#credentials = vault.#credentialsFrom(passphrase, keyFile);
    try {
      vault.#db = await loadBrokerDatabase(
        bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
        vault.#credentials,
      );
    } catch (error) {
      fail('broker_unlock_failed', `vault could not be unlocked: ${String(error?.message ?? error).slice(0, 80)}`);
    }
    vault.#filePath = path.resolve(filePath);
    vault.#open = true;
    vault.#readOnly = readOnly === true;
    vault.#fenceTokenDigest = fenceTokenDigest;
    vault.#loadedBytes = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    vault.#loadedDigest = vault.#digestOf(bytes);
    vault.#loadedStamp = vault.#stampOf();
    vault.#originDecisions = vault.#readOriginDecisions();
    vault.#siteLockDecisions = vault.#readSiteLockDecisions();
    return vault;
  }

  #stampOf() {
    try {
      const stat = statSync(this.#filePath);
      return `${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}`;
    } catch { return null; }
  }

  /**
   * Read the file again when another writer changed it since this handle last
   * read or wrote it — KeeVault storing a value copied in the person's own
   * browser (keevault_private_store), the Broker app, a sync — so an import
   * made elsewhere is seen without unlocking again (D-526 piece 4). Every
   * write of this handle is saved at once, so there is nothing of its own to
   * merge; a file that cannot be read or opened leaves the handle as it was.
   */
  async discardPendingChanges() {
    this.#requireOpen();
    try {
      const bytes = this.#loadedBytes.slice(0);
      const db = await loadBrokerDatabase(bytes, this.#credentials);
      this.#db = db;
      guardVaultDatabaseReads(this.#db);
      this.#originDecisions = this.#readOriginDecisions();
      this.#changedOriginDecisions.clear();
      this.#changedSiteLockDecisions.clear();
      this.#siteLockDecisions = this.#readSiteLockDecisions();
      this.#siteLockDecisionsStamp = null;
      this.#syncSiteLockDecisions();
      return true;
    } catch {
      this.lock();
      return false;
    }
  }

  async refresh({ requireReadable = false, discardPending = false } = {}) {
    this.#requireOpen();
    const stamp = this.#stampOf();
    if (stamp === null && requireReadable) return frozen({ refreshed: false, unreadable: true });
    if (stamp === null || (!discardPending && stamp === this.#loadedStamp)) return frozen({ refreshed: false });
    let bytes;
    try { bytes = readFileSync(this.#filePath); } catch {
      return frozen(requireReadable ? { refreshed: false, unreadable: true } : { refreshed: false });
    }
    const digest = this.#digestOf(bytes);
    if (!discardPending && digest === this.#loadedDigest) {
      this.#loadedStamp = stamp;
      return frozen({ refreshed: false });
    }
    let db;
    try {
      db = await loadBrokerDatabase(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), this.#credentials);
    } catch {
      return frozen({ refreshed: false, unreadable: true });
    }
    if (!this.#open) return frozen({ refreshed: false });
    this.#db = db;
    guardVaultDatabaseReads(this.#db);
    this.#loadedBytes = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    this.#loadedDigest = digest;
    this.#loadedStamp = stamp;
    this.#originDecisions = this.#readOriginDecisions();
    if (discardPending) {
      this.#changedOriginDecisions.clear();
      this.#changedSiteLockDecisions.clear();
      this.#siteLockDecisions = this.#readSiteLockDecisions();
      this.#siteLockDecisionsStamp = null;
    }
    this.#syncSiteLockDecisions();
    return frozen({ refreshed: true });
  }

  #digestOf(data) {
    const { createHash } = require('node:crypto');
    return createHash('sha256').update(Buffer.from(data)).digest('hex');
  }

  // Argon2id over the KDBX composite key (SHA-256 of the password hash and the key file's hash: the same on every machine
  // that opens this vault with the same passphrase and key file; not the per-save seeds, which change each save), then
  // HKDF-SHA256. Fixed parameters, so the key travels; never cheaper than RECORD_ROOT_KDF.
  async #recordRootFrom(credentials) {
    let composite = null, stretched = null;
    try {
      composite = Buffer.from(await credentials.getHash());
      stretched = await argon2.hash(composite, { salt: RECORD_ROOT_SALT, memoryCost: RECORD_ROOT_KDF.memoryKiB,
        timeCost: RECORD_ROOT_KDF.iterations, parallelism: RECORD_ROOT_KDF.parallelism, type: argon2.argon2id,
        raw: true, hashLength: 32 });
      return Buffer.from(hkdfSync('sha256', stretched, Buffer.from('apc-broker-vault-record-root.v1'), Buffer.alloc(0), 32));
    } catch { return null; } finally { composite?.fill(0); stretched?.fill(0); }
  }

  /** Derive the record root once for this open (it costs what opening the vault costs); later calls answer at once.
   *  Resolves true when recordSigningKey can answer. */
  async prepareRecordKeys() {
    this.#requireOpen();
    if (this.#recordRoot) return true;
    this.#recordRootPending ??= (async () => {
      const credentials = this.#credentials;
      const root = await this.#recordRootFrom(credentials);
      // (a lock, or another open, while it ran: the root is dropped)
      if (this.#open && this.#credentials === credentials && root) this.#recordRoot = root; else root?.fill(0);
      this.#recordRootPending = null;
      return this.#recordRoot !== null;
    })();
    return this.#recordRootPending;
  }

  /** A 32-byte key for one named purpose of the broker's own records, the same wherever this vault opens with the same
   *  passphrase and key file; null until prepareRecordKeys() has resolved (or when it cannot be derived). A field
   *  written into the vault cannot produce it. */
  recordSigningKey(purpose) {
    this.#requireOpen();
    if (!this.#recordRoot || typeof purpose !== 'string' || !/^[a-z0-9.-]{1,64}$/u.test(purpose)) return null;
    return Buffer.from(hkdfSync('sha256', this.#recordRoot, Buffer.alloc(0), Buffer.from(purpose), 32));
  }

  #credentialsFrom(passphrase, keyFile) {
    const keyFileBytes = keyFile === undefined ? null
      : new Uint8Array(readFileSync(boundedString(keyFile, 512, 'keyFile')));
    if (passphrase instanceof VaultKey) {
      // setPassword(null) clears synchronously in the constructor. Assign only
      // after construction; ready then resolves without clearing this hash.
      const credentials = new kdbxweb.Credentials(null, keyFileBytes);
      const bytes = passphrase.bytes();
      try { credentials.passwordHash = kdbxweb.ProtectedValue.fromBinary(bytes); }
      finally { bytes.fill(0); }
      return credentials;
    }
    return new kdbxweb.Credentials(
      kdbxweb.ProtectedValue.fromString(passphrase),
      keyFileBytes,
    );
  }

  // (#writeRotated superseded by the single-writer save() protocol.)

  #requireOpen() {
    if (!this.#open) fail('broker_locked', 'the vault is locked');
    guardVaultDatabaseReads(this.#db);
  }

  /**
   * Persist changes under the single-writer protocol: advisory lock
   * (APC-vs-APC), re-read + three-way reconciliation when a foreign writer
   * (e.g. KeeVault) changed the file since we loaded — their changes
   * survive ours — then atomic write (temp, fsync, rename) with bounded
   * retry when the disk moves mid-window. External vaults back up to
   * APC's own state root, never the foreign system's directory.
   */
  async save({ expectedDigest, syncDirectory = false, lockWaitMs = 0, [PERSON_SAVE]: person = null, [TIDY_PUBLISH]: tidyPublish } = {}) {
    this.#requireOpen();
    if (this.#readOnly) {
      fail('broker_read_only', 'this vault is bound read-only; writable in the binding enables the merge protocol');
    }
    // RULING 140 (11 Dec 2026): this handle's own use record may be saving in the background, holding the write lock.
    // A save that lands then waits for it (at most that one save) and is not refused as if another program held the
    // lock. With no record saving this line does nothing and adds no turn of the loop.
    while (this.#siteSaving !== null) await this.#siteSaving;
    this.#requireOpen();
    let release;
    try {
      // RULING 175: lockWaitMs and the person's pass are given by the viewer's vault routes only (the pass under a
      // key no other file holds). Without them this is one try, as before, in the same turn of the loop, and nothing
      // bounds the write.
      release = this.#tryWriteLock(this.#fenceTokenDigest, lockWaitMs);
      if (!release) { person?.contention(); release = await this.#waitWriteLock(this.#fenceTokenDigest, lockWaitMs); }
      for (let attempt = 0; attempt < 3; attempt += 1) {
        let base = this.#db;
        const diskBytes = existsSync(this.#filePath) ? readFileSync(this.#filePath) : null;
        const diskDigest = diskBytes === null ? null : this.#digestOf(diskBytes);
        if (diskDigest === null) fail('broker_revision_conflict', 'Vault disappeared before save; the old copy was not recreated.');
        if (expectedDigest !== undefined && diskDigest !== expectedDigest) {
          fail('broker_revision_conflict', 'vault changed before save');
        }
        this.#liftProfileTimes(this.#db);
        if (diskDigest !== null && diskDigest !== this.#loadedDigest) {
          const arrayBuffer = diskBytes.buffer.slice(
            diskBytes.byteOffset, diskBytes.byteOffset + diskBytes.byteLength);
          base = await loadBrokerDatabase(arrayBuffer, this.#credentials);
          const before = await loadBrokerDatabase(this.#loadedBytes, this.#credentials);
          // KDBX normalizes timestamps, empty values and new-object defaults on
          // serialization. Compare like with like, not in-memory library internals.
          const local = await loadBrokerDatabase(await this.#db.save(), this.#credentials);
          this.#unionProfileMarkers(base, local);
          rebaseVaultEdits(before, local, base);
        }
        this.#applyProfilePurgeMarkers(base);
        this.#liftProfileTimes(base);
        const saved = await base.save();
        if (tidyPublish) {
          // The login check is synchronous: no yield between its cancellation fence and rename.
          const pending = tidyPublish(this.#digestOf(saved));
          if (pending) await pending;
        }
        const beforeWrite = existsSync(this.#filePath) ? this.#digestOf(readFileSync(this.#filePath)) : null;
        if (expectedDigest !== undefined && beforeWrite !== expectedDigest) {
          fail('broker_revision_conflict', 'vault changed before save');
        }
        if (beforeWrite !== diskDigest) {
          continue;
        }
        // RULING 175: a contended person's save that is past its bound, or was refused there, publishes nothing.
        // Checked here, before anything is touched, and again at the last point before the file is replaced.
        const tooLate = () => person?.contended === true && (person.abandoned || performance.now() >= person.deadline);
        const refuseLate = () => fail('broker_write_contended', 'the vault was busy for as long as this save could wait; try again');
        if (tooLate()) refuseLate();
        this.#rotateBackup(diskBytes);
        const tmp = `${this.#filePath}.tmp`;
        // (SIGNINR2 F3: under the vault's write lock a stale temporary file, or a link planted at its name, is removed, never
        // written through.)
        try { unlinkSync(tmp); } catch { /* none */ }
        const handle = openSync(tmp, SIDE_WRITE_FLAGS, 0o600);
        try {
          writeFileSync(handle, Buffer.from(saved));
          fsyncSync(handle);
        } finally {
          closeSync(handle);
        }
        // The last safe point: the new file is whole on disk under its temporary name and nothing has been replaced.
        if (tooLate()) { try { unlinkSync(tmp); } catch { /* none */ } refuseLate(); }
        if (person) person.committed = true;
        renameSync(tmp, this.#filePath);
        if (syncDirectory && process.platform !== 'win32') {
          const directory = openSync(path.dirname(this.#filePath), fsConstants.O_RDONLY | fsConstants.O_DIRECTORY);
          try { fsyncSync(directory); } finally { closeSync(directory); }
        }
        this.#db = base;
        guardVaultDatabaseReads(this.#db);
        this.#loadedBytes = saved;
        this.#loadedDigest = this.#digestOf(saved);
        this.#loadedStamp = this.#stampOf();
        this.#saveOriginDecisions();
        this.#saveSiteLockDecisions();
        return frozen({ schema: APC_BROKER_VAULT_SCHEMA, saved: true, filePath: this.#filePath });
      }
      fail('broker_write_contended', 'the vault kept changing during the write window; try again');
    } catch (error) {
      if (error?.code === 'vault_fenced') {
        // A warm broker must never publish a refused edit with a later save.
        const reloaded = await this.refresh({ requireReadable: true, discardPending: true });
        if (reloaded.unreadable) this.lock();
      }
      throw error;
    } finally { release?.(); }
  }

  // The file no longer holds what this handle read or wrote last.
  #movedOnDisk() {
    try { return this.#open && this.#digestOf(readFileSync(this.#filePath)) !== this.#loadedDigest; } catch { return false; }
  }

  // One try at the vault's write lock. Held by another writer: the busy refusal, or null when the caller may wait.
  // RULING 175. With no wait this is the one try every writer makes. A real try writes and syncs a small record even
  // when it loses, and on a busy disk that sync can stall this whole process behind the holder's own publish, past
  // the bound. So a save that may wait first looks: while a living process holds the lock it does not try.
  #tryWriteLock(tokenDigest, waitMs = 0) {
    if (waitMs > 0 && this.#writeLockHeldByTheLiving()) { assertVaultFence(this.#filePath, tokenDigest); return null; }
    try { return acquireVaultWriteLock(this.#filePath, { tokenDigest, busy: vaultBusy }); }
    catch (error) {
      if (error?.code !== 'broker_write_locked' || !(waitMs > 0)) throw error;
      return null;
    }
  }

  // Reads only. True only for a complete record of a process that is alive; no file, an unreadable record or a dead
  // holder all go to the real try, which alone decides what may be reclaimed.
  #writeLockHeldByTheLiving() {
    try {
      const match = /^(\d+) -?\d+$/u.exec(readFileSync(`${vaultFenceTarget(this.#filePath)}.apc.lock`, 'utf8'));
      if (!match) return false;
      try { process.kill(Number(match[1]), 0); return true; }
      catch (error) { return error.code !== 'ESRCH'; }
    } catch { return false; }
  }

  // The bounded wait (never more than 5 s): one look every 20 ms and a try when the lock looks free; at its end,
  // the same refusal as with no wait.
  async #waitWriteLock(tokenDigest, waitMs) {
    const until = performance.now() + Math.min(5_000, waitMs);
    for (;;) {
      await new Promise(resolve => setTimeout(resolve, 20));
      this.#requireOpen();
      if (performance.now() < until) {
        const release = this.#tryWriteLock(tokenDigest, waitMs);
        if (release) return release;
      } else if (this.#writeLockHeldByTheLiving()) {
        assertVaultFence(this.#filePath, tokenDigest);
        const error = vaultBusy();
        error.message += ` Lock file: ${vaultFenceTarget(this.#filePath)}.apc.lock`;
        throw error;
      } else return this.#tryWriteLock(tokenDigest, 0);
    }
  }

  #rotateBackup(previousBytes) {
    if (previousBytes === null) return;
    const root = this.#backupStateRoot ?? stateRootOf();
    const isExternal = !this.#filePath.startsWith(`${root}/`);
    // Different vaults can share a basename. Their sibling write locks protect
    // different files, so retention must also be scoped to the full source
    // path. Leave legacy basename-only backups untouched: their source cannot
    // be established safely after the fact.
    const backupDir = isExternal
      ? path.join(root, 'backups', path.basename(this.#filePath), this.#digestOf(this.#filePath))
      : path.dirname(this.#filePath);
    mkdirSync(backupDir, { recursive: true });
    const backup = path.join(backupDir, `${path.basename(this.#filePath)}.${Date.now().toString(36)}.bak`);
    writeFileSync(backup, previousBytes, { mode: 0o600 });
    const backups = readdirSync(backupDir)
      .filter(name => name.startsWith(path.basename(this.#filePath)) && name.endsWith('.bak'))
      .sort();
    while (backups.length > 10) unlinkSync(path.join(backupDir, backups.shift()));
  }

  #rollbackImportedEntries(ids, foldersBefore) {
    const wanted = new Set(ids);
    const root = this.#db.getDefaultGroup();
    const walk = (group, prefix) => {
      for (let index = group.entries.length - 1; index >= 0; index -= 1) {
        if (wanted.has(group.entries[index].uuid.id)) group.entries.splice(index, 1);
      }
      for (let index = group.groups.length - 1; index >= 0; index -= 1) {
        const child = group.groups[index], name = prefix ? `${prefix}/${child.name}` : child.name;
        walk(child, name);
        if (!foldersBefore.has(name) && child.entries.length === 0 && child.groups.length === 0) group.groups.splice(index, 1);
      }
    };
    walk(root, '');
  }

  /** Whether the bound file changed outside this open handle. This checks only bytes and preserves any in-memory edits. */
  revisionChanged() {
    this.#requireOpen();
    try { return this.#digestOf(readFileSync(this.#filePath)) !== this.#loadedDigest; } catch { return true; }
  }

  /** Internal agent import boundary. The planner callback receives a custody-only port and never escapes it.
   * A write creates entries in memory and lets the caller publish one atomic vault save. */
  agentImport({ build, entryOf: makeEntry, planId = null, write = false } = {}) {
    this.#requireOpen();
    if (typeof build !== 'function' || typeof makeEntry !== 'function') fail('broker_input_invalid', 'Invalid password import planner.');
    const current = build(this.#importPort());
    if (!current || typeof current.planId !== 'string' || !current.plan || !current.reply
      || (planId !== null && current.planId !== planId)) {
      return { ok: false, code: 'import_plan_changed', error: 'The file or vault changed since the summary. Nothing was saved.' };
    }
    if (!write) return current.reply;
    const counts = current.plan.counts, made = [], foldersBefore = new Set(this.list().folders);
    try {
      for (const add of current.plan.adds) made.push(this.createEntry(makeEntry(add)).entry.id);
    } catch (error) {
      this.#rollbackImportedEntries(made, foldersBefore);
      throw error;
    }
    return { ok: true, write: made.length > 0,
      rollback: () => this.#rollbackImportedEntries(made, foldersBefore),
      reply: { ok: true, imported: counts.new + counts.different, marked: counts.different, skipped: counts.same,
        unread: counts.unread, noSite: counts.noSite, noPassword: counts.noPassword, left: current.reply.left } };
  }

  // What bringing a person's file of logins in may know of this vault and do to it: which logins and cards are there
  // (a name, its sites and a user name each; never a secret), whether a value it holds is the saved one, and new
  // entries of the person's own. It changes no entry that exists, and what it reads stays in the engine.
  #importPort() {
    const receipt = 'apc.import.v1';
    const byId = new Map();
    const held = [];
    // Each value is read once, however often it is asked after.
    const texts = new Map();
    const read = (entry, label) => {
      const key = `${entry.uuid.id}\n${label}`;
      if (!texts.has(key)) texts.set(key, withVaultCustodyRead('import comparison', () => this.#plainField(entry, label) ?? ''));
      return texts.get(key);
    };
    for (const entry of this.#allEntries()) {
      const type = this.#plainField(entry, 'APC Type');
      const kind = personalEntryType(type) === 'card' ? 'card'
        : (type === null ? entry.fields.get('Password') !== undefined : type === 'login' || type === 'signup-pending') ? 'login' : null;
      if (kind === null) continue;
      byId.set(entry.uuid.id, entry);
      held.push(frozen({ id: entry.uuid.id, kind, title: this.#plainField(entry, 'Title') ?? '', site: this.#plainField(entry, 'URL') ?? '',
        sites: frozen([...entry.fields.keys()].filter(label => /^KP2A_URL(?:_\d+)?$/u.test(label)).map(label => this.#plainField(entry, label) ?? '')),
        user: kind === 'login' ? read(entry, 'UserName') : '', agentOrigin: this.#plainField(entry, ORIGIN_PROVENANCE_FIELD) === 'agent' }));
    }
    let numbers = null;
    return frozen({
      rev: this.#loadedDigest,
      held: frozen(held),
      // Is this what the entry holds under that name.
      same: (id, label, value) => read(byId.get(id), label) === value,
      // The cards one of whose values is this number, however the card names and spaces it.
      cards: number => {
        if (numbers === null) {
          numbers = new Map();
          for (const { id, kind } of held) {
            if (kind !== 'card') continue;
            for (const label of byId.get(id).fields.keys()) {
              const digits = read(byId.get(id), label).replace(/[\s-]/gu, '');
              if (!/^\d{8,24}$/u.test(digits)) continue;
              if (!numbers.has(digits)) numbers.set(digits, new Set());
              numbers.get(digits).add(id);
            }
          }
        }
        return [...(numbers.get(number) ?? [])];
      },
      create: spec => { this.createEntry(spec); },
      receipt: () => this.#db.meta.customData.get(receipt)?.value ?? null,
      note: value => { this.#db.meta.customData.set(receipt, { value: boundedString(value, 1_024, 'receipt'), lastModified: new Date() }); },
    });
  }

  // Private native-extension boundary. No database object escapes this method.
  #extensionSerial(fn) {
    const result = this.#extensionTail.then(fn);
    this.#extensionTail = result.catch(() => {});
    return result;
  }

  humanExtensionAction(request) {
    return this.#extensionSerial(() => this.#humanExtensionAction(request));
  }

  /** Engine-side typed port. Never return this port or its private snapshots
   * to an agent. The caller owns the release evaluation and owner decision.
   * No raw database, credential, generic field name, or raw vault PUT. */
  async #saveCardBillingAddresses(valid, saveOptions = {}) {
    // The marker is private KDBX metadata. Publish it with the addresses, so
    // a retry won't silently restore a derived item the person deleted.
    const marker = 'apc.card-address-import.v1';
    const before = this.#db.meta.customData.get(marker)?.value;
    let handled = [];
    const invalid = () => fail('broker_card_address_import_state','Invalid card-address import state.');
    if (before !== undefined) {
      try { handled = JSON.parse(before); } catch { invalid(); }
      if (!Array.isArray(handled) || handled.length > 4096 || handled.some(id => typeof id !== 'string' || !/^[A-Za-z0-9+/]{22}==$/u.test(id))) invalid();
    }
    const lockDigest = () => this.#digestOf(JSON.stringify(this.#readSiteLockDecisions()));
    const locks = lockDigest();
    const recheck = () => {
      valid();
      if (lockDigest() !== locks) fail('broker_revision_conflict','The vault site locks changed.');
    };
    const cards = [], entries = [];
    const valueOf = (row, label) => withVaultCustodyRead('vault-owned billing address import', () => {
      const cell = this.#entryById(row.id).fields.get(label);
      return cell instanceof kdbxweb.ProtectedValue ? cell.getText() : typeof cell === 'string' ? cell : '';
    });
    for (const row of this.list().entries) {
      if (row.type !== 'card' && row.type !== 'address') continue;
      // Do not reclassify site-locked or private card values into an unbound address.
      const fields = personalFieldChoices(row.type, row.fields, row.confirmedFields);
      const readRefused = row.siteLocked || row.hiddenFromAgent || row.pending;
      if (row.type === 'card') {
        const label = fields.get('billing address');
        // Inbound capture and agent-added origins have their own release
        // restrictions. Do not launder those values through a new entry.
        if (!readRefused && !row.agentOrigin && label && !row.capturedFields.includes(label)) {
          cards.push({ id:row.id, type:'card', billing:valueOf(row,label) });
        }
      } else entries.push({ type:'address', readRefused, fields:readRefused ? {} : Object.fromEntries(ADDRESS_PLACE_PARTS
        .filter(part => fields.has(part)).map(part => [part,valueOf(row,fields.get(part))])) });
    }
    const plan = planCardBillingAddresses({cards,entries,handledSourceIds:handled,writable:true});
    if (!plan.handledSourceIds.length) return null;
    const next = [...new Set([...handled,...plan.handledSourceIds])];
    if (next.length > 4096) invalid();
    const revision = this.#loadedDigest;
    for (const {title,parts} of plan.creates) this.createEntry({type:'address',title,folder:'Profiles/Addresses',
      tags:['from-card'],fields:Object.entries(parts).filter(([,value]) => value).map(([label,value]) => ({label,value,secret:true}))});
    this.#db.meta.customData.set(marker,{value:JSON.stringify(next),lastModified:new Date()});
    recheck();
    await this.save({expectedDigest:revision,syncDirectory:true,...saveOptions,[TIDY_PUBLISH]:recheck});
    return {ok:true,made:plan.creates.length,rev:this.#loadedDigest};
  }

  personTidyStore({env=process.env}={}) {
    const live=this;
    const deny=(code='broker_tidy_ineligible')=>fail(code,'This tidy was not applied.');
    const fields=new Set(['Title','UserName','URL','Notes','Folder']);
    const receiptKey=id=>'apc.person-tidy.v1.'+id;
    const safeId=id=>typeof id==='string'&&/^[a-f0-9]{64}$/u.test(id);
    const side=(binding,id)=>path.join(brokerStateRoot({env}),'tidy-revisions',binding+'.'+id);
    const plain=v=>v===undefined?null:typeof v==='string'?v:v instanceof kdbxweb.ProtectedValue?withVaultCustodyRead('owner tidy metadata',()=>v.getText()):deny();
    const protectedCell=v=>v instanceof kdbxweb.ProtectedValue;
    // PET0912 ruling 112b: the port's whole read set. The only cells it ever decodes are the before-values of Title,
    // UserName, Notes and URL. Classification reads plain metadata cells only: a protected one refuses, undecoded.
    const meta=(e,label)=>{const x=e.fields.get(label);return x===undefined?null:typeof x==='string'?x:deny();};
    const snapshot=(v,entryId,changes)=>{
      const e=v.#entryById(entryId),type=meta(e,'APC Type'),provenance=meta(e,ORIGIN_PROVENANCE_FIELD),adopted=adoptedOriginOf(provenance);
      const agentOwned=e.tags.includes('agent-managed')||provenance==='agent'||e.customData?.get?.(LEGACY_AGENT_CREATED_KEY)?.value===LEGACY_AGENT_CREATED_VALUE;
      // A login the person created or adopted: typed 'login', or untyped with a Password (another tool's entry, as list() reads it).
      if((type!==null&&type!=='login')||!e.fields.has('Password')||(agentOwned&&!adopted)||e.fields.has(PENDING_FIELD)||[...e.fields.keys()].some(isHideFromAgentLabel)
        ||['local.keeweb.keevault.identity.v1','local.keeweb.keevault.browser-preferences.v1'].some(key=>e.customData?.get(key)?.value==='1'))deny();
      let marks={};const raw=meta(e,CAPTURED_FROM_FIELD);
      if(raw!==null){try{marks=JSON.parse(raw);}catch{deny();}if(!marks||typeof marks!=='object'||Array.isArray(marks))deny();}
      const diff=changes.map(({field,value})=>{
        if(!fields.has(field)||typeof value!=='string'||Object.hasOwn(marks,field)||e.customData?.has(enrolledFieldKey(field)))deny();
        if(field==='Folder'){
          if(!/^[A-Za-z0-9+/]{22}==$/u.test(value))deny();const group=v.#folderById(value);
          return {field,before:e.parentGroup.uuid.id,after:group.uuid.id,fromPath:v.#segmentsOf(e.parentGroup),toPath:v.#segmentsOf(group)};
        }
        const prior=e.fields.get(field);
        return {field,before:plain(prior),after:value,protected:prior===undefined||protectedCell(prior)};
      });
      const trust=v.#digestOf(JSON.stringify([v.#readOriginDecisions()[entryId]??null,v.#readSiteLockDecisions()[entryId]??null]));
      // What the release gate is asked about, before the edit: the saved site, the owner's lock and the owner's own
      // remembered destinations for this entry. No value of the entry beyond its saved site and title.
      const origin=plain(e.fields.get('URL')),decisions=v.#approvedOriginDecisions(e),lock=v.#approvedSiteLockDecision(e),mirror=meta(e,SITE_LOCK_FIELD);
      const unreadable=lock===null&&mirror!==null&&mirror.trim()&&mirror.trim().toLowerCase()!=='off'?brokerLockSite(origin)??null:null;
      const facts={id:entryId,type:'login',origin:origin||null,agentOrigin:false,...(adopted?{adoptedOrigin:adopted}:{}),
        capturedFields:Object.keys(capturedFieldOrigins(raw)).filter(label=>e.fields.has(label)),canRemember:true,
        ...(lock?.locked===true?{siteLocked:true,siteLockSite:lock.site}:unreadable!==null?{siteLocked:true,siteLockSite:unreadable,siteLockRecordUnreadable:true}:{}),
        allowedOrigins:[...approvalOrigins(decisions)],allowedRelationships:decisions.map(d=>structuredClone(d.relationship))};
      return {entryId,revision:v.#loadedDigest,database:v.#db.getDefaultGroup().uuid.id,origin,title:plain(e.fields.get('Title')),folderPath:v.#segmentsOf(e.parentGroup),
        records:structuredClone(decisions),facts,trust,diff};
    };
    // Serialize with the existing binding and fenced KDBX writer. Work on a
    // fresh authenticated handle: a refusal cannot dirty the warm owner's DB.
    const inside=fn=>live.#extensionSerial(async()=>{
      live.#requireOpen();if(live.#readOnly)deny('broker_read_only');
      const unlock=acquireBindingLock({env}), v=new ApCBrokerVault(), credentials=live.#credentials;
      try{
        const binding=loadBinding({env}),id=boundVaultId(binding);
        if(!binding.writable||!binding.vaultPath||path.resolve(binding.vaultPath)!==live.#filePath||!lstatSync(binding.vaultPath).isFile()||insideVaultKeyStore(binding.vaultPath,{env}))deny('broker_tidy_binding_changed');
        const valid=()=>{const latest=loadBinding({env});if(!live.#open||credentials!==live.#credentials||JSON.stringify(latest)!==JSON.stringify(binding))deny('broker_tidy_binding_changed');};
        v.#filePath=live.#filePath;v.#credentials=credentials;v.#open=true;v.#readOnly=false;v.#fenceTokenDigest=live.#fenceTokenDigest;v.#backupStateRoot=brokerStateRoot({env});
        const refreshed=await v.refresh({requireReadable:true,discardPending:true});if(refreshed.unreadable)deny('broker_locked');valid();
        return await fn(v,id,valid);
      }finally{if(v.#open)v.lock();unlock();}
    });
    const importCardAddresses = () => inside(async (v, _binding, valid) => {
      const result = await v.#saveCardBillingAddresses(valid);
      return {ok:true,made:result?.made ?? 0};
    });
    const parseRecord=(v,binding,id,foreignOk=false)=>{
      if(!safeId(id))deny();const cell=v.#db.meta.customData.get(receiptKey(id));if(!cell)return null;
      let rec;try{rec=JSON.parse(cell.value);}catch{deny('broker_tidy_record_invalid');}
      if(rec?.v!==1||rec.id!==id||!Array.isArray(rec.diff)||rec.diff.length>5||!rec.diff.length)deny('broker_tidy_record_invalid');
      // Ruling 113: a receipt written under another binding (the vault was moved, or it came from another computer) is listed, never undone here.
      if(rec.binding!==binding||rec.database!==v.#db.getDefaultGroup().uuid.id){if(foreignOk)return {...rec,foreign:true};deny('broker_tidy_not_undoable_here');}
      return rec;
    };
    const setCell=(v,e,row,undo)=>{
      if(!fields.has(row.field))deny();const value=undo?row.before:row.after;
      if(row.field==='Folder'){const to=v.#folderById(value);if(e.parentGroup!==to)v.#db.move(e,to);}
      else {
        if(value===null&&undo)e.fields.delete(row.field);
        else if(typeof value==='string'&&value.length<=8192)e.fields.set(row.field,row.protected?protectedOrEmpty(value):value);
        else deny();
        if(row.field==='URL'&&Array.isArray(e.urls)){const extra=e.urls.filter(u=>u!==row.before&&u!==row.after);e.urls=value?[value,...extra]:extra;}
      }
    };
    // LOGINUPDATE1812: never feed credentials into a tidy diff, its metadata receipts or its undo log.
    // The exact saved UserName and replacement stay inside this port, not in the review object.
    const login = (v, entryId, field) => {
      if (!['Password', 'UserName'].includes(field)) deny();
      const matches = v.#allEntries().filter(e => e.uuid.id === entryId);
      if (matches.length !== 1) deny();
      const [entry] = matches;
      // The ordinary snapshot checks person/adoption, type, visibility and pending state. No cell diff.
      const state = snapshot(v, entryId, []);
      const captured = JSON.parse(meta(entry, CAPTURED_FROM_FIELD) ?? '{}');
      if (!entry.fields.has(field) || Object.hasOwn(captured, field) || entry.customData?.has(enrolledFieldKey(field))) deny();
      return { entry, state, username: entry.fields.get('UserName') };
    };
    const prepareLogin = (entryId, field, value, expectedUsername) => {
      const replacement = protectedValue(value);
      return inside((v, binding) => {
        const { state, username } = login(v, entryId, field);
        const { revision, trust, origin, title, facts } = state;
        const publish = revalidate => inside(async (fresh, current, valid) => {
          const next = login(fresh, entryId, field);
          if (binding !== current || next.state.revision !== revision || next.state.trust !== trust
            || !withVaultCustodyRead('verify login selection', () => sameVaultValue(username, next.username))) deny('broker_tidy_stale');
          // Check the optional account guard only at authorized write time. A pending review cannot test guesses.
          const check = () => {
            valid(); revalidate();
            if (fresh.#digestOf(JSON.stringify([fresh.#readOriginDecisions()[entryId] ?? null,
              fresh.#readSiteLockDecisions()[entryId] ?? null])) !== trust) deny('broker_tidy_stale');
          };
          check();
          if (expectedUsername !== undefined && (typeof expectedUsername !== 'string' || username === undefined
            || !withVaultCustodyRead('verify login selection', () => sameVaultValue(username,
              protectedCell(username) ? protectedOrEmpty(expectedUsername) : expectedUsername)))) deny('broker_tidy_stale');
          fresh.#pushHistory(next.entry);
          next.entry.fields.set(field, replacement);
          next.entry.times.update();
          await fresh.save({ expectedDigest: revision, syncDirectory: true, [TIDY_PUBLISH]: check });
          return fresh.#loadedDigest;
        });
        return { binding, revision, origin, title, facts, publish };
      });
    };
    const stamp=(binding,id,nonce,digest)=>createHmac('sha256',Buffer.from(nonce,'hex')).update(JSON.stringify([binding,id,digest])).digest('hex');
    return Object.freeze({
      prepareLogin,
      importCardAddresses,
      inspect:(entryId,changes,id)=>inside((v,binding)=>{if(!safeId(id))deny();const prior=parseRecord(v,binding,id,true);
        return {binding,prior:prior?{requestHash:prior.requestHash,undone:prior.undone===true,foreign:prior.foreign===true,changeCount:prior.diff.length}:null,...snapshot(v,entryId,changes)};}),
      commit:(expected,changes,op,revalidate)=>inside(async(v,binding,valid)=>{
        if(!safeId(op.id)||!safeId(op.requestHash)||typeof revalidate!=='function'||binding!==expected.binding)deny();
        const prior=parseRecord(v,binding,op.id);if(prior){if(prior.requestHash!==op.requestHash)deny('broker_tidy_replay_conflict');return {applied:true,replayed:true,changeCount:prior.diff.length};}
        const cur=snapshot(v,expected.entryId,changes);if(cur.revision!==expected.revision||cur.trust!==expected.trust||JSON.stringify(cur.diff)!==JSON.stringify(expected.diff))deny('broker_tidy_stale');
        await revalidate();valid();const changed=cur.diff.filter(x=>x.before!==x.after);if(!changed.length)return {unchanged:true,changeCount:0};
        const e=v.#entryById(cur.entryId),nonce=randomBytes(32).toString('hex');v.#pushHistory(e);
        for(const row of changed)setCell(v,e,row,false);e.times.update();
        const rec={v:1,id:op.id,requestHash:op.requestHash,requester:op.requester,binding,database:cur.database,entryId:cur.entryId,trust:cur.trust,diff:cur.diff,changedAt:new Date().toISOString(),nonce,undone:false};
        v.#db.meta.customData.set(receiptKey(op.id),{value:JSON.stringify(rec),lastModified:new Date()});
        await v.save({expectedDigest:cur.revision,syncDirectory:true,[TIDY_PUBLISH]:async digest=>{
          await revalidate();valid();if(v.#digestOf(JSON.stringify([v.#readOriginDecisions()[cur.entryId]??null,v.#readSiteLockDecisions()[cur.entryId]??null]))!==cur.trust)deny('broker_tidy_stale');
          const file=side(binding,op.id);mkdirSync(path.dirname(file),{recursive:true,mode:0o700});writeSideFile(file,stamp(binding,op.id,nonce,digest));
        }});
        return {applied:true,changeCount:changed.length};
      }),
      history:()=>inside((v,binding)=>{
        const prefix=receiptKey(''),rows=[];
        for(const key of v.#db.meta.customData.keys()){
          if(!key.startsWith(prefix))continue;
          let rec;try{rec=parseRecord(v,binding,key.slice(prefix.length),true);}catch{continue;} // one unreadable receipt never hides the rest
          if(rec)rows.push({id:rec.id,entryId:rec.entryId,requester:rec.requester,diff:rec.diff,changedAt:rec.changedAt,undone:rec.undone===true,undoableHere:rec.foreign!==true&&rec.undone!==true});
        }
        return rows.sort((a,b)=>String(a.changedAt).localeCompare(String(b.changedAt)));
      }),
      undo:id=>inside(async(v,binding,valid)=>{
        const rec=parseRecord(v,binding,id);if(!rec||rec.undone)deny('broker_tidy_stale');
        const check=()=>{valid();let token;try{token=readSideFile(side(binding,id));}catch{deny('broker_tidy_stale');}
          if(stamp(binding,id,rec.nonce,v.#loadedDigest)!==token||v.#digestOf(JSON.stringify([v.#readOriginDecisions()[rec.entryId]??null,v.#readSiteLockDecisions()[rec.entryId]??null]))!==rec.trust)deny('broker_tidy_stale');};
        check();const e=v.#entryById(rec.entryId);v.#pushHistory(e);for(const row of rec.diff)if(row.before!==row.after)setCell(v,e,row,true);e.times.update();
        v.#db.meta.customData.set(receiptKey(id),{value:JSON.stringify({...rec,undone:true}),lastModified:new Date()});
        await v.save({expectedDigest:v.#loadedDigest,syncDirectory:true,[TIDY_PUBLISH]:check});return {ok:true,undone:true};
      })
    });
  }

  // The one entry revision: the token `apc credentials entry-info` and deck read, so a replacement made through the
  // private store and one made through update-from-clipboard are guarded by the same value. The locked
  // save({ expectedDigest }) still refuses a write racing another writer.
  privateTransferRevision(entryId) {
    this.#requireOpen();
    return this.#factsOf(this.#entryById(entryId)).revision;
  }

  privateTransferEntryInfo(entryId) {
    return this.#extensionSerial(async () => {
      const refreshed = await this.refresh();
      if (refreshed.unreadable) throw Error('vault_unavailable');
      return this.privateTransferRevision(entryId);
    });
  }

  // Blind writes lack a trusted card role. Refuse before history, metadata or
  // field mutation; a subsequent payment must never promote the caller's label.
  #refuseBlindCardWrite(entry) {
    if (this.#descriptor(entry).type === 'card') fail('broker_private_field_invalid', 'A blind import cannot add or replace fields on a payment card.');
  }

  privateTransferStore({entryId, fieldLabel, value, expectedRevision, replace = false}) {
    return this.#extensionSerial(async () => {
      const refreshed = await this.refresh();
      if (refreshed.unreadable) throw Error('vault_unavailable');
      const entry = this.#entryById(entryId);
      this.#refuseBlindCardWrite(entry);
      const exists = entry.fields.has(fieldLabel);
      if (exists && !replace) throw Error('field_exists');
      if (replace && (!exists || expectedRevision !== this.privateTransferRevision(entryId))) throw Error('revision_conflict');
      return this.#savePrivateEdit(this.#loadedDigest, () => {
        // The replaced value stays in the entry's history and moves its revision.
        if (exists) { refuseAgentReserved(fieldLabel); this.#pushHistory(entry); this.updateField(entryId, fieldLabel, value, {secret:true, agent:true, [HISTORY_PUSHED]:true}); }
        else this.addFieldToEntry(entryId, {label:fieldLabel, value, secret:true}, {agent:true});
        this.#noteStoredBlind(entry, fieldLabel);
        return {fieldCreated:!exists, fieldReplaced:exists};
      });
    });
  }

  async #savePrivateEdit(expectedDigest, edit, syncDirectory = false) {
    const snapshot = await withVaultCustodyRead('KDBX snapshot', () => this.#db.save());
    try {
      const result = edit();
      await this.save({expectedDigest, syncDirectory});
      return result;
    } catch (error) {
      if (error?.code === 'vault_fenced') throw error;
      try { this.#db = await loadBrokerDatabase(snapshot, this.#credentials); }
      catch { this.#open = false; }
      if (error?.code === 'broker_revision_conflict') throw Error('revision_conflict');
      throw error;
    }
  }

  #enrollmentRecord(operation) {
    const item = this.#db.meta.customData.get(enrollmentOperationKey(operation));
    if (item === undefined) return null;
    let row;
    try { row = JSON.parse(item.value); } catch { enrollmentConflict(); }
    if (typeof row?.entryId !== 'string' || typeof row.label !== 'string'
      || typeof row.tag !== 'string' || !/^[a-f0-9]{64}$/u.test(row.tag)) enrollmentConflict();
    return row;
  }

  #enrollmentTag(entryId, label, operation, bytes, createKeyAt) {
    const stored = this.#db.meta.customData.get(ENROLLMENT_MAC_KEY);
    if (stored === undefined && !createKeyAt) enrollmentConflict();
    if (stored !== undefined && (typeof stored.value !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(stored.value)))
      enrollmentConflict();
    const key = stored === undefined ? randomBytes(32) : Buffer.from(stored.value, 'base64url');
    try {
      const encoded = key.toString('base64url');
      if (stored !== undefined && (key.length !== 32 || encoded !== stored.value)) enrollmentConflict();
      if (stored === undefined) this.#db.meta.customData.set(ENROLLMENT_MAC_KEY, { value: encoded, lastModified: createKeyAt });
      const scope = JSON.stringify(['apc.key-enrollment.v1', entryId, label, operation]);
      return createHmac('sha256', key).update(scope).update('\0').update(bytes).digest('hex');
    } finally {
      key.fill(0);
    }
  }

  async #refreshEnrollment(checkBinding) {
    const refreshed = await this.refresh({ requireReadable: true });
    checkBinding?.();
    if (refreshed.unreadable) fail('vault_unavailable', 'The current vault could not be read.');
  }

  enrollmentStatus({ entryId, label, operation, checkBinding }) {
    return this.#extensionSerial(async () => {
      await this.#refreshEnrollment(checkBinding);
      const row = this.#enrollmentRecord(operation);
      if (row && (row.entryId !== entryId || row.label !== label)) enrollmentConflict();
      if (!row) this.#entryById(entryId);
      return row !== null;
    });
  }

  enrollOriginal({ entryId, label, operation, original, checkBinding }) {
    return this.#extensionSerial(async () => {
      await this.#refreshEnrollment(checkBinding);
      const row = this.#enrollmentRecord(operation);
      if (row) {
        if (row.entryId !== entryId || row.label !== label
          || row.tag !== this.#enrollmentTag(entryId, label, operation, original)) enrollmentConflict();
        return true;
      }
      const entry = this.#entryById(entryId);
      this.#refuseBlindCardWrite(entry);
      if (entry.fields.has(label)) fail('field_exists', 'The entry already has that field.');
      refusePasskeyKeyField(label);
      if (/^(?:title|username|url|notes)$/iu.test(label.trim()))
        fail('broker_field_reserved', 'A descriptive field cannot hold an enrolled key.');
      return this.#savePrivateEdit(this.#loadedDigest, () => {
        checkBinding?.();
        this.addFieldToEntry(entryId, { label, value: original.toString('base64url'), secret: true }, { agent: true });
        this.#noteStoredBlind(entry, label);
        const lastModified = new Date();
        entry.customData ??= new Map();
        entry.customData.set(enrolledFieldKey(label), { value: operation, lastModified });
        // One vault-wide record per operation. Save it with the field so replay survives loss of the reply.
        const tag = this.#enrollmentTag(entryId, label, operation, original, lastModified);
        this.#db.meta.customData.set(enrollmentOperationKey(operation), {
          value: JSON.stringify({ entryId, label, tag }), lastModified,
        });
        return true;
      }, true);
    });
  }

  // Rotation metadata is separate from user fields. Its only key material is
  // an authenticated ciphertext; normal entry, field and history readers have no release route to it.
  rotationRecord(entryId, label) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    return { record: entry.customData?.get(rotationRecordKey(label))?.value ?? null, revision: this.#loadedDigest };
  }

  async rotationStatus(entryId, label, operation) {
    const rows = readRotationOperations(this.rotationRecord(entryId, label).record);
    const latest = rows.at(-1);
    const row = operation === undefined ? latest : rows.find(item => item.id === operation);
    const state = rotationVersionState(row);
    // An explicitly selected older operation is a historical receipt.
    if (!row || row !== latest) return state;
    const entry = this.#entryById(entryId);
    const protectedField = this.#descriptor(entry).fields.some(field => field.label === label && field.protected);
    const matches = protectedField && withVaultCustodyRead('verify recorded rotation version', () =>
      recordedRotationFieldMatches(this.#plainField(entry, label), entryId, label, row));
    if (matches) return state;
    const expectedCurrent = state.versions.current;
    state.versions.current = null;
    const active = row.phase === 'staged' || row.phase === 'promoted';
    const recovery = active
      ? 'Restore the expected protected field from vault history, then use rotation-reopen or rotation-reverse with the same operation ID.'
      : 'This operation is closed. Use a new operation ID to rotate the current protected field.';
    return {...state, blocked:'field_changed_outside_rotation', expectedCurrent, recovery};
  }

  saveRotation({entryId, label, revision, record, replacement}) {
    return this.#extensionSerial(async () => {
      this.#requireOpen();
      const refreshed = await this.refresh({ requireReadable: true });
      if (refreshed.unreadable || this.#loadedDigest !== revision) throw Error('revision_conflict');
      const entry = this.#entryById(entryId);
      if (replacement !== undefined) this.#refuseBlindCardWrite(entry);
      return this.#savePrivateEdit(revision, () => {
        // A site lock may be recorded even while the KDBX snapshot is being encrypted.
        siteLockDecision(this.#descriptor(entry), undefined);
        if (replacement !== undefined) {
          this.updateField(entryId, label, replacement, {secret:true, agent:true, [ROTATION_WRITE]:true});
          this.#noteStoredBlind(entry, label);
        }
        entry.customData ??= new Map();
        entry.customData.set(rotationRecordKey(label),
          {value:record, lastModified:new Date()});
        entry.times.update();
      }, true);
    });
  }

  async #humanExtensionAction(request) {
    this.#requireOpen();
    const refreshed = await this.refresh();
    if (refreshed.unreadable) throw Error('vault_unavailable');
    const { humanVaultAction, authoringAction } = await import('./apc-extension-human.mjs');
    const hash = Buffer.from(this.#loadedDigest, 'hex');
    if (request.action) {
      let privateValue;
      const receipt = humanVaultAction(this.#db, hash, request, bytes => {
        privateValue = JSON.parse(Buffer.from(bytes).toString('utf8'));
      }, entry => this.#descriptor(entry));
      return request.action === 'human-login-fill' ? privateValue : receipt;
    }
    const expectedDigest = this.#loadedDigest;
    const snapshot = await withVaultCustodyRead('KDBX snapshot', () => this.#db.save());
    try {
      if (this.#readOnly && request.operation?.startsWith('save-')) throw Error('vault_unavailable');
      const operation = authoringAction(this.#db, hash, request, (entry, type, options) => {
        if (options?.agent !== false) throw Error('invalid_argument');
        if (this.#plainField(entry, 'APC Type') === type) return;
        if (entry.fields.has('APC Type')) this.updateField(entry.uuid.id, 'APC Type', type, {secret:false, agent:false});
        else this.addFieldToEntry(entry.uuid.id, {label:'APC Type', value:type, secret:false}, {agent:false});
      }, (group, type, origin) => {
        const {entry} = this.createEntry({type, title:'Untitled account', folder:this.#pathOf(group), ...(origin ? {origin} : {})}, {agent:false});
        return this.#entryById(entry.id);
      }, (entry, label, value, secret) => {
        // Empty values and long legacy titles need the KDBX compatibility path.
        if (!value || (label === 'Title' && value.length > 128)) return false;
        if (label === 'Title') this.updateEntry(entry.uuid.id, {title:value}, {agent:false});
        else if (entry.fields.has(label)) this.updateField(entry.uuid.id, label, value, {secret, agent:false});
        else this.addFieldToEntry(entry.uuid.id, {label, value, secret}, {agent:false});
        return true;
      }, entry => this.#descriptor(entry));
      if (!operation.changed) return operation.result;
      await this.save({ expectedDigest });
      const replay = authoringAction(this.#db, Buffer.from(this.#loadedDigest, 'hex'), request, undefined, undefined, undefined, entry => this.#descriptor(entry));
      if (replay.changed || replay.result.committed !== true) throw Error('save_result_unknown');
      return replay.result;
    } catch (error) {
      if (error?.code === 'vault_fenced') throw error;
      // Preserve unrelated edits that existed before this operation.
      try {
        if (this.#loadedDigest === expectedDigest) {
          this.#db = await loadBrokerDatabase(snapshot, this.#credentials);
        } else {
          const bytes = readFileSync(this.#filePath);
          this.#db = await loadBrokerDatabase(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), this.#credentials);
          this.#loadedBytes = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          this.#loadedDigest = this.#digestOf(bytes);
          this.#loadedStamp = this.#stampOf();
        }
      } catch { this.#open = false; }
      if (error?.code === 'broker_revision_conflict') throw Error('revision_conflict');
      if (error?.code === 'broker_site_locked') throw error;
      if (['invalid_argument', 'not_found', 'revision_conflict', 'existing_entry_conflict', 'idempotency_conflict', 'replay_stale', 'authoring_failed', 'vault_unavailable'].includes(error?.message)) throw error;
      throw Error('save_result_unknown');
    }
  }

  /** Drop credentials and database references from memory. */
  lock() {
    this.#requireOpen();
    this.#fenceTokenDigest = undefined;
    this.#db = null;
    this.#loadedBytes = null;
    this.#credentials = null;
    this.#lastSiteUse = null;
    this.#recordRoot?.fill(0);
    this.#recordRoot = null;
    this.#open = false;
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, locked: true });
  }

  /** Ensure a nested folder path exists ("Finance/Crypto") and return it. */
  ensureFolder(folderPath) {
    this.#requireOpen();
    if (folderPath === undefined || folderPath === null || folderPath === '') {
      return this.#db.getDefaultGroup();
    }
    boundedString(folderPath, 512, 'folderPath');
    let group = this.#db.getDefaultGroup();
    for (const rawSegment of folderPath.split('/')) {
      const segment = rawSegment.trim();
      if (!FOLDER_SEGMENT_RE.test(segment)) {
        fail('broker_folder_invalid', `folder segment "${segment}" is invalid (no slashes, 1-64 chars)`);
      }
      const existing = group.groups.find(child => child.name === segment);
      group = existing ?? this.#db.createGroup(group, segment);
    }
    return group;
  }

  /** Rename a folder path's terminal group. */
  renameFolder(folderPath, newName) {
    this.#requireOpen();
    boundedString(folderPath, 512, 'folderPath');
    boundedString(newName, 64, 'newName');
    if (!FOLDER_SEGMENT_RE.test(newName)) {
      fail('broker_folder_invalid', 'new folder name is invalid');
    }
    const group = this.#groupAt(folderPath);
    group.name = newName;
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, renamed: folderPath, to: newName });
  }

  /** Move a folder under a new parent path. */
  moveFolder(folderPath, newParentPath) {
    this.#requireOpen();
    const group = this.#groupAt(folderPath);
    const parent = newParentPath === '' || newParentPath === undefined
      ? this.#db.getDefaultGroup() : this.#groupAt(newParentPath);
    if (this.#isAncestor(group, parent)) {
      fail('broker_folder_invalid', 'cannot move a folder inside itself');
    }
    // kdbxweb owns child-array bookkeeping through db.move — direct
    // parentGroup assignment desyncs the tree from the XML model.
    this.#db.move(group, parent);
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, moved: folderPath });
  }

  #groupAt(folderPath) {
    let group = this.#db.getDefaultGroup();
    if (folderPath === '' || folderPath === undefined) return group;
    for (const segment of folderPath.split('/')) {
      const next = group.groups.find(child => child.name === segment.trim());
      if (!next) fail('broker_folder_absent', `folder "${folderPath}" does not exist`);
      group = next;
    }
    return group;
  }

  #isAncestor(candidate, node) {
    for (let walk = node; walk; walk = walk.parentGroup) {
      if (walk === candidate) return true;
    }
    return false;
  }

  // -------------------------------------------------------------------------
  // Entries
  // -------------------------------------------------------------------------
  /**
   * Create an entry of a typed convention. Custom fields arrive as
   * {label, value, secret} records; secrets become protected values,
   * plain fields stay readable. Returns a descriptor — never a value.
   */
  createEntry(spec, options) {
    this.#requireOpen();
    // FRICTION (the owner's mail report, item 3): a refused create leaves nothing behind. Before this, a create refused
    // at its second field (a number for a value, a name used twice) left the half-made entry, and any folder made for
    // it, in the open vault for the next save to write.
    const fresh = this.#firstNewFolder(spec?.folder);
    const made = { entry: null };
    try {
      return this.#createEntryIn(spec, options, made);
    } catch (error) {
      const beside = made.entry?.parentGroup?.entries ?? [];
      if (beside.includes(made.entry)) beside.splice(beside.indexOf(made.entry), 1);
      const at = fresh ? fresh.parent.groups.findIndex(group => group.name === fresh.name) : -1;
      if (at >= 0) fresh.parent.groups.splice(at, 1);
      throw error;
    }
  }

  // The first folder of a path that the vault does not have yet (its parent and its name), or null.
  #firstNewFolder(folderPath) {
    if (typeof folderPath !== 'string' || folderPath === '') return null;
    let group = this.#db.getDefaultGroup();
    for (const segment of folderPath.split('/')) {
      const name = segment.trim();
      const next = group.groups.find(child => child.name === name);
      if (!next) return { parent: group, name };
      group = next;
    }
    return null;
  }

  #createEntryIn({ type, title, origin, folder, username, password, fields, notes, tags, emptySecretFields }, { agent = false } = {}, made = {}) {
    if (!ENTRY_TYPES.has(type)) {
      fail('broker_type_invalid', `entry type must be one of ${[...ENTRY_TYPES].join(', ')}`);
    }
    boundedString(title, 128, 'title');
    if (origin !== undefined && !ORIGIN_RE.test(origin)) {
      fail('broker_origin_invalid', 'origin must be one canonical https origin');
    }
    // FRICTION (item 3): the rows' shape is said by a code, never by an uncoded TypeError (a map, a null row).
    if (fields !== undefined && fields !== null && (!Array.isArray(fields) || fields.some(field => field === null || typeof field !== 'object'))) {
      fail('broker_input_invalid', 'fields is a list of {label, value} rows');
    }
    for (const field of fields ?? []) {
      refuseAllowedOriginsField(field?.label);
      if (agent === true) refuseAgentReserved(field?.label);
    }
    const group = this.ensureFolder(folder);
    const entry = made.entry = this.#db.createEntry(group);
    // CARDREAD (ruling: a new card gets no empty Password field, whoever makes it. kdbxweb adds one to
    // every new entry (kdbx-entry.ts create); a card has no password, and the empty row was what the owner saw.
    if (type === 'card' && password === undefined) entry.fields.delete('Password');
    entry.fields.set('Title', protectedValue(title));
    if (origin !== undefined) {
      entry.fields.set('URL', protectedValue(origin));
      // Native URL list for KeePass/KeeVault interop: their tooling reads
      // entry.urls, ours reads the URL field — write both, always.
      try { entry.urls = [origin]; } catch { /* older kdbxweb without urls */ }
    }
    if (username !== undefined) entry.fields.set('UserName', protectedValue(username));
    if (password !== undefined) entry.fields.set('Password', protectedValue(password));
    if (notes !== undefined) entry.fields.set('Notes', protectedValue(notes));
    // The typed convention rides a PLAIN field: kdbxware mangles colon
    // tags across save/reload (verified), and the type is not a secret.
    entry.fields.set('APC Type', type);
    // User tags survive only as whitespace-free words (the KDBX wire
    // format is space-separated).
    entry.tags = (Array.isArray(tags) ? tags : [])
      .map(tag => String(tag).replace(/\s+/gu, '-').slice(0, 64))
      .filter(tag => tag.length > 0);
    const customDescriptors = [];
    // OAuth profiles scaffold their conventional fields on creation so
    // the TUI and agent flows see a complete surface immediately.
    if (type === 'oauth-profile') {
      const provider = (fields ?? []).find(f => f.label === 'provider')?.value
        ?? (origin ?? '').includes('google') ? 'google' : 'generic';
      for (const label of [...OAUTH_PLAIN, ...OAUTH_PROTECTED]) {
        const supplied = (fields ?? []).find(f => f.label === label);
        entry.fields.set(label, OAUTH_PROTECTED.includes(label)
          ? protectedOrEmpty(supplied?.value) : (supplied?.value ?? (label === 'provider' ? provider : '')));
      }
    }
    for (const field of type === 'oauth-profile'
      ? (fields ?? []).filter(f => ![...OAUTH_PLAIN, ...OAUTH_PROTECTED].includes(f.label)) : (fields ?? [])) {
      const descriptor = this.addCustomField(entry, field);
      customDescriptors.push(descriptor);
    }
    // TABS15: a person surface (the TUI's Keys tab) may start a key with its secret field empty and protected, as the app
    // does; only when asked, so no other caller's entries change. At most four labels, each new to the entry.
    for (const label of Array.isArray(emptySecretFields) ? emptySecretFields : []) {
      if (emptySecretFields.length > 4 || typeof label !== 'string' || !FIELD_LABEL_RE.test(label) || entry.fields.has(label)) {
        fail('broker_field_invalid', 'empty secret fields are up to four new labels of 1-64 word/dash/dot/space characters');
      }
      refuseAllowedOriginsField(label);
      if (agent === true) refuseAgentReserved(label);
      entry.fields.set(label, protectedOrEmpty(''));
    }
    // An agent-created entry's origin is the agent's choice, not the user's.
    if (agent === true) entry.fields.set(ORIGIN_PROVENANCE_FIELD, 'agent');
    return frozen({
      schema: APC_BROKER_VAULT_SCHEMA,
      entry: this.#descriptor(entry, customDescriptors),
      created: true,
    });
  }

  // Dedicated person-approval APIs. There is no agent operation for either API.
  // The KDBX field is a readable mirror only: imported fields are not approvals.
  setAllowedOrigins(entryId, origins, { agent = false, who, channel } = {}) {
    this.#requireOpen();
    if (agent) refuseAgentReserved(ALLOWED_ORIGINS_FIELD);
    if (channel !== 'broker-app' || typeof who !== 'string' || !who.trim()) {
      fail('broker_person_approval_required', 'Confirm allowed origins in the Broker app');
    }
    const canonical = canonicalApprovalOrigins(origins);
    return this.approveAllowedRelationships(entryId, canonical.map(origin => ({
      pageOrigin: origin, frameOrigin: origin, formOrigins: [origin],
    })), { who, channel, replace: true });
  }

  approveAllowedRelationships(entryId, relationships, { who, channel, agent = false, replace = false } = {}) {
    this.#requireOpen();
    if (agent || !['dialog', 'relay', 'broker-app'].includes(channel)
      || typeof who !== 'string' || !who.trim() || who.length > 128) {
      fail('broker_person_approval_required', 'A recorded person decision is required');
    }
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    if (!Array.isArray(relationships) || relationships.length > 32) {
      fail('broker_origin_invalid', 'Use at most 32 exact origin relationships');
    }
    const entry = this.#entryById(entryId);
    const entryOrigin = this.#plainField(entry, 'URL') ?? null;
    const when = new Date().toISOString();
    const decisions = relationships.map(relationship => ({
      who: who.trim(), channel, when, entryOrigin,
      relationship: canonicalApprovalRelationship(relationship),
    }));
    const previous = replace ? [] : this.#approvedOriginDecisions(entry);
    const byRelationship = new Map([...previous, ...decisions].map(decision => [JSON.stringify(decision.relationship), decision]));
    if (byRelationship.size > 32) fail('broker_origin_invalid', 'Use at most 32 exact origin relationships');
    this.#originDecisions[entryId] = [...byRelationship.values()];
    this.#changedOriginDecisions.add(entryId);
    const allowedOrigins = approvalOrigins(this.#originDecisions[entryId]);
    entry.fields.set(ALLOWED_ORIGINS_FIELD, JSON.stringify(allowedOrigins));
    entry.times.update();
    return frozen({ entryId, allowedOrigins, decisions: structuredClone(decisions) });
  }

  // A lock is authoritative only as a recorded Broker-app decision. Its KDBX
  // field is a mirror: an import, merge or generic field edit has no authority.
  setSiteLock(entryId, locked, { agent = false, who, channel } = {}) {
    this.#requireOpen();
    if (agent) refuseAgentReserved(SITE_LOCK_FIELD);
    if (channel !== 'broker-app' || typeof who !== 'string' || !who.trim() || who.length > 128) {
      fail('broker_person_approval_required', 'Confirm the site lock in the Broker app');
    }
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    if (typeof locked !== 'boolean') fail('broker_input_invalid', 'The site lock must be on or off');
    const entry = this.#entryById(entryId);
    const site = brokerLockSite(this.#plainField(entry, 'URL'));
    if (locked && !site) fail('broker_origin_invalid', 'Save a valid website before enabling the site lock');
    const decision = { locked, site: locked ? site : null, who: who.trim(), channel, when: new Date().toISOString() };
    this.#siteLockDecisions[entryId] = decision;
    this.#changedSiteLockDecisions.add(entryId);
    entry.fields.set(SITE_LOCK_FIELD, locked ? site : 'off');
    entry.times.update();
    return frozen({ entryId, siteLocked: locked, siteLockSite: decision.site, decision: structuredClone(decision) });
  }

  /** AGENTADDR01431: the person's "Hide from agent" switch on an address, an email, a phone number or a profile (its home
   *  and work address). A person's screen only, as the site lock: no agent operation reaches it, and `agent: true` is
   *  refused. On writes the plain mark; off removes it, so an entry that was never hidden and one un-hidden are the same. */
  setHideFromAgent(entryId, hidden, { agent = false, who, channel } = {}) {
    this.#requireOpen();
    if (agent) refuseAgentReserved(HIDE_FROM_AGENT_FIELD);
    if (channel !== 'broker-app' || typeof who !== 'string' || !who.trim() || who.length > 128) {
      fail('broker_person_approval_required', 'Change "Hide from agent" in the Broker app');
    }
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    if (typeof hidden !== 'boolean') fail('broker_input_invalid', '"Hide from agent" is on or off');
    const entry = this.#entryById(entryId);
    if (!AGENT_HIDE_TYPES.has(this.#descriptor(entry).type)) {
      fail('broker_type_invalid', 'only an address, an email, a phone number or a profile is hidden from the agent');
    }
    // Every spelling of the label goes (another tool's copy included), so "off" leaves nothing that could still hide.
    for (const label of [...entry.fields.keys()].filter(isHideFromAgentLabel)) entry.fields.delete(label);
    if (hidden) entry.fields.set(HIDE_FROM_AGENT_FIELD, 'on');
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, hiddenFromAgent: hidden });
  }

  #siteLockDecisionsPath() { return `${this.#filePath}.apc-site-lock-decisions.json`; }

  #readSiteLockDecisions() {
    try {
      const data = JSON.parse(readSideFile(this.#siteLockDecisionsPath()));
      if (data.schema !== 'apc-site-lock-decisions.v1' || data.vaultPath !== this.#filePath
        || !data.entries || typeof data.entries !== 'object' || Array.isArray(data.entries)) return {};
      // Path plus entry UUID owns the lock. A KDBX import may change the root
      // group UUID, but it cannot clear authority for a surviving entry.
      return data.entries;
    } catch { return {}; }
  }

  #saveSiteLockDecisions() {
    if (!this.#changedSiteLockDecisions.size) return;
    this.#syncSiteLockDecisions();
    const entries = { ...this.#siteLockDecisions };
    for (const entryId of this.#changedSiteLockDecisions) entries[entryId] = this.#siteLockDecisions[entryId];
    const file = this.#siteLockDecisionsPath();
    writeSideFile(file, JSON.stringify({ schema: 'apc-site-lock-decisions.v1', vaultPath: this.#filePath,
      databaseId: this.#db.getDefaultGroup().uuid.id, entries }));
    this.#siteLockDecisions = entries;
    this.#changedSiteLockDecisions.clear();
  }

  #validSiteLockDecision(decision) {
    return !!decision && typeof decision.locked === 'boolean' && decision.channel === 'broker-app'
      && typeof decision.who === 'string' && !!decision.who.trim() && decision.who.length <= 128
      && Number.isFinite(Date.parse(decision.when))
      && (decision.locked ? !!decision.site && brokerLockSite(decision.site) === decision.site : decision.site === null);
  }

  #syncSiteLockDecisions() {
    let stamp;
    try {
      const stat = statSync(this.#siteLockDecisionsPath(), { bigint: true });
      stamp = `${stat.ino}:${stat.size}:${stat.mtimeNs}`;
    } catch { return; } // An absent/unreadable mirror never clears an enabled lock.
    if (stamp === this.#siteLockDecisionsStamp) return;
    const disk = this.#readSiteLockDecisions();
    for (const [entryId, decision] of Object.entries(disk)) {
      // A pending local person decision owns this handle until its save. Other
      // handles' saved person decisions are visible synchronously before write.
      if (!this.#changedSiteLockDecisions.has(entryId) && this.#validSiteLockDecision(decision)) {
        this.#siteLockDecisions[entryId] = decision;
      }
    }
    this.#siteLockDecisionsStamp = stamp;
  }

  #approvedSiteLockDecision(entry) {
    this.#syncSiteLockDecisions();
    const decision = this.#siteLockDecisions[entry.uuid.id];
    return this.#validSiteLockDecision(decision) ? decision : null;
  }

  // 0.10.14 item 6 (a reviewer 00:10:17Z H1): a site lock never disappears silently. Where the vault's own mirror (the
  // entry's APC Site Lock field) says the entry is locked and no valid person decision can be read for it (the record is
  // missing, was written for another path to this vault, or names what no lock decision may name), the entry is LOCKED
  // to its saved site. Returns that site, or null when the mirror does not say locked or the entry has no saved site.
  #unreadableLockSite(entry, decision, origin) {
    if (decision !== null) return null;
    const mirror = this.#plainField(entry, SITE_LOCK_FIELD);
    if (typeof mirror !== 'string' || !mirror.trim() || mirror.trim().toLowerCase() === 'off') return null;
    return brokerLockSite(origin) ?? null;
  }

  /** How many entries are locked to their saved site only because their lock record could not be read (item 6). */
  unreadableLockRecords() {
    this.#requireOpen();
    return this.list().entries.filter(entry => entry.siteLockRecordUnreadable === true).length;
  }

  #originDecisionsPath() { return `${this.#filePath}.apc-origin-decisions.json`; }

  #readOriginDecisions() {
    try {
      const data = JSON.parse(readSideFile(this.#originDecisionsPath()));
      if (data.schema !== 'apc-origin-decisions.v1' || data.vaultPath !== this.#filePath
        || data.databaseId !== this.#db.getDefaultGroup().uuid.id || !data.entries || typeof data.entries !== 'object') return {};
      return data.entries;
    } catch { return {}; }
  }

  #saveOriginDecisions() {
    if (!this.#changedOriginDecisions.size) return;
    const entries = this.#readOriginDecisions();
    for (const entryId of this.#changedOriginDecisions) entries[entryId] = this.#originDecisions[entryId];
    const file = this.#originDecisionsPath();
    writeSideFile(file, JSON.stringify({ schema: 'apc-origin-decisions.v1', vaultPath: this.#filePath,
      databaseId: this.#db.getDefaultGroup().uuid.id, entries }));
    this.#originDecisions = entries;
    this.#changedOriginDecisions.clear();
  }

  #approvedOriginDecisions(entry) {
    const decisions = this.#originDecisions[entry.uuid.id];
    if (!Array.isArray(decisions) || decisions.length > 32) return [];
    const entryOrigin = this.#plainField(entry, 'URL') ?? null;
    return decisions.filter(decision => {
      if (decision.entryOrigin !== entryOrigin || typeof decision.who !== 'string' || !decision.who.trim()
        || !['dialog', 'relay', 'broker-app'].includes(decision.channel) || !Number.isFinite(Date.parse(decision.when))) return false;
      try { canonicalApprovalRelationship(decision.relationship); return true; } catch { return false; }
    });
  }

  // Private broker-only redaction input. Never place these values in descriptors,
  // replies or logs; the caller supplies them to the page-text sanitizer only.
  reviewRedactions(entryId, destination) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    // Unknown destination: omit sanitizer inputs rather than disclose locked values.
    try { siteLockDecision(this.#descriptor(entry), destination); } catch (error) {
      if (error.code === 'broker_site_locked') return [];
      throw error;
    }
    return [...new Set([...entry.fields.keys()].map(label => this.#plainField(entry, label))
      .filter(value => typeof value === 'string' && value.length > 0))];
  }

  /** Add a labeled custom field to an entry BY ID — the agent-extension
   *  surface the owner op and TUI both ride. Duplicate labels refuse.
   *  `agent: true` (owner agent ops only) refuses reserved labels. */
  addFieldToEntry(entryId, field, { agent = false } = {}) {
    this.#requireOpen();
    refuseAllowedOriginsField(field?.label);
    if (agent === true) refuseAgentReserved(field?.label);
    const entry = this.#entryById(entryId);
    const descriptor = this.addCustomField(entry, field);
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, ...descriptor });
  }

  /** Add a labeled custom field to an entry (the agent-extension surface). */
  addCustomField(entry, { label, value, secret = true }) {
    this.#requireOpen();
    refuseAllowedOriginsField(label);
    if (!label || !FIELD_LABEL_RE.test(label)) {
      fail('broker_field_invalid', 'field labels are 1-64 chars of word/dash/dot/space');
    }
    if (entry.fields.get(label) !== undefined) {
      fail('broker_field_exists', `field "${label}" already exists on this entry`);
    }
    const valueText = boundedString(value, 8_192, 'value');
    // Personal details never become plain KDBX custom fields, even when a
    // generic field editor or caller requests unprotected storage.
    if (this.#personalType(entry) || this.#keySecretField(entry, label)
      || (this.#plainField(entry, 'APC Type') === 'totp-seed' && /^(?:(?:totp|otp|authenticator)[\s_-]*)?(?:setup[\s_-]*)?(?:seed|secret|key)$/iu.test(label))) secret = true;
    entry.fields.set(label, secret ? protectedValue(valueText) : valueText);
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, field: label, secret: secret === true });
  }

  /**
   * Stamp a live-login proof: after credentials from this entry
   * authenticated against its origin, record the date (plain field —
   * dates are not secrets). Audit surfaces stale or absent stamps so a
   * silently-rotted credential is visible BEFORE it hits a live wall
   * (the GMG lesson, 2026-09-22: server rejections are generic and the
   * vault otherwise looks perfectly healthy).
   */
  markVerified(entryId) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    entry.fields.set('APC Verified', new Date().toISOString().slice(0, 10));
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId,
      verifiedAt: entry.fields.get('APC Verified') });
  }

  /** Record that an agent operation chose this entry's origin. The owner
   *  calls this for every agent-created entry; the TUI and imports never do.
   *  It is a plain, reserved field that agent operations cannot write. */
  markAgentOrigin(entryId) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    entry.fields.set(ORIGIN_PROVENANCE_FIELD, 'agent');
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, agentOrigin: true });
  }

  /** A person may adopt an agent-created entry only for its current exact
   * origin. The argument never establishes a new release destination. */
  adoptAgentOrigin(entryId, origin, { who, channel, agent = false } = {}) {
    this.#requireOpen();
    if (agent || !['dialog', 'relay', 'broker-app'].includes(channel)
      || typeof who !== 'string' || !who.trim() || who.length > 128) {
      fail('broker_person_approval_required', 'A recorded person decision is required');
    }
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    const entry = this.#entryById(entryId);
    const savedOrigin = this.#plainField(entry, 'URL') ?? null;
    if (this.#plainField(entry, ORIGIN_PROVENANCE_FIELD) !== 'agent'
      || !savedOrigin || !ORIGIN_RE.test(savedOrigin) || origin !== savedOrigin) {
      fail('broker_origin_invalid', 'Adoption requires this entry\'s exact saved origin');
    }
    entry.fields.set(ORIGIN_PROVENANCE_FIELD, `person:${savedOrigin}`);
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, origin: savedOrigin,
      adopted: true, who: who.trim(), channel });
  }

  /** Record owner-observed inbound capture provenance without retaining a value. */
  markCapturedField(entryId, field, origin) {
    this.#requireOpen();
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    const entry = this.#entryById(entryId);
    if (typeof field !== 'string' || !entry.fields.has(field) || !ORIGIN_RE.test(origin ?? '')) {
      fail('broker_input_invalid', 'Capture provenance requires an existing field and exact origin');
    }
    const previous = capturedFieldRecord(this.#plainField(entry, CAPTURED_FROM_FIELD)); // AGENTADDR01431: the blind marks of other fields stay
    previous[field] = origin;
    entry.fields.set(CAPTURED_FROM_FIELD, JSON.stringify(previous));
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, field, captured: true });
  }

  /** ADDRESSSAVE: mark an address, email or phone the broker saved from a submitted form as pending (broker.addressSave
   *  "ask"). The owner's own save path only: no agent operation reaches it. */
  markPendingSave(entryId) {
    this.#requireOpen();
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    const entry = this.#entryById(entryId);
    // The type as every descriptor reads it (no new raw read site).
    if (!ADDRESS_SAVE_TYPES.has(this.#descriptor(entry).type)) {
      fail('broker_type_invalid', 'only an address, an email or a phone number is saved pending');
    }
    entry.fields.set(PENDING_FIELD, PENDING_ADDRESS_SAVE);
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, pending: true });
  }

  /** ADDRESSSAVE: the person keeps a pending entry. A recorded person decision only, as adoptAgentOrigin. */
  acceptPendingEntry(entryId, { who, channel, agent = false } = {}) {
    this.#requireOpen();
    if (agent || !['dialog', 'relay', 'broker-app'].includes(channel)
      || typeof who !== 'string' || !who.trim() || who.length > 128) {
      fail('broker_person_approval_required', 'A recorded person decision is required');
    }
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    const entry = this.#entryById(entryId);
    if (!entry.fields.has(PENDING_FIELD)) fail('broker_state_invalid', 'entry is not pending');
    entry.fields.delete(PENDING_FIELD);
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, pending: false, who: who.trim(), channel });
  }

  /** ADDRESSSAVE: the id of a saved entry of this type (address, email or phone) that already holds every given value (each
   *  {label, value} by its schema label, compared as a person reads it: case, spacing and character width aside), or
   *  null. Values are compared inside custody; none is returned. */
  personalEntryMatching(type, fields) {
    this.#requireOpen();
    if (!ADDRESS_SAVE_TYPES.has(type) || !Array.isArray(fields) || fields.length < 1 || fields.length > 16
      || fields.some(field => typeof field?.label !== 'string' || typeof field?.value !== 'string')) {
      fail('broker_input_invalid', 'a duplicate check takes an address, email or phone type and its labelled values');
    }
    const same = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    // The entries of the type by the audited type reader; one read site, here, for the values compared (custody only:
    // a comparison, as audit() digests, never a release).
    return withVaultCustodyRead('personal duplicate check', () => {
      for (const candidate of this.entriesByType(type)) {
        // AGENTADDR01431 (ruling 3, and the routing seat's of 23:35Z): the match is made only on what the agent reads of
        // the entry (agentReadableLabels: the same pairs `values` is made from). The only caller is the agent's address
        // save (src/apc-broker-address-save.mjs), whose "duplicate" receipt with an entry's id tells the agent its words
        // are that entry's; so an entry the person hid, one locked to a site, a field stored blind (captured from a page
        // or by another blind route), and a second or tied label the listing leaves out never make it. Such words are
        // saved as a new entry instead, holding only what the agent itself typed. An entry that matches on fields the
        // agent could read is an ordinary duplicate, as before.
        const pairs = agentReadableLabels(candidate);
        if (pairs === null) continue;
        const entry = this.#entryById(candidate.id);
        // What the entry says by meaning (the one read site); a name kept as a given and a family name is said as one.
        const said = new Map();
        for (const [meaning, saved] of pairs) {
          const text = `${this.#plainField(entry, saved) ?? ''}`.trim();
          said.set(meaning, said.has(meaning) ? `${said.get(meaning)} ${text}` : text);
        }
        if (fields.every(({ label, value }) => said.has(label) && same(said.get(label)) === same(value))) return candidate.id;
      }
      return null;
    });
  }

  /** Entries whose title contains the substring — identity/account
   *  disambiguation when one origin serves several accounts (multiple
   *  Gmail identities, for example). Descriptor output only. */
  entriesByTitle(substr) {
    this.#requireOpen();
    const needle = boundedString(substr, 128, 'title substring').toLowerCase();
    return this.#allEntries()
      .filter(entry => (this.#plainField(entry, 'Title') ?? '').toLowerCase().includes(needle))
      .map(entry => this.#descriptor(entry));
  }

  /** Find the entries whose origin matches exactly (site association). */
  entriesByOrigin(origin) {
    this.#requireOpen();
    if (!ORIGIN_RE.test(origin ?? '')) {
      fail('broker_origin_invalid', 'origin must be one canonical https origin');
    }
    // Entries store full URLs (often with paths); refs carry the origin.
    // Match the entry whose URL is the origin itself or any path under it.
    const under = value => value === origin || value.startsWith(`${origin}/`);
    return this.#allEntries()
      .filter(entry => under(this.#plainField(entry, 'URL') ?? '')
        || (Array.isArray(entry.urls) && entry.urls.some(u => under(`${u}`))))
      .map(entry => this.#descriptor(entry));
  }

  /** Update an entry's metadata; move it between folders when asked.
   *  `agent: true` (owner agent ops only) may retitle only an entry the agent
   *  itself created: a person's entry keeps the title the approval dialog shows. */
  updateEntry(entryId, { title, folder, notes } = {}, { agent = false } = {}) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    if (agent === true && title !== undefined && this.#plainField(entry, ORIGIN_PROVENANCE_FIELD) !== 'agent') {
      refuseAgentReserved('Title');
    }
    if (title !== undefined) entry.fields.set('Title', protectedValue(boundedString(title, 128, 'title')));
    if (notes !== undefined) entry.fields.set('Notes', protectedValue(notes));
    if (folder !== undefined) {
      const target = this.ensureFolder(folder);
      this.#db.move(entry, target);
    }
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entry: this.#descriptor(entry), updated: true });
  }

  /** Set an EXISTING field's value (title/label preserved).
   *  `agent: true` (owner agent ops only) refuses URL, Title and APC fields. */
  // 0.10.14 item 2: a replaced protected value is kept in the entry's history (as rotatePassword and a store with
  // replace keep it), whoever replaces it: an agent's brokerUpdateField, the Broker app's edit sheet, an import. The
  // value is never decoded for it: a protected or secret field that is not empty is pushed. (The private store pushes
  // its own, HISTORY_PUSHED, so it is never pushed twice.)
  updateField(entryId, label, value, { secret, agent = false, [HISTORY_PUSHED]: pushed = false, [ROTATION_WRITE]: rotation = false } = {}) {
    this.#requireOpen();
    boundedString(label, 64, 'label');
    refuseAllowedOriginsField(label);
    if (agent === true) refuseAgentReserved(label);
    const entry = this.#entryById(entryId);
    const previous = entry.fields.get(label);
    if (previous === undefined) {
      fail('broker_field_absent', `field "${label}" does not exist — use addFieldToEntry`);
    }
    const valueText = boundedString(value, 8_192, 'value');
    if (this.#personalType(entry) || this.#keySecretField(entry, label)
      || (this.#plainField(entry, 'APC Type') === 'totp-seed' && /^(?:(?:totp|otp|authenticator)[\s_-]*)?(?:setup[\s_-]*)?(?:seed|secret|key)$/iu.test(label))) secret = true;
    const wasProtected = previous instanceof kdbxweb.ProtectedValue;
    const previousEmpty = typeof previous?.byteLength === 'number' ? previous.byteLength === 0 : String(previous).length === 0;
    if (pushed !== true && (wasProtected || secret !== false) && !previousEmpty) this.#pushHistory(entry);
    entry.fields.set(label, secret === false && !(wasProtected && previousEmpty) ? valueText : protectedValue(valueText));
    if (!rotation) entry.customData?.delete(enrolledFieldKey(label));
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, field: label, updated: true });
  }

  /**
   * Health audit — digests only, values never materialize outside this
   * process: reused passwords surface as sha256 collisions; weakness is
   * a charset/length estimate; staleness rides modification times.
   */
  audit() {
    this.#requireOpen();
    const { createHash } = require('node:crypto');
    const byDigest = new Map();
    const entries = [];
    for (const entry of this.#allEntries()) {
      const type = this.#plainField(entry, 'APC Type');
      // KeePass-family entries carry no APC Type; anything holding a
      // Password field is a login for audit purposes (interop: their
      // tools write plain fields, ours typed — both audited alike).
      const hasPassword = entry.fields.get('Password') !== undefined;
      if (type === null ? !hasPassword : (type !== 'login' && type !== 'signup-pending')) continue;
      const password = this.#plainField(entry, 'Password');
      const username = this.#plainField(entry, 'UserName');
      const item = {
        id: entry.uuid.id,
        title: this.#plainField(entry, 'Title'),
        origin: brokerDisplaySite(this.#plainField(entry, 'URL')),
        type,
        hasUsername: username !== null,
        hasMfaSeed: [...entry.fields.keys()].some(label => /^otp$|totp|mfa|authenticator|2fa/iu.test(label)),
        weak: false, reused: false,
        // kdbxweb's field is lastModTime (lastModificationTime never existed).
        modifiedAt: entry.times.lastModTime?.toISOString?.() ?? null,
      };
      if (password !== null && password.length > 0) {
        const classes = [/[a-z]/u, /[A-Z]/u, /[0-9]/u, /[^a-zA-Z0-9]/u]
          .filter(re => re.test(password)).length;
        // ~entropy floor: length * log2 of the effective alphabet.
        const alphabetBits = Math.log2([26, 26, 10, 33].slice(0, Math.max(2, classes)).reduce((a, b) => a + b, 0));
        if (password.length < 12 || password.length * alphabetBits < 60) item.weak = true;
        const digest = createHash('sha256').update(password).digest('hex');
        byDigest.set(digest, [...(byDigest.get(digest) ?? []), item.id]);
      } else {
        item.weak = true; // a login with no password at all
      }
      entries.push(item);
    }
    const reusedIds = new Set([...byDigest.values()].filter(ids => ids.length > 1).flat());
    for (const item of entries) if (reusedIds.has(item.id)) item.reused = true;
    const now = Date.now();
    for (const item of entries) {
      // Absent timestamps are unknown, not stale.
      if (!item.modifiedAt) continue;
      const modified = Date.parse(item.modifiedAt);
      if (Number.isFinite(modified) && now - modified > 180 * 86_400_000) item.stale = true;
    }
    for (const item of entries) {
      item.verifiedAt = this.#plainField(this.#entryById(item.id), 'APC Verified');
      if (item.verifiedAt === null) item.verification = 'never-proven';
      else {
        const days = (Date.now() - Date.parse(item.verifiedAt)) / 86_400_000;
        item.verification = days > 180 ? 'stale-proof' : days > 90 ? 'aging-proof' : 'proven';
      }
    }
    return frozen({
      schema: APC_BROKER_VAULT_SCHEMA,
      summary: frozen({
        logins: entries.length,
        weak: entries.filter(e => e.weak).length,
        reused: entries.filter(e => e.reused).length,
        stale: entries.filter(e => e.stale ?? false).length,
        withoutMfa: entries.filter(e => !e.hasMfaSeed).length,
        unproven: entries.filter(e => e.verification === 'never-proven').length,
        staleProof: entries.filter(e => e.verification === 'stale-proof').length,
      }),
      entries: Object.freeze(entries.map(item => Object.freeze(item))),
    });
  }

  /** Remove an entry (to the recycle bin when one exists). */
  removeEntry(entryId) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    // kdbxweb decides: with a Recycle Bin (KeePass meta: enabled + a bin
    // group — KeeVault's vaults have one) the entry MOVES there; without
    // one it is deleted for good. Binned entries are excluded from every
    // lookup either way. (The second argument is ignored by kdbxweb.)
    this.#db.remove(entry, true);
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, removed: entryId });
  }

  // 0.10.14 item 5 (a reviewer 23:49:42Z P1): an agent changes, adds to or removes only an entry an agent created that
  // the person has not adopted (adoption makes it the person's: its provenance reads person:<origin>). The owner's four
  // agent ops (brokerUpdateField, brokerUpdateEntry, brokerAddField, brokerRemoveEntry) ask this first, before anything
  // changes; the kept narrow paths (a captured secret stored as a new field of the entry saved for that page, a
  // regenerated engine password, the verified mark, the broker's own passkey, a reviewed login update) have their own rules.
  refuseAgentChange(entryId) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    if (this.#descriptor(entry).adoptedOrigin || !this.#agentOwned(entry)) {
      fail('broker_person_entry', 'a person stored this entry; direct edits require a supported login change');
    }
    return frozen({ entryId, agentMade: true });
  }

  /** Whether removeEntry lands in a Recycle Bin rather than deleting. */
  hasRecycleBin() {
    this.#requireOpen();
    return Boolean(this.#db.meta.recycleBinEnabled && this.#db.meta.recycleBinUuid);
  }

  // Recycle Bin — a human surface only. Binned entries never resolve
  // refs, reveal values, or appear in list(); these two calls exist so
  // the TUI can show the bin and put an entry back.
  #recycleBinGroup() {
    const uuid = this.#db.meta.recycleBinUuid;
    return uuid ? this.#db.getGroup(uuid) ?? null : null;
  }

  #binnedEntries() {
    const bin = this.#recycleBinGroup();
    const out = [];
    const walk = group => {
      out.push(...group.entries.filter(entry => !this.#privateDocument(entry)));
      for (const child of group.groups) walk(child);
    };
    if (bin) walk(bin);
    return out;
  }

  // Where a binned entry goes back to: the folder it was deleted from
  // (kdbxweb records it; KDBX 4.1 persists it), else the vault root.
  #restoreTarget(entry) {
    const bin = this.#recycleBinGroup();
    const previous = entry.previousParentGroup ? this.#db.getGroup(entry.previousParentGroup) : null;
    if (previous && !(bin && this.#isAncestor(bin, previous))) return previous;
    return this.#db.getDefaultGroup();
  }

  #pathOf(group) {
    const segments = [];
    for (let walk = group; walk && walk !== this.#db.getDefaultGroup(); walk = walk.parentGroup) {
      segments.unshift(walk.name);
    }
    return segments.join('/');
  }

  /** Binned entries as descriptors (never values), each with the folder
   *  a restore returns it to and when it was binned. */
  listRecycleBin() {
    this.#requireOpen();
    return frozen({
      schema: APC_BROKER_VAULT_SCHEMA,
      entries: Object.freeze(this.#binnedEntries().map(entry => frozen({
        ...this.#descriptor(entry),
        folder: this.#pathOf(this.#restoreTarget(entry)),
        deletedAt: entry.times.locationChanged?.toISOString?.() ?? null,
      }))),
    });
  }

  /** Put a binned entry back where it was deleted from (or the root). */
  restoreEntry(entryId) {
    this.#requireOpen();
    const entry = this.#binnedEntries().find(candidate => candidate.uuid.id === entryId);
    if (!entry) fail('broker_entry_absent', 'no binned entry with that id');
    this.#db.move(entry, this.#restoreTarget(entry));
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, restored: entryId, folder: this.#folderOf(entry) });
  }

  /** Entries of one typed convention — identity lookup, audits. */
  entriesByType(type) {
    this.#requireOpen();
    if (!ENTRY_TYPES.has(type)) {
      fail('broker_type_invalid', 'entry type is not a known convention');
    }
    return this.#allEntries()
      .filter(entry => this.#plainField(entry, 'APC Type') === type)
      .map(entry => this.#descriptor(entry));
  }

  /**
   * Complete a signup-pending entry: the site accepted the generated
   * credentials, so the entry graduates to a login — carrying any
   * server-issued secrets as labeled custom fields. The generated
   * password stays exactly where it was (it IS the login now).
   */
  completeSignup(entryId, { fields, agent = false } = {}) {
    this.#requireOpen();
    for (const field of fields ?? []) {
      refuseAllowedOriginsField(field?.label);
      if (agent === true) refuseAgentReserved(field?.label);
    }
    const entry = this.#entryById(entryId);
    if (this.#plainField(entry, 'APC Type') !== 'signup-pending') {
      fail('broker_state_invalid', 'entry is not signup-pending');
    }
    entry.fields.set('APC Type', 'login');
    const added = [];
    for (const field of fields ?? []) {
      added.push(this.addCustomField(entry, field));
    }
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA,
      entry: this.#descriptor(entry, added), completed: true });
  }

  /** Resolve one field's VALUE — the only value-exiting accessor, built
   *  for the custody path: callers pass an entry id and a field label. */
  revealValue(entryId, fieldLabel, destination, custody) {
    this.#requireOpen();
    boundedString(fieldLabel, 64, 'fieldLabel');
    // PASSKEYTRUST (I1): a passkey's private key leaves only through the passkey op's own read.
    if (custody !== PASSKEY_RECORD_READ) refusePasskeyKeyField(fieldLabel);
    const entry = this.#entryById(entryId);
    // The actual accessor refuses missing page evidence, even if a caller skipped preflight.
    if (typeof destination === 'string') destination = undefined;
    const descriptor = this.#descriptor(entry);
    siteLockDecision(descriptor, destination);
    const value = entry.fields.get(fieldLabel);
    // A TOTP seed is never a generic vault value. Only the broker's gated
    // derivation path receives the process-local custody mark; all terminal,
    // extension, identity, TUI and generic broker callers fail before bytes
    // are decoded. Non-secret TOTP metadata remains descriptor-readable.
    if (descriptor.type === 'totp-seed' && isProtectedField(value) && custody !== TOTP_SEED_DERIVE) {
      fail('broker_totp_seed_unreleasable', 'A TOTP seed may only be used inside the broker code-derivation path.');
    }
    if (value === undefined) fail('broker_field_absent', `field "${fieldLabel}" does not exist`);
    const text = typeof value?.getText === 'function' ? value.getText() : String(value);
    if (destination?.pageOrigin && descriptor.type === 'card' && descriptor.capturedFields.includes(fieldLabel)
      && !Object.hasOwn(descriptor.confirmedFields ?? {}, fieldLabel) && !compatibleSavedCardPart(descriptor, fieldLabel, text)) {
      fail('broker_personal_field_invalid', 'The saved field conflicts with the selected card part.');
    }
    if (destination?.kind === 'terminal-fd3' && isProtectedField(value))
      return this.#fd3Value(entry, fieldLabel, text);
    return text;
  }

  #fd3Value(entry, label, text) {
    const entryId = entry.uuid.id;
    const operation = entry.customData?.get(enrolledFieldKey(label))?.value;
    const enrolled = operation === undefined ? null : this.#enrollmentRecord(operation);
    const enrolledHere = enrolled?.entryId === entryId && enrolled.label === label;
    if (enrolledHere) {
      const original = Buffer.from(text, 'base64url');
      let matches = false;
      try {
        matches = original.toString('base64url') === text && enrolled.tag === this.#enrollmentTag(entryId, label, operation, original);
        if (matches) return original;
      } finally {
        if (!matches) original.fill(0);
      }
    }
    // A foreign edit can leave either marker behind. Match the current protected field
    // against the authenticated rotation version before decoding it.
    const record = entry.customData?.get(rotationRecordKey(label))?.value;
    if (record === undefined) return text;
    let current;
    try { current = readRotationOperations(record).at(-1); }
    catch (error) {
      if (error?.code === 'rotation_conflict') return text;
      throw error;
    }
    if (current && (enrolledHere || current.encoding === 'raw32')
      && recordedRotationFieldMatches(text, entryId, label, current)) return decodeRotationField(text, current.encoding);
    return text;
  }

  /** 0.10.14 item 8 (LOCKED-VALUE-MASKING-FIX.md §4): the reply scrub's own read. Whatever the engine typed into a
   *  page is masked wherever a page shows it back, so the scrub must know the value even where the site lock refuses
   *  a RELEASE (a lock decides where a value may go, never whether it is hidden). This read releases nothing: the owner
   *  compares its result with reply text inside the process and drops it. It is never reached by an op, and nothing it
   *  returns flows into a reply, a journal, a log or an error (its refusals carry no value). revealValue is unchanged:
   *  every release still passes the lock. Its call sites are pinned (tests/sitelock35-release-static.test.mjs). */
  scrubRead(entryId, fieldLabel) {
    this.#requireOpen();
    boundedString(fieldLabel, 64, 'fieldLabel');
    const entry = this.#entryById(entryId);
    const value = entry.fields.get(fieldLabel);
    if (value === undefined) fail('broker_field_absent', `field "${fieldLabel}" does not exist`);
    return withVaultCustodyRead('reply scrub', () => (typeof value?.getText === 'function' ? value.getText() : String(value)));
  }

  /** Whether a field holds no value — answered from its length alone, so
   *  the value is never decrypted (the TUI draws empty rows as "—"). */
  fieldIsEmpty(entryId, fieldLabel) {
    this.#requireOpen();
    const value = this.#entryById(entryId).fields.get(fieldLabel);
    if (value === undefined) return true;
    return typeof value?.byteLength === 'number' ? value.byteLength === 0 : String(value).length === 0;
  }

  /** AGENTADDR01431 (owner, 4 Dec 2026): what an agent may read of this entry, { meaning: text }, or null: the fields of an
   *  address, an email or a phone item and a profile's home and work address, unless the person hid the entry. Every test
   *  is made here on the vault's own descriptor (agentReadableLabels, src/apc-broker-personal-policy.mjs), and no caller
   *  names a field, so nothing else of any entry is read through this. A value is given as it is stored; an empty one
   *  and one longer than an address part are left out. */
  agentReadableValues(entryId) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    const pairs = agentReadableLabels(this.#descriptor(entry));
    if (pairs === null) return null;
    const values = {};
    withVaultCustodyRead('agent-readable address', () => {
      for (const [meaning, label] of pairs) {
        const value = entry.fields.get(label);
        const text = typeof value?.getText === 'function' ? value.getText() : `${value ?? ''}`;
        if (!text.trim() || text.length > AGENT_VALUE_MAX) continue;
        // Two labels for one meaning are a name's two parts (ruling 5): said one after the other, as a fill types them.
        const said = values[meaning] === undefined ? text : `${values[meaning].trim()} ${text.trim()}`;
        if (said.length <= AGENT_VALUE_MAX) values[meaning] = said;
      }
    });
    return Object.keys(values).length ? frozen(values) : null;
  }

  // PROFILES35: a profile's documents are its KDBX attachments, named by slot (src/pure/profile-schema.mjs).
  // Person surfaces only (the app, the TUI): no agent operation stores or removes a document.
  // PROFILES35 fix round 4: a profile's removals and re-adds are an event log in its closed protected marker
  // (src/pure/profile-schema.mjs). A key's state is its latest event across the entry and every history copy; every
  // save applies it after any merge (#applyProfilePurgeMarkers), whoever wrote it. Removing drops the attachment by name
  // in the current entry; a history copy drops a reference only where both the name and the bytes match.
  #profileMarker(entry) {
    return parseProfileMarker(withVaultCustodyRead('profile purge marker', () => this.#plainField(entry, PROFILE_PURGED_FIELD)));
  }

  #setProfileMarker(entry, events) {
    if (events.length) entry.fields.set(PROFILE_PURGED_FIELD, kdbxweb.ProtectedValue.fromString(profileMarkerText(events)));
    else entry.fields.delete(PROFILE_PURGED_FIELD);
  }

  #profileEvents(entry) {
    return latestProfileEvents(this.#profileMarker(entry), ...(entry.history ?? []).map(old => this.#profileMarker(old)));
  }

  // One event for one document. Fix round 6: the event's time and the entry's time are set here, in one step, to one
  // whole second strictly after the entry's previous version and every event it carries (nextProfileEventAt); nothing
  // resets the entry's time afterwards. Returns whether an event was written.
  #noteProfileEvent(entry, name, hash, state) {
    const events = this.#profileEvents(entry);
    const key = profileDocumentKey(name, hash);
    if (state === 'restored' && !events.some(row => row.k === key)) return false;
    // Delta 6 P2 (d): past the entry's own time and every history copy's, in whole seconds.
    const before = Math.max(entry.times.lastModTime?.getTime?.() ?? 0, ...(entry.history ?? []).map(old => old.times?.lastModTime?.getTime?.() ?? 0));
    const at = nextProfileEventAt(events, before, Date.now());
    this.#setProfileMarker(entry, latestProfileEvents(events, [{ k: key, s: state, at }]));
    entry.times.lastModTime = new Date(at);
    return true;
  }

  // Round 7 (delta 7 P2): with History disabled, kdbxweb's merge keeps one side's entry and no history copy of the
  // other, so a removal recorded only on the losing side was lost. Before any merge, each profile on both sides carries
  // the union of both sides' events (latest per key, a tie to removed); entry times are untouched.
  #unionProfileMarkers(base, local) {
    const profiles = db => new Map([...db.getDefaultGroup().allEntries()]
      .filter(entry => isProfileType(this.#plainField(entry, 'APC Type'))).map(entry => [entry.uuid.id, entry]));
    const theirs = profiles(base);
    for (const [id, mine] of profiles(local)) {
      const other = theirs.get(id);
      if (!other) continue;
      const events = latestProfileEvents(this.#profileEvents(mine), this.#profileEvents(other));
      if (!events.length) continue;
      for (const entry of [mine, other]) {
        if (profileMarkerText(this.#profileMarker(entry)) !== profileMarkerText(events)) this.#setProfileMarker(entry, events);
      }
    }
  }

  // A later edit stamps the entry from the clock, which may sit behind its newest event; the entry is lifted back to
  // that event before any merge and before any write, so the copy that carries the event stays the newer one.
  #liftProfileTimes(db) {
    for (const entry of db.getDefaultGroup().allEntries()) {
      if (!isProfileType(this.#plainField(entry, 'APC Type'))) continue;
      const floor = profileEntryFloor(this.#profileEvents(entry));
      if ((entry.times.lastModTime?.getTime?.() ?? 0) < floor) entry.times.lastModTime = new Date(floor);
    }
  }

  #touchProfile(entry) {
    entry.times.update();
    const floor = profileEntryFloor(this.#profileEvents(entry));
    if ((entry.times.lastModTime?.getTime?.() ?? 0) < floor) entry.times.lastModTime = new Date(floor);
  }

  #purgeProfileDocument(entry, name) {
    const held = entry.binaries.get(name);
    const hash = typeof held?.hash === 'string' ? held.hash : null;
    entry.binaries.delete(name);
    const key = profileDocumentKey(name, hash);
    for (const old of entry.history ?? []) {
      for (const [label, value] of [...old.binaries]) if (profileDocumentKey(label, value?.hash) === key) old.binaries.delete(label);
    }
    return this.#noteProfileEvent(entry, name, hash, 'removed');
  }

  // Before any write, after any merge: every profile's removed keys leave the entry and every history copy; the current
  // entry keeps the merged log, pruned (pruneProfileEvents). Other KeePass tools ignore the marker (a residual).
  #applyProfilePurgeMarkers(db) {
    let touched = false;
    const now = Date.now();
    for (const entry of db.getDefaultGroup().allEntries()) {
      if (!isProfileType(this.#plainField(entry, 'APC Type'))) continue;
      const copies = [entry, ...(entry.history ?? [])];
      const events = this.#profileEvents(entry);
      if (!events.length && !entry.fields.has(PROFILE_PURGED_FIELD)) continue;
      const removed = removedProfileKeys(events);
      const held = new Set();
      for (const copy of copies) {
        for (const [label, value] of [...copy.binaries]) {
          const key = profileDocumentKey(label, value?.hash);
          if (removed.has(key)) { copy.binaries.delete(label); touched = true; } else held.add(key);
        }
      }
      const kept = pruneProfileEvents(events, held, now);
      if (profileMarkerText(this.#profileMarker(entry)) !== profileMarkerText(kept)) { this.#setProfileMarker(entry, kept); touched = true; }
    }
    if (touched) db.cleanup({ binaries: true });
  }

  #profileEntry(entryId) {
    const entry = this.#entryById(entryId);
    // The type through the audited descriptor, not a raw field read.
    if (this.#descriptor(entry).type !== PROFILE_TYPE) fail('broker_profile_absent', 'no profile with that id');
    return entry;
  }

  #protectedDocumentBinary(bytes) {
    return this.#db.createBinary(kdbxweb.ProtectedValue.fromBinary(bytes));
  }

  async setProfileDocument(entryId, { document, name, mimeType, bytes } = {}) {
    this.#requireOpen();
    const entry = this.#profileEntry(entryId);
    const slot = document === undefined ? null : profileDocument(document);
    if (document !== undefined && !slot) fail('broker_document_invalid', 'unknown document slot');
    const type = String(mimeType ?? '').toLowerCase();
    if (slot && !slot.accept.includes(type)) fail('broker_document_type', `${slot.title} takes ${slot.accept.join(', ')}`);
    const stored = slot ? profileDocumentName(slot.id, type) : boundedString(name, 128, 'name');
    if (!stored || /[\x00-\x1f\x7f/\\]/u.test(stored)) fail('broker_document_invalid', 'a document needs a plain file name');
    if (!slot && profileDocumentOf(stored)) fail('broker_document_invalid', 'that name belongs to a document slot; choose the slot');
    const data = bytes instanceof Uint8Array ? bytes : null;
    if (!data || data.byteLength === 0 || data.byteLength > MAX_PROFILE_DOCUMENT_BYTES) {
      fail('broker_document_size', `a document is 1 byte to ${MAX_PROFILE_DOCUMENT_BYTES / 1024 / 1024} MB`);
    }
    const binary = await this.#protectedDocumentBinary(data);
    // A slot holds one file: replacing a JPEG with a PDF must not leave both.
    let replaced = false;
    if (slot) for (const existing of [...entry.binaries.keys()]) if (profileDocumentOf(existing) === slot.id) replaced = this.#purgeProfileDocument(entry, existing) || replaced;
    // An Other document given again under its own name replaces it: the old bytes go the same way.
    if (!slot && entry.binaries.has(stored)) replaced = this.#purgeProfileDocument(entry, stored) || replaced;
    entry.binaries.set(stored, binary);
    // The same bytes given again under the same name are wanted again: a re-add is a later event than the removal.
    const noted = this.#noteProfileEvent(entry, stored, binary.hash, 'restored') || replaced;
    // A replaced scan must not stay in the file unreferenced.
    this.#db.cleanup({ binaries: true });
    // An event already set the entry's time; a plain add stamps it from the clock, never behind an event it carries.
    if (!noted) this.#touchProfile(entry);
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, document: slot?.id ?? null, name: stored, bytes: data.byteLength });
  }

  removeProfileDocument(entryId, name) {
    this.#requireOpen();
    const entry = this.#profileEntry(entryId);
    if (!entry.binaries.has(name)) fail('broker_document_absent', 'no document with that name');
    // The removal's event set the entry's time; no reset follows (fix round 6).
    this.#purgeProfileDocument(entry, name);
    this.#db.cleanup({ binaries: true });
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, removed: name });
  }

  // The bytes of one document, for the broker's upload port only; a person's surface saves a copy the same way.
  profileDocumentBytes(entryId, name, destination) {
    this.#requireOpen();
    const entry = this.#profileEntry(entryId);
    if (typeof destination === 'string') destination = undefined;
    siteLockDecision(this.#descriptor(entry), destination);
    const binary = entry.binaries.get(name);
    if (binary === undefined) fail('broker_document_absent', 'no document with that name');
    const value = binary?.value ?? binary;
    const bytes = typeof value?.getBinary === 'function' ? value.getBinary() : value instanceof ArrayBuffer ? new Uint8Array(value) : null;
    if (!bytes) fail('broker_document_absent', 'the document has no stored bytes');
    return { name, mimeType: profileMimeOf(name), bytes: new Uint8Array(bytes) };
  }

  /** Descriptive listing — titles, origins, labels, protection flags. No values. */
  list() {
    this.#requireOpen();
    const folders = [];
    const walkFolder = (group, prefix) => {
      for (const child of group.groups) {
        if (this.#db.meta.recycleBinUuid
          && child.uuid.id === this.#db.meta.recycleBinUuid.id) continue;
        const name = prefix ? `${prefix}/${child.name}` : child.name;
        folders.push(name);
        walkFolder(child, name);
      }
    };
    walkFolder(this.#db.getDefaultGroup(), '');
    return frozen({
      schema: APC_BROKER_VAULT_SCHEMA,
      folders,
      entries: this.#allEntries().map(entry => this.#descriptor(entry)),
    });
  }

  // Exclude these before *any* broker lookup, including exact UUID and
  // recycle-bin lookups. A missing/edited type alone must not promote an
  // image to an inline profile attachment or login.
  #privateDocument(entry) {
    return entry.fields.has(DOCUMENT_KIND_FIELD) || isDocumentType(this.#plainField(entry, 'APC Type'));
  }

  #allEntries({ includeDocuments = false } = {}) {
    const out = [];
    const walk = group => {
      for (const entry of group.entries) if (includeDocuments || !this.#privateDocument(entry)) out.push(entry);
      for (const child of group.groups) {
        // The recycle bin is not part of the active surface: trashed
        // entries must not resolve refs or appear in listings.
        if (this.#db.meta.recycleBinUuid
          && child.uuid.id === this.#db.meta.recycleBinUuid.id) continue;
        walk(child);
      }
    };
    walk(this.#db.getDefaultGroup());
    return out;
  }

  #plainField(entry, label) {
    const value = entry.fields.get(label);
    if (value === undefined) return null;
    return withVaultMetadataRead(label, () => typeof value?.getText === 'function' ? value.getText() : String(value));
  }

  // PROFILES35 round 8 (delta 8 P3): a personal type written by another tool with spaces or capitals (" Profile ", " Email ",
  // "CARD") is forced protected as its trimmed form is.
  // TABS15: a key's own secret field (KEY_SECRET_FIELDS) on an entry of that key type.
  #keySecretField(entry, label) {
    const type = String(this.#plainField(entry, 'APC Type') ?? '').trim().toLowerCase();
    return Object.hasOwn(KEY_SECRET_FIELDS, type) && KEY_SECRET_FIELDS[type] === label;
  }

  #personalType(entry) {
    return personalEntryType(this.#plainField(entry, 'APC Type')) !== null;
  }

  #entryById(id, options) {
    const entry = this.#allEntries(options).find(candidate => candidate.uuid.id === id);
    if (!entry) fail('broker_entry_absent', 'no entry with that id');
    return entry;
  }

  #descriptor(entry, extraFields) {
    guardVaultEntryReads(entry);
    const siteLockDecision = this.#approvedSiteLockDecision(entry);
    const fields = [];
    for (const [label, value] of entry.fields) {
      if (label === 'Title' || label === 'URL' || label === SITE_LOCK_FIELD || label === ORIGIN_PROVENANCE_FIELD || label === CAPTURED_FROM_FIELD || label === CONFIRMED_FIELDS_FIELD || isAgentProposedUrlField(label)
        || label === PROFILE_PURGED_FIELD || label === PENDING_FIELD) continue;
      if (isHideFromAgentLabel(label)) continue; // AGENTADDR01431: the switch is said below, never listed as a field (any spelling)
      fields.push({ label, protected: isProtectedField(value) });
    }
    // Display-safe identity: the email's domain is not a secret; the
    // local part is. Masked on the value side so the TUI list never
    // carries raw usernames.
    const username = withVaultCustodyRead('masked username descriptor', () => this.#plainField(entry, 'UserName'));
    let usernameMasked = null;
    // KeePass-family entries carry an EMPTY UserName by default: no mask.
    if (username !== null && username.length > 0) {
      const at = username.indexOf('@');
      usernameMasked = at > 0
        ? `${username.slice(0, 1)}***@${username.slice(at + 1)}`
        : `${username.slice(0, 1)}***`;
    }
    // One read of the type serves the type and a profile's documents.
    // Round 7 (delta 7 P3): a profile is read as the purge reads it (isProfileType); every other type as main.
    const rawType = this.#plainField(entry, 'APC Type');
    // CARDTYPECASE: a personal type is described as the vault reads it ('CARD', ' Card ': card), so every release gate sees it.
    const apcType = isProfileType(rawType) ? PROFILE_TYPE : personalEntryType(rawType) ?? rawType;
    const origin = this.#plainField(entry, 'URL') ?? (Array.isArray(entry.urls) ? entry.urls[0] ?? null : null);
    const unreadableLockSite = this.#unreadableLockSite(entry, siteLockDecision, origin);
    const type = ['local.keeweb.keevault.identity.v1', 'local.keeweb.keevault.browser-preferences.v1'].some(key => entry.customData?.get(key)?.value === '1')
      ? 'address' : apcType;
    // AGENTADDR01431: the person's "Hide from agent" switch, said only where it is on; every other descriptor keeps its shape.
    // Read closed: hidden unless the field is absent or every copy of it says exactly "off" (see HIDE_FROM_AGENT_FIELD).
    const hideLabels = AGENT_HIDE_TYPES.has(type) ? [...entry.fields.keys()].filter(isHideFromAgentLabel) : [];
    const blindFields = !AGENT_HIDE_TYPES.has(type) ? [] : Object.entries(capturedFieldRecord(this.#plainField(entry, CAPTURED_FROM_FIELD)))
      .filter(([label, mark]) => mark === BLIND_STORE_MARK && entry.fields.has(label)).map(([label]) => label);
    const hiddenFromAgent = hideLabels.length > 0 && withVaultCustodyRead('hide-from-agent descriptor', () =>
      !hideLabels.every(label => `${this.#plainField(entry, label) ?? ''}`.trim().toLowerCase() === 'off'));
    const confirmedFields = type === 'card' && entry.fields.has(CONFIRMED_FIELDS_FIELD)
      ? withVaultCustodyRead('confirmed-fields descriptor', () => this.#confirmedFields(entry)) : null;
    return frozen({
      id: entry.uuid.id,
      // KeePass-family tools store Title (and UserName) as PLAIN strings;
      // ours store protected. #plainField reads either.
      title: this.#plainField(entry, 'Title') ?? '',
      origin,
      // True when an agent operation created or changed this entry's origin.
      // Binding ON applies the agent-origin restrictions; OFF treats this as
      // informational provenance and retains it in reviewer/person prompts.
      agentOrigin: this.#plainField(entry, ORIGIN_PROVENANCE_FIELD) === 'agent',
      adoptedOrigin: adoptedOriginOf(this.#plainField(entry, ORIGIN_PROVENANCE_FIELD)),
      capturedFields: Object.freeze(Object.keys(capturedFieldOrigins(this.#plainField(entry, CAPTURED_FROM_FIELD)))
        .filter(label => entry.fields.has(label))),
      // CARDFIX1212: meanings the person confirmed and that still stand ({ field: meaning }); said only where there are any.
      ...(confirmedFields ? { confirmedFields } : {}),
      // AGENTADDR01431: fields stored blind (see #noteStoredBlind), said only where there are any; every other descriptor keeps its shape.
      ...(blindFields.length ? { blindFields: Object.freeze(blindFields) } : {}),
      canRemember: !this.#readOnly,
      // Lock facts exist only on locked entries; unlocked descriptors keep main's shape.
      ...(siteLockDecision?.locked === true ? { siteLocked: true, siteLockSite: siteLockDecision.site,
        siteLockDecision: structuredClone(siteLockDecision) }
        : unreadableLockSite !== null ? { siteLocked: true, siteLockSite: unreadableLockSite, siteLockRecordUnreadable: true } : {}),
      allowedOrigins: approvalOrigins(this.#approvedOriginDecisions(entry)),
      allowedRelationships: structuredClone(this.#approvedOriginDecisions(entry).map(decision => decision.relationship)),
      allowedOriginDecisions: structuredClone(this.#approvedOriginDecisions(entry)),
      type,
      folder: this.#folderOf(entry),
      usernameMasked,
      fields: [...fields, ...(extraFields ?? [])],
      tags: Object.freeze([...entry.tags]),
      verifiedAt: this.#plainField(entry, 'APC Verified'),
      // ADDRESSSAVE: only a pending entry says so; every other descriptor keeps main's shape.
      ...(entry.fields.has(PENDING_FIELD) ? { pending: true } : {}),
      ...(hiddenFromAgent ? { hiddenFromAgent: true } : {}),
      createdAt: entry.times.creationTime?.toISOString?.() ?? null,
      modifiedAt: entry.times.lastModTime?.toISOString?.() ?? null,
      // KeePass metadata the desktop clients show: an expiry (only when the
      // entry is set to expire) and how many prior versions it keeps.
      expiresAt: entry.times.expires ? entry.times.expiryTime?.toISOString?.() ?? null : null,
      historyCount: Array.isArray(entry.history) ? entry.history.length : 0,
      // PROFILES35: names, types and sizes of a profile's documents; other entries keep main's shape.
      ...(apcType === PROFILE_TYPE ? { documents: Object.freeze([...entry.binaries].map(([name, binary]) => {
        const value = binary?.value ?? binary;
        return Object.freeze({ id: profileDocumentOf(name), name, type: profileMimeOf(name), bytes: value?.byteLength ?? 0 });
      })) } : {}),
    });
  }

  #folderOf(entry) {
    const segments = [];
    for (let walk = entry.parentGroup; walk && walk !== this.#db.getDefaultGroup(); walk = walk.parentGroup) {
      segments.unshift(walk.name);
    }
    return segments.join('/');
  }

  // -------------------------------------------------------------------------
  // KeeVault management by KDBX uuid (KEEVERBS28): the folder tree and the
  // value-free entry facts `apc credentials` and deck read, and the folder
  // moves, URL additions, rotations and secret-field stores they make.
  // Folders are named by uuid, not path: KeePass allows two sibling folders
  // with one name. Every value stays inside; callers save() afterwards.
  // -------------------------------------------------------------------------
  /** The folder tree without the root and the recycle bin, sorted by path. */
  folderTree() {
    this.#requireOpen();
    const root = this.#db.getDefaultGroup();
    const folders = [];
    const walk = (group, segments) => {
      for (const child of this.#activeChildren(group)) {
        const childPath = [...segments, child.name];
        folders.push(frozen({ id: child.uuid.id, name: child.name, path: Object.freeze(childPath), parentId: group.uuid.id,
          entries: child.entries.filter(entry => !this.#privateDocument(entry)).length, subgroups: this.#activeChildren(child).length }));
        walk(child, childPath);
      }
    };
    walk(root, []);
    folders.sort((left, right) => comparePaths(left.path, right.path));
    return frozen({ root: frozen({ id: root.uuid.id, name: root.name }), folders: Object.freeze(folders) });
  }

  /** Value-free facts of one entry: labels and whether each holds anything, extra URLs, its folder, a revision. */
  entryFacts(entryId) {
    this.#requireOpen();
    return this.#factsOf(this.#entryById(entryId));
  }

  /** The facts of every active entry, sorted by folder path, title and id. */
  allEntryFacts() {
    this.#requireOpen();
    return Object.freeze(this.#allEntries().map(entry => this.#factsOf(entry)).sort((left, right) =>
      comparePaths(left.folderPath, right.folderPath) || left.title.localeCompare(right.title, 'en')
        || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0)));
  }

  /** A folder under a parent folder (the root when none). An exact-name sibling is returned, not duplicated. */
  createFolderIn(name, parentId) {
    this.#requireOpen();
    const segment = folderSegment(name);
    const parent = this.#folderById(parentId);
    const existing = this.#activeChildren(parent).find(child => child.name === segment);
    if (existing) return frozen({ folder: this.#folderFacts(existing), created: false });
    return frozen({ folder: this.#folderFacts(this.#db.createGroup(parent, segment)), created: true });
  }

  renameFolderById(folderId, name) {
    this.#requireOpen();
    const group = this.#nonRootFolder(folderId);
    const segment = folderSegment(name);
    if (group.name === segment) return frozen({ folder: this.#folderFacts(group), changed: false });
    if (this.#activeChildren(group.parentGroup).some(child => child !== group && child.name === segment)) {
      fail('broker_folder_exists', 'a sibling folder already has that name');
    }
    group.name = segment;
    group.times.update();
    return frozen({ folder: this.#folderFacts(group), changed: true });
  }

  moveFolderById(folderId, parentId) {
    this.#requireOpen();
    const group = this.#nonRootFolder(folderId);
    const parent = this.#folderById(parentId);
    if (this.#isAncestor(group, parent)) fail('broker_folder_invalid', 'cannot move a folder inside itself');
    if (group.parentGroup === parent) return frozen({ folder: this.#folderFacts(group), changed: false });
    if (this.#activeChildren(parent).some(child => child.name === group.name)) {
      fail('broker_folder_exists', 'the destination already has a folder with that name');
    }
    this.#db.move(group, parent);
    return frozen({ folder: this.#folderFacts(group), changed: true });
  }

  moveEntryToFolder(entryId, folderId) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    const target = this.#folderById(folderId);
    if (entry.parentGroup === target) return frozen({ changed: false });
    this.#db.move(entry, target);
    return frozen({ changed: true });
  }

  /**
   * Add a website to an entry: the URL field when it is empty, else the next KP2A_URL field (KeePass's extra-URL
   * convention, which autofill reads). An agent only ever sets the empty URL of an entry it created itself; every
   * other site an agent adds is a PROPOSAL in the next "APC Agent URL" field, which nothing treats as the entry's
   * site. So an agent never widens where a credential is offered or filled, even one a person typed or copied into
   * an entry the agent filed.
   */
  addEntryUrl(entryId, url, { agent = false } = {}) {
    this.#requireOpen();
    const value = entryUrlValue(url);
    const entry = this.#entryById(entryId);
    const identity = urlIdentity(value);
    const present = [...entry.fields.keys()].filter(label => label === 'URL' || label.startsWith('KP2A_URL') || isAgentProposedUrlField(label))
      .map(label => this.#plainField(entry, label) ?? '');
    if (present.some(existing => urlIdentity(existing) === identity)) return frozen({ targetField: null, alreadyPresent: true, proposed: false });
    const urlEmpty = (this.#plainField(entry, 'URL') ?? '') === '';
    const proposed = agent === true && !(urlEmpty && this.#agentOwned(entry));
    let targetField;
    if (proposed) {
      targetField = AGENT_PROPOSED_URL_FIELD;
      let index = 1;
      for (; entry.fields.has(targetField); index += 1) targetField = `${AGENT_PROPOSED_URL_FIELD} ${index + 1}`;
      if (index > MAX_PROPOSED_URLS) fail('broker_too_many_proposals', `an entry holds at most ${MAX_PROPOSED_URLS} proposed sites`);
    } else if (urlEmpty) {
      targetField = 'URL';
    } else {
      targetField = 'KP2A_URL';
      for (let index = 1; entry.fields.has(targetField); index += 1) targetField = `KP2A_URL_${index}`;
    }
    this.#pushHistory(entry);
    entry.fields.set(targetField, value);
    // The agent's own entry: an origin it set is still the agent's, never a trust anchor.
    if (agent === true && targetField === 'URL') entry.fields.set(ORIGIN_PROVENANCE_FIELD, 'agent');
    entry.times.update();
    return frozen({ targetField, alreadyPresent: false, proposed });
  }

  /** Replace a password APC generated with a new generated one, keeping the old one in history. A password a
   *  person chose, typed or copied is rotated on the site and in apc broker together, never here. */
  rotatePassword(entryId, { length = 32, classes } = {}) {
    this.#requireOpen();
    const entry = this.#entryById(entryId);
    if (!entry.tags.includes(GENERATED_TAG) && entry.customData?.get?.(LEGACY_AGENT_CREATED_KEY)?.value !== LEGACY_AGENT_CREATED_VALUE) {
      fail('broker_person_entry', 'only a password APC generated is rotated here; rotate a person\'s login on the site and in apc broker');
    }
    const { password } = generatePassword({ length, ...(classes !== undefined ? { classes } : {}) });
    this.#pushHistory(entry);
    entry.fields.set('Password', kdbxweb.ProtectedValue.fromString(password));
    entry.times.update();
    return frozen({ passwordLength: password.length });
  }

  /** SIGNUPPW0105: a new password APC generated, for an entry the site has not accepted yet (still signup-pending): the
   *  old one stays in history. Never a login: a password a site holds is changed on the site and here together. The
   *  caller (the owner's brokerSignup {entryId}) generates it; nothing here returns it. Refused on a read-only vault
   *  before anything changes, so a fill can never use a password that was not saved. */
  regeneratePendingPassword(entryId, password) {
    this.#requireOpen();
    if (this.#readOnly) fail('broker_read_only', 'this vault is bound read-only');
    const entry = this.#entryById(entryId);
    if (this.#plainField(entry, 'APC Type') !== 'signup-pending') {
      fail('broker_state_invalid', 'entry is not signup-pending');
    }
    const text = boundedString(password, 128, 'password');
    this.#pushHistory(entry);
    entry.fields.set('Password', protectedValue(text));
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entry: this.#descriptor(entry), regenerated: true, passwordLength: [...text].length });
  }

  /**
   * Store a secret in one custom field: create it, or replace it only when
   * asked (the old value stays in the entry's history). A label differing from
   * an existing one only by case is a conflict, not a second field.
   */
  storeSecretField(entryId, label, value, { replace = false, agent = false } = {}) {
    this.#requireOpen();
    if (typeof label !== 'string' || STANDARD_FIELDS.has(label) || label.startsWith('KP2A_URL') || !FIELD_LABEL_RE.test(label)) {
      fail('broker_field_invalid', 'store into one custom field label (1-64 chars of word/dash/dot/space)');
    }
    refuseAllowedOriginsField(label);
    if (agent === true) refuseAgentReserved(label);
    const entry = this.#entryById(entryId);
    if (agent === true) this.#refuseBlindCardWrite(entry);
    const folded = label.normalize('NFC').toLowerCase();
    if ([...entry.fields.keys()].some(existing => existing !== label && existing.normalize('NFC').toLowerCase() === folded)) {
      fail('broker_field_conflict', 'the entry has a field whose label differs only by case');
    }
    const exists = entry.fields.has(label);
    if (exists && replace !== true) fail('broker_field_exists', `field "${label}" already exists on this entry`);
    const text = boundedString(value, 8_192, 'value');
    if (exists) this.#pushHistory(entry);
    entry.fields.set(label, kdbxweb.ProtectedValue.fromString(text));
    entry.customData?.delete(enrolledFieldKey(label));
    if (agent === true) this.#noteStoredBlind(entry, label); // AGENTADDR01431: a clipboard value the agent never saw
    entry.times.update();
    return frozen({ fieldCreated: !exists, fieldReplaced: exists });
  }

  // AGENTADDR01431 (attack findings, 4 Dec 2026): a value an agent had stored WITHOUT seeing it (the extension's private
  // store, `apc credentials update-from-clipboard`) is marked where the entry is one an agent may read (an address, an
  // email, a phone item, a profile). The descriptor then names the field in blindFields: agentReadableLabels leaves it out
  // of `values`, and after a fill the page reads treat it as a hidden value (agentPageReading), so a blind copy cannot be
  // read back through an address. Nothing else reads the mark: the entry fills as it did, with the same approvals, and
  // other types are as they were.
  #noteStoredBlind(entry, field) {
    if (typeof field !== 'string' || !AGENT_HIDE_TYPES.has(this.#descriptor(entry).type)) return;
    const record = capturedFieldRecord(this.#plainField(entry, CAPTURED_FROM_FIELD));
    if (record[field] !== undefined) return;
    record[field] = BLIND_STORE_MARK;
    entry.fields.set(CAPTURED_FROM_FIELD, JSON.stringify(record));
  }

  // CARDFIX1212: the stamp of one field's current value (never the value, never its bytes, outside this process).
  #confirmationStamp(entry, field) {
    const value = entry.fields.get(field);
    if (value === undefined) return null;
    const empty = value instanceof kdbxweb.ProtectedValue ? value.byteLength === 0 : `${value ?? ''}`.length === 0;
    if (empty) return null;
    return createHash('sha256').update(`apc.confirmed-field.v1\n${entry.uuid.id}\n${field}\n`).update(JSON.stringify(logicalValue(value))).digest('hex');
  }
  // The confirmations that still stand for this entry: the field exists and holds the value the person confirmed.
  #confirmedFields(entry) {
    const record = confirmedFieldsRecord(withVaultCustodyRead('read card confirmations', () => this.#plainField(entry, CONFIRMED_FIELDS_FIELD)));
    const standing = Object.fromEntries(Object.entries(record).filter(([field, row]) => entry.fields.has(field)
      && this.#confirmationStamp(entry, field) === row.stamp).map(([field, row]) => [field, row.meaning]));
    return Object.keys(standing).length ? Object.freeze(standing) : null;
  }
  // CARDFIX1212: the person confirms, once, what a card's field is. Only the Personal tab's own action calls this (the
  // owner's TUI, in-process): no agent operation reaches it, and a page's or an agent's label is never the source. The
  // meaning is one of the card's parts; the confirmation stands while the value is the one confirmed.
  confirmFieldMeaning(entryId, label, meaning) {
    this.#requireOpen();
    if (this.#readOnly) fail('broker_read_only');
    boundedString(label, 64, 'label');
    const entry = this.#entryById(entryId);
    const type = this.#personalType(entry) ? this.#descriptor(entry).type : null;
    if (type !== 'card') fail('broker_field_invalid', 'only a card field has a meaning to confirm');
    if (brokerReservedField(label)) fail('broker_field_reserved');
    if (!entry.fields.has(label)) fail('broker_field_absent', `field "${label}" does not exist`);
    if (!confirmableCardMeaning(meaning)) {
      fail('broker_field_invalid', 'the meaning must be one of the card\'s parts');
    }
    const stamp = withVaultCustodyRead('confirm card field', () => this.#confirmationStamp(entry, label));
    if (stamp === null) fail('broker_field_invalid', 'an empty field has nothing to confirm');
    const record = confirmedFieldsRecord(withVaultCustodyRead('read card confirmations', () => this.#plainField(entry, CONFIRMED_FIELDS_FIELD)));
    Object.defineProperty(record, label, { value: { meaning, stamp }, enumerable: true, configurable: true });
    this.#pushHistory(entry);
    entry.fields.set(CONFIRMED_FIELDS_FIELD, protectedValue(JSON.stringify(record)));
    entry.times.update();
    return frozen({ schema: APC_BROKER_VAULT_SCHEMA, entryId, field: label, meaning, confirmed: true });
  }

  // Created by an agent: the agent-managed tag (APC and the retired broker set it), APC's agent origin marker, or
  // the retired broker's provenance record.
  #agentOwned(entry) {
    return entry.tags.includes('agent-managed') || this.#plainField(entry, ORIGIN_PROVENANCE_FIELD) === 'agent'
      || entry.customData?.get?.(LEGACY_AGENT_CREATED_KEY)?.value === LEGACY_AGENT_CREATED_VALUE;
  }

  // Keep the replaced value in history, within the vault's own history limit, but never fewer than the one just
  // replaced (a limit of 0 would otherwise lose it).
  #pushHistory(entry) {
    pushEntryHistory(entry);
    const limit = this.#db.meta.historyMaxItems;
    const keep = Number.isInteger(limit) && limit >= 0 ? Math.max(limit, 1) : null;
    if (keep !== null && entry.history.length > keep) entry.removeHistory(0, entry.history.length - keep);
  }

  #activeChildren(group) {
    const binId = this.#db.meta.recycleBinUuid?.id ?? null;
    return group.groups.filter(child => child.uuid.id !== binId);
  }

  #folderById(folderId) {
    const root = this.#db.getDefaultGroup();
    if (folderId === undefined || folderId === null || folderId === root.uuid.id) return root;
    const search = group => {
      for (const child of this.#activeChildren(group)) {
        if (child.uuid.id === folderId) return child;
        const found = search(child);
        if (found) return found;
      }
      return null;
    };
    return search(root) ?? fail('broker_folder_absent', 'no folder with that id');
  }

  #nonRootFolder(folderId) {
    const group = this.#folderById(folderId);
    if (group === this.#db.getDefaultGroup()) fail('broker_folder_invalid', 'the vault root cannot be renamed or moved');
    return group;
  }

  #segmentsOf(group) {
    const segments = [];
    for (let walk = group; walk && walk !== this.#db.getDefaultGroup(); walk = walk.parentGroup) segments.unshift(walk.name);
    return segments;
  }

  #folderFacts(group) {
    return frozen({ id: group.uuid.id, name: group.name, path: Object.freeze(this.#segmentsOf(group)) });
  }

  #factsOf(entry) {
    const additionalUrls = [];
    const proposedUrls = [];
    const customFields = [];
    for (const [label, value] of entry.fields) {
      if (STANDARD_FIELDS.has(label)) continue;
      if (label.startsWith('KP2A_URL') || isAgentProposedUrlField(label)) {
        if (typeof value === 'string' && value) (label.startsWith('KP2A_URL') ? additionalUrls : proposedUrls).push(frozen({ field: label, url: value }));
        continue;
      }
      // APC's own plain fields (type, origin source, verification) are not the person's custom fields.
      if (agentReservedFieldLabel(label)) continue;
      const isProtected = typeof value?.getText === 'function';
      customFields.push(frozen({ label, protected: isProtected,
        populated: isProtected ? value.byteLength > 0 : `${value ?? ''}`.length > 0 }));
    }
    additionalUrls.sort((left, right) => left.field.localeCompare(right.field, 'en'));
    proposedUrls.sort((left, right) => left.field.localeCompare(right.field, 'en'));
    customFields.sort((left, right) => (left.label < right.label ? -1 : left.label > right.label ? 1 : 0));
    const parent = entry.parentGroup ?? null;
    // KDBX keeps times to the second, so a revision read before a save matches the one read after a reload. The
    // history length and the labels move with every value change made here (each pushes history) within one second.
    const seconds = time => (time?.getTime?.() === undefined ? 'unknown' : Math.floor(time.getTime() / 1000));
    const revision = createHash('sha256').update('apc-entry-management-revision.v1\0')
      .update(`${entry.uuid.id}\0${seconds(entry.times.lastModTime)}\0${seconds(entry.times.locationChanged)}\0`)
      .update(`${parent?.uuid.id ?? 'none'}\0${Array.isArray(entry.history) ? entry.history.length : 0}\0`)
      .update([...entry.fields.keys()].sort().join('\0')).digest('base64url');
    return frozen({
      id: entry.uuid.id,
      title: this.#plainField(entry, 'Title') ?? '',
      url: this.#plainField(entry, 'URL') ?? '',
      additionalUrls: Object.freeze(additionalUrls),
      proposedUrls: Object.freeze(proposedUrls),
      folderId: parent?.uuid.id ?? null,
      folderPath: Object.freeze(parent ? this.#segmentsOf(parent) : []),
      customFields: Object.freeze(customFields),
      agentManaged: this.#agentOwned(entry),
      revision: `keevault-entry-revision://${revision}`,
    });
  }
}

// The KeePass standard fields; everything else on an entry is a custom field.
const STANDARD_FIELDS = new Set(['Title', 'UserName', 'Password', 'URL', 'Notes']);
const MAX_PROPOSED_URLS = 20;
// The tag on an entry whose password APC generated (apc credentials create): the only kind rotated here.
export const GENERATED_TAG = 'agent-generated';
// How the retired KeeVault broker marked the entries its agents created.
const LEGACY_AGENT_CREATED_KEY = 'local.keeweb.agent-broker.provenance';
const LEGACY_AGENT_CREATED_VALUE = 'agent-created-v1';

function comparePaths(left, right) {
  const joined = parts => parts.join('\u0000');
  return joined(left) < joined(right) ? -1 : joined(left) > joined(right) ? 1 : 0;
}

const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/u;

function folderSegment(name) {
  const segment = typeof name === 'string' ? name.trim() : '';
  if (!FOLDER_SEGMENT_RE.test(segment) || segment.includes('\\') || CONTROL_CHARACTERS.test(segment)) {
    fail('broker_folder_invalid', 'a folder name is 1-64 characters with no slash');
  }
  return segment;
}

// An entry website: an http(s) URL without credentials; its fragment is dropped.
function entryUrlValue(url) {
  let parsed;
  try { parsed = new URL(boundedString(url, 2048, 'url')); } catch { fail('broker_url_invalid', 'pass one http(s) URL'); }
  const loopback = parsed.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname);
  if ((parsed.protocol !== 'https:' && !loopback) || parsed.username || parsed.password) {
    fail('broker_url_invalid', 'pass one https URL without credentials');
  }
  parsed.hash = '';
  return parsed.toString();
}

// Two URLs name one website when they match with the fragment dropped and the scheme and host normalized.
function urlIdentity(value) {
  try {
    const parsed = new URL(value.includes('://') ? value : `https://${value}`);
    parsed.hash = '';
    return parsed.toString();
  } catch { return value; }
}

function frozen(value) {
  return Object.freeze(value);
}

// APC's own state root: engine-local vaults, external-vault backups,
// and lock siblings live relative to it.
function stateRootOf() {
  const { homedir } = require('node:os');
  return resolveLegacyApcPaths({ home: homedir }).brokerLiteralRoot;
}

// ---------------------------------------------------------------------------
// Generator — CSPRNG-backed, never logged.
// ---------------------------------------------------------------------------
const GENERATOR_CLASSES = Object.freeze({
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~',
});

// SIGNUPPW0105: `symbols`, optional, narrows the symbols class to the ones a site takes (a subset of the class).
export function generatePassword({ length = 20, classes = ['lower', 'upper', 'digits', 'symbols'], symbols } = {}) {
  if (!Number.isSafeInteger(length) || length < 12 || length > 128) {
    fail('broker_policy_invalid', 'length must be 12-128');
  }
  if (!Array.isArray(classes) || classes.length === 0
    || classes.some(name => !GENERATOR_CLASSES[name])) {
    fail('broker_policy_invalid', `classes must be a non-empty subset of ${Object.keys(GENERATOR_CLASSES).join(', ')}`);
  }
  if (symbols !== undefined && (typeof symbols !== 'string' || symbols.length === 0
    || [...symbols].some(ch => !GENERATOR_CLASSES.symbols.includes(ch)))) {
    fail('broker_policy_invalid', `symbols must be a non-empty subset of ${GENERATOR_CLASSES.symbols}`);
  }
  const pools = classes.map(name => (name === 'symbols' && symbols !== undefined ? [...new Set(symbols)].join('') : GENERATOR_CLASSES[name]));
  const alphabet = pools.join('');
  // Rejection sampling keeps the uniform distribution (modulo bias removed).
  const max = 256 - (256 % alphabet.length);
  let password = '';
  while (password.length < length) {
    const bytes = randomBytes(length * 2);
    for (const byte of bytes) {
      if (byte >= max) continue;
      password += alphabet[byte % alphabet.length];
      if (password.length === length) break;
    }
  }
  // Guarantee at least one character from each requested class. SIGNUPPW0105: the character replaced is one whose own
  // class keeps another, so making room for one class never takes away another's only character.
  for (const pool of pools) {
    if (![...password].some(ch => pool.includes(ch))) {
      const ownCount = ch => { const own = pools.find(row => row.includes(ch)); return [...password].filter(other => own.includes(other)).length; };
      const spare = [...password].map((ch, index) => (ownCount(ch) > 1 ? index : -1)).filter(index => index >= 0);
      const position = spare.length ? spare[randomInt(spare.length)] : randomInt(password.length);
      password = password.slice(0, position) + pool[randomInt(pool.length)] + password.slice(position + 1);
    }
  }
  const entropyBits = Math.round(length * Math.log2(alphabet.length));
  return frozen({ schema: APC_BROKER_VAULT_SCHEMA, password, entropyBits, length });
}

/** Passphrase mode — diceware-style words drawn from a CSPRNG wordlist. */
const WORDLIST = Object.freeze([...new Set(('abacus abbey acute admiral aegis agile album amber anchor anvil apple arbor arrow aspen atlas aurora axiom azure baguette balcony ballot bamboo banjo barge basil beacon beagle beetle belfry bengal bicycle binary birch bison blanco bonfire borax botany boulder bracket bramble breeze bridge brittle bronze buccaneer bugle bulldozer burrow cabin cadence cairn calico camel cameo candle canopy cardinal cargo caribou cascade cashew cathedral cedar cello census ceramic chalice chapel charter chestnut chisel cinder citrus clover cobalt cobra comet compass concert conduit copper coral cosmos cottage coyote crater crayon crescent cricket crimson compass cruiser crystal cumin curtain cygnet cymbal dahlia damask dapper darling dawn decoy deluxe denim diorama dolphin domino donor dossier drumlin dune duplex dusk eagle earthy easel eclipse eclair edge egret elixir ember emblem emerald empire enamel encore energy engine ensign equity escort estuary ether eucalypt evening exact excerpt exodus fabric falcon fanfare fathom fennel fern fescue fiddle fig filbert finch fjord flannel flint flora focal foliage forage fossil fountain foxglove fragment fresco frigate fulcrum funnel gabion gable galaxy gallery gambit gantry garland garnet gazebo gentian geode geyser gimbal ginger glacier glider globe glutton gondola gossamer granite grapnel gravel grotto guitar gumbo gusto gypsum hamlet harmonica hatchet hazel helix henna heron hickory hollow honeydew horizon hubris humid hummus hurricane hyacinth hydrant icicle idiom igloo impala indigo ingot inlet iris island isthmus ivory jackal jamboree jasper jigsaw jonquil jubilee juniper kayak kelp kestrel kiln kiosk kitten kiwi knapsack koala kudzu lagoon lantern lapis larch lariat lattice laurel lavender ledge legacy lemon lentil lever lilac limber linden lithium lizard lobster locket locust lodestone lotus lucid lumber lynx magnolia mahogany mallard mammoth mandolin mangrove manifold maple marigold marlin marsh mascot mason meadow mercury meridian mesa meteor millet mimosa mineral mirage mitten monsoon moor moraine morocco mosaic motif mulberry mural musket myrrh nacho nautilus nectar neptune nest nichrome nimbus noble nomad noodle north notch nougat novella nugget nutmeg oasis obelisk oboe ocena octave onyx opal orbit orchard origami osprey ottoman outback ozone paddle pagoda palisade pamphlet papaya paprika parable parallax parsley pastel pasture patio pavilion peacock pebble pelican pendant pergola perihelion petunia pewter phantom phlox piano piccolo pigment pilgrim pineapple pippin pivot placid plasma plateau plaudit plumage plywood polka pomelo poncho poplar poppy porcelain portal posse potato powder prairie pristine propeller prow pulse pumice pumpkin puzzle pyramid quagmire quanta quarry quartz quasar quench quill quilt quinoa quorum rabbit raccoon radish rafter ragtime rainier rampart rancid rapids raspberry ravel ravine rebate refuge regatta relics remora replica rescuer reservoir resin retina rhubarb ripple risotto riverboat roan robin rocinante rodent rogue romanesco rotor rotunda roulade rowan rubble ruby rudder runway rustic saffron sage sailboat salamander salmon sandbox sapphire sardine savanna sawmill scallop scarf scepter schema schooner scribe scythe seabed seance seaweed sequoia serenade sesame shako shale shanty sherbet shingle shoal sienna signal silica silk silo since siphon skillet skyline slalom slate sleigh smalt snuggle sojourn solstice sonata sorrel spatula spectrum sphere spice spindrift spiral spleen spruce squash stadium stallion stanza starling steeple stellar stipple stucco studio sturgeon suave sulcus sundial sunflower surplus swamp swivel sycamore syllable symphony szechuan tableau talon tandem tangerine tapestry tapioca tarragon tavern teak tempo tenant tendril terrapin thicket thimble thistle thorium thyme tidal tiller timber tinder toffee toggle tomato topaz torrent tortoise totem toucan tournament travertine trestle trillium trinket triumphant trombone tropic trout truffle tugboat tundra turbine turnip turret tussock twine ulysses umbrella umber umpire uncle unicorn unison upland urban utopia valance valley vanilla vantage vault vector velcro veneer verdant vernon vertebrate vestige viaduct viceroy vigil vignette vinegar viola violet viridian vista vitreous vivid vortex voyage wafer waffle wagon walnut walrus wapiti warbler warren wasabi waterfall wattle weasel welt whale wharf wheat whorl wicker wildcat willow windlass winter wisteria wolverine wombat woodland woven wrench xylophone yacht yarborough yellowstone yonder yucca zamboni zephyr zeppelin zenith zinnia zodiac zombie zucchini').split(' '))]);

export function generatePassphrase({ words = 5, separator = '-' } = {}) {
  if (!Number.isSafeInteger(words) || words < 4 || words > 12) {
    fail('broker_policy_invalid', 'words must be 4-12');
  }
  if (typeof separator !== 'string' || separator.length > 1) {
    fail('broker_policy_invalid', 'separator must be a single character');
  }
  const picked = [];
  for (let index = 0; index < words; index += 1) {
    picked.push(WORDLIST[randomInt(WORDLIST.length)]);
  }
  const entropyBits = Math.round(words * Math.log2(WORDLIST.length));
  return frozen({ schema: APC_BROKER_VAULT_SCHEMA, passphrase: picked.join(separator), entropyBits, words });
}

function canonicalApprovalOrigins(origins) {
  if (!Array.isArray(origins) || origins.length > 32) fail('broker_origin_invalid', 'Use at most 32 exact origins');
  return [...new Set(origins.map(value => {
    try {
      const url = new URL(value);
      if (url.origin !== value || url.username || url.password || !['https:', 'http:'].includes(url.protocol)) throw new Error();
      return url.origin;
    } catch { fail('broker_origin_invalid', 'Allowed origins must be exact http or https origins without paths'); }
  }))];
}

function capturedFieldOrigins(value) {
  try {
    const parsed = JSON.parse(value ?? '{}');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return Object.fromEntries(Object.entries(parsed).filter(([field, origin]) => SAVED_FIELD_LABEL_RE.test(field) && ORIGIN_RE.test(origin)));
  } catch { return {}; }
}
// AGENTADDR01431 (attack findings, 4 Dec 2026): a value stored blind with no page to name (the person's own browser through
// the extension, the clipboard) is recorded in the same closed field with this word where a page's origin would stand; see
// #noteStoredBlind. It is NOT a captured field: capturedFieldOrigins above, and so every descriptor's capturedFields and
// the fill policy that reads them, are as they were. The record is the origins plus these marks; a mark is kept for any
// label a store accepts (another tool's "Phone #" too).
const BLIND_STORE_MARK = 'blind';
function capturedFieldRecord(value) {
  const origins = capturedFieldOrigins(value);
  try {
    const parsed = JSON.parse(value ?? '{}');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return origins;
    return { ...origins, ...Object.fromEntries(Object.entries(parsed).filter(([field, mark]) => mark === BLIND_STORE_MARK && field.length > 0 && field.length <= 256)) };
  } catch { return origins; }
}

function adoptedOriginOf(value) {
  if (typeof value !== 'string' || !value.startsWith('person:')) return null;
  const origin = value.slice('person:'.length);
  return ORIGIN_RE.test(origin) ? origin : null;
}

function canonicalApprovalRelationship(relationship) {
  if (!relationship || !Array.isArray(relationship.formOrigins)) fail('broker_origin_invalid', 'Use an exact page, frame and form relationship');
  return {
    pageOrigin: canonicalApprovalOrigins([relationship.pageOrigin])[0],
    frameOrigin: canonicalApprovalOrigins([relationship.frameOrigin])[0],
    formOrigins: canonicalApprovalOrigins(relationship.formOrigins).sort(),
  };
}

function approvalOrigins(decisions) {
  return [...new Set(decisions.map(({ relationship }) => relationship.pageOrigin))];
}

installVaultReadGuard(ApCBrokerVault.prototype);
