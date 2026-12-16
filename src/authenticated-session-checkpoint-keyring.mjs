import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  authenticatedSessionAuthorityAnchorFromRestoreAuthority as pureAuthorityAnchorFromRestoreAuthority,
  authenticatedSessionAuthorityAnchorSha256 as pureAuthorityAnchorSha256,
  authenticatedSessionAuthorityKeyIdSha256,
  AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA as PURE_AUTHORITY_ANCHOR_SCHEMA,
  AuthenticatedSessionAuthorityHeadError,
  validateAuthenticatedSessionAuthorityAnchor as validatePureAuthorityAnchor,
} from './authenticated-session-authority-head.mjs';

export const AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA =
  PURE_AUTHORITY_ANCHOR_SCHEMA;

export const AUTHENTICATED_SESSION_CHECKPOINT_PURPOSE =
  'apc.authenticated-session.transport-capsule.v1';
export const BROWSER_KERNEL_SESSION_CAPSULE_PURPOSE =
  'apc.browser-kernel.session-capsule.v1';
export const CHECKPOINT_SEALED_RECORD_SCHEMA = 'apc-checkpoint-sealed-record.v1';

const ALGORITHM = 'aes-256-gcm';
const CUSTODY_CLASSES = new Set(['ephemeral_test', 'device_only']);
const KEY_ID = /^apc-checkpoint:[A-Za-z0-9._:-]{1,96}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SALT_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const MAX_AAD_BYTES = 64 * 1024;
const MAX_PLAINTEXT_BYTES = 384 * 1024;
const MAX_RECORD_BYTES = 544 * 1024;
const HKDF_DOMAIN = Buffer.from('APC-CHECKPOINT-KEYRING-HKDF-SHA256-V1\0', 'utf8');
const AAD_DOMAIN = Buffer.from('APC-CHECKPOINT-KEYRING-AES-256-GCM-AAD-V1\0', 'utf8');
const AUTHORITY_ERROR_CODES = new Map([
  [
    'authenticated_session_authority_anchor_invalid',
    'checkpoint_keyring_authority_anchor_invalid',
  ],
  [
    'authenticated_session_authority_owner_generation_reuse',
    'checkpoint_keyring_authority_owner_generation_reuse',
  ],
  [
    'authenticated_session_authority_owner_ledger_invalid',
    'checkpoint_keyring_authority_owner_ledger_invalid',
  ],
  [
    'authenticated_session_authority_owner_ledger_exhausted',
    'checkpoint_keyring_authority_owner_ledger_exhausted',
  ],
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class CheckpointKeyringError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CheckpointKeyringError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new CheckpointKeyringError(code, message);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    fail('checkpoint_keyring_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function copiedBytes(value, field, maximumBytes, { allowEmpty = false } = {}) {
  if (!(Buffer.isBuffer(value) || value instanceof Uint8Array)) {
    fail('checkpoint_keyring_input_invalid', `${field} must be bytes`);
  }
  const copy = Buffer.from(value);
  if ((!allowEmpty && copy.length === 0) || copy.length > maximumBytes) {
    copy.fill(0);
    fail('checkpoint_keyring_input_invalid', `${field} exceeds its fixed byte budget`);
  }
  return copy;
}

function encodedBytes(value, expectedBytes, maximumBytes, field) {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9_-]+$/u.test(value)) {
    fail('checkpoint_keyring_record_invalid', `${field} is not canonical base64url`);
  }
  const decoded = Buffer.from(value, 'base64url');
  if ((expectedBytes !== null && decoded.length !== expectedBytes)
    || decoded.length > maximumBytes || decoded.toString('base64url') !== value) {
    decoded.fill(0);
    fail('checkpoint_keyring_record_invalid', `${field} is not canonical base64url`);
  }
  return decoded;
}

function frame(...parts) {
  const chunks = [];
  for (const part of parts) {
    const bytes = Buffer.isBuffer(part) ? part : Buffer.from(part, 'utf8');
    if (bytes.length > 0xffff_ffff) {
      fail('checkpoint_keyring_input_invalid', 'checkpoint keyring frame is too large');
    }
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    chunks.push(length, bytes);
  }
  return Buffer.concat(chunks);
}

function checkedPurpose(purpose) {
  if (!new Set([
    AUTHENTICATED_SESSION_CHECKPOINT_PURPOSE,
    BROWSER_KERNEL_SESSION_CAPSULE_PURPOSE,
  ]).has(purpose)) {
    fail(
      'checkpoint_keyring_purpose_refused',
      'checkpoint keyring purpose is unsupported',
    );
  }
  return purpose;
}

function checkedScope(scope) {
  if (typeof scope !== 'string' || scope.length === 0
    || Buffer.byteLength(scope, 'utf8') > 256) {
    fail('checkpoint_keyring_high_water_invalid', 'checkpoint high-water scope is invalid');
  }
  return scope;
}

function checkedHighWater(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  canonicalJson(value, { maxDepth: 3, maxNodes: 8, maxBytes: 512 });
  exactKeys(
    value,
    ['capsuleSha256', 'checkpointEpoch', 'scope', 'sessionGeneration'],
    field,
  );
  if (checkedScope(value.scope) !== value.scope
    || !Number.isSafeInteger(value.sessionGeneration) || value.sessionGeneration < 1
    || !Number.isSafeInteger(value.checkpointEpoch) || value.checkpointEpoch < 1
    || !SHA256_HEX.test(value.capsuleSha256 ?? '')) {
    fail('checkpoint_keyring_high_water_invalid', `${field} is invalid`);
  }
  return Object.freeze({
    scope: value.scope,
    sessionGeneration: value.sessionGeneration,
    checkpointEpoch: value.checkpointEpoch,
    capsuleSha256: value.capsuleSha256,
  });
}

function sameHighWater(left, right) {
  if (left === null || right === null) return left === right;
  return left.scope === right.scope
    && left.sessionGeneration === right.sessionGeneration
    && left.checkpointEpoch === right.checkpointEpoch
    && left.capsuleSha256 === right.capsuleSha256;
}

function checkedAuthorityScope(scope) {
  if (!UUID.test(scope ?? '')) {
    fail(
      'checkpoint_keyring_authority_anchor_invalid',
      'authenticated-session authority scope must be one canonical flow UUID',
    );
  }
  return scope;
}

function sameAuthorityAnchor(left, right) {
  if (left === null || right === null) return left === right;
  return canonicalJson(left, {
    maxDepth: 10,
    maxNodes: 600,
    maxBytes: 64 * 1024,
  }) === canonicalJson(right, {
    maxDepth: 10,
    maxNodes: 600,
    maxBytes: 64 * 1024,
  });
}

function authorityErrorCode(error, fallback) {
  if (!(error instanceof AuthenticatedSessionAuthorityHeadError)) return fallback;
  return AUTHORITY_ERROR_CODES.get(error.code) ?? fallback;
}

function translateAuthorityError(error, fallback, message) {
  if (error instanceof CheckpointKeyringError) throw error;
  fail(
    authorityErrorCode(error, fallback),
    `${message}: ${error?.message ?? 'unknown authority failure'}`,
  );
}

export function validateAuthenticatedSessionAuthorityAnchor(value) {
  try {
    return validatePureAuthorityAnchor(value);
  } catch (error) {
    translateAuthorityError(
      error,
      'checkpoint_keyring_authority_anchor_invalid',
      'authenticated-session authority anchor is invalid',
    );
  }
}

export function authenticatedSessionAuthorityAnchorSha256(value) {
  try {
    return pureAuthorityAnchorSha256(value);
  } catch (error) {
    translateAuthorityError(
      error,
      'checkpoint_keyring_authority_anchor_invalid',
      'authenticated-session authority anchor digest input is invalid',
    );
  }
}

export function authenticatedSessionAuthorityAnchorFromRestoreAuthority(
  previous,
  nextRestoreAuthority,
) {
  try {
    return pureAuthorityAnchorFromRestoreAuthority(
      previous,
      nextRestoreAuthority,
    );
  } catch (error) {
    translateAuthorityError(
      error,
      'checkpoint_keyring_authority_transition_invalid',
      'authenticated-session authority transition is invalid',
    );
  }
}

function checkedAuthorityAnchor(value) {
  return validateAuthenticatedSessionAuthorityAnchor(value);
}

function derivedAuthorityAnchor(previous, nextRestoreAuthority) {
  return authenticatedSessionAuthorityAnchorFromRestoreAuthority(
    previous,
    nextRestoreAuthority,
  );
}

function authorityHighWater(anchor) {
  const head = anchor.restoreAuthority.custodyHead;
  return checkedHighWater({
    scope: anchor.restoreAuthority.scope,
    sessionGeneration: head.sessionGeneration,
    checkpointEpoch: head.checkpointEpoch,
    capsuleSha256: head.capsuleSha256,
  }, 'authority-derived high-water tuple');
}

function checkedRecord(record) {
  canonicalJson(record, {
    maxDepth: 4,
    maxNodes: 16,
    maxBytes: MAX_RECORD_BYTES,
  });
  exactKeys(record, [
    'algorithm', 'ciphertext', 'keyId', 'nonce', 'salt', 'schema', 'tag',
  ], 'checkpoint sealed record');
  if (record.schema !== CHECKPOINT_SEALED_RECORD_SCHEMA
    || record.algorithm !== ALGORITHM || !KEY_ID.test(record.keyId ?? '')) {
    fail('checkpoint_keyring_record_invalid', 'checkpoint sealed record header is invalid');
  }
  const salt = encodedBytes(record.salt, SALT_BYTES, SALT_BYTES, 'record salt');
  const nonce = encodedBytes(record.nonce, NONCE_BYTES, NONCE_BYTES, 'record nonce');
  const tag = encodedBytes(record.tag, TAG_BYTES, TAG_BYTES, 'record authentication tag');
  const ciphertext = encodedBytes(
    record.ciphertext,
    null,
    MAX_PLAINTEXT_BYTES,
    'record ciphertext',
  );
  salt.fill(0);
  nonce.fill(0);
  tag.fill(0);
  ciphertext.fill(0);
  return Object.freeze({ ...record });
}

export function validateCheckpointSealedRecord(record) {
  return checkedRecord(record);
}

function recordAad({ purpose, aad, record }) {
  return frame(
    AAD_DOMAIN,
    purpose,
    record.schema,
    record.algorithm,
    record.keyId,
    record.salt,
    record.nonce,
    aad,
  );
}

function keyInfo(purpose) {
  return frame(HKDF_DOMAIN, purpose);
}

export function validateCheckpointKeyring(keyring, { requireRealOrigin = false } = {}) {
  if (!keyring || typeof keyring !== 'object'
    || !CUSTODY_CLASSES.has(keyring.custodyClass)
    || typeof keyring.realOriginAllowed !== 'boolean'
    || !Number.isSafeInteger(keyring.custodySecurityEpoch)
    || keyring.custodySecurityEpoch < 1
    || ['currentKeyId', 'seal', 'open', 'readHighWater', 'advanceHighWater']
      .some(method => typeof keyring[method] !== 'function')) {
    fail(
      'checkpoint_keyring_contract_invalid',
      'checkpoint keyring does not implement the opaque fixed custody contract',
    );
  }
  let keyId;
  try {
    keyId = keyring.currentKeyId();
  } catch {
    fail('checkpoint_keyring_contract_invalid', 'checkpoint keyring identity is unavailable');
  }
  if (!KEY_ID.test(keyId ?? '')) {
    fail(
      'checkpoint_keyring_contract_invalid',
      'checkpoint keyring policy is internally inconsistent',
    );
  }
  if (requireRealOrigin || keyring.custodyClass !== 'ephemeral_test'
    || keyring.realOriginAllowed !== false) {
    fail(
      requireRealOrigin
        ? 'checkpoint_keyring_real_origin_refused'
        : 'checkpoint_keyring_unpromoted_custody_refused',
      requireRealOrigin
        ? 'checkpoint keyring custody is not approved for real origins'
        : 'device-only checkpoint custody has not been promoted',
    );
  }
  return keyring;
}

export const requireCheckpointKeyring = validateCheckpointKeyring;

export function validateCheckpointAuthorityKeyring(
  keyring,
  { requireRealOrigin = false } = {},
) {
  const checked = validateCheckpointKeyring(keyring, { requireRealOrigin });
  if (['readAuthorityAnchor', 'advanceAuthorityAnchor']
    .some(method => typeof checked[method] !== 'function')) {
    fail(
      'checkpoint_keyring_contract_invalid',
      'checkpoint keyring does not implement the external authority CAS contract',
    );
  }
  return checked;
}

export const requireCheckpointAuthorityKeyring = validateCheckpointAuthorityKeyring;

export class EphemeralCheckpointKeyring {
  #authorityAnchors = new Map();
  #destroyed = false;
  #highWater = new Map();
  #keyId;
  #root;

  constructor() {
    if (arguments.length !== 0) {
      fail(
        'checkpoint_keyring_input_invalid',
        'ephemeral checkpoint custody does not accept signer, password, or supplied key material',
      );
    }
    this.#root = randomBytes(KEY_BYTES);
    this.#keyId = `apc-checkpoint:ephemeral-test:${sha256(this.#root).slice(0, 32)}`;
    Object.defineProperties(this, {
      custodyClass: {
        value: 'ephemeral_test', enumerable: true, configurable: false, writable: false,
      },
      custodySecurityEpoch: {
        value: 1, enumerable: true, configurable: false, writable: false,
      },
      realOriginAllowed: {
        value: false, enumerable: true, configurable: false, writable: false,
      },
    });
  }

  #assertActive() {
    if (this.#destroyed || !this.#root) {
      fail('checkpoint_keyring_destroyed', 'ephemeral checkpoint custody has been destroyed');
    }
  }

  #checkedBoundAuthorityAnchor(value) {
    const anchor = checkedAuthorityAnchor(value);
    const keyIdSha256 = authenticatedSessionAuthorityKeyIdSha256(this.#keyId);
    const checkpoints = [
      anchor.restoreAuthority.current,
      anchor.restoreAuthority.staged,
    ].filter(checkpoint => checkpoint !== null);
    if (!checkpoints.every(checkpoint =>
      checkpoint.custodyClass === this.custodyClass
      && checkpoint.custodySecurityEpoch === this.custodySecurityEpoch
      && checkpoint.keyIdSha256 === keyIdSha256)) {
      fail(
        'checkpoint_keyring_authority_custody_mismatch',
        'authenticated-session authority is not bound to this checkpoint custody',
      );
    }
    return anchor;
  }

  currentKeyId() {
    this.#assertActive();
    return this.#keyId;
  }

  seal({ purpose, aad, bytes } = {}) {
    this.#assertActive();
    checkedPurpose(purpose);
    let aadCopy = null;
    let plaintext = null;
    let salt = null;
    let nonce = null;
    let key = null;
    let ciphertext = null;
    let tag = null;
    try {
      aadCopy = copiedBytes(aad, 'checkpoint AAD', MAX_AAD_BYTES, { allowEmpty: true });
      plaintext = copiedBytes(bytes, 'checkpoint plaintext', MAX_PLAINTEXT_BYTES);
      salt = randomBytes(SALT_BYTES);
      nonce = randomBytes(NONCE_BYTES);
      key = Buffer.from(hkdfSync('sha256', this.#root, salt, keyInfo(purpose), KEY_BYTES));
      const header = {
        schema: CHECKPOINT_SEALED_RECORD_SCHEMA,
        algorithm: ALGORITHM,
        keyId: this.#keyId,
        salt: salt.toString('base64url'),
        nonce: nonce.toString('base64url'),
      };
      const cipher = createCipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
      cipher.setAAD(recordAad({ purpose, aad: aadCopy, record: header }));
      ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      tag = cipher.getAuthTag();
      return checkedRecord({
        ...header,
        ciphertext: ciphertext.toString('base64url'),
        tag: tag.toString('base64url'),
      });
    } finally {
      aadCopy?.fill(0);
      plaintext?.fill(0);
      salt?.fill(0);
      nonce?.fill(0);
      key?.fill(0);
      ciphertext?.fill(0);
      tag?.fill(0);
    }
  }

  open({ purpose, aad, record } = {}) {
    this.#assertActive();
    checkedPurpose(purpose);
    const checked = checkedRecord(record);
    if (checked.keyId !== this.#keyId) {
      fail('checkpoint_keyring_key_mismatch', 'checkpoint sealed record belongs to another key');
    }
    let aadCopy = null;
    let salt = null;
    let nonce = null;
    let tag = null;
    let ciphertext = null;
    let key = null;
    let updateOutput = null;
    let finalOutput = null;
    let plaintext = null;
    try {
      aadCopy = copiedBytes(aad, 'checkpoint AAD', MAX_AAD_BYTES, { allowEmpty: true });
      salt = encodedBytes(checked.salt, SALT_BYTES, SALT_BYTES, 'record salt');
      nonce = encodedBytes(checked.nonce, NONCE_BYTES, NONCE_BYTES, 'record nonce');
      tag = encodedBytes(checked.tag, TAG_BYTES, TAG_BYTES, 'record authentication tag');
      ciphertext = encodedBytes(
        checked.ciphertext,
        null,
        MAX_PLAINTEXT_BYTES,
        'record ciphertext',
      );
      key = Buffer.from(hkdfSync('sha256', this.#root, salt, keyInfo(purpose), KEY_BYTES));
      const decipher = createDecipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
      decipher.setAAD(recordAad({ purpose, aad: aadCopy, record: checked }));
      decipher.setAuthTag(tag);
      updateOutput = decipher.update(ciphertext);
      finalOutput = decipher.final();
      plaintext = Buffer.concat([updateOutput, finalOutput]);
      if (plaintext.length === 0 || plaintext.length > MAX_PLAINTEXT_BYTES) throw new Error('size');
      return Buffer.from(plaintext);
    } catch (error) {
      if (error instanceof CheckpointKeyringError) throw error;
      fail(
        'checkpoint_keyring_authentication_failed',
        'checkpoint sealed record could not be authenticated',
      );
    } finally {
      aadCopy?.fill(0);
      salt?.fill(0);
      nonce?.fill(0);
      tag?.fill(0);
      ciphertext?.fill(0);
      key?.fill(0);
      updateOutput?.fill(0);
      finalOutput?.fill(0);
      plaintext?.fill(0);
    }
  }

  readAuthorityAnchor(scope) {
    this.#assertActive();
    const checked = checkedAuthorityScope(scope);
    if (this.#highWater.has(checked)) {
      fail(
        'checkpoint_keyring_authority_migration_refused',
        'legacy checkpoint high-water state cannot be migrated implicitly to authority CAS',
      );
    }
    const current = this.#authorityAnchors.get(checked);
    return current === undefined ? null : checkedAuthorityAnchor(current);
  }

  advanceAuthorityAnchor(expected, next) {
    this.#assertActive();
    const checkedExpected = expected === null
      ? null : this.#checkedBoundAuthorityAnchor(expected);
    const checkedNext = this.#checkedBoundAuthorityAnchor(next);
    const scope = checkedAuthorityScope(checkedNext.restoreAuthority.scope);
    if (checkedExpected !== null
      && checkedExpected.restoreAuthority.scope !== scope) {
      fail(
        'checkpoint_keyring_authority_transition_invalid',
        'expected and next authority anchors must share one scope',
      );
    }
    if (this.#highWater.has(scope)) {
      fail(
        'checkpoint_keyring_authority_migration_refused',
        'legacy checkpoint high-water state cannot be migrated implicitly to authority CAS',
      );
    }
    const current = this.#authorityAnchors.get(scope) ?? null;
    if (!sameAuthorityAnchor(current, checkedExpected)) return false;
    const derived = derivedAuthorityAnchor(
      checkedExpected,
      checkedNext.restoreAuthority,
    );
    if (!sameAuthorityAnchor(derived, checkedNext)) {
      fail(
        'checkpoint_keyring_authority_transition_invalid',
        'next authority anchor is not the exact internally derived adjacent record',
      );
    }
    this.#authorityAnchors.set(scope, checkedAuthorityAnchor(checkedNext));
    return true;
  }

  readHighWater(scope) {
    this.#assertActive();
    const checked = checkedScope(scope);
    const authority = this.#authorityAnchors.get(checked);
    if (authority !== undefined) return authorityHighWater(authority);
    const current = this.#highWater.get(checked);
    return current ? Object.freeze({ ...current }) : null;
  }

  advanceHighWater(expected, next) {
    this.#assertActive();
    const checkedExpected = checkedHighWater(expected, 'expected high-water tuple', {
      nullable: true,
    });
    const checkedNext = checkedHighWater(next, 'next high-water tuple');
    const scope = checkedScope(checkedNext.scope);
    if (this.#authorityAnchors.has(scope)) {
      fail(
        'checkpoint_keyring_high_water_migration_refused',
        'authority CAS state cannot be migrated implicitly to legacy high-water state',
      );
    }
    if (checkedExpected !== null && checkedExpected.scope !== scope) {
      fail(
        'checkpoint_keyring_high_water_invalid',
        'expected and next high-water tuples must share one scope',
      );
    }
    const current = this.#highWater.get(scope) ?? null;
    if (!sameHighWater(current, checkedExpected)) return false;
    if ((current === null && checkedNext.checkpointEpoch !== 1)
      || (current !== null
        && (checkedNext.checkpointEpoch <= current.checkpointEpoch
          || checkedNext.sessionGeneration < current.sessionGeneration))) {
      fail(
        'checkpoint_keyring_high_water_rollback',
        'checkpoint high-water tuple must advance monotonically',
      );
    }
    this.#highWater.set(scope, { ...checkedNext });
    return true;
  }

  destroy() {
    if (this.#destroyed) return;
    this.#destroyed = true;
    this.#root?.fill(0);
    this.#root = null;
    this.#keyId = null;
    this.#highWater.clear();
    this.#authorityAnchors.clear();
  }
}

export const authenticatedSessionCheckpointKeyringVersion = () =>
  'p1-authenticated-session-checkpoint-keyring-v2';
