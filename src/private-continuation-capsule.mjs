import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  hkdfSync,
  randomBytes,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const CAPSULE_SCHEMA = 'apc-private-continuation-capsule.v1';
const CONTEXT_SCHEMA = 'apc-private-continuation-context.v1';
const STATE_SCHEMA = 'apc-private-continuation-state.v1';
const ALGORITHM = 'aes-256-gcm';
const KEY_DERIVATION = 'hkdf-sha256-ed25519-pkcs8-v1';
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const MAX_PLAINTEXT_BYTES = 96 * 1024;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const AAD_DOMAIN = Buffer.from('APC-PRIVATE-CONTINUATION-AAD-V1\0', 'utf8');
const HKDF_SALT_DOMAIN = Buffer.from('APC-PRIVATE-CONTINUATION-HKDF-SALT-V1\0', 'utf8');
const HKDF_INFO = Buffer.from('APC-PRIVATE-CONTINUATION-AES-256-GCM-V1\0', 'utf8');

const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class PrivateContinuationCapsuleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PrivateContinuationCapsuleError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function validateContext(context) {
  exactKeys(context, [
    'accountBindingDigest', 'argumentDigest', 'graphDigest', 'lifecycleDigest',
    'phaseIndex', 'projectionReferenceDigest', 'schema', 'scopeId',
  ], 'private continuation context');
  if (context.schema !== CONTEXT_SCHEMA || !UUID.test(context.scopeId ?? '')
    || !Number.isInteger(context.phaseIndex) || context.phaseIndex < 1 || context.phaseIndex > 6
    || [
      context.accountBindingDigest,
      context.argumentDigest,
      context.graphDigest,
      context.lifecycleDigest,
      context.projectionReferenceDigest,
    ].some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_context_invalid',
      'private continuation context is invalid or incomplete',
    );
  }
  canonicalJson(context, { maxBytes: 8 * 1024 });
  return clone(context);
}

function validateState(state) {
  exactKeys(state, ['responseProjections', 'schema'], 'private continuation state');
  if (state.schema !== STATE_SCHEMA || !Array.isArray(state.responseProjections)
    || state.responseProjections.length < 1 || state.responseProjections.length > 6
    || state.responseProjections.some(item => !item || typeof item !== 'object' || Array.isArray(item))) {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_state_invalid',
      'private continuation state requires one to six response projections',
    );
  }
  canonicalJson(state, { maxBytes: MAX_PLAINTEXT_BYTES });
  return clone(state);
}

function signerMaterial(signer) {
  if (!signer?.privateKey || !KEY_ID.test(signer.keyId ?? '')
    || signer.privateKey.asymmetricKeyType !== 'ed25519') {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_key_invalid',
      'private continuation capsule requires the APC Ed25519 private key',
    );
  }
  let privateDer;
  let publicDer;
  try {
    privateDer = signer.privateKey.export({ format: 'der', type: 'pkcs8' });
    publicDer = createPublicKey(signer.privateKey).export({ format: 'der', type: 'spki' });
  } catch {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_key_invalid',
      'private continuation key material could not be exported',
    );
  }
  const expectedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (expectedKeyId !== signer.keyId) {
    privateDer.fill(0);
    throw new PrivateContinuationCapsuleError(
      'private_continuation_key_invalid',
      'private continuation key identity is stale',
    );
  }
  const salt = createHash('sha256').update(HKDF_SALT_DOMAIN).update(publicDer).digest();
  const key = Buffer.from(hkdfSync('sha256', privateDer, salt, HKDF_INFO, 32));
  privateDer.fill(0);
  salt.fill(0);
  return { key, keyId: expectedKeyId };
}

function aadBytes(context) {
  return Buffer.concat([AAD_DOMAIN, Buffer.from(canonicalJson(context), 'utf8')]);
}

function decodeBase64url(value, bytes, field) {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9_-]+$/u.test(value)) {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_encoding_invalid',
      `${field} is not canonical base64url`,
    );
  }
  const decoded = Buffer.from(value, 'base64url');
  if ((bytes !== null && decoded.length !== bytes) || decoded.toString('base64url') !== value) {
    decoded.fill(0);
    throw new PrivateContinuationCapsuleError(
      'private_continuation_encoding_invalid',
      `${field} is not canonical base64url`,
    );
  }
  return decoded;
}

export function validatePrivateContinuationCapsule(capsule, { context = null } = {}) {
  exactKeys(capsule, [
    'algorithm', 'ciphertext', 'contextDigest', 'keyDerivation', 'keyId', 'nonce',
    'schema', 'tag',
  ], 'private continuation capsule');
  if (capsule.schema !== CAPSULE_SCHEMA || capsule.algorithm !== ALGORITHM
    || capsule.keyDerivation !== KEY_DERIVATION || !KEY_ID.test(capsule.keyId ?? '')
    || !SHA256_HEX.test(capsule.contextDigest ?? '')) {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_capsule_invalid',
      'private continuation capsule header is invalid',
    );
  }
  const nonce = decodeBase64url(capsule.nonce, NONCE_BYTES, 'capsule nonce');
  const tag = decodeBase64url(capsule.tag, TAG_BYTES, 'capsule authentication tag');
  const ciphertext = decodeBase64url(capsule.ciphertext, null, 'capsule ciphertext');
  nonce.fill(0);
  tag.fill(0);
  ciphertext.fill(0);
  if (Buffer.byteLength(capsule.ciphertext, 'utf8') > Math.ceil(MAX_PLAINTEXT_BYTES * 4 / 3) + 8) {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_capsule_invalid',
      'private continuation capsule exceeds its bounded size',
    );
  }
  if (context !== null) {
    const checked = validateContext(context);
    if (capsule.contextDigest !== sha256(canonicalJson(checked))) {
      throw new PrivateContinuationCapsuleError(
        'private_continuation_context_mismatch',
        'private continuation capsule is detached from its public context',
      );
    }
  }
  canonicalJson(capsule, { maxBytes: 160 * 1024 });
  return clone(capsule);
}

export function sealPrivateContinuationCapsule({ state, context, signer } = {}) {
  const checkedState = validateState(state);
  const checkedContext = validateContext(context);
  const plaintext = Buffer.from(canonicalJson(checkedState), 'utf8');
  const aad = aadBytes(checkedContext);
  const nonce = randomBytes(NONCE_BYTES);
  const { key, keyId } = signerMaterial(signer);
  let ciphertext;
  let tag;
  try {
    const cipher = createCipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad);
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    tag = cipher.getAuthTag();
  } finally {
    plaintext.fill(0);
    key.fill(0);
  }
  return validatePrivateContinuationCapsule({
    schema: CAPSULE_SCHEMA,
    algorithm: ALGORITHM,
    keyDerivation: KEY_DERIVATION,
    keyId,
    contextDigest: sha256(canonicalJson(checkedContext)),
    nonce: nonce.toString('base64url'),
    ciphertext: ciphertext.toString('base64url'),
    tag: tag.toString('base64url'),
  }, { context: checkedContext });
}

export function openPrivateContinuationCapsule({ capsule, context, signer } = {}) {
  const checkedContext = validateContext(context);
  const checkedCapsule = validatePrivateContinuationCapsule(capsule, { context: checkedContext });
  const { key, keyId } = signerMaterial(signer);
  if (checkedCapsule.keyId !== keyId) {
    key.fill(0);
    throw new PrivateContinuationCapsuleError(
      'private_continuation_key_mismatch',
      'private continuation capsule belongs to another APC key',
    );
  }
  const nonce = decodeBase64url(checkedCapsule.nonce, NONCE_BYTES, 'capsule nonce');
  const tag = decodeBase64url(checkedCapsule.tag, TAG_BYTES, 'capsule authentication tag');
  const ciphertext = decodeBase64url(checkedCapsule.ciphertext, null, 'capsule ciphertext');
  const aad = aadBytes(checkedContext);
  let plaintext = null;
  try {
    const decipher = createDecipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new Error('plaintext too large');
    const decoded = JSON.parse(plaintext.toString('utf8'));
    if (canonicalJson(decoded) !== plaintext.toString('utf8')) throw new Error('noncanonical plaintext');
    return validateState(decoded);
  } catch {
    throw new PrivateContinuationCapsuleError(
      'private_continuation_authentication_failed',
      'private continuation capsule could not be authenticated',
    );
  } finally {
    key.fill(0);
    nonce.fill(0);
    tag.fill(0);
    ciphertext.fill(0);
    plaintext?.fill(0);
  }
}

export const privateContinuationCapsuleVersion = () => 'r43f10-private-continuation-capsule-v1';
