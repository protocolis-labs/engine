import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new DsseEd25519Error('dsse_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function checkedPayloadType(payloadType) {
  if (typeof payloadType !== 'string' || payloadType.length < 1
    || Buffer.byteLength(payloadType, 'utf8') > 512) {
    throw new DsseEd25519Error('dsse_payload_type_invalid', 'DSSE payload type is invalid');
  }
  return payloadType;
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new DsseEd25519Error('dsse_signer_invalid', 'DSSE Ed25519 signer is invalid');
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  if (signer.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new DsseEd25519Error('dsse_signer_invalid', 'DSSE signer identity is stale');
  }
  return signer;
}

function canonicalBase64(value, field, maximumDecodedBytes) {
  if (typeof value !== 'string'
    || value.length > Math.ceil(maximumDecodedBytes / 3) * 4) {
    throw new DsseEd25519Error('dsse_encoding_invalid', `${field} is not base64`);
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length > maximumDecodedBytes || bytes.toString('base64') !== value) {
    throw new DsseEd25519Error('dsse_encoding_invalid', `${field} is not canonical base64`);
  }
  return bytes;
}

export class DsseEd25519Error extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DsseEd25519Error';
    this.code = code;
  }
}

export function dssePreAuthenticationEncoding(payloadType, payload) {
  const type = checkedPayloadType(payloadType);
  if (!Buffer.isBuffer(payload)) {
    throw new DsseEd25519Error('dsse_payload_invalid', 'DSSE payload must be bytes');
  }
  const typeBytes = Buffer.from(type, 'utf8');
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, 'utf8'),
    typeBytes,
    Buffer.from(` ${payload.length} `, 'utf8'),
    payload,
  ]);
}

export function signCanonicalJsonDsse({ payloadType, value, signer } = {}) {
  const checked = checkedSigner(signer);
  const type = checkedPayloadType(payloadType);
  const payload = Buffer.from(canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  }), 'utf8');
  return {
    payloadType: type,
    payload: payload.toString('base64'),
    signatures: [{
      keyid: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      sig: sign(
        null,
        dssePreAuthenticationEncoding(type, payload),
        checked.privateKey,
      ).toString('base64'),
    }],
  };
}

export function verifyCanonicalJsonDsse({
  envelope,
  payloadType,
  trustedKeyIds,
  maximumPayloadBytes = 128 * 1024 * 1024,
} = {}) {
  exactKeys(envelope, ['payload', 'payloadType', 'signatures'], 'DSSE envelope');
  const type = checkedPayloadType(payloadType);
  if (envelope.payloadType !== type || !Array.isArray(envelope.signatures)
    || envelope.signatures.length !== 1 || !Array.isArray(trustedKeyIds)
    || trustedKeyIds.length < 1 || trustedKeyIds.some(key => !KEY_ID_RE.test(key ?? ''))
    || !Number.isSafeInteger(maximumPayloadBytes) || maximumPayloadBytes < 1) {
    throw new DsseEd25519Error('dsse_envelope_invalid', 'DSSE envelope or trust policy is invalid');
  }
  const record = envelope.signatures[0];
  exactKeys(record, ['keyid', 'publicKeySpki', 'sig'], 'DSSE signature');
  if (!trustedKeyIds.includes(record.keyid) || !KEY_ID_RE.test(record.keyid ?? '')) {
    throw new DsseEd25519Error('dsse_signature_untrusted', 'DSSE signature identity is untrusted');
  }
  const payload = canonicalBase64(envelope.payload, 'DSSE payload', maximumPayloadBytes);
  const publicDer = canonicalBase64(record.publicKeySpki, 'DSSE public key', 512);
  const signature = canonicalBase64(record.sig, 'DSSE signature', 512);
  let publicKey;
  try {
    publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  } catch {
    throw new DsseEd25519Error('dsse_signature_invalid', 'DSSE public key is invalid');
  }
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || !publicKey.export({ format: 'der', type: 'spki' }).equals(publicDer)
    || record.keyid !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || !verify(
      null,
      dssePreAuthenticationEncoding(type, payload),
      publicKey,
      signature,
    )) {
    throw new DsseEd25519Error('dsse_signature_invalid', 'DSSE signature is invalid');
  }
  let value;
  try {
    value = JSON.parse(payload.toString('utf8'));
  } catch {
    throw new DsseEd25519Error('dsse_payload_invalid', 'DSSE payload is not JSON');
  }
  const canonical = canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: maximumPayloadBytes,
  });
  if (!payload.equals(Buffer.from(canonical, 'utf8'))) {
    throw new DsseEd25519Error('dsse_payload_noncanonical', 'DSSE JSON payload is not canonical');
  }
  return {
    value,
    payload,
    payloadSha256: sha256(payload),
    keyId: record.keyid,
  };
}
