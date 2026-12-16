// Account-page captures cross the kernel socket only as authenticated ciphertext.
// The one-use recipient key stays in the warm owner; neither CLI replies nor
// kernel logs receive plaintext. This is not isolation from this OS user.
import { createCipheriv, createDecipheriv, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes, randomUUID } from 'node:crypto';
import { ApcBrokerBrowserPortError } from './apc-broker-browser-port-error.mjs';
import { isBrokerSafeErrorCode } from './apc-broker-denial.mjs';

// Only a known browser-port exception may explain a capture refusal. Crypto,
// binding and other failures remain opaque; no exception text crosses IPC.
export function privateCaptureRefusal(error) {
  return { code: 'identity_private_capture_refused',
    ...(error instanceof ApcBrokerBrowserPortError && isBrokerSafeErrorCode(error.code) ? { reason: error.code } : {}) };
}

export function throwPrivateCaptureRefusal(reply) {
  const code = isBrokerSafeErrorCode(reply?.reason) ? reply.reason : 'broker_private_capture_invalid';
  throw Object.assign(new Error('Private account capture refused.'), { code });
}

const SCHEMA = 'apc-broker-sealed-capture.v1';
const MAX_BYTES = 65_536;
const fail = () => { throw Object.assign(new Error('Private account capture refused.'), { code: 'broker_private_capture_invalid' }); };
const publicText = key => key.export({ type: 'spki', format: 'pem' });
const peerKey = text => {
  if (typeof text !== 'string' || text.length > 512) fail();
  const key = createPublicKey(text);
  if (key.asymmetricKeyType !== 'x25519') fail();
  return key;
};
const bytes = (text, max, exact = null) => {
  if (typeof text !== 'string' || text.length > Math.ceil(max / 3) * 4) fail();
  const value = Buffer.from(text, 'base64');
  if (!value.length || value.length > max || (exact !== null && value.length !== exact)
    || value.toString('base64') !== text) fail();
  return value;
};
const bindingBytes = binding => {
  if (typeof binding !== 'string' || !binding.length || binding.length > 2048) fail();
  return Buffer.from(binding);
};
function sharedKey(privateKey, publicKey, iv, binding) {
  const shared = diffieHellman({ privateKey, publicKey });
  try { return Buffer.from(hkdfSync('sha256', shared, iv, binding, 32)); }
  finally { shared.fill(0); }
}

// Validate before reading/clicking a private source.
export function captureRecipient(recipient, binding, expected) {
  try {
    const bound = bindingBytes(binding);
    const context = JSON.parse(binding);
    const validate = () => {
      if (context.schema !== SCHEMA || typeof context.nonce !== 'string' || !/^[a-f0-9-]{36}$/u.test(context.nonce)
        || !Number.isSafeInteger(context.expiresAt) || context.expiresAt <= Date.now()
        || context.expiresAt > Date.now() + ((expected?.purpose ?? 'capture') === 'capture' ? 60_000 : 180_000)
        || !['field', 'selection', 'copy-button'].includes(context.mode)
        || context.purpose !== (expected?.purpose ?? 'capture')
        || context.targetId !== (expected?.targetId ?? null)
        || ['identityId', 'origin', 'selector', 'mode'].some(key => context[key] !== expected?.[key])) fail();
    };
    validate();
    return { publicKey: peerKey(recipient), binding: bound, validate };
  }
  catch { fail(); }
}

export function sealCapture(value, recipient) {
  let plain, key;
  try {
    recipient.validate();
    if (typeof value !== 'string' || !value.length || Buffer.byteLength(value) > MAX_BYTES) fail();
    plain = Buffer.from(value);
    const pair = generateKeyPairSync('x25519');
    const iv = randomBytes(12);
    key = sharedKey(pair.privateKey, recipient.publicKey, iv, recipient.binding);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(recipient.binding);
    const payload = Buffer.concat([cipher.update(plain), cipher.final()]);
    return { schema: SCHEMA, publicKey: publicText(pair.publicKey), iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'), payload: payload.toString('base64') };
  } catch { fail(); }
  finally { plain?.fill(0); key?.fill(0); }
}

export function createCaptureRecipient({ identityId, origin, selector, mode = 'field', purpose = 'capture', targetId = null }) {
  let pair = generateKeyPairSync('x25519');
  const expiresAt = Date.now() + (purpose === 'capture' ? 60_000 : 180_000);
  const binding = JSON.stringify({ schema: SCHEMA, nonce: randomUUID(), identityId, origin, selector, mode, purpose, targetId, expiresAt });
  return {
    recipient: publicText(pair.publicKey), binding,
    open(envelope) {
      let key, plain, partial;
      try {
        if (!pair || expiresAt <= Date.now() || envelope?.schema !== SCHEMA) fail();
        const iv = bytes(envelope.iv, 12, 12);
        key = sharedKey(pair.privateKey, peerKey(envelope.publicKey), iv, bindingBytes(binding));
        const decipher = createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAAD(bindingBytes(binding));
        decipher.setAuthTag(bytes(envelope.tag, 16, 16));
        partial = decipher.update(bytes(envelope.payload, MAX_BYTES));
        plain = Buffer.concat([partial, decipher.final()]);
        return plain.toString('utf8');
      } catch { fail(); }
      finally { pair = null; key?.fill(0); partial?.fill(0); plain?.fill(0); }
    },
    dispose() { pair = null; },
  };
}

export function privateAccountSource(source, kernelRequest) {
  if (typeof source.identityId !== 'string' || !source.identityId.length) fail();
  if (source.frame !== undefined || source.frameName !== undefined) fail();
  let disposed = false;
  return {
    async read({ mode = 'field' } = {}) {
      if (disposed) fail();
      const recipient = createCaptureRecipient({ ...source, mode });
      try {
        const result = await kernelRequest({ op: 'privateCapture', identityId: source.identityId,
          source: { origin: source.origin, selector: source.selector }, mode,
          recipient: recipient.recipient, binding: recipient.binding });
        if (disposed) fail();
        if (result?.ok !== true) throwPrivateCaptureRefusal(result);
        return recipient.open(result.sealed);
      } finally { recipient.dispose(); }
    },
    async dispose() { disposed = true; },
  };
}
