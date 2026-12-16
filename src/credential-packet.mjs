import { createHash, createHmac } from 'node:crypto';
import { closeSync, readFileSync } from 'node:fs';

const MAGIC = 'KVUWC001';
const HEADER_BYTES = 17;
const BEARER_SCHEME = 1;
const FORM_SCHEME = 3;
const MAX_USERNAME_BYTES = 4 * 1024;
const MAX_PASSWORD_BYTES = 16 * 1024;
const MAX_PACKET_BYTES = HEADER_BYTES + MAX_USERNAME_BYTES + MAX_PASSWORD_BYTES;
const REFERENCE = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;

export class CredentialPacketError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CredentialPacketError';
    this.code = code;
  }
}

export class EphemeralFormCredential {
  constructor(username, password, reference) {
    this.username = username;
    this.password = password;
    this.reference = reference;
    this.destroyed = false;
  }

  text() {
    if (this.destroyed) throw new CredentialPacketError('credential_destroyed', 'credential material has already been destroyed');
    const decoder = new TextDecoder('utf-8', { fatal: true });
    try {
      return {
        username: decoder.decode(this.username),
        password: decoder.decode(this.password),
      };
    } catch {
      throw new CredentialPacketError('credential_encoding_invalid', 'form credential fields must be UTF-8');
    }
  }

  destroy() {
    if (this.destroyed) return;
    this.username.fill(0);
    this.password.fill(0);
    this.destroyed = true;
  }
}

export class EphemeralBearerCredential {
  #token;

  constructor(token, reference) {
    if (!Buffer.isBuffer(token) || token.length < 1 || token.length > MAX_PASSWORD_BYTES) {
      throw new CredentialPacketError('credential_packet_invalid', 'bearer credential has an invalid size');
    }
    this.#token = Buffer.from(token);
    this.reference = reference;
    this.destroyed = false;
  }

  authorizationValue() {
    if (this.destroyed) throw new CredentialPacketError('credential_destroyed', 'credential material has already been destroyed');
    const decoder = new TextDecoder('utf-8', { fatal: true });
    let token;
    try {
      token = decoder.decode(this.#token);
    } catch {
      throw new CredentialPacketError('credential_encoding_invalid', 'bearer credential must be UTF-8');
    }
    if (!/^[\x21-\x7e]+$/u.test(token) || /[\s,]/u.test(token)) {
      throw new CredentialPacketError('credential_encoding_invalid', 'bearer credential contains invalid HTTP field bytes');
    }
    return `Bearer ${token}`;
  }

  deriveApplicationSecurityCommitmentKey(custodyKey, context) {
    if (this.destroyed) throw new CredentialPacketError('credential_destroyed', 'credential material has already been destroyed');
    if (!Buffer.isBuffer(custodyKey) || custodyKey.length !== 32
      || typeof context !== 'string' || context.length < 1
      || Buffer.byteLength(context, 'utf8') > 4_096) {
      throw new CredentialPacketError(
        'credential_commitment_context_invalid',
        'application security commitment context is invalid',
      );
    }
    return createHmac('sha256', custodyKey)
      .update('APC-BROKER-CREDENTIAL-SECURITY-COMMITMENT-V1\0', 'utf8')
      .update(context, 'utf8')
      .update('\0', 'utf8')
      .update(this.#token)
      .digest();
  }

  destroy() {
    if (this.destroyed) return;
    this.#token.fill(0);
    this.destroyed = true;
  }

  isZeroed() {
    return this.#token.every(value => value === 0);
  }
}

function readAndClosePacket(fd) {
  try {
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function validateReference(expectedReference, environment) {
  const supplied = environment.UWC_CREDENTIAL_REF;
  if (typeof expectedReference !== 'string' || !REFERENCE.test(expectedReference)) {
    throw new CredentialPacketError('credential_ref_invalid', 'a valid opaque KeeVault reference is required');
  }
  if (supplied !== expectedReference) {
    throw new CredentialPacketError('credential_ref_mismatch', 'the broker credential reference does not match the requested reference');
  }
  return supplied;
}

/** Pure canonical descriptor metadata validation; no read, close or authority. */
export function validateBrokerCredentialDescriptor(expectedReference, environment = process.env) {
  const reference = validateReference(expectedReference, environment);
  const descriptor = environment.UWC_CREDENTIAL_FD;
  const fd = typeof descriptor === 'string' && descriptor.length <= 10 ? Number(descriptor) : NaN;
  if (!Number.isSafeInteger(fd) || fd < 3 || fd > 2_147_483_647 || String(fd) !== descriptor) {
    throw new CredentialPacketError('credential_fd_unavailable', 'the private APC credential descriptor is unavailable');
  }
  return Object.freeze({ reference, fd });
}

export function brokerAccountBinding(reference, targetOrigin) {
  if (typeof reference !== 'string' || !REFERENCE.test(reference)) {
    throw new CredentialPacketError('credential_ref_invalid', 'a valid opaque KeeVault reference is required');
  }
  let target;
  try {
    target = new URL(targetOrigin);
  } catch {
    throw new CredentialPacketError('credential_origin_invalid', 'credential account target origin is invalid');
  }
  if (!['http:', 'https:'].includes(target.protocol) || target.origin !== targetOrigin
    || target.username || target.password || target.hash) {
    throw new CredentialPacketError('credential_origin_invalid', 'credential account target must be one canonical HTTP(S) origin');
  }
  const digest = createHash('sha256')
    .update(`apc-broker-account.v1\0${reference}\0${target.origin}`)
    .digest('hex');
  return { kind: 'opaque_account', opaqueId: `broker-account:${digest.slice(0, 40)}` };
}

export function readBrokerFormCredential(expectedReference, {
  environment = process.env,
  readPacket = readAndClosePacket,
} = {}) {
  const { reference, fd } = validateBrokerCredentialDescriptor(expectedReference, environment);
  let packet;
  try {
    packet = readPacket(fd);
  } catch {
    throw new CredentialPacketError('credential_packet_read_failed', 'the private credential packet could not be read');
  }
  if (!Buffer.isBuffer(packet)) packet = Buffer.from(packet);
  try {
    if (packet.length < HEADER_BYTES || packet.length > MAX_PACKET_BYTES) {
      throw new CredentialPacketError('credential_packet_invalid', 'the credential packet has an invalid size');
    }
    if (packet.subarray(0, 8).toString('ascii') !== MAGIC || packet[8] !== FORM_SCHEME) {
      throw new CredentialPacketError('credential_packet_invalid', 'the credential packet type is unsupported');
    }
    const usernameLength = packet.readUInt32BE(9);
    const passwordLength = packet.readUInt32BE(13);
    if (
      usernameLength < 1 || usernameLength > MAX_USERNAME_BYTES
      || passwordLength < 1 || passwordLength > MAX_PASSWORD_BYTES
      || HEADER_BYTES + usernameLength + passwordLength !== packet.length
    ) {
      throw new CredentialPacketError('credential_packet_invalid', 'the credential packet lengths are invalid');
    }
    const username = Buffer.from(packet.subarray(HEADER_BYTES, HEADER_BYTES + usernameLength));
    const password = Buffer.from(packet.subarray(HEADER_BYTES + usernameLength));
    return new EphemeralFormCredential(username, password, reference);
  } finally {
    packet.fill(0);
  }
}

export function readBrokerBearerCredential(expectedReference, {
  environment = process.env,
  readPacket = readAndClosePacket,
} = {}) {
  const { reference, fd } = validateBrokerCredentialDescriptor(expectedReference, environment);
  let packet;
  try {
    packet = readPacket(fd);
  } catch {
    throw new CredentialPacketError('credential_packet_read_failed', 'the private credential packet could not be read');
  }
  if (!Buffer.isBuffer(packet)) packet = Buffer.from(packet);
  try {
    if (packet.length < HEADER_BYTES || packet.length > MAX_PACKET_BYTES
      || packet.subarray(0, 8).toString('ascii') !== MAGIC || packet[8] !== BEARER_SCHEME) {
      throw new CredentialPacketError('credential_packet_invalid', 'the credential packet type is unsupported');
    }
    const usernameLength = packet.readUInt32BE(9);
    const tokenLength = packet.readUInt32BE(13);
    if (usernameLength !== 0 || tokenLength < 1 || tokenLength > MAX_PASSWORD_BYTES
      || HEADER_BYTES + tokenLength !== packet.length) {
      throw new CredentialPacketError('credential_packet_invalid', 'the bearer credential packet lengths are invalid');
    }
    return new EphemeralBearerCredential(packet.subarray(HEADER_BYTES), reference);
  } finally {
    packet.fill(0);
  }
}

export function readBrokerCredential(expectedReference, {
  environment = process.env,
  readPacket = readAndClosePacket,
} = {}) {
  const { reference, fd } = validateBrokerCredentialDescriptor(expectedReference, environment);
  let packet;
  try {
    packet = readPacket(fd);
  } catch {
    throw new CredentialPacketError(
      'credential_packet_read_failed',
      'the private credential packet could not be read',
    );
  }
  if (!Buffer.isBuffer(packet)) packet = Buffer.from(packet);
  try {
    if (packet.length < HEADER_BYTES || packet.length > MAX_PACKET_BYTES
      || packet.subarray(0, 8).toString('ascii') !== MAGIC) {
      throw new CredentialPacketError(
        'credential_packet_invalid',
        'the credential packet has an invalid size or type',
      );
    }
    const scheme = packet[8];
    const usernameLength = packet.readUInt32BE(9);
    const secretLength = packet.readUInt32BE(13);
    if (scheme === FORM_SCHEME
      && usernameLength >= 1 && usernameLength <= MAX_USERNAME_BYTES
      && secretLength >= 1 && secretLength <= MAX_PASSWORD_BYTES
      && HEADER_BYTES + usernameLength + secretLength === packet.length) {
      return new EphemeralFormCredential(
        Buffer.from(packet.subarray(HEADER_BYTES, HEADER_BYTES + usernameLength)),
        Buffer.from(packet.subarray(HEADER_BYTES + usernameLength)),
        reference,
      );
    }
    if (scheme === BEARER_SCHEME && usernameLength === 0
      && secretLength >= 1 && secretLength <= MAX_PASSWORD_BYTES
      && HEADER_BYTES + secretLength === packet.length) {
      return new EphemeralBearerCredential(packet.subarray(HEADER_BYTES), reference);
    }
    throw new CredentialPacketError(
      'credential_packet_invalid',
      'the credential packet scheme or lengths are unsupported',
    );
  } finally {
    packet.fill(0);
  }
}
