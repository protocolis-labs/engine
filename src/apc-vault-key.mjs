import { createHash } from 'node:crypto';
import { inspect } from 'node:util';

/** Opaque in every diagnostic surface; bytes leave only through an explicit copy. */
export class VaultKey {
  #key;
  constructor(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) {
      throw new TypeError('vault key must contain 32 bytes');
    }
    this.#key = Buffer.from(bytes);
    Object.freeze(this);
  }
  destroy() { this.#key.fill(0); }
  bytes() { return Buffer.from(this.#key); }
  toString() { return '[vault key]'; }
  toJSON() { return '[vault key]'; }
  [Symbol.toPrimitive]() { return '[vault key]'; }
  [inspect.custom]() { return '[vault key]'; }
}

export function deriveVaultKey(passphrase) {
  if (typeof passphrase !== 'string') throw new TypeError('a passphrase is required');
  return new VaultKey(createHash('sha256').update(passphrase, 'utf8').digest());
}

export function parseVaultKeyFrame(frame) {
  if (typeof frame !== 'string' || !/^APCVK1:[A-Za-z0-9+/]{43}=\n$/u.test(frame)) return null;
  const encoded = frame.slice(7, -1);
  const bytes = Buffer.from(encoded, 'base64');
  return bytes.length === 32 && bytes.toString('base64') === encoded ? new VaultKey(bytes) : null;
}

export function vaultKeyFrame(key) {
  const bytes = key.bytes();
  try { return `APCVK1:${bytes.toString('base64')}\n`; }
  finally { bytes.fill(0); }
}
