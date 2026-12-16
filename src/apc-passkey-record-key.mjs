// The key that signs the broker's passkey records (D-526 review): 32 random
// bytes in the broker's own state directory, readable by this user only
// (0600), made on first use, never in the vault. A record in the vault whose
// signature does not match (one written by anything but the broker — a
// KeeVault store into `APC Passkey`, an edit by hand) is never used.
import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import path from 'node:path';

export const PASSKEY_RECORD_KEY_FILE = 'passkey-record.key';
const KEY_BYTES = 32;

function read(file) {
  const key = Buffer.from(readFileSync(file, 'utf8').trim(), 'base64');
  if (key.length !== KEY_BYTES) throw Object.assign(new Error('the passkey record key is malformed'), { code: 'broker_passkey_record_key_invalid' });
  try { chmodSync(file, 0o600); } catch { /* the owner's own file */ }
  return key;
}

export function passkeyRecordKey(stateRoot) {
  const file = path.join(stateRoot, PASSKEY_RECORD_KEY_FILE);
  try { return read(file); } catch (error) { if (error?.code !== 'ENOENT') throw error; }
  mkdirSync(stateRoot, { recursive: true, mode: 0o700 });
  const key = randomBytes(KEY_BYTES);
  let descriptor;
  try { descriptor = openSync(file, 'wx', 0o600); }
  catch (error) { if (error?.code === 'EEXIST') return read(file); throw error; }
  try { writeSync(descriptor, `${key.toString('base64')}\n`); } finally { closeSync(descriptor); }
  return key;
}
