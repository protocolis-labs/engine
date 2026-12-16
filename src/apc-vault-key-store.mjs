// APC's own vault-key store (Linux): the DERIVED vault key
// (the APCVK1 frame deriveVaultKey makes, never the master) in ONE file per vault, in a
// dedicated key directory under the broker state root. Owner ruling 2 Dec 2026
//: no OS key store; the attacker's H2-H5 and H7.
//
// - The directory is 0700 and the person's own; a broader mode is narrowed on write, and a
//   symlink, another owner or a broader mode on read locks.
// - The file is 0600, written through an exclusive temp file, fsync and rename, then the
//   directory is fsynced.
// - The file names its vault. The reader requires that name and the requested vault to be one
//   absolute path, and, when a binding names a vault, that vault too (a vault named only by
//   APC_BROKER_VAULT or the default, with no binding, still reads its own key).
// - The reader opens with O_NOFOLLOW and checks the OPENED file (fstat): a regular file,
//   owned by the person, no group/other bits, exactly one hard link, at most 4 KiB. The
//   directory's identity must not change across the read.
// - Every failure is 'locked' with no value, no path and no reason.
// - Hosted (the holder, src/apc-hosted.mjs, or APC_HOSTED_TENANT): no call here touches the filesystem.
//
// Limits (said in the help): the key is plaintext at rest, protected by the account and the
// disk encryption only; root/admin can read it; backups of $HOME carry it; it opens every
// vault that has the same master, including broker/backups/.
import {
  closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync,
  readSync, renameSync, unlinkSync, writeSync,
} from 'node:fs';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { homedir } from 'node:os';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { loadBinding } from './apc-broker-binding.mjs';
import { parseVaultKeyFrame, vaultKeyFrame } from './apc-vault-key.mjs';
// HOSTEDSWITCH (stack 0.10.14.7, proposal): the session program removes the switch from its environment at start
// (10.14), so the store asks the holder, which decided when it was evaluated (C4, §5.1).
import { isHosted } from './apc-hosted.mjs';

export const VAULT_KEY_FILE_SCHEMA = 'apc-vault-key-file.v1';
const KEY_DIRECTORY = 'vault-keys';
const MAX_BYTES = 4096;
const { O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_DIRECTORY } = constants;

/** True when this process is a hosted (cloud) run: the store answers before any file call. */
export function vaultKeyStoreHosted(env = process.env) {
  const on = value => typeof value === 'string' && value !== '' && value !== '0' && value.toLowerCase() !== 'false';
  return isHosted() || on(env?.APC_HOSTED_TENANT);
}

/** The platform whose vault key lives in this store: Linux, where the owner, mode and link
 *  checks are proved. macOS keeps its keychain; Windows (no ACL check yet; never DPAPI or
 *  Credential Manager) and the other platforms keep refusing. */
export function vaultKeyStorePlatform(platform = process.platform) {
  return platform === 'linux';
}

/** The dedicated key directory (a path only; nothing is created or read). */
export function vaultKeyDirectory({ env = process.env } = {}) {
  return path.join(resolveLegacyApcPaths({ env, home: homedir }).brokerRoot, KEY_DIRECTORY);
}

const keyFileName = vaultPath => `${createHash('sha256').update(path.resolve(vaultPath)).digest('hex')}.key`;
const euid = () => (typeof process.geteuid === 'function' ? process.geteuid() : -1);
const privateDirectory = stat => stat.isDirectory() && !stat.isSymbolicLink() && stat.uid === euid()
  && (stat.mode & 0o077) === 0;
const sameNode = (a, b) => a.dev === b.dev && a.ino === b.ino;
const absolute = value => typeof value === 'string' && value !== '' && !value.includes('\0') && path.isAbsolute(value);

const LOCKED = Object.freeze({ state: 'locked' });
const ABSENT = Object.freeze({ state: 'absent' });

function closeQuietly(fd) { try { closeSync(fd); } catch { /* already closed */ } }

// One file's bytes through the descriptor that passed the checks: never the path again.
function readChecked(directory, name) {
  let before;
  try { before = lstatSync(directory); } catch (error) { return error?.code === 'ENOENT' ? ABSENT : LOCKED; }
  if (!privateDirectory(before)) return LOCKED;
  let fd;
  try { fd = openSync(path.join(directory, name), O_RDONLY | O_NOFOLLOW | O_NONBLOCK); } catch (error) {
    return error?.code === 'ENOENT' ? ABSENT : LOCKED;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== euid() || (stat.mode & 0o077) !== 0 || stat.nlink !== 1
      || stat.size > MAX_BYTES) return LOCKED;
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    for (;;) {
      const read = readSync(fd, buffer, length, buffer.length - length, null);
      if (read === 0) break;
      length += read;
      if (length > MAX_BYTES) { buffer.fill(0); return LOCKED; }
    }
    let after;
    try { after = lstatSync(directory); } catch { buffer.fill(0); return LOCKED; }
    if (!privateDirectory(after) || !sameNode(before, after)) { buffer.fill(0); return LOCKED; }
    const text = buffer.subarray(0, length).toString('utf8');
    buffer.fill(0);
    return { state: 'read', text };
  } catch { return LOCKED; } finally { closeQuietly(fd); }
}

function parseRecord(text, resolvedVault) {
  let record;
  try { record = JSON.parse(text); } catch { return LOCKED; }
  if (!record || typeof record !== 'object' || record.schema !== VAULT_KEY_FILE_SCHEMA
    || record.vaultPath !== resolvedVault || typeof record.frame !== 'string') return LOCKED;
  const key = parseVaultKeyFrame(`${record.frame}\n`);
  return key ? { state: 'ok', key } : LOCKED;
}

/** The stored key for `vaultPath`: { state: 'ok', key } | { state: 'absent' } | { state: 'locked' }.
 *  When a binding names a vault it must be this vault (`requireBinding: false` only for enroll's
 *  read-back). */
export function readVaultKeyFile({ vaultPath, env = process.env, requireBinding = true,
  boundVaultPath = () => loadBinding({ env }).vaultPath } = {}) {
  if (vaultKeyStoreHosted(env)) return ABSENT;
  if (!absolute(vaultPath)) return ABSENT;
  const resolvedVault = path.resolve(vaultPath);
  const found = readChecked(vaultKeyDirectory({ env }), keyFileName(resolvedVault));
  if (found.state !== 'read') return found;
  if (requireBinding) {
    let bound = null;
    try { bound = boundVaultPath(); } catch { bound = null; }
    if (bound !== null && bound !== undefined && (!absolute(bound) || path.resolve(bound) !== resolvedVault)) return LOCKED;
  }
  return parseRecord(found.text, resolvedVault);
}

/** Value-free: 'derived-key', 'absent' or 'locked'. */
export function vaultKeyFileState(options = {}) {
  const found = readVaultKeyFile(options);
  if (found.state === 'ok') { found.key.destroy(); return 'derived-key'; }
  return found.state;
}

// The key directory, created 0700 and re-checked through a descriptor that cannot follow a
// symlink; a broader mode (umask, an older directory) is narrowed on that descriptor.
function preparedDirectory(env) {
  const directory = vaultKeyDirectory({ env });
  mkdirSync(path.dirname(directory), { recursive: true, mode: 0o700 });
  try { mkdirSync(directory, { mode: 0o700 }); } catch (error) { if (error?.code !== 'EEXIST') throw error; }
  const fd = openSync(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    if (!stat.isDirectory() || stat.uid !== euid()) throw new Error('key directory refused');
    if ((stat.mode & 0o077) !== 0) fchmodSync(fd, 0o700);
    if ((fstatSync(fd).mode & 0o077) !== 0) throw new Error('key directory refused');
  } finally { closeSync(fd); }
  if (!privateDirectory(lstatSync(directory))) throw new Error('key directory refused');
  return directory;
}

function fsyncDirectory(directory) {
  let fd;
  try { fd = openSync(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW); fsyncSync(fd); } catch { /* best effort */ }
  finally { if (fd !== undefined) closeQuietly(fd); }
}

function sameKey(a, b) {
  const left = a.bytes(), right = b.bytes();
  try { return timingSafeEqual(left, right); } finally { left.fill(0); right.fill(0); }
}

/** Store `key` (a VaultKey) for `vaultPath`; true only when it reads back identical. */
export function writeVaultKeyFile({ vaultPath, key, env = process.env } = {}) {
  if (vaultKeyStoreHosted(env)) return false;
  if (!absolute(vaultPath) || typeof key?.bytes !== 'function') return false;
  const resolvedVault = path.resolve(vaultPath);
  let directory, temporary, fd;
  const record = Buffer.from(`${JSON.stringify({ schema: VAULT_KEY_FILE_SCHEMA, vaultPath: resolvedVault,
    frame: vaultKeyFrame(key).slice(0, -1) })}\n`, 'utf8');
  try {
    directory = preparedDirectory(env);
    temporary = path.join(directory, `.${randomBytes(12).toString('hex')}.tmp`);
    fd = openSync(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
    fchmodSync(fd, 0o600);
    let written = 0;
    while (written < record.length) written += writeSync(fd, record, written, record.length - written);
    fsyncSync(fd);
    closeSync(fd); fd = undefined;
    renameSync(temporary, path.join(directory, keyFileName(resolvedVault)));
    temporary = undefined;
    fsyncDirectory(directory);
  } catch {
    return false;
  } finally {
    record.fill(0);
    if (fd !== undefined) closeQuietly(fd);
    if (temporary !== undefined) { try { unlinkSync(temporary); } catch { /* never created */ } }
  }
  const back = readVaultKeyFile({ vaultPath: resolvedVault, env, requireBinding: false });
  if (back.state !== 'ok') return false;
  try { return sameKey(back.key, key); } finally { back.key.destroy(); }
}

/** Delete the stored key for `vaultPath`: { removed } (true only when a file was there and is gone). */
export function removeVaultKeyFile({ vaultPath, env = process.env } = {}) {
  if (vaultKeyStoreHosted(env)) return Object.freeze({ removed: false });
  if (!absolute(vaultPath)) return Object.freeze({ removed: false });
  const directory = vaultKeyDirectory({ env });
  let stat;
  try { stat = lstatSync(directory); } catch { return Object.freeze({ removed: false }); }
  // Never through a symlinked or foreign directory; unlink never follows the final name.
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== euid()) return Object.freeze({ removed: false });
  try { unlinkSync(path.join(directory, keyFileName(vaultPath))); } catch { return Object.freeze({ removed: false }); }
  fsyncDirectory(directory);
  return Object.freeze({ removed: true });
}
