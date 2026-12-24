// APC Broker — the vault binding, shared by every consumer (TUI, warm
// owner, headless CLI). One KDBX may serve two brokering systems: the
// file is the core, and which file APC mounts is exactly this binding.
// Bindings contain paths only — never contents or passphrases.
import { readFileSync, writeFileSync, mkdirSync, openSync, closeSync, fsyncSync, chmodSync,
  lstatSync, fstatSync, linkSync, unlinkSync, renameSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { validateKdbxStructure } from './pure/kdbx-structure.mjs';
import { acquireVaultFileLock } from './apc-vault-file-lock.mjs';
import { acquireVaultWriteLock, vaultFenceTarget } from './apc-vault-fence.mjs';
import { PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE, insideVaultKeyStore } from './apc-protected-paths.mjs';

export function brokerStateRoot({ env = process.env } = {}) {
  return resolveLegacyApcPaths({ env, home: homedir }).brokerRoot;
}

function bindingPath(options) {
  return path.join(brokerStateRoot(options), 'binding.json');
}

// Stable across saves. The app associates this identity with the file bytes it opened.
export function boundVaultId({ vaultPath }) {
  return vaultPath ? createHash('sha256').update(path.resolve(vaultPath)).digest('hex') : null;
}

export function loadBinding(options = {}) {
  try {
    const binding = JSON.parse(readFileSync(bindingPath(options), 'utf8'));
    return Object.freeze({
      vaultPath: typeof binding.vaultPath === 'string' ? binding.vaultPath : null,
      keyFile: typeof binding.keyFile === 'string' ? binding.keyFile : null,
      writable: binding.writable === true,
    });
  } catch {
    return Object.freeze({ vaultPath: null, keyFile: null, writable: false });
  }
}

// 0.10.14 item 6: how many entries of the bound vault are held to their saved site only because their lock record could
// not be read, as counted when a session's owner last opened the vault (apc status is passive: it never opens the vault).
// A count and paths only, never a value.
const lockRecordsPath = options => path.join(brokerStateRoot(options), 'lock-records.json');
export function saveLockRecordsNote({ vaultPath, unreadable }, options = {}) {
  if (typeof vaultPath !== 'string' || !Number.isSafeInteger(unreadable) || unreadable < 0) return;
  const file = lockRecordsPath(options);
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.tmp`;
  writeFileSync(temporary, JSON.stringify({ schema: 'apc-lock-records.v1', vaultPath: path.resolve(vaultPath), unreadable,
    checkedAt: new Date().toISOString() }), { mode: 0o600 });
  renameSync(temporary, file);
}
export function loadLockRecordsNote({ vaultPath }, options = {}) {
  try {
    const note = JSON.parse(readFileSync(lockRecordsPath(options), 'utf8'));
    if (note?.schema !== 'apc-lock-records.v1' || typeof vaultPath !== 'string' || note.vaultPath !== path.resolve(vaultPath)
      || !Number.isSafeInteger(note.unreadable) || note.unreadable < 0 || typeof note.checkedAt !== 'string') return null;
    return { unreadable: note.unreadable, checkedAt: note.checkedAt };
  } catch { return null; }
}

export const NEW_VAULT_LIMIT = 1024 * 1024;
const conflict = message => Object.assign(new Error(message), { status: 409, code: 'vault_exists' });
const present = file => {
  try { lstatSync(file); return true; } catch (error) { if (error.code === 'ENOENT') return false; throw error; }
};
export function vaultFileName(name = 'Protocolis') {
  const characters = Array.from(String(name).normalize('NFKC').replace(/\.kdbx$/iu, '')
    .replace(/[^\p{L}\p{N} _-]/gu, '').trim()).slice(0, 80);
  while (Buffer.byteLength(characters.join('')) > 240) characters.pop();
  const clean = characters.join('').trim();
  // Keep filenames portable, including Windows device names.
  return `${!clean || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/iu.test(clean) ? 'Protocolis' : clean}.kdbx`;
}
export function validateNewVault(bytes) {
  if (bytes.length > NEW_VAULT_LIMIT) throw Object.assign(new Error('New vault exceeds the 1 MiB upload limit.'), { status: 413, code: 'body_too_large' });
  validateVaultSignature(bytes);
}
// Retain the exported name for callers; validation now covers framing as well.
export const validateVaultSignature = validateKdbxStructure;
export function acquireBindingLock(options = {}) {
  mkdirSync(brokerStateRoot(options), { recursive: true, mode: 0o700 });
  return acquireVaultFileLock(`${bindingPath(options)}.lock`, () => conflict('The vault binding is busy. Try again.'));
}
const bestEffortUnlink = file => { try { unlinkSync(file); } catch { /* private staging file; retry on later cleanup */ } };
function writeBinding({ vaultPath, keyFile, writable }, options, exclusive = false) {
  // H6: no binding points into APC's vault-key folder (the CLI, the brokerAttach op and the TUI all
  // land here); the refusal names no path.
  for (const bound of [vaultPath, keyFile]) {
    if (typeof bound === 'string' && bound !== '' && insideVaultKeyStore(bound, options)) {
      throw Object.assign(new Error(PATH_REFUSED_MESSAGE), { code: PATH_REFUSED_CODE });
    }
  }
  const target = bindingPath(options), temporary = `${target}.${randomBytes(12).toString('hex')}.tmp`;
  const bytes = `${JSON.stringify({
    vaultPath: vaultPath ?? null,
    keyFile: keyFile ?? null,
    writable: writable === true,
    savedAt: new Date().toISOString(),
  }, null, 2)}\n`;
  try {
    const fd = openSync(temporary, 'wx', 0o600);
    try { writeFileSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
    // link + unlink is an atomic no-replace move on the same filesystem.
    // Unlike rename(), it cannot clobber a destination created by another process.
    if (exclusive) linkSync(temporary, target); else renameSync(temporary, target);
  } finally { bestEffortUnlink(temporary); }
  return loadBinding(options);
}
export function saveBinding(binding, options = {}) {
  const release = acquireBindingLock(options);
  const vaultLocks = [];
  try {
    const targets = [loadBinding(options).vaultPath, binding.vaultPath]
      .filter(file => typeof file === 'string' && file !== '').map(vaultFenceTarget);
    for (const target of new Set(targets)) vaultLocks.push(acquireVaultWriteLock(target, { metadataOnly: true }));
    return writeBinding(binding, options);
  } finally {
    for (const unlock of vaultLocks.reverse()) unlock();
    release();
  }
}

// Both human surfaces supply an encrypted file here. The viewer never receives
// a password. The TUI uses ApCBrokerVault.create for this private staging file.
export async function createBoundVault(name, writeVault, options = {}) {
  const target = path.join(brokerStateRoot(options), 'vaults', vaultFileName(name));
  const refuseExisting = () => {
    if (present(bindingPath(options))) throw conflict('A vault binding already exists.');
    if (present(target)) throw conflict('A vault with this name already exists.');
  };
  refuseExisting();
  const release = acquireBindingLock(options);
  const temporary = path.join(path.dirname(target), `.${randomBytes(12).toString('hex')}.tmp`);
  let releaseVault;
  let published = false, committed = false;
  try {
    refuseExisting();
    mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    const dir = lstatSync(path.dirname(target));
    if (!dir.isDirectory() || dir.isSymbolicLink()) throw conflict('The vaults folder must be a local directory.');
    releaseVault = acquireVaultWriteLock(target);
    chmodSync(path.dirname(target), 0o700);
    await writeVault(temporary);
    const stat = lstatSync(temporary);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Invalid vault staging file.');
    if (stat.size > NEW_VAULT_LIMIT) validateNewVault({ length: stat.size });
    chmodSync(temporary, 0o600);
    const fd = openSync(temporary, 'r+');
    let publication;
    try {
      const bytes = readFileSync(fd);
      validateNewVault(bytes);
      fsyncSync(fd);
      const saved = fstatSync(fd);
      publication = { size: saved.size, modified: saved.mtime.toISOString(), rev: createHash('sha256').update(bytes).digest('hex') };
    } finally { closeSync(fd); }
    refuseExisting();
    linkSync(temporary, target); published = true;
    const binding = writeBinding({ vaultPath: target, keyFile: null, writable: true }, options, true);
    committed = true;
    return { ...binding, publication };
  } catch (error) {
    // Remove only the inode we published, never a replacement from another writer.
    if (!committed && published && present(target) && present(temporary) && lstatSync(target).ino === lstatSync(temporary).ino) unlinkSync(target);
    if (error.code === 'EEXIST') throw conflict('A vault binding or file already exists.');
    throw error;
  } finally {
    bestEffortUnlink(temporary);
    releaseVault?.();
    release();
  }
}
