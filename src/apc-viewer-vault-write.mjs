// Encrypted uploads use the broker's advisory lock and backup namespace. No
// credentials enter this layer; KDBX framing is checked without a key or authentication.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { acquireBindingLock, brokerStateRoot, loadBinding } from './apc-broker-binding.mjs';
import { validateKdbxStructure } from './pure/kdbx-structure.mjs';
import { acquireVaultWriteLock } from './apc-vault-fence.mjs';

const failure = (status, code, message) => Object.assign(new Error(message), { status, code });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const changed = () => failure(412, 'vault_changed', 'The vault or its binding changed. Reload before saving.');
const cleanup = file => { try { fs.unlinkSync(file); } catch { /* already published, or best-effort cleanup */ } };

function stage(file, bytes, mode) {
  const fd = fs.openSync(file, 'wx', mode);
  try {
    fs.writeFileSync(fd, bytes); fs.fsyncSync(fd);
    const stat = fs.fstatSync(fd);
    return { size: stat.size, modified: stat.mtime.toISOString() };
  } finally { fs.closeSync(fd); }
}
function syncDirectory(dir) {
  if (process.platform === 'win32') return;
  const fd = fs.openSync(dir, 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

// Parse generation numbers without floating-point rounding or lexical ordering.
const generation = value => [...value].reduce((n, digit) => n * 36n + BigInt(parseInt(digit, 36)), 0n);
function backupGenerations(dir, basename, target) {
  const escaped = basename.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`^${escaped}\\.([0-9a-z]+)\\.bak$`);
  return fs.readdirSync(dir).flatMap(name => {
    const match = pattern.exec(name);
    return match && path.join(dir, name) !== target ? [{ name, number: generation(match[1]) }] : [];
  }).sort((a, b) => a.number < b.number ? -1 : a.number > b.number ? 1 : a.name.localeCompare(b.name));
}

export function replaceVault({ binding, revision, bytes, env }) {
  // The broker locks/backs up/renames the lexical path. Parent symlinks are
  // harmless; only a symlink in the final component would itself be replaced.
  const target = path.resolve(binding.vaultPath);
  if (fs.lstatSync(target).isSymbolicLink())
    throw failure(409, 'vault_symlink', 'This vault file is a symbolic link. Bind the real file before saving.');
  validateKdbxStructure(bytes);
  const releaseVault = acquireVaultWriteLock(target);
  let releaseBinding;
  const temporary = `${target}.${randomBytes(12).toString('hex')}.tmp`;
  let backupTemporary;
  try {
    try { releaseBinding = acquireBindingLock({ env }); }
    catch (error) {
      if (error.status === 409) throw failure(409, 'vault_busy', error.message);
      throw error;
    }
    const checkBinding = () => {
      const current = loadBinding({ env });
      if (current.vaultPath !== binding.vaultPath || current.keyFile !== binding.keyFile || !current.writable) throw changed();
      if (fs.lstatSync(target).isSymbolicLink())
        throw failure(409, 'vault_symlink', 'This vault file is a symbolic link. Bind the real file before saving.');
    };
    checkBinding();
    // Use the same lexical target throughout, as the broker does.
    const fd = fs.openSync(target, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW);
    let previous, stat;
    try {
      stat = fs.fstatSync(fd);
      if (!stat.isFile()) throw changed();
      previous = fs.readFileSync(fd);
    } finally { fs.closeSync(fd); }
    if (`"${digest(previous)}"` !== revision) throw changed();
    const limit = previous.length + Math.max(1024 * 1024, Math.ceil(previous.length / 4));
    if (bytes.length > limit) throw failure(413, 'body_too_large', `Vault upload exceeds its ${limit}-byte limit.`);

    const root = brokerStateRoot({ env }), basename = path.basename(target);
    const backupDir = target.startsWith(`${root}/`) ? path.dirname(target)
      : path.join(root, 'backups', basename, digest(target));
    const published = { ...stage(temporary, bytes, stat.mode & 0o777), rev: digest(bytes) };
    fs.mkdirSync(backupDir, { recursive: true });
    backupTemporary = path.join(backupDir, `.${basename}.${randomBytes(12).toString('hex')}.tmp`);
    stage(backupTemporary, previous, 0o600);
    let backup;
    for (;;) {
      const generations = backupGenerations(backupDir, basename, target);
      const largest = generations.at(-1)?.number ?? -1n;
      const now = BigInt(Date.now()), next = now > largest ? now : largest + 1n;
      backup = path.join(backupDir, `${basename}.${next.toString(36)}.bak`);
      // Atomic exclusive publication of a complete staged file. Unlike a
      // rename or truncating write, a collision cannot destroy a generation.
      try { fs.linkSync(backupTemporary, backup); break; }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
    }
    syncDirectory(backupDir);
    const backups = backupGenerations(backupDir, basename, target);
    while (backups.length > 10) {
      const index = backups.findIndex(item => path.join(backupDir, item.name) !== backup);
      fs.unlinkSync(path.join(backupDir, backups.splice(index, 1)[0].name));
    }
    // Also detect non-APC writers that changed the file while staging. Foreign
    // writers ignoring the advisory lock can still race the final rename.
    checkBinding();
    if (`"${digest(fs.readFileSync(target))}"` !== revision) throw changed();
    fs.renameSync(temporary, target);
    // Publication has committed. A later cleanup/directory-sync failure must
    // never roll it back or report that an already-published write failed.
    try { syncDirectory(path.dirname(target)); } catch { /* publication committed */ }
    return published;
  } finally {
    cleanup(temporary);
    if (backupTemporary) cleanup(backupTemporary);
    releaseBinding?.();
    releaseVault();
  }
}
