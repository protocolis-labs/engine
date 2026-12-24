// The window fence and each cooperating writer share the per-save lock.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { acquireVaultFileLock } from './apc-vault-file-lock.mjs';

const SCHEMA = 'apc-vault-fence.v1';
const TOKEN_SIZE = 32;
const MAX_TTL_MS = 120 * 60_000;
const READ_FLAGS = fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW;
const WRITE_FLAGS = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
export const FENCE_GUIDANCE = 'Agents must never break another holder’s fence.';
export const FENCE_LIMIT = 'The fence is advisory among APC writers. The same Unix user can bypass it by writing files directly.';
export const fenceOperationPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const failure = (code, message, status = 409) => Object.assign(new Error(message), { code, status });
const busyVault = () => failure('vault_busy', 'Another APC writer is saving this vault. Try again.');
const fenced = () => failure('vault_fenced', 'The vault writer fence refuses this operation. Check apc credentials fence status.');
const fencePath = target => target + '.fence';

export function vaultFenceTarget(vaultPath) {
  const target = path.resolve(vaultPath);
  try { return fs.realpathSync(target); }
  catch (error) { if (error.code === 'ENOENT') return target; throw error; }
}

function readFence(target) {
  let fd;
  try {
    fd = fs.openSync(fencePath(target), READ_FLAGS);
  } catch (error) {
    return error.code === 'ENOENT' ? null : { damaged: true };
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 1024 || (stat.mode & 0o777) !== 0o600
        || (process.getuid && stat.uid !== process.getuid())) return { damaged: true };
    const row = JSON.parse(fs.readFileSync(fd, 'utf8'));
    if (row?.schema !== SCHEMA || typeof row.operation !== 'string' || !fenceOperationPattern.test(row.operation)
        || !Number.isSafeInteger(row.holderPid) || row.holderPid <= 0 || row.holderPid > 2_147_483_647
        || !Number.isSafeInteger(row.startedAt) || row.startedAt < 0 || row.startedAt > 8.64e15 - MAX_TTL_MS
        || !Number.isSafeInteger(row.expiresAt) || row.expiresAt <= row.startedAt
        || row.expiresAt - row.startedAt > MAX_TTL_MS
        || typeof row.tokenDigest !== 'string' || !/^[0-9a-f]{64}$/u.test(row.tokenDigest)) return { damaged: true };
    return row;
  } catch {
    return { damaged: true };
  } finally { fs.closeSync(fd); }
}

const expired = row => !row.damaged && Date.now() >= row.expiresAt;
const matchesToken = (row, digest) => !row.damaged && typeof digest === 'string' && /^[0-9a-f]{64}$/u.test(digest)
  && timingSafeEqual(Buffer.from(row.tokenDigest, 'hex'), Buffer.from(digest, 'hex'));

function checkFence(target, tokenDigest) {
  const row = readFence(target);
  if (row && !expired(row) && !matchesToken(row, tokenDigest)) throw fenced();
}

export function assertVaultFence(vaultPath, tokenDigest) {
  checkFence(vaultFenceTarget(vaultPath), tokenDigest);
}

function unavailableParent(target) {
  try { fs.accessSync(path.dirname(target), fs.constants.W_OK); return false; }
  catch (error) { return ['ENOENT', 'EACCES', 'EPERM', 'EROFS'].includes(error.code); }
}

export function acquireVaultWriteLock(vaultPath, { tokenDigest, busy = busyVault, metadataOnly = false } = {}) {
  const target = vaultFenceTarget(vaultPath);
  let unlock;
  try {
    unlock = acquireVaultFileLock(target + '.apc.lock', busy);
  } catch (error) {
    checkFence(target, tokenDigest);
    // Binding or payment metadata may describe a future vault or a vault
    // on a read-only mount. Those parents cannot host a new fence.
    if (metadataOnly && ['ENOENT', 'EACCES', 'EPERM', 'EROFS'].includes(error.code) && unavailableParent(target)) return () => {};
    throw error;
  }
  try {
    checkFence(target, tokenDigest);
    return unlock;
  } catch (error) {
    unlock();
    throw error;
  }
}

function sameFile(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size
    && left.mtimeMs === right.mtimeMs && left.ctimeMs === right.ctimeMs;
}

// Read encrypted bytes only. A vanished file or one that changed while it
// was read gives no stable sample, including an atomic replacement.
function sampleVault(target) {
  let fd;
  try {
    fd = fs.openSync(target, READ_FLAGS);
    const before = fs.fstatSync(fd);
    if (!before.isFile()) throw failure('vault_unavailable', 'The bound vault is not a regular file.');
    const hash = createHash('sha256');
    const chunk = Buffer.alloc(64 * 1024);
    let remaining = before.size;
    while (remaining > 0) {
      const amount = fs.readSync(fd, chunk, 0, Math.min(chunk.length, remaining), null);
      if (!amount) return null;
      remaining -= amount;
      hash.update(chunk.subarray(0, amount));
    }
    if (!sameFile(before, fs.fstatSync(fd)) || !sameFile(before, fs.lstatSync(target))) return null;
    return { dev: before.dev, ino: before.ino, size: before.size, mtimeMs: before.mtimeMs,
      ctimeMs: before.ctimeMs, sha256: hash.digest('hex') };
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    if (error.code === 'ELOOP') throw failure('vault_unavailable', 'Bind the real vault file before continuing.');
    throw error;
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

const publicFacts = sample => sample && ({ size: sample.size, mtimeMs: sample.mtimeMs, ino: sample.ino, sha256: sample.sha256 });
const sameSample = (a, b) => a && b && sameFile(a, b) && a.sha256 === b.sha256;
function holderAlive(pid) {
  try { process.kill(pid, 0); return true; }
  catch (error) { return error.code !== 'ESRCH'; }
}

export function vaultFenceStatus(target) {
  const row = readFence(target);
  return { present: row !== null, expired: row ? expired(row) : false,
    ...(row?.damaged ? { damaged: true } : row && {
      operation: row.operation, holderPid: row.holderPid, holderAlive: holderAlive(row.holderPid),
      startedAt: new Date(row.startedAt).toISOString(), expiresAt: new Date(row.expiresAt).toISOString(),
    }), vault: publicFacts(sampleVault(target)), guidance: FENCE_GUIDANCE };
}

export function readVaultFenceTokenDigest() {
  const token = Buffer.alloc(TOKEN_SIZE + 1);
  try {
    let length = 0;
    while (length < token.length) {
      const amount = fs.readSync(4, token, length, token.length - length, null);
      if (!amount) break;
      length += amount;
    }
    return length === TOKEN_SIZE ? sha256(token.subarray(0, length)) : null;
  } catch { return null; }
  finally { token.fill(0); }
}

function syncParent(target) {
  if (process.platform === 'win32') return;
  const fd = fs.openSync(path.dirname(target), fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function publishFence(target, row, previous) {
  const file = fencePath(target);
  const temporary = file + '.' + randomBytes(12).toString('hex') + '.tmp';
  const fd = fs.openSync(temporary, WRITE_FLAGS, 0o600);
  try {
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, JSON.stringify(row) + '\n');
      fs.fsyncSync(fd);
    }
    finally { fs.closeSync(fd); }
    if (previous) fs.renameSync(temporary, file);
    else fs.linkSync(temporary, file);
  } finally {
    try { fs.unlinkSync(temporary); } catch { /* private staging cleanup */ }
  }
}

function tokenOutput() {
  const badOutput = () => failure('fence_token_fd_invalid', 'Provide a separate writable inherited FD 3 for the fence token.', 400);
  let output;
  try { output = fs.fstatSync(3); }
  catch { throw badOutput(); }
  if (!output.isFIFO() && !output.isSocket() && !output.isFile()) throw badOutput();
  for (const fd of [1, 2]) {
    const stream = fs.fstatSync(fd);
    if (output.dev === stream.dev && output.ino === stream.ino) throw badOutput();
  }
  return token => {
    try {
      let written = 0;
      while (written < token.length) {
        const amount = fs.writeSync(3, token, written, token.length - written);
        if (!amount) throw badOutput();
        written += amount;
      }
    } catch { throw badOutput(); }
    finally { try { fs.closeSync(3); } catch { /* token write already determined */ } }
  };
}

export async function acquireVaultFence(target, operation, ttlMinutes, checkBinding) {
  // Concurrent acquisitions can see the short save lock before the winner's
  // record. Give it time to publish so the losing receipt identifies it.
  let unlock;
  for (const wait of [0, 10, 25, 50, 100]) {
    if (wait) await delay(wait);
    const current = readFence(target);
    if (current && !expired(current)) throw fenced();
    try { unlock = acquireVaultFileLock(target + '.apc.lock', busyVault); break; }
    catch (error) { if (error.code !== 'vault_busy' || wait === 100) throw error; }
  }
  try {
    checkBinding?.();
    const previous = readFence(target);
    if (previous && !expired(previous)) throw fenced();
    if (!fs.lstatSync(target, { throwIfNoEntry: false })?.isFile())
      throw failure('vault_unavailable', 'The bound vault is not an available regular file.');
    const output = tokenOutput();
    const token = randomBytes(TOKEN_SIZE);
    try {
      const startedAt = Date.now();
      const row = { schema: SCHEMA, operation, holderPid: process.pid, startedAt,
        expiresAt: startedAt + ttlMinutes * 60_000, tokenDigest: sha256(token) };
      try { publishFence(target, row, previous); }
      catch (error) { if (error.code === 'EEXIST') throw fenced(); throw error; }
      try {
        syncParent(target);
        output(token);
      } catch (error) {
        if (previous) publishFence(target, previous, true);
        else fs.unlinkSync(fencePath(target));
        syncParent(target);
        throw error;
      }
    } finally { token.fill(0); }
  } finally { unlock(); }
}

export function removeVaultFence(target, operation, { tokenDigest, auditBreak, checkBinding } = {}) {
  const unlock = acquireVaultFileLock(target + '.apc.lock', busyVault);
  try {
    checkBinding?.();
    const row = readFence(target);
    if (!row || row.operation !== operation || (!auditBreak && !matchesToken(row, tokenDigest))) throw fenced();
    auditBreak?.();
    fs.unlinkSync(fencePath(target));
    try { syncParent(target); } catch { /* removal already committed */ }
  } finally { unlock(); }
}

export async function waitForVaultSettle(target, quietSeconds, timeoutSeconds) {
  const deadline = performance.now() + timeoutSeconds * 1000;
  let previous = null, quietSince;
  for (;;) {
    const sample = sampleVault(target);
    const observedAt = performance.now();
    if (!sameSample(previous, sample)) quietSince = observedAt;
    if (sample && observedAt - quietSince >= quietSeconds * 1000) return publicFacts(sample);
    const remaining = deadline - observedAt;
    if (remaining <= 0) throw failure('vault_settle_timeout', 'The encrypted vault did not stay unchanged for the requested quiet interval.');
    previous = sample;
    await delay(Math.min(1000, remaining));
  }
}
