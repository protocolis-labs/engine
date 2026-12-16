// APC writers share the PID/time lock format for vaults and side files.
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';

const unlink = file => { try { fs.unlinkSync(file); } catch { /* best-effort private cleanup */ } };
function snapshot(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW);
  try { return { stat: fs.fstatSync(fd), bytes: fs.readFileSync(fd) }; }
  finally { fs.closeSync(fd); }
}
const same = (a, b) => a.stat.dev === b.stat.dev && a.stat.ino === b.stat.ino && a.bytes.equals(b.bytes);
function reclaimable(record) {
  const match = /^(\d+) (-?\d+)$/u.exec(record.bytes.toString('utf8'));
  const pid = Number(match?.[1]), at = Number(match?.[2]);
  if (match?.[0].length === record.bytes.length && Number.isSafeInteger(pid) && pid > 0 && pid <= 2_147_483_647 && Number.isSafeInteger(at)) {
    // Never expire a live or inaccessible PID, even after clock jumps or PID
    // reuse. Only ESRCH proves death; all other probe errors fail closed.
    try { process.kill(pid, 0); return false; }
    catch (error) { if (error.code !== 'ESRCH') return false; }
    return Date.now() - at > 30_000;
  }
  // The broker can pause between exclusive open and its PID write. An
  // incomplete record gives no proof of death, regardless of its mtime.
  return false;
}
function releaseRecord(lock, owner) {
  try { if (same(owner, snapshot(lock))) fs.unlinkSync(lock); }
  catch { /* release must not undo committed publication */ }
}
function publishRecord(lock) {
  const temporary = `${lock}.${randomBytes(16).toString('hex')}.tmp`;
  try {
    const fd = fs.openSync(temporary, 'wx', 0o600);
    let owner;
    try {
      const bytes = Buffer.from(`${process.pid} ${Date.now()}`);
      fs.writeFileSync(fd, bytes); fs.fsyncSync(fd);
      owner = { stat: fs.fstatSync(fd), bytes };
    } finally { fs.closeSync(fd); }
    // The public name first appears with a complete, fsynced record. EEXIST
    // is contention; no public lock is ever renamed or displaced.
    fs.linkSync(temporary, lock);
    return owner;
  } finally { unlink(temporary); }
}
function unchangedStale(lock, expected) {
  const current = snapshot(lock);
  // Re-probe liveness under recovery ownership, then prove the same inode
  // and exact bytes immediately before unlinking. A change means busy.
  return same(expected, current) && reclaimable(current) && same(current, snapshot(lock));
}
function acquireRecovery(lock, busy) {
  try { return publishRecord(lock); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  // Our recovery records are always complete. An ambiguous recovery record
  // is never removed; only an unchanged, old record of a dead PID qualifies.
  const old = snapshot(lock);
  if (!reclaimable(old) || !unchangedStale(lock, old)) throw busy(lock);
  fs.unlinkSync(lock);
  try { return publishRecord(lock); }
  catch (error) { if (error.code === 'EEXIST') throw busy(lock); throw error; }
}

export function acquireVaultFileLock(lock, busy) {
  const contention = (file = lock) => {
    const error = busy();
    error.message += ` Lock file: ${file}`;
    return error;
  };
  let owner;
  try { owner = publishRecord(lock); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    try {
      const old = snapshot(lock);
      if (!reclaimable(old)) throw contention();
      const recovery = `${lock}.recover`, recoveryOwner = acquireRecovery(recovery, contention);
      try {
        if (!unchangedStale(lock, old)) throw contention();
        fs.unlinkSync(lock);
        try { owner = publishRecord(lock); }
        catch (error) { if (error.code === 'EEXIST') throw contention(); throw error; }
      } finally { releaseRecord(recovery, recoveryOwner); }
    } catch (error) {
      if (error.code === 'ENOENT') throw contention();
      throw error;
    }
  }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    releaseRecord(lock, owner);
  };
}
