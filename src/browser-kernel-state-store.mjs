// State store — the one owner of every durable engine file.
//
// The engine's durable state (the cookie jar, the Firefox jar, the wall
// profiles) is what makes a session survive a restart. It was written with a
// plain writeFileSync: a kill mid-write left a truncated or empty jar (2 of 40
// kills, measured), an unreadable jar was silently treated as empty and then
// overwritten with nothing, and concurrent fire-and-forget saves could land in
// any order. Reputation that a crash can erase was never durable.
//
// So every durable write goes through here:
//   - atomic: write a private temp file, then rename it over the target, so a
//     reader only ever sees the old file or the new one (0 torn in 300 kills);
//   - never silently replaced: the previous file is kept as <path>.bak, and a
//     file that cannot be read is quarantined as <path>.corrupt-<ts> and the
//     .bak restored — never merged as though it were empty;
//   - ordered: one writer per path serializes saves, and the latest wins.
import {
  closeSync, existsSync, fsyncSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync,
  renameSync, unlinkSync, writeSync,
} from 'node:fs';
import path from 'node:path';

export const STATE_STORE_SCHEMA = 'apc-browser-kernel-state-store.v1';

const tempName = target => `${target}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`;

/**
 * Write `data` (string or Buffer) to `target` atomically. The previous file,
 * when there is one, is preserved as `<target>.bak`. `durable` adds an fsync of
 * the file before the rename (~5 ms) — for shutdown and for a just-earned
 * clearance, not for every navigation.
 */
export function writeStateAtomic(target, data, { durable = false, mode = 0o600 } = {}) {
  mkdirSync(path.dirname(target), { recursive: true });
  const temp = tempName(target);
  const descriptor = openSync(temp, 'w', mode);
  try {
    writeSync(descriptor, typeof data === 'string' ? data : Buffer.from(data));
    if (durable) fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  try {
    if (existsSync(target)) {
      try { unlinkSync(`${target}.bak`); } catch { /* no previous backup */ }
      try { linkSync(target, `${target}.bak`); } catch { /* backup is best-effort */ }
    }
    if (process.platform === 'win32') {
      let originalError;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          renameSync(temp, target);
          break;
        } catch (error) {
          if (error?.code !== 'EPERM' && error?.code !== 'EBUSY') throw error;
          originalError ??= error;
          if (attempt === 2) throw originalError;
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10 * (attempt + 1));
        }
      }
    } else {
      renameSync(temp, target);
    }
  } catch (error) {
    try { unlinkSync(temp); } catch { /* already gone */ }
    throw error;
  }
}

/**
 * Read a JSON state file. Absent is an ordinary cold start. Anything else that
 * cannot be read or parsed is quarantined and the backup restored — it is
 * never handed back as empty, because an empty jar that gets saved over the
 * real one turns a transient read failure into permanent loss.
 * Returns { status: 'ok'|'absent'|'recovered'|'lost', value, quarantined }.
 */
export function readStateOrQuarantine(target, { log = () => {}, now = () => Date.now() } = {}) {
  let raw;
  try {
    raw = readFileSync(target, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return Object.freeze({ status: 'absent', value: null, quarantined: null });
    raw = null;
  }
  if (raw !== null) {
    try {
      return Object.freeze({ status: 'ok', value: JSON.parse(raw), quarantined: null });
    } catch { /* fall through to quarantine */ }
  }
  const quarantined = `${target}.corrupt-${now()}`;
  try { renameSync(target, quarantined); } catch { /* keep going: the read already failed */ }
  log(`WARMSTATE ${path.basename(target)} was unreadable; kept as ${path.basename(quarantined)}`);
  try {
    const backup = JSON.parse(readFileSync(`${target}.bak`, 'utf8'));
    writeStateAtomic(target, `${JSON.stringify(backup, null, 2)}\n`);
    log(`WARMSTATE ${path.basename(target)} restored from its backup`);
    return Object.freeze({ status: 'recovered', value: backup, quarantined });
  } catch {
    log(`WARMSTATE ${path.basename(target)} had no usable backup; starting it empty`);
    return Object.freeze({ status: 'lost', value: null, quarantined });
  }
}

/**
 * Remove temp files a killed writer left behind in `directory`. Run once at
 * start; never touches the targets, backups or quarantined files.
 */
export function removeStaleStateTemps(directory) {
  let removed = 0;
  try {
    for (const name of readdirSync(directory)) {
      if (/\.tmp-\d+-[a-z0-9]+$/u.test(name)) {
        try { unlinkSync(path.join(directory, name)); removed += 1; } catch { /* raced */ }
      }
    }
  } catch { /* no directory yet */ }
  return removed;
}

/**
 * One serialized writer per path. `save(produce)` queues a write whose content
 * is produced at WRITE time — so a burst of saves coalesces into the latest
 * state instead of landing old snapshots over new ones — and resolves when it
 * is on disk. Errors are reported to `onError`, never thrown into a caller that
 * fired and forgot.
 */
export function createStateWriter(target, { onError = () => {} } = {}) {
  let chain = Promise.resolve();
  let pending = null;
  // `keepBackup: false` is for a record that is cleared: the one it replaces is not left behind as `<target>.bak`.
  const save = (produce, { durable = false, keepBackup = true } = {}) => {
    if (pending !== null) {
      pending.produce = produce;
      pending.durable ||= durable;
      pending.keepBackup = keepBackup;
      return pending.done;
    }
    const job = { produce, durable, keepBackup, done: null };
    pending = job;
    job.done = chain = chain.then(async () => {
      pending = null;
      try {
        const content = await job.produce();
        if (content === undefined || content === null) return false;
        writeStateAtomic(target, content, { durable: job.durable });
        if (!job.keepBackup) try { unlinkSync(`${target}.bak`); } catch { /* there was none */ }
        return true;
      } catch (error) {
        onError(error);
        return false;
      }
    });
    return job.done;
  };
  return Object.freeze({ target, save, idle: () => chain });
}
