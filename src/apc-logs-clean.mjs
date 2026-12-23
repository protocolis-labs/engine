// The engine's logs delete themselves: the logs of sessions that have ended, the oldest first.
//
// What counts as a log: in a session's own folder, its journal and its two timing files; beside the folders, a
// label's supervisor log. Nothing else is touched: not the folder, not the small record that says what the session
// was, not a download, and nothing a site needs to keep a person signed in (none of that is kept there).
//
// It only ever removes a plain file, by its own name, in a folder it has just looked at. It follows no link, waits for
// nothing a command needs, and needs no repair if it is cut short: a second run, or a second engine running at the
// same moment, finds less to do.
import fs from 'node:fs/promises';
import path from 'node:path';
import { browserProcessAlive } from './apc-browser-session-status.mjs';

export const SESSION_LOG_FILES = Object.freeze(['journal.jsonl', 'op-phases.log', 'actfast.jsonl']);
const SESSION_FOLDER = /^warm-[a-z0-9]{1,16}-(\d{1,10})$/u;
const SUPERVISOR_LOG = /^([A-Za-z0-9._-]{1,48})\.supervisor\.log$/u;
const DAY_MS = 86_400_000;
const MIB = 1024 * 1024;
// A folder or a file changed this lately may belong to a session that is only now starting or ending.
export const LOGS_SETTLE_MS = 10 * 60_000;

const plainFile = async file => {
  try { const stat = await fs.lstat(file); return stat.isFile() && !stat.isSymbolicLink() ? stat : null; } catch { return null; }
};
const readSmall = async file => {
  const stat = await plainFile(file);
  if (stat === null || stat.size > 65_536) return null;
  try { const value = JSON.parse(await fs.readFile(file, 'utf8')); return value !== null && typeof value === 'object' ? value : null; } catch { return null; }
};

/**
 * cleanLogs({ sessionsRoot, keepDays, maxMiB, now, alive, self })
 *   keepDays   a number of days, or 'never': then nothing is deleted, whatever maxMiB says
 *   maxMiB     all sessions' logs together; over it, ended sessions' logs go, the oldest first
 *   alive      whether a process still runs (a session whose process runs is never touched)
 *   self       the name of the folder of the session that is cleaning, never touched
 * Gives { off, removed: [{ file, bytes, why: 'age'|'size' }], bytesBefore, bytesAfter }. Never throws.
 */
export async function cleanLogs({ sessionsRoot, keepDays = 14, maxMiB = 200, now = Date.now(), alive = browserProcessAlive, self = null, settleMs = LOGS_SETTLE_MS } = {}) {
  const out = { off: keepDays === 'never', removed: [], bytesBefore: 0, bytesAfter: 0 };
  if (out.off || !Number.isSafeInteger(keepDays) || keepDays < 1 || !Number.isFinite(maxMiB) || maxMiB <= 0) { out.off = true; return out; }
  let root, entries;
  try {
    // The folder itself, as it really is: every file removed below is named from here.
    root = await fs.realpath(sessionsRoot);
    entries = await fs.readdir(root, { withFileTypes: true });
  } catch { return out; }
  const candidates = [];
  let total = 0, looked = 0;
  for (const entry of entries) {
    if ((looked += 1) % 200 === 0) await new Promise(resolve => setImmediate(resolve));
    const folder = SESSION_FOLDER.exec(entry.name);
    if (folder !== null && entry.isDirectory() && !entry.isSymbolicLink()) {
      const dir = path.join(root, entry.name);
      const logs = [];
      for (const name of SESSION_LOG_FILES) { const stat = await plainFile(path.join(dir, name)); if (stat !== null) logs.push({ file: path.join(dir, name), dir, bytes: stat.size, changed: stat.mtimeMs }); }
      for (const log of logs) total += log.bytes;
      if (logs.length === 0 || entry.name === self) continue;
      // Ended: neither the process the folder is named for, nor the one its record names, still runs.
      const record = await readSmall(path.join(dir, 'session.json'));
      if (alive(Number(folder[1])) || (Number.isSafeInteger(record?.pid) && alive(record.pid))) continue;
      candidates.push(...logs);
      continue;
    }
    const supervisor = SUPERVISOR_LOG.exec(entry.name);
    if (supervisor !== null) {
      const file = path.join(root, entry.name), stat = await plainFile(file);
      if (stat === null) continue;
      total += stat.size;
      // A label's supervisor log goes only when no session of that label runs.
      const record = await readSmall(path.join(root, `${supervisor[1]}.session.json`));
      if (Number.isSafeInteger(record?.pid) && alive(record.pid)) continue;
      candidates.push({ file, dir: root, bytes: stat.size, changed: stat.mtimeMs });
    }
  }
  out.bytesBefore = total;
  const remove = async (log, why) => {
    try {
      // Once more, just before: the folder is still the folder that was looked at, and the file still a plain file.
      if (await fs.realpath(log.dir) !== log.dir) return;
      // (Gone already, to another cleaning: it no longer counts.)
      if (await plainFile(log.file) === null) { total -= log.bytes; return; }
      await fs.unlink(log.file);
      total -= log.bytes;
      out.removed.push({ file: log.file, bytes: log.bytes, why });
    } catch { /* not ours to remove: nothing to do */ }
  };
  const settled = candidates.filter(log => now - log.changed >= settleMs).sort((a, b) => a.changed - b.changed);
  const old = [], rest = [];
  for (const log of settled) (now - log.changed > keepDays * DAY_MS ? old : rest).push(log);
  for (const log of old) await remove(log, 'age');
  for (const log of rest) { if (total <= maxMiB * MIB) break; await remove(log, 'size'); }
  out.bytesAfter = total;
  return out;
}

/**
 * Cleaning for a running session: once a little after it starts, then every six hours, never on a command's path.
 * `settings` is asked each time, so a person's change takes hold. Gives a function that stops it.
 */
export function scheduleLogCleaning({ sessionsRoot, self, settings, firstAfterMs = 20_000, everyMs = 6 * 3_600_000, report = () => {} } = {}) {
  let running = false;
  const run = async () => {
    if (running) return;
    running = true;
    try {
      const { keepDays, maxMiB } = settings();
      const done = await cleanLogs({ sessionsRoot, keepDays, maxMiB, self });
      if (done.removed.length > 0) report({ files: done.removed.length, bytes: done.bytesBefore - done.bytesAfter });
    } catch { /* never into the session */ } finally { running = false; }
  };
  const first = setTimeout(run, firstAfterMs), again = setInterval(run, everyMs);
  first.unref?.(); again.unref?.();
  return () => { clearTimeout(first); clearInterval(again); };
}
