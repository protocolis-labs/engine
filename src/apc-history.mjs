// The history record on disk: one file for each run of a session under <stateRoot>/history, append only.
//
// A file is written by one process and never reopened for writing. Its first row names the last file that process
// saw and that file's last hash, so files hang together the way rows do. Reading never changes anything.
import fs from 'node:fs';
import path from 'node:path';
import { resolveApcPaths } from './apc-paths.mjs';
import { loadApcSettings } from './apc-settings.mjs';
import { HISTORY_FILE_NAME, HISTORY_REMOVED_FILE, HistoryRowError, joinHistoryRows, makeHistoryRow, readHistoryText } from './pure/history-row.mjs';

export const HISTORY_FOLDER = 'history';
export const HISTORY_LIMIT = 100;
export const HISTORY_LIMIT_MAX = 1000;
export const HISTORY_RESULT_VALUES = Object.freeze(['confirmed', 'done', 'unclear', 'failed', 'refused', 'held']);
export class HistoryQueryError extends Error {
  constructor(message) { super(message); this.name = 'HistoryQueryError'; this.status = 400; this.code = 'invalid_history_filter'; this.exitCode = 2; }
}
// A file's last change and the time in its last row come from one clock; this much is allowed between them.
const SLACK_MS = 2_000;

export const historyDir = stateRoot => path.join(stateRoot, HISTORY_FOLDER);
// Where this installation keeps its history: under the state root the engine's own paths give, and nowhere else.
// Every writer and every reader asks here, so they cannot disagree.
export function historyFolder({ env = process.env } = {}) {
  return historyDir(resolveApcPaths({ env, settings: () => loadApcSettings({ env }) }).stateRoot);
}
const dayOf = at => new Date(at).toISOString().slice(0, 10);
// The name of a session's file: the day it was opened, the session, and a number where that name is taken already.
export const historyFileName = (at, sessionId, part = 1) => `${dayOf(at)}-${sessionId}${part > 1 ? `.${part}` : ''}.jsonl`;

const listed = dir => {
  let names;
  try { names = fs.readdirSync(dir); } catch { return []; }
  const files = [];
  for (const file of names) {
    if (!HISTORY_FILE_NAME.test(file)) continue;
    try { const stat = fs.statSync(path.join(dir, file)); if (stat.isFile()) files.push({ file, changed: stat.mtimeMs }); } catch { /* gone meanwhile */ }
  }
  // The file changed last comes first; of two changed together, the later name.
  return files.sort((a, b) => b.changed - a.changed || (a.file < b.file ? 1 : -1));
};

// One file, read and checked: { file, state: 'whole'|'edited'|'unfinished', at, why, rows }. `rows` are the rows that
// fit the chain, in the file's order. A file that cannot be read counts as edited.
export function readHistoryFile(dir, file) {
  let text;
  try { text = fs.readFileSync(path.join(dir, file), 'utf8'); } catch { return { file, state: 'edited', at: 0, why: 'unreadable', rows: [], lines: 0 }; }
  const lines = text.length === 0 ? 0 : (text.endsWith('\n') ? text.slice(0, -1) : text).split('\n').length;
  return { file, ...readHistoryText(text), lines };
}

const ms = value => {
  if (value === undefined || value === null) return null;
  const at = value instanceof Date ? value.getTime() : typeof value === 'number' ? value : Date.parse(String(value));
  return Number.isFinite(at) ? at : null;
};
const newerFirst = (a, b) => (a.at !== b.at ? (a.at < b.at ? 1 : -1) : a.file !== b.file ? (a.file < b.file ? 1 : -1) : b.seq - a.seq);
const cursorOf = entry => `${entry.at}~${entry.file}~${entry.seq}`;
const cursorFrom = text => {
  if (typeof text !== 'string') return null;
  const [at, file, seq] = text.split('~');
  return ms(at) !== null && HISTORY_FILE_NAME.test(file ?? '') && /^\d+$/u.test(seq ?? '') ? { at, file, seq: Number(seq) } : null;
};

// How the files hang together: a file names the last file its writer saw, and that file's last hash. Gives the files
// that are named and not there (unless removed by age), and marks a named file that no longer holds the row seen.
function linked(dir, read, names, load) {
  // What was removed by age: the latest day the removal file names. A file from before that day is not missing.
  let removedBefore = '';
  if (fs.existsSync(path.join(dir, HISTORY_REMOVED_FILE))) {
    for (const row of load(HISTORY_REMOVED_FILE).rows) if (row.action === 'history.removed' && row.before > removedBefore) removedBefore = row.before;
  }
  const gaps = [];
  gaps.removals = fs.existsSync(path.join(dir, HISTORY_REMOVED_FILE))
    ? load(HISTORY_REMOVED_FILE).rows.filter(row => row.action === 'history.removed').map(row => ({ at: row.at, before: row.before, files: row.files })) : [];
  for (const one of [...read.values()]) {
    const after = one.rows[0]?.after;
    if (!after || one.file === HISTORY_REMOVED_FILE) continue;
    if (!names.has(after.file)) {
      if (after.file.slice(0, 10) >= removedBefore) gaps.push({ file: after.file, namedBy: one.file });
      continue;
    }
    // The file it names is there: the row it saw must still be in it.
    const named = load(after.file);
    if (named.state !== 'edited' && !named.rows.some(row => row.hash === after.hash)) read.set(after.file, { ...named, state: 'edited', at: named.rows.length, why: 'cut' });
  }
  return gaps;
}
const stated = read => [...read.values()].map(one => ({ file: one.file, state: one.state, at: one.at, why: one.why, rows: one.rows.length })).sort((a, b) => (a.file < b.file ? 1 : -1));
const statedForRead = read => [...read.values()].map(one => {
  const first = one.rows.find(row => row?.session);
  const last = one.rows.at(-1);
  return {
    file: one.file, state: one.state, at: one.at, why: one.why, rows: one.rows.length,
    untrusted: one.state === 'whole' ? 0 : Math.max(1, (one.lines ?? one.rows.length) - one.rows.length),
    session: first?.session?.label || first?.session?.id || null,
    from: last?.at ?? null,
  };
}).sort((a, b) => (a.file < b.file ? 1 : -1));

// Every file of the record, checked: { files: [{ file, state, at, why, rows }], gaps, removals }. `rows` counts the rows that fit.
export function checkHistory({ dir } = {}) {
  const files = listed(dir), names = new Set(files.map(item => item.file));
  const read = new Map();
  const load = file => { if (!read.has(file)) read.set(file, readHistoryFile(dir, file)); return read.get(file); };
  for (const { file } of files) load(file);
  const gaps = linked(dir, read, names, load);
  return { files: stated(read), gaps: [...gaps], removals: gaps.removals };
}

/**
 * The record, newest first.
 *
 * readHistory({ dir, site, agent, session, since, until, result, writes, limit, before, all })
 *   dir      the history folder (historyDir(stateRoot))
 *   site     an origin ("https://shop.example") or a host name ("shop.example")
 *   agent    the name the caller declared            session  a session's id or its label
 *   since, until   a time (ISO text, a Date or ms): rows from then on, rows up to then
 *   result   one of the result words, or several     writes   true: writes only; false: everything else
 *   limit    at most this many (100; never more than 1000)
 *   before   the `next` of an earlier answer: go on from there
 *   all      also give the history.opened rows (left out otherwise: what they say is in `files` and `gaps`)
 *
 * Gives { rows, next, gaps, removals, files }:
 *   rows   entries, each a row with `file` added. A write's `started` and `ended` rows are one entry, the ended row
 *          with `started: { at, seq }`. A started row whose end was never written is an entry with `result: null`.
 *   next   what to pass as `before` for the rows after these, or null
 *   gaps   [{ file, namedBy }]: a file that another file names as the last it saw and that is not there, unless it
 *          was removed by age
 *   removals  [{ at, before, files }]: what the removal file says was removed by age, and when. A person should see
 *          these: a removal nobody expected is the trace of one written in by hand.
 *   files  [{ file, state, at, why, rows }] for every file looked at: 'whole', 'edited' or 'unfinished' (with the
 *          place and the reason where it is not whole, and how many rows fit). checkHistory looks at every file.
 */
export function readHistory({ dir, site, agent, session, since, until, result, writes, limit = HISTORY_LIMIT, before, all = false, siteMatch = 'exact', agentMatch = 'exact' } = {}) {
  const wanted = Math.min(HISTORY_LIMIT_MAX, Math.max(1, Number.isSafeInteger(limit) ? limit : HISTORY_LIMIT));
  const from = ms(since), to = ms(until), cursor = cursorFrom(before);
  const resultValues = result === undefined || result === null ? [] : [].concat(result);
  const invalidResult = resultValues.find(value => !HISTORY_RESULT_VALUES.includes(value));
  if (invalidResult !== undefined) throw new HistoryQueryError(`Unknown history result: ${invalidResult}. Use ${HISTORY_RESULT_VALUES.join(', ')}.`);
  const results = result === undefined || result === null ? null : new Set(resultValues);
  let host = null;
  if (typeof site === 'string' && site) { try { host = new URL(site).origin; } catch { host = site.toLowerCase(); } }
  const fits = entry => {
    if (!all && entry.action === 'history.opened') return false;
    const at = Date.parse(entry.at);
    if (from !== null && at < from) return false;
    if (to !== null && at > to) return false;
    if (cursor !== null && newerFirst(entry, cursor) <= 0) return false;
    if (host !== null) {
      if (typeof entry.site !== 'string') return false;
      if (siteMatch === 'contains') {
        if (!entry.site.toLowerCase().includes(String(site).toLowerCase())) return false;
      } else {
        let name = null;
        try { name = new URL(entry.site).hostname; } catch { /* not an address */ }
        if (entry.site !== host && name !== host) return false;
      }
    }
    if (typeof agent === 'string' && agent) {
      const actualAgent = String(entry.agent?.name ?? '').toLowerCase(), wantedAgent = agent.toLowerCase();
      if (agentMatch === 'contains' ? !actualAgent.includes(wantedAgent) : actualAgent !== wantedAgent) return false;
    }
    if (typeof session === 'string' && session && entry.session?.id !== session && entry.session?.label !== session) return false;
    if (results !== null && !results.has(entry.result)) return false;
    if (typeof writes === 'boolean' && entry.write !== writes) return false;
    return true;
  };
  const files = listed(dir), names = new Set(files.map(item => item.file));
  const read = new Map();
  const load = file => { if (!read.has(file)) read.set(file, readHistoryFile(dir, file)); return read.get(file); };
  // A file opened after the latest time asked for holds nothing that early.
  const lastDay = to !== null || cursor !== null ? dayOf(Math.min(to ?? Infinity, cursor ? Date.parse(cursor.at) : Infinity)) : null;
  const entries = [];
  let unread = 0;
  for (let index = 0; index < files.length; index += 1) {
    const { file, changed } = files[index];
    if (from !== null && changed + SLACK_MS < from) { unread = 0; break; } // this file and all after it ended before `since`
    if (entries.length >= wanted) {
      entries.sort(newerFirst);
      // No file from here on was changed late enough to hold a row newer than the last one wanted.
      if (changed + SLACK_MS < Date.parse(entries[wanted - 1].at)) { unread = files.length - index; break; }
    }
    if (lastDay !== null && file.slice(0, 10) > lastDay) continue;
    for (const entry of joinHistoryRows(load(file).rows)) {
      const whole = { ...entry, file, id: `${file}:${entry.seq ?? entry.started?.seq ?? entry.hash ?? entry.at}` };
      if (fits(whole)) entries.push(whole);
    }
  }
  entries.sort(newerFirst);
  const rows = entries.slice(0, wanted);
  const gaps = linked(dir, read, names, load);
  return {
    rows,
    next: rows.length > 0 && (entries.length > wanted || unread > 0) ? cursorOf(rows[rows.length - 1]) : null,
    gaps: [...gaps],
    removals: gaps.removals,
    files: statedForRead(read),
  };
}

const DAY_MS = 86_400_000;
const LOCK_STALE_MS = 10 * 60_000;
/**
 * Removal by age: a session's file that was begun before the days kept, and not written to since, is deleted. What is
 * removed is said first, in the removal file (a chain of its own), so that a removed file is not taken for a missing
 * one. `keepDays: 'never'` removes nothing. One removal runs at a time; a second one meanwhile does nothing.
 * If the removal file is not a whole chain, nothing is removed: a person should look at it first.
 * Gives { off, removed: [file names], before }. Never throws.
 */
export function pruneHistory({ dir, keepDays, now = Date.now() } = {}) {
  const out = { off: !(Number.isSafeInteger(keepDays) && keepDays >= 1), removed: [], before: null };
  if (out.off) return out;
  const cutoff = now - keepDays * DAY_MS, before = dayOf(cutoff);
  let old;
  try {
    old = listed(dir).filter(item => item.file.slice(0, 10) < before && item.changed < cutoff).filter(item => { try { return fs.lstatSync(path.join(dir, item.file)).isFile(); } catch { return false; } });
  } catch { return out; }
  if (old.length === 0) return out;
  const lock = path.join(dir, 'removed.lock'), ledger = path.join(dir, HISTORY_REMOVED_FILE);
  try { if (now - fs.statSync(lock).mtimeMs > LOCK_STALE_MS) fs.rmSync(lock, { force: true }); } catch { /* no lock there */ }
  let held = null;
  try { held = fs.openSync(lock, 'wx', 0o600); } catch { return out; }
  try {
    const same = text => text;
    let rows = [];
    if (fs.existsSync(ledger)) {
      const read = readHistoryFile(dir, HISTORY_REMOVED_FILE);
      if (read.state !== 'whole') return out;
      rows = read.rows;
    } else {
      const first = makeHistoryRow({ at: now, session: null, phase: 'single', action: 'history.opened', after: null }, { seq: 0, prev: null, scrub: same });
      fs.writeFileSync(ledger, `${JSON.stringify(first)}\n`, { mode: 0o600, flag: 'wx' });
      rows = [first];
    }
    const said = makeHistoryRow({ at: now, session: null, phase: 'single', action: 'history.removed', before, files: old.length }, { seq: rows.length, prev: rows.at(-1).hash, scrub: same });
    fs.appendFileSync(ledger, `${JSON.stringify(said)}\n`, { mode: 0o600 });
    out.before = before;
    for (const item of old) { try { fs.unlinkSync(path.join(dir, item.file)); out.removed.push(item.file); } catch { /* gone already */ } }
  } catch { /* what was said stands; the next removal goes on */ } finally {
    try { fs.closeSync(held); } catch { /* closed */ }
    try { fs.rmSync(lock, { force: true }); } catch { /* gone */ }
  }
  return out;
}

// Exporters need every page, while the screen deliberately starts with the newest page.
export function readHistoryAll(options = {}) {
  const rows = [], files = new Map(), gaps = new Map();
  let before = options.before, page = { rows: [], next: null, files: [], gaps: [] };
  for (let guard = 0; guard < 100_000; guard += 1) {
    page = readHistory({ ...options, limit: HISTORY_LIMIT, before });
    rows.push(...page.rows);
    for (const file of page.files ?? []) files.set(file.file, file);
    for (const gap of page.gaps ?? []) gaps.set(`${gap.file}\\0${gap.namedBy}`, gap);
    if (!page.next) break;
    if (page.next === before) throw new HistoryQueryError('History pagination did not advance.');
    before = page.next;
  }
  if (page.next) throw new HistoryQueryError('History has too many pages to export safely.');
  return { ...page, rows, next: null, files: [...files.values()], gaps: [...gaps.values()] };
}

/**
 * A session's own file, opened for writing by the one process that serves the session.
 *
 * openHistory({ dir, session: { id, label }, agent, scrub, clock })
 *   scrub   the caller's scrub for text that came from a page or a caller; text is not kept without it
 *
 * Gives { file, append(input), unsaved(), close() }:
 *   append   makes a row from `input` (see makeHistoryRow; the time, the session and the agent are filled in here)
 *            and writes it. { ok: true, row } or { ok: false, code }. It never throws: a row that could not be saved
 *            is counted, and the next row that can be saved is preceded by a history.gap row that says how many.
 *   unsaved  { missed, since } while rows are waiting to be told of, else null
 *   close    lets the file go
 */
export function openHistory({ dir, session, agent = null, scrub, clock = Date.now } = {}) {
  let fd = null, file = null, seq = 0, prev = null, missed = 0, since = null, tried = null, closed = false;
  const write = input => {
    const row = makeHistoryRow({ ...input, at: clock(), session: input.session === null ? null : session,
      agent: input.session === null ? null : input.agent !== undefined ? input.agent : agent }, { seq, prev, scrub });
    const bytes = Buffer.from(`${JSON.stringify(row)}\n`, 'utf8');
    if (fs.writeSync(fd, bytes) !== bytes.length) throw Object.assign(new Error('a row was written in part'), { code: 'history_cut_off' });
    seq += 1; prev = row.hash;
    return row;
  };
  // (A file a row could not be written to whole is left as it is. The next row opens a new one.)
  const leave = () => {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* already gone */ } }
    fd = null; seq = 0; prev = null;
  };
  const open = () => {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    // The last file seen: the one changed last that still has a row that fits.
    let after = null;
    for (const item of listed(dir).slice(0, 8)) {
      const last = readHistoryFile(dir, item.file).rows.at(-1);
      if (last) { after = { file: item.file, hash: last.hash }; break; }
    }
    for (let part = 1; fd === null; part += 1) {
      const name = historyFileName(clock(), session.id, part);
      try { fd = fs.openSync(path.join(dir, name), 'ax', 0o600); file = name; } catch (error) { if (error?.code !== 'EEXIST' || part > 9_999) throw error; }
    }
    try { write({ action: 'history.opened', phase: 'single', after, agent: null }); } catch (error) { leave(); throw error; }
  };
  const failed = error => {
    missed += 1; since ??= clock();
    return { ok: false, code: typeof error?.code === 'string' ? error.code : 'history_not_saved' };
  };
  return {
    get file() { return file; },
    append(input) {
      if (closed) return failed({ code: 'history_closed' });
      try {
        if (fd === null) {
          // (A file that could not be opened is tried again with a later row, at most once a second.)
          if (tried !== null && clock() - tried < 1_000) return failed({ code: 'history_not_open' });
          tried = clock();
          open();
        }
        if (missed > 0) { write({ action: 'history.gap', phase: 'single', missed, since }); missed = 0; since = null; }
        return { ok: true, row: write(input) };
      } catch (error) {
        // A row that could not be made leaves the file as it is; anything else leaves the file.
        if (!(error instanceof HistoryRowError)) leave();
        return failed(error);
      }
    },
    unsaved() { return missed > 0 ? { missed, since: new Date(since).toISOString() } : null; },
    close() {
      closed = true;
      leave();
    },
  };
}
