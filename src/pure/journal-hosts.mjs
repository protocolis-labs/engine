// ENTRYHINTS1112 (ROW36C; the Advisor's closing of the cookie-store flush-lag hole, measured in
// Scratch/entryhints-1112/kill9/RECEIPT.md): the HOST NAMES in the engine's own session journal, for the session a crash
// ended.
//
// WHY: Chromium commits cookies to its store on an interval of about thirty seconds (measured on the pinned Chrome: a
// cookie set at t=0 is absent from the file at 0.65 s and 2.3 s, and present at 35.4 s). So after a crash within that
// window a sign-in is missing from the store, and a list rebuilt from the store alone lacks that site. A sign-in in
// that window can only be on a host the crashed session VISITED, and the engine's own journal says which: each of its
// rows carries the page's ORIGIN (SESSIONSTAB20: "origin only in history"). So the rebuild unions those hosts in. A
// superset, on purpose: it costs an excluded lookup on a site the person merely visited in the crashed session.
//
// THE ONE PROPERTY THIS FILE HAS: it reads host names and nothing else. A row's `page.origin` is reduced to its host
// name; the row's title, every path and every query, and every other field are never read into a result. The journal is
// the engine's OWN record, local, never sent anywhere by this. Called ONLY after an unclean end and ONLY when
// engine.entryHints.signInRebuild is 'on' (it is 'off' until the owner says so: the Advisor has put "the engine's own
// record of sites visited, local only" to the owner in the same question as the cookie file).
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

export const JOURNAL_HOSTS_LIMIT = 4_096;
export const JOURNAL_BYTES_LIMIT = 64 * 1024 * 1024;
const SESSION_DIR = /^warm-[0-9a-z]+-\d+$/u;

const hostOf = origin => { try { const url = new URL(origin); return /^https?:$/u.test(url.protocol) ? url.hostname.toLowerCase() : null; } catch { return null; } };

/**
 * The host names a journal's text names: { ok: true, hosts, rows, tornLast }, or { ok: false, reason }.
 * A torn LAST line is a crash mid-write, and it is the row that was being written as the crash came: the last moment.
 * What is WHOLE in it is kept (an origin whose text is complete is a fact the engine wrote), the cut remainder is lost,
 * and it is counted (`tornLast`). A line that will not parse anywhere else is a damaged journal: unknown, never guessed
 * at. Past `limit` hosts: unknown (which hosts a limit keeps is unspecified).
 */
const WHOLE_ORIGIN = /"origin":"(https?:[^"\\]*)"/gu;
export function journalHosts(text, { limit = JOURNAL_HOSTS_LIMIT } = {}) {
  if (typeof text !== 'string') return { ok: false, reason: 'not_text' };
  const hosts = new Set();
  const lines = text.split('\n');
  let rows = 0;
  for (let at = 0; at < lines.length; at += 1) {
    const line = lines[at];
    if (line.trim() === '') continue;
    let row;
    try { row = JSON.parse(line); } catch {
      if (at !== lines.length - 1) return { ok: false, reason: 'damaged' };
      // The last line, cut by the crash: keep every origin that is whole in it (a title or a path that follows one is
      // never read: only the origin's own text is looked for).
      for (const match of line.matchAll(WHOLE_ORIGIN)) {
        const host = hostOf(match[1]);
        if (host !== null && host !== '') hosts.add(host);
      }
      if (hosts.size > limit) return { ok: false, reason: 'too_many_hosts' };
      return { ok: true, hosts: [...hosts].sort(), rows, tornLast: true };
    }
    rows += 1;
    if (row === null || typeof row !== 'object' || typeof row.page?.origin !== 'string') continue;
    const host = hostOf(row.page.origin);
    if (host === null || host === '') continue;
    hosts.add(host);
    if (hosts.size > limit) return { ok: false, reason: 'too_many_hosts' };
  }
  return { ok: true, hosts: [...hosts].sort(), rows, tornLast: false };
}

/** The session directory a crash ended: the newest `warm-*` under `sessionsRoot` that is not the current one. */
export function previousSessionDirectory({ sessionsRoot = null, current = null } = {}) {
  if (typeof sessionsRoot !== 'string' || sessionsRoot === '') return null;
  let names;
  try { names = readdirSync(sessionsRoot); } catch { return null; }
  const starts = name => { const match = /^warm-([0-9a-z]+)-\d+$/u.exec(name); if (!match) return null; const ms = Number.parseInt(match[1], 36); return Number.isSafeInteger(ms) ? ms : null; };
  return names.filter(name => SESSION_DIR.test(name) && name !== path.basename(current ?? ''))
    .map(name => ({ name, at: starts(name) }))
    .filter(row => row.at !== null)
    .sort((a, b) => b.at - a.at)
    .map(row => path.join(sessionsRoot, row.name))[0] ?? null;
}

/**
 * The host names in the journal of the session a crash ended: { ok: true, hosts, rows, tornLast, absent },
 * or { ok: false, reason }. `absent`: no such journal (a first session, or one that wrote no row): nothing was visited
 * that the engine recorded, which is not a failure.
 */
export function readPreviousSessionHosts({ sessionsRoot = null, current = null, limit = JOURNAL_HOSTS_LIMIT } = {}) {
  const directory = previousSessionDirectory({ sessionsRoot, current });
  if (directory === null) return { ok: true, hosts: [], rows: 0, tornLast: false, absent: true };
  const file = path.join(directory, 'journal.jsonl');
  let info;
  try { info = lstatSync(file); } catch { return { ok: true, hosts: [], rows: 0, tornLast: false, absent: true }; }
  if (!info.isFile()) return { ok: false, reason: 'not_a_plain_file' };
  if (info.size > JOURNAL_BYTES_LIMIT) return { ok: false, reason: 'too_large' };
  let text;
  try { text = readFileSync(file, 'utf8'); } catch { return { ok: false, reason: 'unreadable' }; }
  return { ...journalHosts(text, { limit }), absent: false };
}
