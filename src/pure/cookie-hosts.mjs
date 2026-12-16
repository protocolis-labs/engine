// ENTRYHINTS1112 (Verifier cc05361b6; Leader 21:36Z; the Advisor's terms): the cookie-store HOST-NAME reader used to rebuild
// the list of sites a person may be signed in to after an unclean end.
//
// THE ONE PROPERTY THIS FILE HAS: it reads host names and nothing else.
// - One statement, `SELECT DISTINCT host_key FROM cookies LIMIT <n>`. No other column is named anywhere in this file:
//   not `value`, not `encrypted_value`, not `name`. A query-only connection on a read-only open; the file is never
//   written, copied or moved, and nothing is decrypted (the encrypted values are never selected, so they are never read).
// - Every host with ANY cookie counts as "possibly signed in": a superset, on purpose. A consent cookie makes its site
//   excluded from outside lookups until a real sign-out narrows it; that is the safe direction to be wrong in.
// - THE LIMIT NEVER CUTS. One row more than the bound is asked for; if it comes back the store holds more hosts than the
//   list may certify and the read answers `too_many_hosts` (the list stays unknown). With DISTINCT and no ORDER BY,
//   which hosts a limit keeps is unspecified: a cut list would read the dropped sites as public (seam review 302b60222,
//   and the Advisor independently).
// - This reader is called ONLY when engine.entryHints.signInRebuild is 'on'. That setting is 'off' until the owner says the
//   engine may read its own profile's cookie file. With it off, an unclean end leaves the list unknown (fail closed).
//
// No profile is opened by importing this file. `readCookieHosts` takes a path and is tested on constructed stores.
import { existsSync, lstatSync } from 'node:fs';
import path from 'node:path';

export const COOKIE_HOSTS_LIMIT = 4_096;

/**
 * The opener the owner injects: a FUNCTION that opens node:sqlite's DatabaseSync. Built here, from the one class, for
 * the owner and for every test, so the shape the reader is handed cannot differ between them. (The seam review of
 * 302b60222: the owner handed the class itself and the reader called it as a function. A class called without `new`
 * throws, so the enabled owner answered `unreadable` on every store, and no test could see it: they all injected an
 * arrow function.)
 */
export function sqliteCookieOpener(DatabaseSync) {
  // A constructor, which an arrow function is not: it has no prototype. Refused here, at build time, so the mix-up
  // that caused the finding cannot come back through this function.
  if (typeof DatabaseSync !== 'function' || DatabaseSync.prototype === undefined) {
    throw new TypeError('sqliteCookieOpener needs node:sqlite\'s DatabaseSync (a constructor)');
  }
  return (file, options) => new DatabaseSync(file, options);
}

// Where Chromium keeps a profile's cookie store. Checked in this order; the first that exists is the one.
export const COOKIE_STORE_PATHS = Object.freeze(['Default/Network/Cookies', 'Default/Cookies', 'Cookies']);

export function cookieStorePath(chromeProfileDir) {
  if (typeof chromeProfileDir !== 'string' || !chromeProfileDir) return null;
  for (const rel of COOKIE_STORE_PATHS) {
    const file = path.join(chromeProfileDir, ...rel.split('/'));
    try {
      const info = lstatSync(file);
      if (info.isFile() && info.size > 0) return file;
    } catch { /* absent */ }
  }
  return null;
}

/**
 * The host names in a Chromium cookie store: { ok: true, hosts: [...] } or { ok: false, reason }.
 * `open` is the opener `sqliteCookieOpener` builds from node:sqlite's DatabaseSync (the owner's own shape), so this is
 * tested the way the owner wires it and the caller controls the module load. A store that cannot be opened or read is
 * reported, never guessed at; so is one with more hosts than `limit`.
 */
export function readCookieHosts(file, { open, limit = COOKIE_HOSTS_LIMIT } = {}) {
  if (typeof file !== 'string' || !file || typeof open !== 'function') return { ok: false, reason: 'no_store' };
  const bound = Number.isSafeInteger(limit) && limit > 0 ? limit : COOKIE_HOSTS_LIMIT;
  let info;
  try { info = lstatSync(file); } catch { return { ok: false, reason: 'absent' }; }
  if (!info.isFile()) return { ok: false, reason: 'not_a_plain_file' };
  let db;
  try {
    db = open(file, { readOnly: true });
  } catch {
    return { ok: false, reason: 'unreadable' };
  }
  try {
    let rows;
    try {
      rows = db.prepare('SELECT DISTINCT host_key FROM cookies LIMIT ?').all(bound + 1);
    } catch {
      return { ok: false, reason: 'unreadable' };
    }
    if (!Array.isArray(rows) || rows.length > bound) return { ok: false, reason: 'too_many_hosts' };
    const hosts = [];
    const seen = new Set();
    for (const row of Array.isArray(rows) ? rows : []) {
      const host = typeof row?.host_key === 'string' ? row.host_key.trim().toLowerCase().replace(/^\./u, '') : '';
      if (host === '' || seen.has(host)) continue;
      seen.add(host);
      hosts.push(host);
    }
    return { ok: true, hosts: hosts.sort() };
  } finally {
    try { db.close(); } catch { /* already closed */ }
  }
}
