// What a persistent Chrome profile keeps switched off before its browser starts.
//
// Chrome checks a submitted username and password against its leaked-credentials
// service. On a hit it stops delivering clicks to that tab until someone answers
// a warning, and no driver can see or answer it: every later press lands nowhere
// while the page looks ordinary. The answer can arrive seconds after the login,
// so the same steps pass or fail by timing.
//
// The setting lives in the profile, so no launch argument changes and no page
// can read it. This never stands in a launch's way: whatever it cannot do safely
// and at once, it leaves alone, and the profile keeps Chrome's default.
// (One thing does stand in the way since CARDREST0812: a profile that would keep
// what is typed into a page is not started. See seedProfilePreferences.)
import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, fchmodSync, fsyncSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readlinkSync,
  renameSync, rmSync, writeFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { solverStateRoot } from './challenge-solver-store-path.mjs';

const DEFAULT_FOLDER = 'Default';
// Far past a real profile; the read happens on the owner's thread.
const MAX_FILE_BYTES = 8 * 1024 * 1024;
// A browser could not start in less; the launch keeps what it has left.
const MIN_LAUNCH_BUDGET_MS = 5_000;

export const profilePreferencesPath = (userDataDir, folder = DEFAULT_FOLDER) => join(userDataDir, folder, 'Preferences');

const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const lstatOrNull = file => {
  try {
    return lstatSync(file);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
};

// The preferences with the leak check off, or null when they already say so.
export function withLeakCheckOff(preferences) {
  const profile = isRecord(preferences.profile) ? preferences.profile : {};
  if (profile.password_manager_leak_detection === false) return null;
  return { ...preferences, profile: { ...profile, password_manager_leak_detection: false } };
}

// WEBRTCPREF (0.10.4): WebRTC kept to the browser's proxy. Behind an egress
// proxy, a page's STUN request still leaves by direct UDP and tells the page
// the host's own address beside the proxy's. Full Chrome takes the policy from
// this profile preference (it ignores the --force-webrtc-ip-handling-policy
// switch, measured), and disable_non_proxied_udp sends no UDP and offers no
// host or reflexive address: calls connect only through a relay over TCP,
// reached through the proxy. The setting engine.browser.webrtcPolicy decides
// where: proxied (the default) on a lane whose tunnel leaves through an egress
// proxy, all on every lane, off on none. Anything else reads as the default.
export const WEBRTC_GUARDED_POLICY = 'disable_non_proxied_udp';
export function webrtcGuardFor({ setting, proxied } = {}) {
  const mode = setting === 'all' || setting === 'off' ? setting : 'proxied';
  return mode === 'all' || (mode === 'proxied' && proxied === true);
}

// The preferences with WebRTC's policy as the launch decides, or null when
// nothing changes. The engine writes its value only where the profile holds
// none, and marks it as its own in the same write (Chrome keeps a key it does
// not know). Not guarded, it takes back only a value under its mark (Chrome's
// default returns). A value the profile held before, any value, or one set
// after the engine's, is the person's: never written over, never taken back.
export const WEBRTC_GUARD_MARK = 'apc_webrtc_guard';
export function withWebrtcGuard(preferences, guard) {
  if (preferences.webrtc !== undefined && !isRecord(preferences.webrtc)) return null;
  const webrtc = preferences.webrtc ?? {};
  const value = webrtc.ip_handling_policy;
  const marked = preferences[WEBRTC_GUARD_MARK] === WEBRTC_GUARDED_POLICY;
  const { [WEBRTC_GUARD_MARK]: _mark, ...unmarked } = preferences;
  if (guard && value === undefined) {
    return { ...unmarked, webrtc: { ...webrtc, ip_handling_policy: WEBRTC_GUARDED_POLICY },
      [WEBRTC_GUARD_MARK]: WEBRTC_GUARDED_POLICY };
  }
  if (!marked) return null;
  // Changed since the engine wrote it: the value is the person's; only the mark goes.
  if (value !== WEBRTC_GUARDED_POLICY) return unmarked;
  if (guard) return null;
  const { ip_handling_policy: _released, ...rest } = webrtc;
  return { ...unmarked, webrtc: rest };
}

// CARDREST0812 (8 Dec 2026): Chrome's form history kept off. When a form is sent, Chrome saves what was typed into its
// plain text boxes (table `autofill` of the profile's Web Data) to offer it again, and the broker's own writes count as
// typed (measured on 0.10.14.31.18: the holder and the expiry of a broker-filled card; a security code typed into a
// plain box too). Chrome has one setting for it, the one that also offers saved addresses (autofill.profile_enabled),
// and the broker is the path for both. The setting for saved CARDS is another one (autofill.credit_card_enabled) and is
// not touched: the engine's own card fill asks Chrome to fill from the values it passes.
export function withFormHistoryOff(preferences) {
  const autofill = isRecord(preferences.autofill) ? preferences.autofill : {};
  if (autofill.profile_enabled === false) return null;
  return { ...preferences, autofill: { ...autofill, profile_enabled: false } };
}

const processAlive = pid => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
};

// Chrome's own claim on a profile: a link naming its host and process on Linux
// and macOS, a file it keeps open on Windows. While a browser may hold the
// profile, the preferences are its to write. A claim left by a crash is not one.
export function profileHeld(userDataDir, { platform = process.platform, host = hostname(), alive = processAlive } = {}) {
  if (platform === 'win32') return lstatOrNull(join(userDataDir, 'lockfile')) !== null;
  const lock = join(userDataDir, 'SingletonLock');
  if (lstatOrNull(lock) === null) return false;
  const claim = readlinkSync(lock);
  const split = claim.lastIndexOf('-');
  const pid = Number(claim.slice(split + 1));
  if (split < 1 || !Number.isSafeInteger(pid) || pid < 1 || claim.slice(0, split) !== host) return true;
  return alive(pid);
}

// A regular file of ordinary size that round-trips as text, parsed; an absent
// one reads as empty. Anything else is null: a pipe would stop the owner, a link
// is someone's arrangement, and bytes that would not survive a rewrite stay.
function readRecord(file) {
  const facts = lstatOrNull(file);
  if (facts === null) return { value: {}, facts: null };
  if (!facts.isFile() || facts.size > MAX_FILE_BYTES) return null;
  const bytes = readFileSync(file);
  const text = bytes.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(bytes)) return null;
  const value = JSON.parse(text);
  return isRecord(value) ? { value, facts } : null;
}

const sameFile = (a, b) => (a === null ? b === null
  : b !== null && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs);

function replaceFile(file, text, facts, beforeReplace) {
  mkdirSync(dirname(file), { recursive: true });
  const temporary = `${file}.apc-${randomBytes(6).toString('hex')}`;
  const handle = openSync(temporary, 'wx', 0o600);
  try {
    try {
      if (facts !== null) fchmodSync(handle, facts.mode & 0o777);
      writeFileSync(handle, text);
      fsyncSync(handle);
    } finally {
      closeSync(handle);
    }
    beforeReplace?.();
    // Something wrote since the read: its version stands.
    if (!sameFile(facts, lstatOrNull(file))) return false;
    renameSync(temporary, file);
    return true;
  } finally {
    rmSync(temporary, { force: true });
  }
}

// `whole: false` (a launch with little budget left) writes the form-history setting alone: the leak check and WebRTC's
// policy keep their rule (left for the next launch), the form history does not wait (CARDREST0812, direction 24 (a)).
// CARDREST0812 (a reviewer, 9 Dec 2026): a Preferences file that was READ and is not a JSON record (cut short, not UTF-8, a
// list, empty) is one Chrome itself would throw away at its start, with the form history back on. It is set aside,
// inside the same folder, under one fixed name (an earlier set-aside copy is replaced: nothing piles up, nothing is
// deleted), and the seed writes new settings. Not for a file that could not be read (not a plain file, too large, a
// read error): that still refuses the start. Never on a held profile (the seed does not come here then).
export const PREFERENCES_SET_ASIDE = 'Preferences.apc-set-aside';
const GARBAGE = Symbol('read, and not a JSON record');
function readRecordOrGarbage(file) {
  const facts = lstatOrNull(file);
  if (facts === null) return { value: {}, facts: null };
  if (!facts.isFile() || facts.size > MAX_FILE_BYTES) return null;
  const bytes = readFileSync(file);
  const text = bytes.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(bytes)) return { value: GARBAGE, facts };
  let value;
  try { value = JSON.parse(text); } catch { return { value: GARBAGE, facts }; }
  return { value: isRecord(value) ? value : GARBAGE, facts };
}
function seedFolder(userDataDir, folder, beforeReplace, webrtcGuard, { whole = true } = {}) {
  // A link here could lead out of the profile.
  const place = lstatOrNull(join(userDataDir, folder));
  if (place !== null && !place.isDirectory()) return false;
  const file = profilePreferencesPath(userDataDir, folder);
  let current = readRecordOrGarbage(file);
  if (current === null) return false;
  if (current.value === GARBAGE) {
    if (!sameFile(current.facts, lstatOrNull(file))) return false; // something wrote since the read: its version stands
    renameSync(file, join(userDataDir, folder, PREFERENCES_SET_ASIDE));
    say(PROFILE_LINES.setAside);
    current = { value: {}, facts: null };
  }
  const leak = whole ? withLeakCheckOff(current.value) : null;
  const guarded = !whole || webrtcGuard === null ? leak : withWebrtcGuard(leak ?? current.value, webrtcGuard) ?? leak;
  const next = withFormHistoryOff(guarded ?? current.value) ?? guarded;
  return next === null || replaceFile(file, JSON.stringify(next), current.facts, beforeReplace);
}

// Chrome reopens the profile it last used, which a headed session can change.
function lastUsedFolder(userDataDir) {
  try {
    return readRecord(join(userDataDir, 'Local State'))?.value?.profile?.last_used;
  } catch {
    return null;
  }
}

function profileFolders(userDataDir) {
  const last = lastUsedFolder(userDataDir);
  const named = typeof last === 'string' && last !== DEFAULT_FOLDER && /^[^./\\][^/\\]{0,254}$/u.test(last);
  return named ? [DEFAULT_FOLDER, last] : [DEFAULT_FOLDER];
}

// Chromium's inactive numbered profiles are identified by the on-disk index,
// not by scanning siblings or trusting display names. Never create a stale
// indexed folder, descend a linked folder, or treat arbitrary cache dirs as profiles.
function indexedInactiveFolders(userDataDir) {
  let profile;
  try { profile = readRecord(join(userDataDir, 'Local State'))?.value?.profile; } catch { return []; }
  if (!isRecord(profile?.info_cache)) return [];
  return Object.entries(profile.info_cache).filter(([name, entry]) => name !== profile.last_used
    && /^Profile [1-9]\d*$/u.test(name) && name.length <= 255 && isRecord(entry)
    && lstatOrNull(join(userDataDir, name))?.isDirectory()).map(([name]) => name);
}

// CARDREST0812 (8 Dec 2026): Chrome's session-restore stores kept shut. For every open page Chrome writes the page's
// form state (each changed text box, whoever changed it: a person, the page, the broker) into the profile's
// Sessions/Session_<n> so it can restore the tab, and appends it again at each navigation; the record stays in the live
// file after the tab has gone elsewhere or closed (measured on 0.10.14.31.18: a broker-filled card number, holder and
// expiry, for as long as the browser ran). No switch or preference turns that store off, so its place is taken: each
// store's name inside the profile folder is held by an empty read-only FILE, Chrome cannot make its folder there and
// writes no session record at all. Nothing in the engine reads those stores (the runtime closes every page Chrome
// restores, and the owner removes them at its start and close). What was in a store before, the records of earlier
// runs, is removed here with it. Only these two names are touched; a link is removed as a link and never followed.
export const SESSION_STORES = Object.freeze(['Sessions', 'Sessions_Encrypted']);
function shutFolderSessionStores(userDataDir, folder) {
  const home = join(userDataDir, folder);
  const place = lstatOrNull(home);
  if (place === null) mkdirSync(home, { recursive: true, mode: 0o700 });
  else if (!place.isDirectory()) return false;
  let shut = true;
  for (const name of SESSION_STORES) {
    const store = join(home, name);
    try {
      const facts = lstatOrNull(store);
      if (facts !== null && facts.isFile() && facts.size === 0) {
        if ((facts.mode & 0o222) !== 0) chmodSync(store, 0o400); // an empty file found there: read-only, as one made here
        continue;
      }
      if (facts !== null) rmSync(store, { recursive: true, force: true });
      writeFileSync(store, '', { flag: 'wx', mode: 0o400 });
    } catch {
      shut = false;
    }
  }
  return shut;
}
// Says whether every store is shut; never throws. A profile a browser holds is that browser's: left as it is.
// A profile folder that is itself a link is someone's arrangement and leads out of the engine's state: left alone.

// CARDREST0812 F2 (the verifier's list, a reviewer and the routing seat, 9 Dec 2026): all of this acts only on a profile the
// ENGINE made. A profile is the engine's when
//   (1) its folder does not exist yet, or exists with nothing in it: the engine makes the profile, and leaves a marker;
//   (2) it carries that marker (wherever the state root now is); or
//   (3) it sits inside the engine's own state (the owner's state root, by the owner's own rule, or the identity
//       kernel's): the profiles made before the marker existed, the owner's included. Such a profile is given the
//       marker the first time it is seen with no browser on it, so a later change of the setting does not unprotect it.
// A link is 'linked'; a folder with something in it, no marker and a place outside the engine's state is 'foreign'.
// Nothing in either is read for cleaning or written, by any part of the seed; the start is not refused; one line says so
// per start. A folder someone else made cannot pass: the marker is only written into a folder that was absent, empty
// or inside the engine's state.
// 'unknown': it cannot be told. The state root is not known (a settings file that EXISTS and cannot be read or parsed;
// no settings file at all is the default root, which is known) and the folder has no marker, or the folder itself
// cannot be looked at. The engine's old profile and someone else's folder cannot be told apart then, so no browser is
// started and nothing is written.
export const PROFILE_MARKER = 'apc-engine-profile';
function engineStateRoots({ env = process.env } = {}) {
  const roots = [];
  let known = true;
  try { roots.push(solverStateRoot({ env })); } catch { known = false; }
  for (const name of ['APC_IDENTITY_STATE_ROOT', 'APC_STATE_ROOT']) {
    if (typeof env[name] === 'string' && env[name] !== '') roots.push(resolve(env[name]));
  }
  return { roots, known };
}
const insideFolder = (root, place) => {
  const rel = relative(root, place);
  return rel !== '' && rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
};
// null: the engine's. Otherwise why it is not: 'linked', 'foreign' or 'unknown'. Never throws.
export function profileNotEngines(userDataDir, { stateRoots = engineStateRoots } = {}) {
  try {
    const place = lstatOrNull(userDataDir);
    if (place === null) return null;
    if (place.isSymbolicLink()) return 'linked';
    if (!place.isDirectory()) return 'unknown';
    if (lstatOrNull(join(userDataDir, PROFILE_MARKER))?.isFile() === true) return null;
    const { roots, known } = stateRoots();
    if (roots.some(root => insideFolder(root, resolve(userDataDir)))) return null;
    if (!known) return 'unknown';
    return readdirSync(userDataDir).length === 0 ? null : 'foreign';
  } catch {
    return 'unknown';
  }
}
// Whether a browser holds the profile: 'held' only when a running one is found. A lookup that fails (the folder cannot
// be searched, the claim is not a link) proves nothing, and is not a reason to start unguarded: 'unknown'.
function profileHolder(userDataDir) {
  try { return profileHeld(userDataDir) ? 'held' : 'free'; } catch { return 'unknown'; }
}
// For a profile that is the engine's and that no browser holds: makes the folder when there is none, and leaves the
// engine's marker in it when it has none. Says nothing; a failure shows in the read before the start.
function markProfile(userDataDir) {
  try {
    if (lstatOrNull(userDataDir) === null) mkdirSync(userDataDir, { recursive: true, mode: 0o700 });
    const marker = join(userDataDir, PROFILE_MARKER);
    if (lstatOrNull(marker) === null) writeFileSync(marker, '', { flag: 'wx', mode: 0o600 });
  } catch { /* read before the start */ }
}
export function shutSessionStores(userDataDir) {
  try {
    if (profileNotEngines(userDataDir) !== null || profileHolder(userDataDir) !== 'free') return false;
    return profileFolders(userDataDir).map(folder => shutFolderSessionStores(userDataDir, folder)).every(Boolean);
  } catch {
    return false;
  }
}

// CARDREST0812 (8 Dec 2026): the form history an earlier run left, emptied. Only the tables Chrome keeps it in (in the
// profile's Web Data: the name of a box and what was typed into it), and only while no browser holds the profile.
// A plain DELETE leaves the text in the file's free pages, so the rows are overwritten as they go (secure_delete) and
// the file is rebuilt (VACUUM). Cookies, Login Data, site storage and every other table are not opened or changed. Any
// doubt before the first change leaves the file exactly as it is: not a plain file, too large, an error on opening or
// reading it ('left'). An error once the emptying has begun cannot say how far it got: the rows may be gone and the
// rebuild not done ('unconfirmed': older history may remain in the file).
// Answers 'emptied', 'nothing' (no file, no table, or nothing in it), 'left' or 'unconfirmed'; never throws.
// The form history has two tables: `autofill` (a box's name and what was typed), and, under the engine's own launch,
// `autocomplete` (the same with the box's label; measured on the pinned Chrome, 8 Dec: a sent card form left the holder
// and expiry in both). Fixed names, never a name read from the file.
export const FORM_HISTORY_TABLES = Object.freeze(['autofill', 'autocomplete']);
const MAX_WEB_DATA_BYTES = 64 * 1024 * 1024;
function emptyFolderFormHistory(home, sqlite) {
  const place = lstatOrNull(home);
  if (place === null) return 'nothing';
  if (!place.isDirectory()) return 'left';
  const file = join(home, 'Web Data');
  const facts = lstatOrNull(file);
  if (facts === null) return 'nothing';
  if (!facts.isFile() || facts.size > MAX_WEB_DATA_BYTES || typeof sqlite?.DatabaseSync !== 'function') return 'left';
  let database = null;
  let begun = false;
  try {
    database = new sqlite.DatabaseSync(file);
    const there = database.prepare('SELECT name FROM sqlite_master WHERE type = \'table\'').all().map(row => row.name);
    const tables = FORM_HISTORY_TABLES.filter(name => there.includes(name));
    if (tables.length === 0) return 'nothing';
    const rows = tables.reduce((sum, name) => sum + Number(database.prepare(`SELECT count(*) AS n FROM ${name}`).get().n), 0);
    const free = Number(Object.values(database.prepare('PRAGMA freelist_count').get())[0]);
    if (rows === 0 && free === 0) return 'nothing';
    begun = true;
    database.exec(`PRAGMA secure_delete = ON; ${tables.map(name => `DELETE FROM ${name};`).join(' ')} VACUUM;`);
    return 'emptied';
  } catch {
    return begun ? 'unconfirmed' : 'left';
  } finally {
    try { database?.close(); } catch { /* already closed */ }
  }
}
export function emptyFormHistory(userDataDir, { sqlite = process.getBuiltinModule?.('node:sqlite') } = {}) {
  try {
    if (profileNotEngines(userDataDir) !== null || profileHolder(userDataDir) !== 'free') return 'left';
    const outcomes = profileFolders(userDataDir).map(folder => emptyFolderFormHistory(join(userDataDir, folder), sqlite));
    return ['unconfirmed', 'left', 'emptied'].find(outcome => outcomes.includes(outcome)) ?? 'nothing';
  } catch {
    return 'left';
  }
}

// Run only in the owned, unheld seed. Inactive folders need the form-history
// preference, not changes to their password, leak-check, WebRTC or other settings.
const INACTIVE_LEGACY_LEFT = 'APC: an inactive profile legacy tab record could not be removed; older data may remain';
function prepareInactiveFolders(userDataDir, sqlite) {
  for (const folder of indexedInactiveFolders(userDataDir)) {
    if (profileHolder(userDataDir) !== 'free') return;
    const home = join(userDataDir, folder);
    if (!lstatOrNull(home)?.isDirectory()) continue;
    shutFolderSessionStores(userDataDir, folder);
    try { seedFolder(userDataDir, folder, undefined, null, { whole: false }); } catch { /* verified by the final guard read */ }
    // Only ordinary, singly linked database files (including sidecars) are
    // eligible for in-place maintenance on these newly covered directories.
    const ordinary = ['', '-wal', '-shm', '-journal'].every(suffix => {
      const facts = lstatOrNull(join(home, `Web Data${suffix}`));
      return facts === null || (facts.isFile() && facts.nlink === 1);
    });
    const emptied = ordinary ? emptyFolderFormHistory(home, sqlite) : 'left';
    if (emptied === 'left' || emptied === 'unconfirmed') say(PROFILE_LINES[emptied]);
    // This is the only legacy file added to cleanup: neither a prefix match
    // nor a recursive removal. Leave adjacent storage and non-files alone.
    const legacy = join(home, 'Last Tabs');
    try {
      const facts = lstatOrNull(legacy);
      if (facts?.isFile()) rmSync(legacy);
      else if (facts) say(INACTIVE_LEGACY_LEFT);
    } catch { say(INACTIVE_LEGACY_LEFT); }
  }
}

// Says whether the profile now holds the settings; never throws. webrtcGuard:
// null leaves WebRTC's policy as it is (the seed before WEBRTCPREF, exactly).
// CARDREST0812, made fail-closed (a reviewer direction 24, 9 Dec 2026). What the profile is, read from its real files just
// before the browser starts, never from a result carried here:
//   'guarded'  in every profile folder both store names are empty regular files and the Preferences hold the form
//              history off;
//   'linked'   the profile folder is itself a link: someone's arrangement, left untouched, started as before (the
//              owner refuses such a profile before it gets here);
//   'foreign'  a folder the engine did not make (profileNotEngines): the same, left untouched and started as before;
//   'held'     a running browser is found on the profile: that browser's, left as it is, and the launch goes on as it
//              did before this fix (Chrome hands the start to the browser already running; the driver's launch then
//              fails on its own);
//   'open'     anything else, including a profile whose owner or holder cannot be told: the browser would keep what
//              is typed into a page, or nobody can say it would not. No browser is started on it.
function folderGuarded(userDataDir, folder) {
  for (const name of SESSION_STORES) {
    const facts = lstatOrNull(join(userDataDir, folder, name));
    if (facts === null || !facts.isFile() || facts.size !== 0) return false;
  }
  const record = readRecord(profilePreferencesPath(userDataDir, folder));
  return record !== null && record.facts !== null && isRecord(record.value.autofill) && record.value.autofill.profile_enabled === false;
}
export function profileGuardState(userDataDir) {
  try {
    const others = profileNotEngines(userDataDir);
    if (others === 'unknown') return 'open';
    if (others !== null) return others;
    const holder = profileHolder(userDataDir);
    if (holder !== 'free') return holder === 'held' ? 'held' : 'open';
    return [...profileFolders(userDataDir), ...indexedInactiveFolders(userDataDir)].every(folder => folderGuarded(userDataDir, folder))
      ? 'guarded' : 'open';
  } catch {
    return 'open';
  }
}
// The refusal: one typed reason, no value in it, and the next action. Nothing is latched: the next start seeds again.
// Its second wording is for a profile whose owner cannot be told: the next action is a different one.
export const PROFILE_NOT_GUARDED = 'browser_profile_not_guarded';
const REFUSALS = Object.freeze({
  open: 'APC started no browser: its profile folder could not be set to keep nothing that is typed into a page '
    + '(Chrome\'s session records shut, its form history off). Start again; if this repeats, the profile folder cannot be written '
    + 'or its Preferences file cannot be read.',
  unknown: 'APC started no browser: it could not tell whether the browser profile folder is one it made, so it changed nothing in it '
    + 'and cannot say the folder keeps nothing that is typed into a page. Start again; if this repeats, APC\'s settings file '
    + 'or the profile folder cannot be read.',
});
export const profileNotGuardedError = (why = 'open') => Object.assign(new Error(REFUSALS[why] ?? REFUSALS.open),
  { code: PROFILE_NOT_GUARDED, exitCode: 5 });
// What the engine says, one line on its error stream, no value in any of them. `linked` and `foreign`: once per start.
// `left` and `unconfirmed`: at each start while the old form history is still there.
export const PROFILE_LINES = Object.freeze({
  linked: 'APC: this browser profile folder is a link: it is left untouched, and it keeps what is typed into a page as that browser always has',
  foreign: 'APC: this browser profile folder was not made by APC: it is left untouched, and it keeps what is typed into a page as that browser always has',
  left: 'APC: the form history an earlier run left in this browser profile could not be emptied: older history may remain; nothing new is added to it',
  unconfirmed: 'APC: the clean-up of the form history an earlier run left in this browser profile could not be confirmed: older history may remain; nothing new is added to it',
  setAside: 'APC: the Preferences file of this browser profile could not be read as settings: it was set aside beside itself and new settings were written',
});
function say(line) { try { process.stderr.write(`${line}\n`); } catch { /* no stream */ } }

// Before every persistent launch. Returns whether the whole seed is in the profile (false with little budget left, on a
// held profile, on one that is not the engine's, or where a write did not happen), as it always has. THROWS the refusal
// above when, after the seed, the profile's own files do not show it guarded: the caller cannot start a browser by
// ignoring a result.
export function seedProfilePreferences(userDataDir, { remainingMs = Infinity, beforeReplace, webrtcGuard = null, sqlite } = {}) {
  const others = profileNotEngines(userDataDir);
  // Whose it is cannot be told: refused before anything is written.
  if (others === 'unknown') throw profileNotGuardedError('unknown');
  if (others !== null) {
    // Not the engine's: nothing in it is written, by any part of the seed; said once per start.
    say(PROFILE_LINES[others]);
    return false;
  }
  const holder = profileHolder(userDataDir);
  // No running browser was found and none was ruled out: refused, nothing written.
  if (holder === 'unknown') throw profileNotGuardedError();
  const held = holder === 'held';
  if (!held) {
    markProfile(userDataDir);
    // Whatever the budget: the stores shut, the old form history emptied (said at each start while it cannot be).
    shutSessionStores(userDataDir);
    const emptied = emptyFormHistory(userDataDir, sqlite === undefined ? {} : { sqlite });
    if (emptied === 'left' || emptied === 'unconfirmed') say(PROFILE_LINES[emptied]);
    prepareInactiveFolders(userDataDir, sqlite === undefined ? process.getBuiltinModule?.('node:sqlite') : sqlite);
  }
  const whole = remainingMs >= MIN_LAUNCH_BUDGET_MS;
  let seeded = false;
  try {
    seeded = !held && profileFolders(userDataDir)
      .map(folder => seedFolder(userDataDir, folder, beforeReplace, webrtcGuard, { whole }))
      .every(Boolean) && whole;
  } catch {
    seeded = false;
  }
  if (profileGuardState(userDataDir) === 'open') throw profileNotGuardedError();
  return seeded;
}

// EDGE-NAV K1a (ii) (2 Dec ruling 1): the browser's history kept off (history.saving_disabled), so the profile's History,
// its tab records and the ukm database are not written in the first place. Written as the leak check and WebRTC's policy
// are: into the preferences before the browser starts, only while no browser holds the profile, never through a link,
// never over bytes that would not survive a rewrite. Says whether the profile now holds it; never throws.
export function withHistorySavingOff(preferences) {
  const history = isRecord(preferences.history) ? preferences.history : {};
  if (history.saving_disabled === true) return null;
  return { ...preferences, history: { ...history, saving_disabled: true } };
}
// SIGNINR2 F8 (the owner, 6 Dec 2026: the broker is the only path for passwords): Chrome's own password manager kept off in
// the same write: it neither offers to save a login nor fills one, so a person's click on "Save password?" in a headed
// window can leave no copy in the profile (the engine starts Chrome with --password-store=basic). Written only where the
// profile does not already say so; Chrome's autofill of cards and addresses is a different setting and stays as it is.
export function withPasswordManagerOff(preferences) {
  const profile = isRecord(preferences.profile) ? preferences.profile : {};
  if (preferences.credentials_enable_service === false && preferences.credentials_enable_autosignin === false
    && profile.password_manager_enabled === false) return null;
  return { ...preferences, credentials_enable_service: false, credentials_enable_autosignin: false,
    profile: { ...profile, password_manager_enabled: false } };
}
export function seedHistorySavingOff(userDataDir, { beforeReplace } = {}) {
  try {
    if (profileHeld(userDataDir)) return false;
    return profileFolders(userDataDir).map(folder => {
      const place = lstatOrNull(join(userDataDir, folder));
      if (place !== null && !place.isDirectory()) return false;
      const file = profilePreferencesPath(userDataDir, folder);
      const current = readRecord(file);
      if (current === null) return false;
      const history = withHistorySavingOff(current.value);
      const next = withPasswordManagerOff(history ?? current.value) ?? history;
      return next === null || replaceFile(file, JSON.stringify(next), current.facts, beforeReplace);
    }).every(Boolean);
  } catch {
    return false;
  }
}
