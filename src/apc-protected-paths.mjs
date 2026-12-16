// The ONE refuse list for every engine op that reads or writes a caller-given path (upload,
// attach, drop, download, screenshot, image, a file:// address, broker bind --keyfile, the
// viewer's key-file route). Attacker hardening H1/H6/H8, 2 Dec 2026: once the vault key is a
// file, a page that steers an agent must not be able to read it (or the vault, its key file,
// the broker's cookies and tokens) through an op, nor plant a file next to it.
//
// Refused: anything inside a broker state root (every root apc-paths resolves: legacy, per-user,
// APC_BROKER_STATE_ROOT; this holds the key directory vault-keys/, backups/, engine-made vaults
// and the binding), the viewers' discovery records (their bearer tokens, beside the settings
// file), the bound vault file and its key file, and both cookie jars (the broker's, and the
// engine session's warm-session-state/cookies.json under any label), and every file beside the bound vault or key file
// named after it (<vault>.tmp, <vault>.lock, <vault>.apc-*.json side files: SIGNINR2 F2). A path is matched by its resolved real path AND by filesystem identity
// (dev/ino of every ancestor, and of the file itself), so a symlink or a hard link to a
// protected file is refused too. The refusal names no path and no reason.
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { resolveApcPaths, resolveApcSettingsPath, resolveLegacyApcPaths } from './apc-paths.mjs';
import { vaultEnv } from './apc-owner-env.mjs';

export const PATH_REFUSED_CODE = 'path_refused';
export const PATH_REFUSED_MESSAGE = 'that path is not available to engine operations';
const KEY_DIRECTORY = 'vault-keys';
const WALK_LIMIT = 20_000;
const WALK_DEPTH = 8;

const absolute = value => typeof value === 'string' && value !== '' && !value.includes('\0') && path.isAbsolute(value);
// SIGNINR2 round 2 (MUST-FIX 1, the non-author verify of 57d7321bf): a caller-given path with a '.' or '..' segment is refused
// at this one choke point. The checks below resolve a path lexically, but the writers hand the raw string to the file system,
// which follows a link before it applies '..': /proc/self/root/../<vault folder>/... (on a Mac /Volumes/Macintosh HD/../...)
// reached a file beside the vault that every check judged elsewhere. Engine ops take absolute paths, and a normalised one
// never has such a segment.
export const dotSegments = value => typeof value === 'string' && value.split(/[\\/]+/u).some(segment => segment === '.' || segment === '..');
// (Round 2 NB4: names are compared folded the way a case-insensitive, normalisation-insensitive file system may fold them:
// NFC and NFD, with Unicode case folding approximated by upper-then-lower case.)
const foldings = name => [...new Set(['NFC', 'NFD'].map(form => `${name}`.normalize(form).toUpperCase().toLowerCase()))];
const missing = error => error?.code === 'ENOENT' || error?.code === 'ENOTDIR';
const within = (value, root) => value === root || value.startsWith(root.endsWith(path.sep) ? root : `${root}${path.sep}`);

// The real path of the longest existing prefix, with the rest appended (a path to be created).
function resolvedDestination(value) {
  try { return realpathSync(value); } catch (error) {
    if (!missing(error)) throw error;
    const parent = path.dirname(value);
    if (parent === value) return value;
    return path.join(resolvedDestination(parent), path.basename(value));
  }
}

function identity(value) {
  try { const stat = statSync(value, { bigint: true }); return { dev: stat.dev, ino: stat.ino, stat }; } catch (error) {
    if (missing(error)) return null;
    throw error;
  }
}

function brokerRoots(env) {
  const roots = new Set();
  const add = value => { if (absolute(value)) roots.add(path.resolve(value)); };
  add(env?.APC_BROKER_STATE_ROOT);
  const legacy = resolveLegacyApcPaths({ env, home: homedir });
  add(legacy.brokerRoot);
  try { add(legacy.brokerLiteralRoot); } catch { /* same root, other spelling */ }
  // Each platform default, whatever the override says.
  const { APC_BROKER_STATE_ROOT: _override, ...defaults } = env ?? {};
  add(resolveLegacyApcPaths({ env: defaults, home: homedir }).brokerRoot);
  // The per-user root (XDG_STATE_HOME on Linux) as well, whatever state root the env names.
  const { EXP239_STATE_ROOT: _state, APC_STATE_ROOT: _alias, ...perUser } = defaults;
  for (const source of [env, defaults, perUser]) {
    try { add(resolveApcPaths({ env: source, workExists: () => false, layoutDecisions: new Map() }).brokerRoot); }
    catch { /* an unusable override is refused where it is used */ }
  }
  // Viewer discovery records hold a bearer token: dirname(settings file)/viewers (apc-viewer-api viewersDirectory).
  const { APC_SETTINGS_ROOT: _settings, ...settingsDefaults } = env ?? {};
  for (const source of [env, settingsDefaults]) {
    try { add(path.join(path.dirname(resolveApcSettingsPath({ env: source, home: homedir })), 'viewers')); } catch { /* none */ }
  }
  return [...roots];
}

// The binding's two paths, read here rather than through apc-broker-binding (which uses this module).
function boundPaths(env) {
  try {
    const binding = JSON.parse(readFileSync(path.join(resolveLegacyApcPaths({ env, home: homedir }).brokerRoot, 'binding.json'), 'utf8'));
    return [binding?.vaultPath, binding?.keyFile];
  } catch { return []; }
}

function protectedFiles(env) {
  const files = new Set();
  const add = value => { if (absolute(value)) files.add(path.resolve(value)); };
  for (const bound of boundPaths(env)) add(bound);
  add(vaultEnv('APC_BROKER_VAULT', env));
  add(vaultEnv('APC_BROKER_KEYFILE', env));
  for (const resolve of [() => resolveLegacyApcPaths({ env, home: homedir }).brokerCookiePath,
    () => resolveLegacyApcPaths({ env, home: homedir }).cookieStatePath,
    () => resolveApcPaths({ env, workExists: () => false, layoutDecisions: new Map() }).cookieStatePath]) {
    try { add(resolve()); } catch { /* no cookie path */ }
  }
  return [...files];
}

// SIGNINR2 F2 (6 Dec 2026, the non-author verify of 0.10.14.30.3): every file BESIDE the bound vault or its key file whose
// name begins with that file's own name and a dot: the vault's .tmp and .lock, and its side files <vault>.apc-*.json (the
// site-lock decisions, the origin decisions, the sign-in links) with their temporary and lock files. For a vault bound
// outside the broker's folders these sat in an ordinary folder an op could write: a planted site-lock record lifted a
// person's lock. Matched by name in the vault's folder (its real folder too, case ignored: refusing more is the safe side)
// and by the folder's identity, and an existing sibling by its own identity (a hard link to one is refused).
function protectedSiblings(env) {
  const out = [];
  for (const value of [...boundPaths(env), vaultEnv('APC_BROKER_VAULT', env), vaultEnv('APC_BROKER_KEYFILE', env)]) {
    if (absolute(value)) out.push(path.resolve(value));
  }
  return [...new Set(out)].map(value => {
    let real = null;
    try { real = realpathSync(value); } catch (error) { if (!missing(error)) throw error; }
    const folders = [...new Set([path.dirname(value), ...(real ? [path.dirname(real)] : [])])];
    const prefixes = [...new Set([path.basename(value), ...(real ? [path.basename(real)] : [])].flatMap(name => foldings(`${name}.`)))];
    return { folders, prefixes, folderIds: folders.map(identity).filter(Boolean) };
  });
}

function siblingMatch(target, resolved, siblings) {
  if (!siblings.length) return false;
  const named = name => { const folded = foldings(name); return sibling => sibling.prefixes.some(prefix => folded.some(form => form.startsWith(prefix))); };
  const inFolder = (folder, sibling) => {
    if (sibling.folders.includes(folder)) return true;
    const id = identity(folder);
    return Boolean(id && sibling.folderIds.some(other => other.dev === id.dev && other.ino === id.ino));
  };
  // The path itself and (round 2, MUST-FIX 2) every folder on the way to it: a download INTO <vault>.tmp/x makes the folder
  // <vault>.tmp, and the person's own save of the vault then fails. Judged on the given spelling and on the real one.
  for (const candidate of [target, resolved]) {
    for (let current = candidate; path.dirname(current) !== current; current = path.dirname(current)) {
      const folder = path.dirname(current);
      const matchesName = named(path.basename(current));
      for (const sibling of siblings) if (matchesName(sibling) && inFolder(folder, sibling)) return true;
    }
  }
  // An existing file that IS a sibling under another name: a hard link from elsewhere, or (round 2 NB4) a spelling a
  // case- or normalisation-insensitive file system folds to it, in the vault's own folder whatever its link count.
  const own = identity(target);
  if (own?.stat.isFile()) {
    const ownFolder = path.dirname(resolved);
    for (const sibling of siblings) {
      if (own.stat.nlink <= 1n && !inFolder(ownFolder, sibling)) continue;
      for (const folder of sibling.folders) {
        let names;
        try { names = readdirSync(folder); } catch { continue; }
        for (const name of names) {
          if (!named(name)(sibling)) continue;
          let stat;
          try { stat = lstatSync(path.join(folder, name), { bigint: true }); } catch { continue; }
          if (stat.isFile() && stat.dev === own.dev && stat.ino === own.ino) return true;
        }
      }
    }
  }
  return false;
}

// A session cookie jar under any label: <...>/warm-session-state/cookies.json.
const cookieJar = value => path.basename(value) === 'cookies.json' && path.basename(path.dirname(value)) === 'warm-session-state';

function withReal(values) {
  return values.map(value => {
    let real = null;
    try { real = realpathSync(value); } catch (error) { if (!missing(error)) throw error; }
    return { value, real, id: identity(real ?? value) };
  });
}

// Every regular file's identity under the roots, for a file with more than one link. Past the
// bound the answer is "unknown", which refuses.
function linkedIntoRoots(target, roots) {
  let seen = 0;
  const walk = (directory, depth) => {
    let names;
    try { names = readdirSync(directory); } catch { return false; }
    for (const name of names) {
      if (++seen > WALK_LIMIT) return true;
      const entry = path.join(directory, name);
      let stat;
      try { stat = lstatSync(entry, { bigint: true }); } catch { continue; }
      if (stat.isFile() && stat.dev === target.dev && stat.ino === target.ino) return true;
      if (stat.isDirectory() && depth < WALK_DEPTH && walk(entry, depth + 1)) return true;
    }
    return false;
  };
  return roots.some(root => root.id?.stat.isDirectory() && walk(root.real ?? root.value, 0));
}

function matches(value, { roots, files, jars = false, siblings = [] }) {
  const target = path.resolve(value);
  const resolved = resolvedDestination(target);
  if (jars && (cookieJar(target) || cookieJar(resolved))) return true;
  if (siblingMatch(target, resolved, siblings)) return true;
  for (const root of roots) {
    for (const spelling of [root.value, root.real]) {
      if (spelling && (within(target, spelling) || within(resolved, spelling))) return true;
    }
  }
  for (const file of files) {
    for (const spelling of [file.value, file.real]) {
      if (spelling && (target === spelling || resolved === spelling)) return true;
    }
  }
  // Filesystem identity: an alias the strings above cannot see (case, bind mount, hard link).
  const rootIds = roots.map(root => root.id).filter(Boolean);
  for (let current = resolved; ; current = path.dirname(current)) {
    const id = identity(current);
    if (id && rootIds.some(root => root.dev === id.dev && root.ino === id.ino)) return true;
    if (path.dirname(current) === current) break;
  }
  const own = identity(target);
  if (own) {
    if (files.some(file => file.id && file.id.dev === own.dev && file.id.ino === own.ino)) return true;
    if (own.stat.isFile() && own.stat.nlink > 1n && linkedIntoRoots(own, roots)) return true;
  }
  return false;
}

/** True when an op must not read or write `value`. Any unexpected error refuses. */
export function pathRefused(value, { env = process.env } = {}) {
  if (typeof value !== 'string' || value === '' || value.includes('\0') || dotSegments(value)) return true;
  try {
    return matches(value, { roots: withReal(brokerRoots(env)), files: withReal(protectedFiles(env)), jars: true, siblings: protectedSiblings(env) });
  } catch { return true; }
}

// A folder that holds a protected root or file (by real path, or by the identity of one of the
// protected path's real ancestors): its listing leads into the broker's files.
function holdsProtected(value, { roots, files }) {
  const target = path.resolve(value);
  let real;
  try { real = realpathSync(target); } catch (error) { if (missing(error)) return false; throw error; }
  const own = identity(real);
  if (!own?.stat.isDirectory()) return false;
  for (const entry of [...roots, ...files]) {
    for (const spelling of [entry.value, entry.real]) if (spelling && within(spelling, real)) return true;
    if (!entry.real) continue;
    for (let current = path.dirname(entry.real); ; current = path.dirname(current)) {
      const id = identity(current);
      if (id && id.dev === own.dev && id.ino === own.ino) return true;
      if (path.dirname(current) === current) break;
    }
  }
  return false;
}

/** For a local READ (a file:// address an op opens or fetches): refused when the path is, and
 *  also when it is a folder holding a protected path (a listing of the broker root or above). */
export function localReadRefused(value, { env = process.env } = {}) {
  if (typeof value !== 'string' || value === '' || value.includes('\0') || dotSegments(value)) return true;
  try {
    const sets = { roots: withReal(brokerRoots(env)), files: withReal(protectedFiles(env)), jars: true, siblings: protectedSiblings(env) };
    return matches(value, sets) || holdsProtected(value, sets);
  } catch { return true; }
}

/** Throw the one refusal (code path_refused; no path, no reason) when `value` is refused. */
export function assertPathAllowed(value, options = {}) {
  if (pathRefused(value, options)) {
    throw Object.assign(new Error(PATH_REFUSED_MESSAGE), { code: PATH_REFUSED_CODE });
  }
  return value;
}

// The URL inside view-source: and jar: wrappers (a browser opens the inner address).
function innerAddress(address) {
  let text = String(address ?? '').trim();
  for (let depth = 0; depth < 4; depth += 1) {
    const wrapped = /^(view-source|jar):/iu.exec(text);
    if (!wrapped) break;
    text = text.slice(wrapped[0].length);
  }
  try { return new URL(text); } catch { return null; }
}

/** True for a file:// address, also inside view-source: or jar:. */
export function fileAddress(address) {
  return innerAddress(address)?.protocol === 'file:';
}

/** A file:// address (also inside view-source: or jar:) whose path is refused for a local read:
 *  a protected path by real path or inode, or a folder holding one. Every other address passes,
 *  an ordinary local file included. */
export function fileUrlRefused(address, options = {}) {
  const url = innerAddress(address);
  if (url?.protocol !== 'file:') return false;
  let file;
  try { file = decodeURIComponent(url.pathname.split('!')[0]); } catch { return true; }
  return localReadRefused(file, options);
}

/** True when `value` resolves into APC's vault-key directory (by real path or identity): a
 *  binding's key file, an enrolled vault or the viewer's key-file route may never point there. */
export function insideVaultKeyStore(value, { env = process.env } = {}) {
  if (typeof value !== 'string' || value === '' || value.includes('\0')) return true;
  try {
    const keyDirectory = path.join(resolveLegacyApcPaths({ env, home: homedir }).brokerRoot, KEY_DIRECTORY);
    return matches(value, { roots: withReal([keyDirectory]), files: [] });
  } catch { return true; }
}
