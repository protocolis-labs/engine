import { closeSync, constants, copyFileSync, existsSync, fchmodSync, fstatSync, linkSync, lstatSync, openSync, readdirSync, realpathSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { homedir, hostname as hostName, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PATH_REFUSED_CODE, dotSegments, pathRefused } from './apc-protected-paths.mjs';
import { SOLVER_MODEL_STORE, solverStateRoot } from './challenge-solver-store-path.mjs';

// Agent downloads are data. They cannot replace calibration, executable code,
// or any other engine file, including via an alias outside the checkout.
const engineRoot = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
const protectedRoots = [engineRoot];
// Worktrees import the canonical checkout's dependencies through a symlink.
// That resolved directory is engine code even when it is outside this tree.
try { protectedRoots.push(realpathSync(path.join(engineRoot, 'node_modules'))); }
catch (error) { if (error.code !== 'ENOENT') throw error; }
const engineIdentities = protectedRoots.map(root => statSync(root, { bigint: true }));
const withinEngine = value => protectedRoots.some(root => value === root || value.startsWith(`${root}${path.sep}`));
function hasEngineAncestor(value) {
  // realpath on case-insensitive macOS preserves caller casing. Filesystem
  // identity also recognizes case/Unicode aliases without guessing its rules.
  for (let current = value; ; current = path.dirname(current)) {
    let stat;
    try { stat = statSync(current, { bigint: true }); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (stat && engineIdentities.some(identity => stat.dev === identity.dev && stat.ino === identity.ino)) return true;
    if (path.dirname(current) === current) return false;
  }
}
// SOLVERINSTALL01431 (security review R1): the challenge solver's store holds code the engine imports (its shim and
// node_modules), under the state root, which may sit outside the engine tree. A download never writes there, by any
// alias. Resolved at each check, as the owner resolves its state root (the person's setting may change).
function solverStoreRoots() {
  let store;
  try { store = path.join(solverStateRoot(), SOLVER_MODEL_STORE); } catch { return []; }
  const roots = [path.resolve(store)];
  try { roots.push(realpathSync(store)); } catch (error) { if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error; }
  return roots;
}
function withinSolverStore(target, resolved) {
  const roots = solverStoreRoots();
  if (!roots.length) return false;
  const inside = value => roots.some(root => value === root || value.startsWith(`${root}${path.sep}`));
  if (inside(target) || inside(resolved)) return true;
  const identities = [];
  for (const root of roots) { try { identities.push(statSync(root, { bigint: true })); } catch { /* not created yet */ } }
  if (!identities.length) return false;
  for (let current = resolved; ; current = path.dirname(current)) {
    let stat;
    try { stat = statSync(current, { bigint: true }); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (stat && identities.some(identity => stat.dev === identity.dev && stat.ino === identity.ino)) return true;
    if (path.dirname(current) === current) return false;
  }
}
function resolvedDestination(value) {
  try { return realpathSync(value); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const parent = path.dirname(value);
    if (parent === value) throw error;
    return path.join(resolvedDestination(parent), path.basename(value));
  }
}

// DOWNLOADPLACES01431 (security, design approved 4 Dec; rulings 1-9 of 22:42Z): where an agent's download or picture may be
// written, said by what is plain: a NEW file with a VISIBLE name in a VISIBLE folder, outside the folders the OS keeps for
// applications. Rule 1: no path component, the file's own name included, starts with "." (shell startup files, ~/.ssh,
// ~/.config with autostart and systemd user units, a project's .git/hooks, .envrc, .vscode). Rule 2: nothing under the OS's
// application roots (macOS ~/Library; Windows %APPDATA%, %LOCALAPPDATA%, %PROGRAMDATA%, <home>\AppData and the per-user
// PowerShell profile folders Documents\PowerShell and Documents\WindowsPowerShell; the XDG roots when set). Rule 3: never an
// existing file. The system's temporary folder is admitted by name (on Windows it sits inside %LOCALAPPDATA%): under it
// rule 2 does not apply, rule 1 still does. "Inside" is by path components after '..' is resolved (and links, by the guard,
// which tests the resolved path too), never a string prefix; macOS and Windows compare without case; on Windows a
// component's trailing dots and spaces are dropped and a \\?\ prefix is read through, as the OS does.
export const DOWNLOAD_PLACE_REFUSED = 'download_place_refused';
const SAID = { hidden: 'a hidden folder or name (one starting with ".")', app: 'a folder the system keeps for applications',
  roundabout: 'a path that reaches its folder another way (a device, volume or share path, a stream, or a short name), which may be a folder the system keeps for applications',
  existing: 'an existing file (a download never replaces one)' };
// Round 2 (verify of cba56b6ec): macOS names one folder in several spellings: /System/Volumes/Data/Users/... is /Users/...
// (the data volume's firmlinks), and a name may arrive composed or decomposed (NFC, NFD); both are read as one.
function componentsOf(platform, value) {
  if (platform === 'win32') {
    let text = `${value}`.replace(/\//gu, '\\');
    if (/^\\\\\?\\UNC\\/iu.test(text)) text = `\\\\${text.slice(8)}`;
    else if (/^\\\\[?.]\\/u.test(text)) text = text.slice(4);
    return path.win32.normalize(text).split('\\').filter(Boolean).map(part => part.replace(/[. ]+$/u, '') || part)
      .map(part => part.toLowerCase());
  }
  let text = path.posix.normalize(`${value}`);
  if (platform === 'darwin') text = text.normalize('NFC').replace(/^\/system\/volumes\/data(?=\/|$)/iu, '') || '/';
  const parts = text.split('/').filter(Boolean);
  return platform === 'darwin' ? parts.map(part => part.toLowerCase().normalize('NFC')) : parts;
}
// Windows spellings that reach a folder by another road are refused outright, whatever they name: a device or volume
// path (\\?\GLOBALROOT\..., \\?\Volume{...}\, \\.\<device>), the machine's own shares (\\localhost\C$, an
// administrative share, the host's own name), a stream or attribute after a name (::$INDEX_ALLOCATION, :stream), and a
// short name (APPDAT~1): the OS reads each as a folder this rule could not see by its name.
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0', '0--1.ipv6-literal.net']);
function windowsRoundabout(value, parts, host) {
  const text = `${value}`.replace(/\//gu, '\\');
  if (/^\\\\[?.]\\/u.test(text) && !/^[a-z]:(?:\\|$)/iu.test(text.slice(4)) && !/^unc\\/iu.test(text.slice(4))) return true;
  const unc = /^\\\\[?.]\\unc\\/iu.test(text) ? text.slice(8) : /^\\\\[^?.\\]/u.test(text) ? text.slice(2) : null;
  if (unc !== null) {
    const [server = '', share = ''] = unc.split('\\');
    const name = server.toLowerCase().replace(/[. ]+$/u, '');
    if (share.trim().endsWith('$') || LOOPBACK_HOSTS.has(name) || /^127\./u.test(name) || name.endsWith('.localhost')
      || (typeof host === 'string' && host && (name === host.toLowerCase() || name.split('.')[0] === host.toLowerCase()))) return true;
  }
  const drive = /^[a-z]:$/u.test(parts[0] ?? '') ? 1 : 0;
  return parts.some((part, at) => at >= drive && part.includes(':')) || parts.some(part => /~\d/u.test(part));
}
const within = (root, parts) => root.length > 0 && root.length <= parts.length && root.every((part, at) => parts[at] === part);
/** The application roots this OS declares for the person (where a file can make something run or change an app). */
// Round 2: on Windows the PowerShell profile folders follow Documents where it was moved (OneDrive's folder backup, the
// Known Folder's own path): the real Documents path where the host gives it (documents), OneDrive's own variables, and by
// shape <home>\OneDrive*\Documents\(Windows)PowerShell when neither is known (see placeRule).
export function applicationRoots({ platform = process.platform, home = homedir(), env = process.env, documents = null } = {}) {
  const join = platform === 'win32' ? path.win32.join : path.posix.join;
  const roots = [];
  if (platform === 'darwin') roots.push(join(home, 'Library'));
  if (platform === 'win32') {
    roots.push(env.APPDATA, env.LOCALAPPDATA, env.PROGRAMDATA ?? env.ProgramData ?? join(`${env.SystemDrive ?? 'C:'}\\`, 'ProgramData'),
      join(home, 'AppData'));
    const folders = [join(home, 'Documents'), documents, ...['OneDrive', 'OneDriveConsumer', 'OneDriveCommercial']
      .map(name => (typeof env[name] === 'string' && env[name] ? join(env[name], 'Documents') : null))];
    for (const folder of folders) if (typeof folder === 'string' && folder) roots.push(join(folder, 'PowerShell'), join(folder, 'WindowsPowerShell'));
  }
  for (const name of ['XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME']) if (typeof env[name] === 'string' && env[name]) roots.push(env[name]);
  return roots.filter(root => typeof root === 'string' && root.length > 1);
}
function placeRule(value, { platform, home, env, temps, documents = null, host = null }) {
  const parts = componentsOf(platform, value);
  const temp = temps.map(one => componentsOf(platform, one)).find(root => within(root, parts));
  const tail = temp ? parts.slice(temp.length) : parts;
  if (tail.some(part => part.startsWith('.'))) return 'hidden';
  if (platform === 'win32' && windowsRoundabout(value, temp ? [parts[0], ...tail] : parts, host)) return 'roundabout';
  if (temp) return null;
  if (applicationRoots({ platform, home, env, documents }).some(root => within(componentsOf(platform, root), parts))) return 'app';
  if (platform === 'win32') {
    const own = componentsOf(platform, home);
    const rest = within(own, parts) ? parts.slice(own.length) : [];
    if (rest.length >= 3 && rest[0].startsWith('onedrive') && rest[1] === 'documents' && /^(?:windows)?powershell$/u.test(rest[2])) return 'app';
  }
  return null;
}
/** downloadPlaceRefusal(target, {platform, home, env, tmpdir, documents?, hostname?}) -> null | { rule: 'hidden' | 'app' |
 * 'roundabout', reason }. Pure: reads no file (links, existence and folder identity are the guard's). Paths are the
 * platform's own. */
export function downloadPlaceRefusal(target, { platform = process.platform, home = homedir(), env = process.env, tmpdir: temp = tmpdir(),
  documents = null, hostname = null } = {}) {
  const rule = placeRule(target, { platform, home, env, temps: [temp], documents, host: hostname });
  return rule ? { rule, reason: `not ${SAID[rule]}` } : null;
}
// The guard's own facts: the machine's, the temporary folder as named and as resolved, Windows' real Documents path.
let documentsRead;
function hostDocuments() {
  if (process.platform !== 'win32') return null;
  if (documentsRead !== undefined) return documentsRead;
  documentsRead = null;
  try {
    const said = execFileSync('reg', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders', '/v', 'Personal'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 2_000, windowsHide: true });
    const value = /Personal\s+REG_(?:EXPAND_)?SZ\s+(.+)/u.exec(said)?.[1]?.trim();
    if (value) documentsRead = value.replace(/%([^%]+)%/gu, (whole, name) => process.env[name] ?? whole);
  } catch { /* best-effort: the shapes still hold */ }
  return documentsRead;
}
const identityOf = value => { try { return statSync(value, { bigint: true }); } catch { return null; } };
const sameFolder = (one, two) => one.dev === two.dev && one.ino === two.ino;
// Round 2, item 1: a folder is the folder, whatever it is called. The resolved target's existing folders are compared by
// device and inode (as hasEngineAncestor compares with the engine tree) with the temporary folder (admitted), the app roots,
// and the home's own hidden folders; the nearest one met going up decides. This closes every other spelling of them: a
// firmlink, another Unicode form, a short name, a share, a bind mount.
function identityPlaceRule(resolved, facts) {
  const temps = facts.temps.map(identityOf).filter(Boolean);
  // (The XDG defaults, ~/.config, ~/.local/share and ~/.local/state, are app folders by identity too, wherever a link takes
  //  them: a ~/.config linked to ~/dotfiles/config leaves ~/dotfiles/config/autostart an app folder.)
  const xdgDefaults = facts.platform === 'win32' ? [] : [path.join(facts.home, '.config'), path.join(facts.home, '.local', 'share'),
    path.join(facts.home, '.local', 'state')];
  const apps = [...applicationRoots(facts), ...xdgDefaults].map(identityOf).filter(Boolean);
  const hidden = [];
  try {
    for (const entry of readdirSync(facts.home, { withFileTypes: true }).slice(0, 2_000)) {
      // (A hidden link to a visible folder, ~/.dotfiles -> ~/Projects/dotfiles, leaves that folder visible: real folders only.)
      if (entry.name.startsWith('.') && entry.isDirectory()) {
        const stat = identityOf(path.join(facts.home, entry.name));
        if (stat?.isDirectory()) hidden.push(stat);
      }
    }
  } catch { /* no home to read: the names still hold */ }
  for (let current = resolved; ; current = path.dirname(current)) {
    const stat = identityOf(current);
    if (stat) {
      if (temps.some(one => sameFolder(one, stat))) return null;
      if (apps.some(one => sameFolder(one, stat))) return 'app';
      if (hidden.some(one => sameFolder(one, stat))) return 'hidden';
    }
    if (path.dirname(current) === current) return null;
  }
}
function hostFacts() {
  const temp = tmpdir();
  const temps = [temp];
  try { temps.push(realpathSync(temp), realpathSync.native(temp)); } catch { /* as named */ }
  return { platform: process.platform, home: homedir(), env: process.env, temps, documents: hostDocuments(), host: hostName() };
}
function hostPlaceRule(values, resolved = null) {
  const facts = hostFacts();
  for (const value of values) {
    const rule = placeRule(value, facts);
    if (rule) return rule;
  }
  return resolved === null ? null : identityPlaceRule(resolved, facts);
}
// Ruling 2 and round 2 item 4: the next never loops: a file that does not exist, in Downloads, which the place rule itself
// admits (a Downloads kept by iCloud or Dropbox under ~/Library is not), else the temporary folder; counting up. Item 5: a
// picture's next carries the extension the picture will be written with, and is new with it. The name keeps no control
// character and no leading dot.
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/gu;
function admittedPlace(file) {
  try {
    const resolved = resolvedDestination(file);
    return !withinEngine(file) && !withinEngine(resolved) && !hasEngineAncestor(resolved) && !withinSolverStore(file, resolved)
      && !pathRefused(file) && hostPlaceRule([file, resolved], resolved) === null;
  } catch { return false; }
}
function suggestion(target, extension = null) {
  let own = path.basename(target).replace(CONTROL, '_').replace(/^[.\s]+/u, '') || 'download';
  if (typeof extension === 'string' && extension) own = `${own.replace(/\.[^.]*$/u, '') || 'picture'}${extension}`;
  const { name, ext } = path.parse(own);
  const folders = [path.join(homedir(), 'Downloads'), tmpdir()];
  for (const folder of folders) {
    try { if (!statSync(folder).isDirectory()) continue; } catch { continue; }
    let next = path.join(folder, own);
    for (let copy = 1; existsSync(next) && copy < 1_000; copy += 1) next = path.join(folder, `${name} (${copy})${ext}`);
    if (!existsSync(next) && admittedPlace(next)) return next;
  }
  return path.join(tmpdir(), `${name}-${Date.now()}${ext}`);
}
// Item 6: the refusal is one line whatever the paths hold.
const oneLine = text => `${text}`.replace(CONTROL, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
function refusePlace(why, target, extension = null) {
  const next = suggestion(target, extension);
  return Object.assign(new Error(oneLine(`download writes only a new file with a visible name in a visible folder, outside the system's application folders; not ${SAID[why]}. Give a new file in an ordinary folder, such as ${next}`)),
    { code: DOWNLOAD_PLACE_REFUSED, rule: why, suggestedPath: next });
}
/** Ruling 7: mark a saved download as downloaded where the OS has a mark (macOS quarantine, Windows Zone.Identifier),
 * best-effort, so the OS warns when the person opens it, as for a browser's download. */
export function markDownloaded(file) {
  try {
    if (process.platform === 'darwin') {
      execFileSync('/usr/bin/xattr', ['-w', 'com.apple.quarantine', `0081;${Math.floor(Date.now() / 1000).toString(16)};APC;`, file], { stdio: 'ignore', timeout: 2_000 });
    } else if (process.platform === 'win32') {
      writeFileSync(`${file}:Zone.Identifier`, '[ZoneTransfer]\r\nZoneId=3\r\n');
    }
  } catch { /* best-effort: the file stays saved */ }
}

export function assertAgentDownloadPath(value, { extension = null } = {}) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || value.includes('\0')) {
    throw new Error('download requires an absolute path');
  }
  // SIGNINR2 round 2 (MUST-FIX 1): judged on the spelling the writer will hand to the file system. path.resolve below is
  // lexical, the kernel is not (/proc/self/root/../<vault folder>/... followed the link first), so a '.' or '..' segment is
  // refused here, before anything is resolved; the path checked is then the path written.
  if (dotSegments(value)) throw Object.assign(new Error('download cannot use that path'), { code: PATH_REFUSED_CODE });
  const target = path.resolve(value);
  const resolved = resolvedDestination(target);
  if (withinEngine(target) || withinEngine(resolved) || hasEngineAncestor(resolved)) {
    throw new Error('download cannot write into the engine tree');
  }
  if (withinSolverStore(target, resolved)) throw new Error('download cannot write into the engine tree');
  // H1/H6: the broker's own files and folders (the vault key, the vault, backups) are refused,
  // with no path and no reason.
  if (pathRefused(target)) throw Object.assign(new Error('download cannot use that path'), { code: PATH_REFUSED_CODE });
  const placed = hostPlaceRule([target, resolved], resolved);
  if (placed) throw refusePlace(placed, target, extension);
  // Directory aliases are ordinary destinations (/tmp on macOS, for example).
  // The caller appends the filename and validates that final path separately.
  try { if (statSync(resolved).isDirectory()) return target; }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  let stat;
  try { stat = lstatSync(target); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (stat?.isSymbolicLink() || (stat?.isFile() && stat.nlink !== 1)) {
    throw new Error('download cannot write through a linked file');
  }
  if (stat) throw refusePlace('existing', target, extension);
  return target;
}

/** assertEngineDefaultPath(target, stateRoot): a place the ENGINE chose (never the agent) for its own picture: directly in
 * the session's configured state root (an engine-made name, a new file; the engine tree, the solver store and the broker's
 * files still refused), else the agent's rule. The state root may sit in an application or hidden folder by default
 * (~/.local/state/apc, ~/Library/Application Support/apc, %LOCALAPPDATA%\\apc); the agent cannot name it. */
export function assertEngineDefaultPath(value, stateRoot) {
  let direct = false;
  try { direct = typeof stateRoot === 'string' && path.isAbsolute(stateRoot) && realpathSync(path.dirname(value)) === realpathSync(stateRoot); }
  catch { direct = false; }
  if (!direct) return assertAgentDownloadPath(value);
  const target = path.resolve(value);
  const resolved = resolvedDestination(target);
  if (withinEngine(target) || withinEngine(resolved) || hasEngineAncestor(resolved) || withinSolverStore(target, resolved)) {
    throw new Error('download cannot write into the engine tree');
  }
  if (pathRefused(target)) throw Object.assign(new Error('download cannot use that path'), { code: PATH_REFUSED_CODE });
  let stat;
  try { stat = lstatSync(target); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (stat) throw refusePlace('existing', target);
  return target;
}

/** A file an agent's download made carries no execute bit (a new visible file in a folder on PATH cannot shadow a command). */
export function dropExecuteBits(fdOrPath) {
  if (process.platform === 'win32') return;
  if (typeof fdOrPath === 'number') { const mode = fstatSync(fdOrPath).mode & 0o7777; if (mode & 0o111) fchmodSync(fdOrPath, mode & ~0o7111); return; }
  const mode = lstatSync(fdOrPath).mode & 0o7777;
  if (mode & 0o7111) { const fd = openSync(fdOrPath, constants.O_RDONLY | constants.O_NOFOLLOW); try { fchmodSync(fd, mode & ~0o7111); } finally { closeSync(fd); } }
}

/** Round 2 item 7: publish a finished temporary file at target, never over a file: a hard link where the filesystem has
 * them, else (a FAT or exFAT drive) an exclusive copy. Returns the published file's identity. */
const NO_LINKS = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EXDEV', 'EMLINK', 'EINVAL', 'UNKNOWN']);
export function publishDownload(temporary, target, { link = linkSync } = {}) {
  try { link(temporary, target); return lstatSync(target, { bigint: true }); }
  catch (error) { if (!NO_LINKS.has(error?.code)) throw error; }
  copyFileSync(temporary, target, constants.COPYFILE_EXCL);
  try {
    const stat = lstatSync(target, { bigint: true });
    if (!stat.isFile()) throw new Error('download requires an unlinked regular file');
    dropExecuteBits(target);
    return stat;
  } catch (error) { try { unlinkSync(target); } catch { /* gone */ } throw error; }
}

export function writeAgentDownload(value, bytes) {
  const target = assertAgentDownloadPath(value);
  // No truncation until the opened inode has passed the hard-link check.
  // O_NOFOLLOW also prevents a final-path symlink swapped after validation.
  // DOWNLOADPLACES01431: O_EXCL, a download never replaces a file (the guard said so; this holds it against a race).
  let fd;
  try { fd = openSync(target, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600); }
  catch (error) { if (error.code === 'EEXIST') throw refusePlace('existing', target); throw error; }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) throw new Error('download requires an unlinked regular file');
    dropExecuteBits(fd);
    writeFileSync(fd, bytes);
  } finally { closeSync(fd); }
  markDownloaded(target);
}
