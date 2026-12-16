// DOCREAD0108 (tier 3): the parent's side of the scan reader. Imported by readDocument only when a call has a page for
// the model (a run that reads digital documents never loads this). It decides whether a scan can be read here at all
// (a platform this release confines the reader on, the engine's own model install intact, memory to spare), admits one
// call's scans at a time across every caller on the machine, and runs the scan reader's process
// (src/apc-document-scan-child.mjs) for that call only: denied the network for its whole life, its memory bounded by the
// OS where the platform has such a bound, a temporary folder of its own that is removed with it, killed from here at the
// call's deadline. The design: docread-tier3-spike/DESIGN-TIER3-REV2.md parts 2, 3 and 5 (with 2a, 2b), as changed by the
// signed DESIGN-VERDICT-REV2e.md: 2 GiB and no swap, admission by real headroom checked again before every launch, ONE
// FRESH PROCESS PER SCANNED PAGE under one slot and one deadline, and an out-of-memory kill told from any other end by
// asking for the page's own named scope.
import { execFile, execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { lstat, readdir, readlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isBuiltin } from 'node:module';
import { READER_ENV_OVERRIDES } from './apc-document-read.mjs';
import { SCAN_LIMITS, SCAN_WORDS, scanAdmission, verifyModelInstall } from './apc-document-scan.mjs';
import { SCAN_MODEL_MANIFESTS, readerPlatform } from './apc-document-pins.mjs';
import { resolveSet } from './apc-models.mjs';
// HOSTEDSWITCH (a reviewer 1 Dec, ruling 2): GOVERNED. In hosted mode the scan model folder is the one the start record
// names, or none (then the page is "not available", exactly as today where no model is installed); never under HOME, and
// the account's home is never asked for. On a person's own machine nothing here changes.
import { isHosted, hostedScanModelRoot } from './apc-hosted.mjs';

const CHILD = fileURLToPath(new URL('./apc-document-scan-child.mjs', import.meta.url));
const NOT_READ = "so this page's words were not read; its picture is offered.";

// The legacy scan installer destination: the folder that holds `ocria-nano/`.
export function scanModelRoot(env = process.env) {
  if (isHosted()) return hostedScanModelRoot();
  return env.APC_SCAN_MODEL_ROOT || env.APC_TEST_SCAN_MODEL_ROOT || path.join(env.HOME || os.homedir(), '.local', 'share', 'apc', 'scan-model');
}

// How the scan reader's process is confined on this platform, as the command it is started through; null where this
// release has no way to deny it the network (then there is no scan reader here: REV2 part 3).
// linux-x64-gnu: a cgroup v2 scope of its own with MEM and no swap (systemd-run --user, no root), named by the caller
// (`unit`: one scope per page attempt, so what became of it can be asked for by name afterwards; never --collect, which
// would take the answer away with the scope), in the user manager's app.slice, inside a new user and network namespace
// (unshare -Un: the worker's measure; -rn and systemd's IPAddressDeny do not hold there). Every word of it execs in place:
// the scope holds the reader's one process.
// darwin: sandbox-exec with every network operation denied. (darwin has no memory bound of this kind without root: the
// admission rule below is what stands there, and no hard ceiling is claimed.)
const SCAN_SLICE = 'app.slice';
export function scanConfinement(platform = readerPlatform(), unit = null) {
  if (platform === 'linux-x64-gnu') return ['systemd-run', '--user', '--scope', '--quiet', `--slice=${SCAN_SLICE}`, ...(unit ? ['--unit', unit] : []),
    '-p', `MemoryMax=${SCAN_LIMITS.memBytes}`, '-p', 'MemorySwapMax=0', 'unshare', '-Un'];
  if (platform === 'darwin-arm64' && fs.existsSync('/usr/bin/sandbox-exec')) return ['/usr/bin/sandbox-exec', '-p', '(version 1)(allow default)(deny network*)'];
  return null;
}

// ---- the memory a scan child could really use (REV2e: admission by real headroom) ----
// linux: the smallest of what the host would hand over (MemAvailable, not the free list) and, at every level that has a
// bound, the bound less what is in use there, up the chain the new scope is made in: the user manager's app.slice, the
// manager, the user's slices, the mount root. A level with no memory files takes nothing away; a bound whose use cannot
// be read, or no running user manager, makes the answer unknown (NaN), and unknown is refused.
const CGROUP = '/sys/fs/cgroup';
const readText = file => { try { return fs.readFileSync(file, 'utf8'); } catch (error) { return error?.code === 'ENOENT' ? null : undefined; } };
function levelRoom(dir) {
  const max = readText(path.join(dir, 'memory.max'));
  if (max === null) return Infinity;            // no memory controller at this level
  if (max === undefined) return NaN;
  const bound = max.trim();
  if (bound === 'max') return Infinity;
  if (!/^\d+$/u.test(bound)) return NaN;
  const used = readText(path.join(dir, 'memory.current'));
  if (typeof used !== 'string' || !/^\d+$/u.test(used.trim())) return NaN;
  return Math.max(0, Number(bound) - Number(used.trim()));
}
function chainRoom(dir) {
  let room = Infinity;
  // (every level from the group itself up to the mount root, the root included where it carries a bound: a container's does)
  for (let at = dir; at === CGROUP || at.startsWith(`${CGROUP}/`); at = path.dirname(at)) {
    const here = levelRoom(at);
    if (Number.isNaN(here)) return NaN;
    room = Math.min(room, here);
    if (at === CGROUP) break;
  }
  return room;
}
// Where a scan scope is made, and the only chain that bounds it (TIER3-REVIEW-RULINGS, S3 REVISED): systemd-run --user
// places the scope in the user manager's app.slice whatever group the CALLER sits in (a terminal, an ssh session, a
// service), so the caller's own group is not consulted. The manager must be there: its group exists and holds processes.
const userManager = () => { const uid = typeof process.getuid === 'function' ? process.getuid() : -1; return `/user.slice/user-${uid}.slice/user@${uid}.service`; };
const scanSliceDir = () => path.join(CGROUP, userManager(), SCAN_SLICE);
function userManagerRuns() {
  const dir = path.join(CGROUP, userManager());
  try { if (!fs.statSync(dir).isDirectory()) return false; } catch { return false; }
  const listed = readText(path.join(dir, 'cgroup.procs'));
  if (typeof listed === 'string' && listed.trim() !== '') return true;
  // (A manager's own processes sit in a group beneath its own: the group's events say whether anything lives under it.)
  return /^populated 1$/mu.test(readText(path.join(dir, ['cgroup', 'events'].join('.'))) ?? '');
}
function linuxHeadroom() {
  const available = /^MemAvailable:\s+(\d+) kB$/mu.exec(readText('/proc/meminfo') ?? '');
  // No manager, no scope to make: unknown, and unknown is refused (the page's picture is offered).
  if (!available || !userManagerRuns()) return NaN;
  const here = chainRoom(scanSliceDir());
  return Number.isNaN(here) ? NaN : Math.min(Number(available[1]) * 1024, here);
}
export function availableBytes() {
  if (process.platform === 'linux') return linuxHeadroom();
  let free = os.freemem();
  if (process.platform === 'darwin') {
    // (Node's figure on darwin is the free list alone; what the system would hand over is that plus what it holds inactive.)
    try {
      const out = execFileSync('/usr/bin/vm_stat', { encoding: 'utf8', timeout: 2_000 });
      const size = Number(/page size of (\d+)/u.exec(out)?.[1] ?? 16_384);
      const pages = name => Number(new RegExp(`${name}:\\s+(\\d+)`, 'u').exec(out)?.[1] ?? 0);
      free = Math.max(free, (pages('Pages free') + pages('Pages inactive') + pages('Pages speculative') + pages('Pages purgeable')) * size);
    } catch { /* Node's figure stands */ }
  }
  const limit = typeof process.constrainedMemory === 'function' ? process.constrainedMemory() : 0;
  return limit > 0 ? Math.min(free, limit) : free;
}
const memorySaid = admission => `${admission.why[0].toUpperCase()}${admission.why.slice(1)}, ${NOT_READ}`;

// The install, checked against the engine's manifest. Hashing the model is done once for a given set of files (their
// sizes, times and inodes); any change is hashed again before the model is used.
let verified = null;
async function installSignature(root, manifest) {
  const pkg = path.join(root, manifest.package);
  const walk = async (dir, base) => {
    const out = [];
    const named = (await readdir(dir, { withFileTypes: true })).map(entry => { const { name } = entry; return { entry, name }; })
      .sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const { entry, name } of named) {
      const full = path.join(dir, name), rel = base ? `${base}/${name}` : name;
      if (entry.isDirectory()) out.push(...await walk(full, rel));
      else {
        const s = await lstat(full, { bigint: true });
        out.push(`${rel}:${s.dev}:${s.ino}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`);
      }
    }
    return out;
  };
  // (with where the package's link points, when it is the installer's link to a generation)
  try { return [root, (await lstat(path.join(root, `.${manifest.package}.partial`)).catch(() => null)) ? 'partial' : '', await readlink(pkg).catch(() => ''), ...await walk(pkg, '')].join('\n'); }
  catch { return null; }
}
// Named roots keep the legacy verifier, its generation binding, and its page diagnostics.
export async function resolveNamedScanModel(named, platform, { rehash = false } = {}) {
  const manifest = SCAN_MODEL_MANIFESTS[platform];
  if (!manifest) return { code: 'unsupported', said: SCAN_WORDS.absent };
  // (A named root's package can be a link the installer replaces: the reader is bound to the folder it named WHEN it was
  // checked, found before the check and found the same after it; a folder that moved meanwhile is not handed to anyone.)
  const packageReal = () => { try { return fs.realpathSync(path.join(named, manifest.package)); } catch { return null; } };
  const before = packageReal();
  const signature = await installSignature(named, manifest);
  const cached = !rehash && signature !== null && verified?.signature === signature && verified.real === before && verified.manifest === manifest;
  const state = cached ? verified.state : await verifyModelInstall(named, manifest);
  if (state.ok) {
    const after = packageReal();
    if (before === null || after !== before) return { code: 'install_changed', said: `The scan reader's installation here changed while it was being checked, ${NOT_READ.replace('its picture is offered.', 'try again; its picture is offered.')}` };
    if (signature !== null) verified = { signature, real: after, manifest, state };
    return { dir: named, bind: { real: after, name: manifest.package } };
  }
  verified = null;
  if (state.why === 'missing' && state.what === 'package') return { code: 'absent', said: SCAN_WORDS.absent };
  const said = state.why === 'missing' || state.why === 'partial' ? `The scan reader's installation here is incomplete (${state.why === 'partial' ? 'an install was left unfinished' : `${state.what} is missing`}), ${NOT_READ}`
    : state.why === 'wrong_platform' ? `The scan reader installed here is for another platform, ${NOT_READ}`
      : `The scan reader's installation here failed its integrity check (${state.why === 'unlisted_file' ? `${state.what} is not one of its files` : `the hash of ${state.what} does not match`}), ${NOT_READ}`;
  return { code: `install_${state.why}`, said };
}

// Readiness and every page launch use the same source selection as 'models status' and 'models verify'.
async function scanModelNow(options) {
  if (isHosted()) {
    const named = hostedScanModelRoot();
    return named === null ? { code: 'absent', said: SCAN_WORDS.absent } : resolveNamedScanModel(named, options.scanPlatform ?? readerPlatform());
  }
  let found;
  try { found = await resolveSet('scan', options); } catch { return { code: 'absent', said: SCAN_WORDS.absent }; }
  if (found.state === 'ready') return { dir: found.dir, bind: found.bind };
  if (found.said) return { code: found.code, said: found.said };
  if (found.state === 'unsupported') return { code: 'unsupported', said: SCAN_WORDS.absent };
  if (found.state === 'missing') return { code: 'absent', said: SCAN_WORDS.absent };
  return { code: 'install_damaged', said: `The scan reader's installation here failed its integrity check (${found.why}), ${NOT_READ}` };
}
// SCANREASONS01015 (0.10.15 item 5c, point 3): whether the scan reader's OWN process could load what it imports, asked from
// the child's file, not this module's: its static imports, file by file (a relative one must be a file there; a package must
// be found in a node_modules folder above the file that imports it, as Node looks for it), and the parser package it loads
// for its first page (`liteparse-scan`). Read from the source text and the file system only: nothing is loaded or started.
// The first missing one, as the words Node itself would give, or null.
const CHILD_LAZY_IMPORTS = Object.freeze(['liteparse-scan']);
function packageFound(name, fromFile) {
  const parts = name.startsWith('@') ? name.split('/').slice(0, 2) : name.split('/').slice(0, 1);
  for (let dir = path.dirname(fromFile); ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, 'node_modules', ...parts, 'package.json'))) return true;
    if (path.dirname(dir) === dir) return false;
  }
}
export function childImportsMissing(entry = CHILD) {
  const seen = new Set(), queue = [entry];
  const importsOf = text => [...text.matchAll(/^\s*(?:import|export)\s[^'"]*?\sfrom\s+['"]([^'"]+)['"]|^\s*import\s+['"]([^'"]+)['"]/gmu)].map(m => m[1] ?? m[2]);
  while (queue.length) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { return `Error [ERR_MODULE_NOT_FOUND]: Cannot find module '${file}'`; }
    const wanted = [...importsOf(text), ...(file === entry ? CHILD_LAZY_IMPORTS : [])];
    for (const specifier of wanted) {
      // (a builtin named without its node: prefix, and a package's own #imports, are no packages to look for)
      if (specifier.startsWith('node:') || specifier.startsWith('#') || isBuiltin(specifier)) continue;
      if (specifier.startsWith('.') || specifier.startsWith('/')) {
        const target = specifier.startsWith('/') ? specifier : path.resolve(path.dirname(file), specifier);
        if (!fs.existsSync(target)) return `Error [ERR_MODULE_NOT_FOUND]: Cannot find module '${target}' imported from ${file}`;
        if (target.endsWith('.mjs') || target.endsWith('.js')) queue.push(target);
      } else if (!packageFound(specifier, file)) return `Error [ERR_MODULE_NOT_FOUND]: Cannot find package '${specifier}' imported from ${file}`;
    }
  }
  return null;
}

// Why a scan cannot be read here, as { code, said }, or null when it can. `said` is the line the reply adds to the page.
// (`env`, `stateRoot`: which store to look in; the process's own by default.)
export async function scanReadiness({ env = process.env, stateRoot = null } = {}) {
  const platform = readerPlatform();
  if (!scanConfinement(platform)) return { code: 'unsupported', said: SCAN_WORDS.absent };
  // (point 3: "ready" only where the reader's own process would start: its imports resolve from where it is)
  const missing = childImportsMissing();
  if (missing !== null) return { code: 'module_missing', said: `The scan reader could not start here: a part it loads is missing from this engine's install (${missing.slice(0, 240)}), ${NOT_READ}` };
  const model = await scanModelNow({ env, stateRoot, scanPlatform: platform });
  if (!model.dir) return model;
  const admission = scanAdmission({ availableBytes: availableBytes() });
  return admission.admit ? null : { code: 'memory', said: memorySaid(admission) };
}

// ---- one call's scans at a time, across every caller of this user ----

// THE SLOT (TIER3-REVIEW-RULINGS S4). One file for the user, in a folder only the user can reach: on linux a folder of
// its own under /run/user/<uid> (the user's runtime folder: nowhere else, and no scan reader where there is none); on
// darwin under the user's own Library/Caches (the home the password database names: not HOME, not TMPDIR). The folder is
// made 0700 and checked to be a directory of this user with exactly that mode before anything in it is trusted. The
// slot is taken by an exclusive create of the one file and held, through the descriptor it was created with, for the
// whole call; the file says who holds it (process and its start time), and, once known, the scope and folder of the
// page attempt in flight, so that whoever finds the holder dead can clean up after it before reading anything itself.
const SLOT_RECORD_MAX = 2_048, LAUNCH_GRACE_MS = 5_000;
// (an exclusive create that follows no link: the slot's record and every takeover file are made with it)
const EXCLUSIVE = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
function slotFolder() {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid === null) return { why: 'this platform names no user' };
  // (The user's runtime folder where the system has made one; a darwin user has none, and there it is the home's caches.)
  let base = null;
  try { if (fs.statSync(`/run/user/${uid}`).isDirectory()) base = `/run/user/${uid}`; } catch { /* no runtime folder */ }
  if (base === null && process.platform === 'darwin' && !isHosted()) { try { base = path.join(os.userInfo().homedir, 'Library', 'Caches'); } catch { base = null; } }
  if (!base) return { why: 'no private per-user folder is known here' };
  const dir = path.join(base, 'apc-scan-slot');
  try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (error) { if (error?.code !== 'EEXIST') return { why: `its folder could not be made (${error?.code ?? 'error'})` }; }
  try {
    const seen = fs.lstatSync(dir);
    if (!seen.isDirectory() || seen.uid !== uid || (seen.mode & 0o777) !== 0o700) return { why: 'its folder is not a private folder of this user' };
  } catch (error) { return { why: `its folder could not be checked (${error?.code ?? 'error'})` }; }
  return { dir, file: path.join(dir, 'slot') };
}
// Who a process is: its pid and the moment it began, as the OS tells it (a pid alone can be another process later).
// linux: the start time in its stat line. darwin: ps's start stamp, asked for off the event loop.
// `processNow(pid, born)` answers 'gone' (no such process: confirmed), 'other' (the pid is another process now: confirmed),
// 'same', or 'unknown' (it is there and its start could not be learned). Only the two confirmed answers mean it is dead.
// (Asked afresh every time: an answer kept from a moment ago could be the start of a process that has since ended, and its
// pid another's by now. Nothing is decided or signalled on a remembered start.)
function startOf(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return Promise.resolve(null);
  if (process.platform === 'linux') {
    const stat = readText(`/proc/${pid}/stat`);
    return Promise.resolve(typeof stat === 'string' ? stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] ?? null : null);
  }
  return new Promise(resolve => {
    execFile('/bin/ps', ['-o', 'lstart=', '-p', `${pid}`], { encoding: 'utf8', timeout: 2_000 }, (error, out) => resolve(error ? null : `${out}`.trim() || null));
  });
}
async function processNow(pid, born) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return 'gone';
  if (process.platform === 'linux') { const seen = readText(`/proc/${pid}/stat`); if (seen === null) return 'gone'; if (seen === undefined) return 'unknown'; }
  else { try { process.kill(pid, 0); } catch (error) { if (error?.code === 'ESRCH') return 'gone'; } }
  if (born == null) return 'unknown';
  const now = await startOf(pid);
  return now === null ? 'unknown' : now === born ? 'same' : 'other';
}
let ownBorn;
// (`unit`: the scope the holder's reader was SEEN in, so it is the holder's own; `pending`: a scope it asked for and had not
// yet seen its reader in; `temp`: the attempt's folder; `child`: the reader's process.)
const recordText = fields => JSON.stringify({ id: fields.id, pid: process.pid, born: ownBorn ?? null, unit: fields.unit ?? null, pending: fields.pending ?? null,
  temp: fields.temp ?? null, child: fields.child ?? null });
// What stands at a slot path: { none } | { bad: why } | { record | null, id, young }. Read through one descriptor, never
// following a link, never waiting on a pipe, never more than a record's size.
function readSlot(file) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) { return error?.code === 'ENOENT' ? { none: true } : { bad: `${error?.code ?? 'unreadable'}` }; }
  try {
    const seen = fs.fstatSync(fd);
    if (!seen.isFile() || seen.size > SLOT_RECORD_MAX) return { bad: 'not a record' };
    const room = Buffer.alloc(SLOT_RECORD_MAX), got = fs.readSync(fd, room, 0, SLOT_RECORD_MAX, 0);
    let record = null;
    try { const parsed = JSON.parse(room.subarray(0, got).toString('utf8')); if (parsed && typeof parsed === 'object' && typeof parsed.id === 'string') record = parsed; } catch { /* its maker's first instant, or its maker died making it */ }
    // (A record is written whole when the slot is made and replaced whole after that. One that cannot be read names nobody.)
    return { record, id: record?.id ?? `file${seen.ino}` };
  } catch (error) { return { bad: `${error?.code ?? 'unreadable'}` }; }
  finally { try { fs.closeSync(fd); } catch { /* closed */ } }
}
// Dead only on a confirmed answer: no such process, or the pid is another process now. An unknown start is a live holder.
// A record that cannot be read names nobody, and nobody is taken for dead on that: it is left where it is (its maker is
// either in its first instant or died between making the file and writing it, and the file's age cannot say which).
async function holderDead(seen) {
  if (seen.record === null) return false;
  const now = await processNow(seen.record.pid, seen.record.born);
  return now === 'gone' || now === 'other';
}
// What a dead holder left, cleaned up to the END before anything is released: its reader's process gone, its scope
// empty (helpers included), a failed scope of its own reset, its folder removed. There is no giving up: the caller keeps
// its takeover for as long as this takes. Only what the record names is touched, and only what it says was its own: a
// scope it never saw its reader in is waited for, never signalled; a reader is signalled only while the pid is still it.
async function reconcile(record, note = () => {}) {
  if (!record) return;
  const { temp, child } = record, owned = typeof record.unit === 'string', unit = record.unit ?? record.pending;
  const scoped = process.platform === 'linux' && typeof unit === 'string' && /^apc-scan-[0-9a-f-]{36}\.scope$/u.test(unit);
  const dir = scoped ? path.join(scanSliceDir(), unit) : null;
  // linux: the scope is judged by its own word alone (its reader lives in it): done only when the scope is GONE or says it
  // holds no process; a scope that is there and cannot say is not done. A scope of the holder's own is ended through the
  // manager; one it never saw its reader in is only waited for. No pid from a record is signalled there.
  // darwin has no scope: the reader's own process is waited for, and ended only on an observation made at that moment
  // that the pid is still that process.
  // A launch that was under way with its reader not yet on record (the holder ended in that instant): that reader was
  // given no page and ends by itself when its channel closes, but nothing names it. Its folder is left and the slot
  // kept until the folder is gone (its owner cleaned up after all) or LAUNCH_GRACE_MS have passed here. (On linux a
  // scope that is there says more than this can: it is asked instead.)
  const folder = typeof temp === 'string' && path.isAbsolute(temp) && path.basename(temp).startsWith('apc-scan-') ? temp : null;
  if (record.pending != null && child == null && folder !== null && !(scoped && scopeState(dir) !== 'gone')) {
    const until = Date.now() + LAUNCH_GRACE_MS;
    while (Date.now() < until && fs.existsSync(folder)) await sleep(50);
  }
  for (let round = 0; ; round += 1) {
    const populated = scoped && scopePopulated(dir);
    // (the recorded reader's own process is waited for on every platform: a scope that emptied while its reader had moved
    // out of it does not say the reader ended; on linux it is only waited for, never signalled)
    const reader = child && Number.isSafeInteger(child.pid) ? await processNow(child.pid, child.born) : 'gone';
    if (!populated && reader !== 'same' && reader !== 'unknown') break;
    if (populated && owned && round % 200 === 0) await userCtl(['kill', '--signal=SIGKILL', unit], 5_000);
    if (process.platform === 'darwin' && reader === 'same') { try { process.kill(child.pid, 'SIGKILL'); } catch { /* gone */ } }
    await sleep(scoped ? 25 : 250);
  }
  if (scoped && owned) {
    // (an emptied scope the manager is still winding down is asked about again, for up to 30 s, so that one that turns
    // failed after the first answer is reset too)
    let after = await userCtl(['show', unit, '-p', 'Result,LoadState,ActiveState'], 5_000);
    for (let wait = 250, until = Date.now() + 30_000; after.code === 0 && /^LoadState=loaded$/mu.test(after.out)
      && /^ActiveState=(?:deactivating|active)$/mu.test(after.out) && Date.now() < until; wait = Math.min(1_000, wait * 2)) {
      await sleep(wait);
      after = await userCtl(['show', unit, '-p', 'Result,LoadState,ActiveState'], 5_000);
    }
    if (after.code === 0 && /^LoadState=loaded$/mu.test(after.out) && /^ActiveState=failed$/mu.test(after.out)) {
      const reset = await userCtl(['reset-failed', unit], 5_000);
      if (reset.code !== 0) note({ why: 'scan_cleanup', unit, said: `the reset of a stopped reader's failed scope did not succeed (${reset.timedOut ? 'timed out' : reset.failed ?? `exit ${reset.code}`}${reset.err ? `, ${reset.err}` : ''})` });
    } else if (after.code !== 0) note({ why: 'scan_cleanup', unit, said: `a stopped reader's scope could not be asked about afterwards (${after.timedOut ? 'timed out' : after.failed ?? `exit ${after.code}`})` });
  }
  if (typeof temp === 'string' && path.isAbsolute(temp) && path.basename(temp).startsWith('apc-scan-')) {
    try { const seen = fs.lstatSync(temp); if (seen.isDirectory() && seen.uid === process.getuid()) fs.rmSync(temp, { recursive: true, force: true }); }
    catch (error) { if (error?.code !== 'ENOENT') note({ why: 'scan_cleanup', unit, said: `a stopped reader's working folder could not be removed (${error?.code ?? 'error'})` }); }
  }
}
// A name in the slot's folder taken WITH its record, in one step: the whole record is written to a file of this claim's
// own (made exclusively, following no link, synced), and that file is LINKED to the name. A link fails where the name is
// taken, as an exclusive create does, so the name never stands with no record or part of one: whoever dies here leaves
// nothing under it. true when taken, false when the name is taken already; throws on anything else.
function claimName(dir, name, text) {
  const claim = path.join(dir, `.claim-${crypto.randomUUID()}`);
  let fd, made = false;
  try {
    // (a record a reader of it would refuse for its size is never published; nor one that was not written whole)
    const bytes = Buffer.from(text, 'utf8');
    if (bytes.length > SLOT_RECORD_MAX) throw Object.assign(new Error('the record is longer than a record may be'), { code: 'record_too_long' });
    fd = fs.openSync(claim, EXCLUSIVE, 0o600);
    made = true;
    if (fs.writeSync(fd, bytes, 0, bytes.length, 0) !== bytes.length) throw Object.assign(new Error('the record was not written whole'), { code: 'record_cut' });
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    try { fs.linkSync(claim, name); return true; }
    catch (error) { if (error?.code === 'EEXIST') return false; throw error; }
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } }
    // (removed only when THIS call made it: a name that was taken already is never removed)
    if (made) { try { fs.unlinkSync(claim); } catch { /* gone */ } }
  }
}
// A DEAD holder's slot is taken over by ONE process: whoever exclusively creates the takeover file named for that dead
// holder (no second process can, for that holder, ever). The winner checks the slot still is that holder's, cleans up
// after it TO THE END (reconcile), removes the slot file only then, and competes for the slot like any caller. A takeover
// whose own creator died is taken over the same way, one name deeper. Nothing is decided by a file's age while its holder
// lives. Resolves true when the slot was freed, false when it is no longer that holder's (it is tried again), 'other'
// when a live reclaimer is at work on it, and { failed: why } when the recovery itself broke.
async function takeOver(slot, dead, note = () => {}) {
  // (a takeover's name: the dead holder's id, then the id of every dead reclaimer before this one; kept to a name's length)
  const named = chain => path.join(slot.dir, `takeover-${chain.length <= 150 ? chain : crypto.createHash('sha256').update(chain).digest('hex')}`);
  const names = [];
  let chain = dead.id;
  // (Each turn either wins a name, finds a LIVE reclaimer at work, or passes one dead reclaimer's name: it ends.)
  for (;;) {
    const token = named(chain);
    names.push(token);
    let won;
    try { won = claimName(slot.dir, token, recordText({ id: crypto.randomUUID() })); }
    catch (error) { return { failed: `its takeover could not be recorded (${error?.code ?? 'error'})` }; }
    if (!won) {
      const other = readSlot(token);
      // (taken and released in the same instant: the slot is tried again)
      if (other.none) return false;
      if (other.bad || !(await holderDead(other))) return 'other';   // a live reclaimer is at work: it is waited for
      chain = `${chain}-${other.id}`;
      continue;
    }
    let freed = false, failed = null;
    try {
      const again = readSlot(slot.file);
      if (!again.none && !again.bad && again.id === dead.id) {
        // (the record as it stands NOW, after the takeover was won: the holder may have put its reader and folder on record
        // after it was first read, under the same id, before it died)
        await reconcile(again.record ?? dead.record, note);
        const last = readSlot(slot.file);
        if (!last.none && !last.bad && last.id === dead.id) { fs.unlinkSync(slot.file); freed = true; }
      } else if (again.none) freed = true;
    } catch (error) { failed = `${error?.code ?? error?.message ?? 'error'}`.slice(0, 80); }
    finally { for (const name of names.reverse()) { try { fs.unlinkSync(name); } catch { /* gone */ } } }
    return failed === null ? freed : { failed };
  }
}
// (One recovery per slot in this process: a caller that polls again joins the one under way.)
const recovering = new Map(), aliveSeen = new Map();
// One try for the slot: { held } (ours: its id) | { busy: true, freed?, recovering? } | { error: why }. A dead holder's
// recovery goes on in the background for as long as it takes; this try waits for it only until `until`.
async function trySlot(slot, until, note = () => {}) {
  const id = crypto.randomUUID();
  // (a wait bounded by `until` whose timer is cleared as soon as the work answers: it keeps no idle process alive)
  const within = promise => {
    let timer;
    const bound = new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, until - Date.now()), undefined); });
    return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
  };
  // (this process's own start, for its record: learned once; a call does not outstay its time for it)
  if (ownBorn == null) ownBorn = await within(startOf(process.pid)) ?? null;
  // The slot and its record are ONE step (claimName): a slot with no record, or with part of one, never exists.
  let taken;
  try { taken = claimName(slot.dir, slot.file, recordText({ id })); }
  catch (error) { return { error: `it could not be taken (${error?.code ?? 'error'})` }; }
  if (taken) return { held: { id } };
  const seen = readSlot(slot.file);
  if (seen.bad) return { error: `what stands there is not a slot record (${seen.bad})` };
  // (`freed`: the slot was just cleared of a dead holder, or was released as it was read: it is tried again at once.)
  if (seen.none) return { busy: true, freed: true };
  // (A holder just seen alive is not asked about again for a moment: that only ever delays a takeover.)
  const alive = aliveSeen.get(slot.file);
  if (alive && alive.id === seen.id && Date.now() < alive.until) return { busy: true };
  // Whether the holder is dead, and its recovery if it is, go on in the background for as long as they take (one per
  // slot in this process); this try waits for them only until `until`.
  let entry = recovering.get(slot.file);
  if (!entry) {
    entry = { dead: false, work: null };
    entry.work = (async () => {
      if (!(await holderDead(seen))) { aliveSeen.set(slot.file, { id: seen.id, until: Date.now() + (process.platform === 'linux' ? 0 : 1_000) }); return 'live'; }
      entry.dead = true;
      return takeOver(slot, seen, note);
    })().catch(error => ({ failed: `${error?.code ?? error?.message ?? 'error'}`.slice(0, 80) })).finally(() => { if (recovering.get(slot.file) === entry) recovering.delete(slot.file); });
    recovering.set(slot.file, entry);
  }
  const done = await within(entry.work);
  if (done === undefined) return { busy: true, recovering: entry.dead };
  if (done === 'live') return { busy: true };
  // (A recovery that broke is said as that: the slot is not another scan's, and it is not free.)
  if (done !== null && typeof done === 'object') return { error: `its recovery from a reader that stopped failed (${done.failed})` };
  if (done === 'other') return { busy: true, recovering: true };
  return { busy: true, freed: true };
}
// The holder's record replaced WHOLE (a new file renamed over the slot's name): never cut short in place, so whoever
// reads it reads a complete record. false when it could not be published.
function publishRecord(slot, fields) {
  const fresh = path.join(slot.dir, `.record-${fields.id}-${crypto.randomBytes(4).toString('hex')}`);
  try {
    // (never one its reader would refuse for its size: a live holder's record must stay readable to whoever finds it)
    const text = recordText(fields);
    if (Buffer.byteLength(text, 'utf8') > SLOT_RECORD_MAX) return false;
    fs.writeFileSync(fresh, text, { mode: 0o600 });
    fs.renameSync(fresh, slot.file);
    return true;
  } catch { try { fs.unlinkSync(fresh); } catch { /* not made */ } return false; }
}
const sleep = ms => new Promise(resolve => { setTimeout(resolve, ms); });
const deferred = () => { let settle; const promise = new Promise(resolve => { settle = resolve; }); return { promise, settle }; };

// ---- systemd's word on one page attempt's scope (linux) ----

// `systemctl --user ...`, bounded: its process is killed when it has not answered in `ms`.
function userCtl(args, ms) {
  return new Promise(resolve => {
    let out = '', err = '', done = false, child;
    const end = value => { if (done) return; done = true; clearTimeout(timer); resolve({ out, err: err.trim().split('\n').at(-1).slice(0, 160), ...value }); };
    const timer = setTimeout(() => { try { child?.kill('SIGKILL'); } catch { /* gone */ } end({ timedOut: true, code: null }); }, Math.max(1, ms));
    try { child = spawn('systemctl', ['--user', ...args], { stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (error) { end({ code: null, failed: `${error?.code ?? error?.message ?? error}` }); return; }
    child.stdout.on('data', chunk => { out = `${out}${chunk}`.slice(0, 8_192); });
    child.stderr.on('data', chunk => { err = `${err}${chunk}`.slice(-2_000); });
    child.on('error', error => end({ code: null, failed: `${error?.code ?? error}` }));
    child.on('close', code => end({ code }));
  });
}
// What the manager says became of a scope: its three properties, or `said`: why they are not known (the question failed,
// was not answered in time, or its answer could not be read; a unit that is gone is said too).
async function scopeEnd(unit, ms) {
  const got = await userCtl(['show', unit, '-p', 'Result,LoadState,ActiveState'], ms);
  if (got.timedOut) return { said: 'the question to the service manager about the reader\'s scope timed out' };
  if (got.code !== 0) return { said: `the scope lookup failed (systemctl show: ${got.failed ?? `exit ${got.code}`}${got.err ? `, ${got.err}` : ''})` };
  const fields = Object.fromEntries(got.out.split('\n').map(line => /^([A-Za-z]+)=(.*)$/u.exec(line)).filter(Boolean).map(found => [found[1], found[2]]));
  if (!['Result', 'LoadState', 'ActiveState'].every(key => typeof fields[key] === 'string' && fields[key] !== ''))
    return { said: `the scope lookup's answer was malformed (${got.out.trim().slice(0, 80) || 'empty'})` };
  if (fields.LoadState === 'not-found') return { fields, said: `the reader's scope was not found afterwards (unit gone; Result=${fields.Result})` };
  return { fields, said: `the reader's scope ended with Result=${fields.Result} (${fields.LoadState}, ${fields.ActiveState})` };
}
// What a scope's cgroup says of itself: 'gone' (its directory is confirmed not there), 'empty' (its own word: populated 0),
// 'populated' (populated 1), or 'unknown' (it is there and its word is missing, unreadable or not in those terms).
// Only 'gone' and 'empty' say that nothing is left in it.
function scopeState(dir) {
  let said;
  // (the kernel's file of a cgroup's own events; its name is put together here so it is not read as a site's address)
  try { said = fs.readFileSync(path.join(dir, ['cgroup', 'events'].join('.')), 'utf8'); }
  catch (error) {
    if (error?.code !== 'ENOENT') return 'unknown';
    try { fs.statSync(dir); return 'unknown'; } catch (inner) { return inner?.code === 'ENOENT' ? 'gone' : 'unknown'; }
  }
  return /^populated 1$/mu.test(said) ? 'populated' : /^populated 0$/mu.test(said) ? 'empty' : 'unknown';
}
const scopePopulated = dir => { const state = scopeState(dir); return state !== 'gone' && state !== 'empty'; };

// ---- one page, one process ----

// (the wrapper's own diagnostic, with or without the path it was run by: W5's unshare says '/usr/bin/unshare: ...')
const WRAPPER_SAID = /^(?:(?:\S*\/)?(?:systemd-run|unshare): |Failed to (?:start|create|connect|allocate))/u;
// Starts the reader for ONE page and asks it for that page. `outcome` resolves once, with one of:
//   { ok: true, result }                         the page's model
//   { setup: said }                              nothing was started: this process could not prepare the attempt
//   { limits: said }                             the confinement itself refused to start the reader (never asked about by name)
//   { oom: true }                                the OS killed it at its memory limit (the manager's word for ITS scope)
//   { stop: 'parse_timeout' | 'parse_crashed', message }   tier 1's own codes: the call's deadline, or any other end
//   { refused: { code, message } }               the reader's own refusal of the page
// `cleaned` resolves when nothing of the attempt is left, and never before: its process gone, every process of its
// scope gone (helpers included), a failed scope's record reset (once, by this owner), its folder removed. It can resolve
// after the outcome, and after the reply; the slot is held until it does.
function scanAttempt({ message, deadlineAt, platform, note, mark, modelDir, modelBind = null }) {
  const linux = platform === 'linux-x64-gnu';
  const outcome = deferred(), gone = deferred();
  let settled = false, child = null, exit = null, ready = false, stderr = '', temp = null, found = null;
  // Whether THIS attempt's process was SEEN inside the scope of this name (its own /proc word while it lived, looked for
  // from the moment it is started). Only then is the scope this attempt's to empty, to have judged or to reset: a launch
  // that failed, or a name that merely exists, owns nothing.
  // The scope is ONE place: the unit's own group under this user's manager, where the launcher is told to make it. Its
  // limits are read there, its emptiness asked there, and only a process whose group is exactly that place is in it.
  let owned = false, groupDir = null, watch = null;
  // (`named`: the reader's pid is on record; `published`: so is its scope, as its own. Both before it is given a page.)
  let named = false, published = false, identity = Promise.resolve(false);
  const inScope = () => {
    if (!child?.pid || groupDir === null) return false;
    const own = /^0::(.*)$/mu.exec(readText(`/proc/${child.pid}/cgroup`) ?? '')?.[1];
    return typeof own === 'string' && path.join(CGROUP, own) === groupDir;
  };
  const sight = () => {
    if (!linux || owned || !inScope()) return;
    owned = true;
    clearInterval(watch);
    published = mark({ unit, pending: null });
  };
  const settle = value => { if (settled) return; settled = true; clearTimeout(timer); outcome.settle(value); };
  const confinementGap = () => {
    // (membership as it is NOW, in that exact place: not what was seen a moment ago, and not a group of the same name elsewhere)
    if (!owned || !inScope()) return 'it was not seen in its own scope';
    const bound = (readText(path.join(groupDir, 'memory.max')) ?? '').trim(), swap = (readText(path.join(groupDir, ['memory', 'swap', 'max'].join('.'))) ?? '').trim();
    if (!/^\d+$/u.test(bound) || Number(bound) > SCAN_LIMITS.memBytes) return 'its memory limit is not in force';
    if (swap !== '0') return 'its swap is not shut off';
    return null;
  };
  // (A fresh, unguessable name for every attempt, across processes and restarts: nothing else can be this unit.)
  const unit = linux ? `apc-scan-${crypto.randomUUID()}.scope` : null;
  if (linux) groupDir = path.join(scanSliceDir(), unit);
  const stopped = () => `the document parser stopped (${exit?.signal ?? (exit?.error ? exit.error.code ?? 'error' : `exit ${exit?.code}`)})`;
  // Every process of the scope ended, however long it takes: asked of the manager at once and again every five seconds.
  // ONE drain for the attempt, whoever asks first (the end's judging, the cleanup): it ends only when the scope is gone or
  // says it is empty. A scope that is this attempt's own is ended through the manager; one its reader was never seen in is
  // only waited for, never signalled.
  let draining = null;
  const emptied = () => draining ??= (async () => {
    const from = Date.now();
    let told = false;
    for (let round = 0; scopePopulated(groupDir); round += 1) {
      if (owned && round % 200 === 0) await userCtl(['kill', '--signal=SIGKILL', unit], 5_000);
      if (!told && Date.now() - from > 30_000) { told = true; note({ why: 'scan_cleanup', unit, said: 'a process of the scan reader\'s scope was still running 30 s after it was stopped; the slot stays taken until it is gone' }); }
      await sleep(25);
    }
  })();
  let timer = null;
  try { temp = fs.mkdtempSync(path.join(os.tmpdir(), 'apc-scan-')); }
  catch (error) {
    gone.settle();
    settle({ setup: `The scan reader's working folder could not be made here (${`${error?.code ?? error?.message ?? error}`.slice(0, 120)}), ${NOT_READ}` });
  }
  // (Its scope's name and folder are on record BEFORE anything is started: a successor can clean up after this holder
  // from the first instant. A record that cannot be written starts nothing.)
  // (`pending`: a launch is asked for and its reader is not on record yet: on linux the scope's name, elsewhere `true`.)
  if (temp && !mark({ unit: null, pending: linux ? unit : true, temp, child: null })) {
    try { fs.rmSync(temp, { recursive: true, force: true }); } catch { /* gone */ }
    temp = null;
    gone.settle();
    settle({ setup: `The scan reader's recovery record could not be written here, ${NOT_READ}` });
  }
  if (temp) {
    try {
      const env = { ...process.env };
      for (const name of READER_ENV_OVERRIDES) delete env[name];
      // (the model's folder as it was checked for THIS reader, a moment ago, and for its whole life: a named root's package
      // is reached through a link of this attempt's own, to the very folder that was checked)
      let readerModelDir = modelDir;
      if (modelBind) {
        readerModelDir = path.join(temp, 'model');
        fs.mkdirSync(readerModelDir, { mode: 0o700 });
        fs.symlinkSync(modelBind.real, path.join(readerModelDir, modelBind.name));
      }
      Object.assign(env, { LITEPARSE_MODEL_DIR: readerModelDir, TMPDIR: temp, APC_DOCUMENT_SCAN_PROCESS: '1' });
      const [command, ...wrap] = scanConfinement(platform, unit);
      child = spawn(command, [...wrap, process.execPath, '--max-old-space-size=512', CHILD], { env, serialization: 'advanced', stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
      // (who the reader is, for a successor to wait on: its pid now, the moment it began as soon as that is known)
      named = Boolean(child.pid) && mark({ ...(linux ? {} : { pending: null }), child: { pid: child.pid, born: null } });
      // (and the moment it began, as soon as that is known: the page is not sent before that is on record too)
      identity = named ? startOf(child.pid).then(born => (exit === null ? mark({ child: { pid: child.pid, born } }) : false), () => false) : Promise.resolve(false);
    } catch (error) {
      exit = { error };
      gone.settle();
      settle({ limits: `The scan reader could not be started under its limits on this host (${`${error?.code ?? error?.message ?? error}`.slice(0, 120)}), ${NOT_READ}` });
    }
  }
  if (child) {
    if (linux) { watch = setInterval(sight, 15); watch.unref?.(); }
    // The call's one deadline: latched BEFORE the kill, so a result that is already on its way no longer counts.
    timer = setTimeout(() => {
      if (settled || exit !== null) return;   // (an end that is being judged keeps its own answer)
      sight();
      settle({ stop: 'parse_timeout', message: 'the scan reader did not finish within the call\'s time and was stopped' });
      try { child.kill('SIGKILL'); } catch { /* gone */ }
    }, Math.max(0, deadlineAt - Date.now()));
    // (A reader that could not be put on record is given nothing: it is stopped, and the slot stays this owner's until
    // its end is confirmed, as for any other.)
    if (child.pid && !named) {
      settle({ setup: `The scan reader's recovery record could not be written here, ${NOT_READ}` });
      try { child.kill('SIGKILL'); } catch { /* gone */ }
    }
    child.stderr?.on('data', chunk => { stderr = `${stderr}${chunk}`.slice(-2_000); });
    child.on('error', error => {
      if (exit !== null) return;
      if (ready) {
        // (The process is there and its channel failed: not a refusal to start it.)
        settle({ stop: 'parse_crashed', message: `the scan reader stopped answering (its channel failed: ${error?.code ?? 'error'})` });
        try { child.kill('SIGKILL'); } catch { /* gone */ }
        return;
      }
      // (Only a launch that made no process is over here. One that did is stopped like any other: its end is the exit event.)
      if (!child.pid) { exit = { error }; gone.settle(); clearInterval(watch); }
      settle({ limits: `The scan reader could not be started under its limits on this host (${`${error?.code ?? 'spawn failed'}`.slice(0, 120)}), ${NOT_READ}` });
      if (child.pid) { try { child.kill('SIGKILL'); } catch { /* gone */ } }
    });
    child.on('exit', (code, signal) => {
      if (exit !== null) return;
      exit = { code, signal }; gone.settle(); clearInterval(watch);
      if (settled) return;
      const killed = signal === 'SIGKILL' || code === 137;
      const wrapper = stderr.split('\n').map(line => line.trim()).filter(line => WRAPPER_SAID.test(line)).at(-1);
      if (!ready && !killed && signal === null && code !== 0 && wrapper) {
        settle({ limits: `The scan reader could not be started under its limits on this host (${wrapper.slice(0, 160)}), ${NOT_READ}` });
        return;
      }
      const tail = stderr.trim() ? `: ${stderr.trim().split('\n').at(-1).slice(0, 200)}` : '';
      if (!killed || !linux) { settle({ stop: 'parse_crashed', message: `${stopped()}${tail}` }); return; }
      // Killed, and not by this call. Whether the OS did it at the memory limit is the manager's to say, for a scope this
      // attempt OWNS, in the time the call has left: its exact word, with the unit loaded and failed. A scope that is
      // still winding down (a helper of the reader alive in it) is emptied and asked about once more.
      void (async () => {
        const left = () => Math.min(5_000, deadlineAt - Date.now()), room = () => deadlineAt - Date.now();
        if (left() <= 0) { note({ why: 'scan_lookup', unit, said: 'the call\'s time had run out before the reader\'s scope could be asked about' }); return false; }
        let answer = await scopeEnd(unit, left());
        const winding = () => owned && answer.fields?.Result === 'oom-kill' && answer.fields.LoadState === 'loaded' && answer.fields.ActiveState === 'deactivating';
        // (winding down: wait for the scope to be EMPTY, for as long as the call has; asked again only once it is)
        if (winding() && room() > 0) { await Promise.race([emptied(), sleep(Math.max(0, room()))]); if (!scopePopulated(groupDir) && left() > 0) answer = await scopeEnd(unit, left()); }
        found = answer;
        if (owned && answer.fields?.Result === 'oom-kill' && answer.fields.LoadState === 'loaded' && answer.fields.ActiveState === 'failed') return true;
        note({ why: 'scan_lookup', unit, said: owned ? answer.said : `${answer.said}; this attempt's process was never seen in that scope` });
        return false;
      })().then(oom => settle(oom ? { oom: true } : { stop: 'parse_crashed', message: stopped() }),
        () => settle({ stop: 'parse_crashed', message: stopped() }));
    });
    child.on('message', said => {
      if (exit !== null || settled) return;   // (nothing counts once its end is being handled, or the deadline was latched)
      if (said?.type === 'ready') {
        if (ready) return;
        ready = true;
        // The page goes to the reader only once who it is (its pid and the moment it began) is on record for whoever may
        // have to clean up after this owner; then, with everything as it stands at that moment:
        void identity.then(recorded => {
          if (exit !== null || settled) return;
          sight();
          // (F8) Not a byte of the page goes to a reader whose confinement is not PROVEN: in its own scope now, that scope's
          // memory bound in force at or under the ceiling, its swap at zero. Anything less: it is stopped, and the page is
          // answered as a launch the host's limits did not hold for, with its picture.
          const unproven = linux ? confinementGap() : null;
          if (unproven) {
            settle({ limits: `The scan reader could not be started under its limits on this host (${unproven}), ${NOT_READ}` });
            try { child.kill('SIGKILL'); } catch { /* gone */ }
            return;
          }
          // (on linux its scope too, as its own; a record that could not be published means no page is sent)
          if (linux && !published) published = mark({ unit, pending: null });
          if (!recorded || (linux && !published)) {
            settle({ setup: `The scan reader's recovery record could not be written here, ${NOT_READ}` });
            try { child.kill('SIGKILL'); } catch { /* gone */ }
            return;
          }
          try { child.send({ ...message, type: 'scan', id: 1 }); }
          catch (error) { settle({ stop: 'parse_crashed', message: `the scan reader stopped answering (its channel failed: ${error?.code ?? 'closed'})` }); }
        });
        return;
      }
      if (said?.type !== 'result' || said.id !== 1) return;
      settle(said.ok ? { ok: true, result: said.result } : { refused: { code: said.code, message: said.error } });
    });
  }
  const resetFailed = async () => {
    const reset = await userCtl(['reset-failed', unit], 5_000);
    if (reset.code !== 0) note({ why: 'scan_cleanup', unit, said: `the reset of the reader's failed scope did not succeed (${reset.timedOut ? 'timed out' : reset.failed ?? `exit ${reset.code}`}${reset.err ? `, ${reset.err}` : ''})` });
  };
  let later = false;
  const cleaned = (async () => {
    await outcome.promise;
    clearInterval(watch);
    // Its process: confirmed gone, however long that takes (asked again every second).
    while (child && exit === null) { sight(); try { child.kill('SIGKILL'); } catch { /* gone */ } await Promise.race([gone.promise, sleep(1_000)]); }
    if (linux && child) {
      // Whatever the reader left running in its scope ends with it; the next page's process is not started, the folder
      // not removed and the slot not freed while any of it lives. (A scope the reader was never seen in is waited for
      // all the same, and nothing in it is signalled.)
      await emptied();
    }
    if (linux && child && owned) {
      // A scope that FAILED stays on the manager's list under its name until it is reset: once, by this owner, after its
      // result was read. A reset that fails is said, and changes nothing of what the page was answered.
      if (found?.fields?.LoadState === 'loaded' && found.fields.ActiveState === 'failed') await resetFailed();
      // (The manager's last word was "still winding down": it is NOT asked again here, before the page is answered. That
      // is left for after the reply: see `finished`.)
      else if (found?.fields?.LoadState === 'loaded') later = true;
    }
    if (temp) { try { fs.rmSync(temp, { recursive: true, force: true }); } catch (error) { note({ why: 'scan_cleanup', unit, said: `the reader's working folder could not be removed (${error?.code ?? 'error'})` }); } }
    if (later) { mark({ temp: null, child: null }); return true; }
    mark({ unit: null, pending: null, temp: null, child: null });
    return false;
  })();
  // What is left for AFTER the reply, for a scope the manager was still winding down when it was last asked (the scope is
  // empty by now; only the manager's own list is behind): asked until it says something else, reset when that is
  // "failed". The slot stays this owner's meanwhile (its record still names the scope: should this process end first, the
  // next caller resets it). Bounded: an emptied scope the manager never finishes with is said, and let go.
  const finished = cleaned.then(async remains => {
    if (!remains) return;
    const until = Date.now() + 30_000;
    // (Each ask comes after a pause, the first one too: the page's reply goes out with the lookups it was answered on.
    // The pauses do not keep a process alive that has nothing else to do: its record does the rest, see above.)
    for (let wait = 250; ; wait = Math.min(1_000, wait * 2)) {
      await new Promise(resolve => { setTimeout(resolve, wait).unref?.(); });
      const answer = await scopeEnd(unit, 5_000), state = answer.fields?.LoadState === 'loaded' ? answer.fields.ActiveState : null;
      // (a lookup that timed out or gave no readable answer is said: the scope's last state is not known, and it is not reset)
      if (!answer.fields) { note({ why: 'scan_cleanup', unit, said: `${answer.said}; the reader's emptied scope was not reset` }); break; }
      if (state === 'failed') { await resetFailed(); break; }
      if (state !== 'deactivating' && state !== 'active') break;
      if (Date.now() >= until) { note({ why: 'scan_cleanup', unit, said: 'the reader\'s emptied scope was still being wound down by the service manager 30 s on; it was not reset' }); break; }
    }
    mark({ unit: null, pending: null });
  });
  return { outcome: outcome.promise, cleaned, finished, launched: child !== null };
}

// The scan reader for one call. Resolves { unavailable: { code, said } } when there is no slot to take here, or it is not
// free within the call's time; else { page(message), close() }. page() reads ONE page in a process of its own (see
// scanAttempt), after the one before it has left nothing behind and with the memory checked again under the slot; besides
// scanAttempt's outcomes it answers { memory: said } (not started: not enough memory now); every answer says whether a
// process was `launched` for it. close() resolves when every attempt is cleaned and the slot is free (or only the manager's
// last word on an emptied scope is awaited: see close()): the call waits for it up to its deadline; past that the cleanup
// goes on, and goes on holding the slot.
// `note(row)`: where a lookup that could not tell, or a cleanup that failed, is recorded (the caller's journal).
export async function openScan({ deadlineAt, note = () => {} }) {
  const slot = slotFolder();
  if (!slot.file) return { unavailable: { code: 'no_slot', said: `The scan reader has no slot to take on this host (${slot.why}), ${NOT_READ}` } };
  let held = null;
  for (let again = 0; ; ) {
    const tried = await trySlot(slot, deadlineAt - 1_500, row => { try { note(row); } catch { /* the reply stands */ } });
    if (tried.held) { held = tried.held; break; }
    // (A slot that was just freed is tried once more before the call's time is weighed: it is free, not busy.)
    if (tried.freed && again < 3) { again += 1; continue; }
    again = 0;
    if (tried.error) return { unavailable: { code: 'no_slot', said: `The scan reader's slot could not be taken here (${tried.error}), ${NOT_READ}` } };
    if (Date.now() + 1_500 >= deadlineAt) return tried.recovering
      ? { unavailable: { code: 'recovering', said: `The scan reader's slot is being recovered from a reader that stopped, and was not free within this call's time, ${NOT_READ.replace('its picture is offered.', 'try again; its picture is offered.')}` } }
      : { unavailable: { code: 'busy', said: `Another scan is being read on this machine and did not finish within this call's time, ${NOT_READ.replace('its picture is offered.', 'try again; its picture is offered.')}` } };
    await sleep(40);
  }
  const platform = readerPlatform(), say = row => { try { note(row); } catch { /* the reply stands */ } };
  // (The holder's record says which scope, folder and reader process are in flight and whether the scope is known to be
  // its own; replaced whole each time. A record that cannot be published stops the attempt it was for.)
  const fields = { id: held.id, unit: null, pending: null, temp: null, child: null };
  const mark = extra => { Object.assign(fields, extra); return publishRecord(slot, fields); };
  const release = () => {
    const seen = readSlot(slot.file);
    if (!seen.none && !seen.bad && seen.id === held.id) { try { fs.unlinkSync(slot.file); } catch { /* gone */ } }
  };
  // (`last`: the attempt before is wholly done, the slot's record cleared; `cleared`: it has left nothing running and no
  // folder, resolving true when only the manager's last word on its emptied scope is still awaited.)
  // (`closed`: close() was called; from that moment no page starts anything, including one already waiting its turn)
  let last = Promise.resolve(), cleared = Promise.resolve(false), idle = true, closing = null, closed = false;
  return {
    async page(message) {
      const closedReply = { launched: false, stop: 'parse_timeout', message: 'the scan session was closed before this page' };
      if (closed) return closedReply;
      if (!idle) await Promise.race([last, sleep(Math.max(0, deadlineAt - Date.now()))]);
      if (closed) return closedReply;
      if (!idle) return { launched: false, stop: 'parse_timeout', message: 'the scan reader for the page before this one was still being stopped at the call\'s deadline' };
      if (Date.now() + 500 > deadlineAt) return { launched: false, stop: 'parse_timeout', message: 'the call\'s time ran out before this page' };
      // This page holds the session from HERE, before anything is awaited: a second page() waits for it, and close() frees
      // the slot only after it, whatever it turns out to be (a launch, or none).
      idle = false;
      const finishedD = deferred(), clearedD = deferred();
      cleared = clearedD.promise;
      last = finishedD.promise.then(() => { idle = true; });
      const none = value => { clearedD.settle(false); finishedD.settle(); return value; };
      let attempt = null;
      try {
        const admission = scanAdmission({ availableBytes: availableBytes() });
        if (!admission.admit) return none({ launched: false, memory: memorySaid(admission) });
        // (the model checked again right before this page's reader: a folder damaged, or replaced, since the last page is
        // seen here, and the reader is handed the folder that was just checked. The check is waited for only within the
        // call's time: it goes on by itself, and nothing is started after the deadline.)
        let timer;
        const bound = new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, deadlineAt - 500 - Date.now()), null); });
        const model = await Promise.race([scanModelNow({ scanPlatform: platform }), bound]).finally(() => clearTimeout(timer));
        if (model === null || Date.now() + 500 > deadlineAt) return none({ launched: false, stop: 'parse_timeout', message: 'the call\'s time ran out while the scan model was being checked' });
        if (!model.dir) return none({ launched: false, install: model.said });
        if (closed) return none(closedReply);
        attempt = scanAttempt({ message, deadlineAt, platform, note: say, mark, modelDir: model.dir, modelBind: model.bind ?? null });
        attempt.cleaned.then(value => clearedD.settle(value), () => clearedD.settle(false));
        attempt.finished.then(() => finishedD.settle(), () => finishedD.settle());
        return { launched: attempt.launched, ...await attempt.outcome };
      } catch (error) {
        // (nothing was started: the session is released for the next page; an attempt that was started keeps it until it ends)
        if (attempt === null) { clearedD.settle(false); finishedD.settle(); }
        throw error;
      }
    },
    // (Resolves with the slot free; or, where the manager is still winding an EMPTIED scope down, as soon as nothing of the
    // reader is left: the reply does not wait for the manager's list, and the slot is freed when that is settled.)
    close() { closed = true; return closing ??= cleared.then(remains => { const freed = last.then(release); return remains ? undefined : freed; }); },
  };
}
