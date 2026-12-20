// Passive site inventory and explicit, guarded forgetting. Never opens profiles,
// cookies, credentials or in-memory owner stores. No recursive deletion.
import { readdirSync, readFileSync, lstatSync, mkdirSync, openSync, closeSync, writeFileSync, unlinkSync, fstatSync, renameSync, rmdirSync } from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { warmSidecars } from './apc-warm-route-store.mjs';
import { browserProcessAlive, isNonLeaderThread } from './apc-browser-session-status.mjs';
import { canonicalSiteOrigin, loadApcSettings, setEngineSettings } from './apc-settings.mjs';
import { openKnowledgeDirectory } from './apc-knowledge-root.mjs';
import { siteMapFileName } from './apc-site-map.mjs';
import { siteMapValid } from './pure/site-map.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';

const entries = dir => { try { return readdirSync(dir, { withFileTypes: true }); } catch (error) { if (error.code === 'ENOENT') return []; throw error; } };
// (A site's map may be larger than the other stores' files: src/apc-site-map.mjs's SITE_MAP_MAX_BYTES.)
const siteMapJson = file => { try { const info = lstatSync(file); return info.isFile() && info.size <= 4 * 1024 * 1024 ? JSON.parse(readFileSync(file, 'utf8')) : null; } catch { return null; } };
const json = file => { try { const info = lstatSync(file); return info.isFile() && info.size <= 2 * 1024 * 1024 ? JSON.parse(readFileSync(file, 'utf8')) : null; } catch { return null; } };
const labelOK = name => typeof name === 'string' && /^[A-Za-z0-9._-]{1,48}$/u.test(name) && !['.', '..'].includes(name);
const scopes = root => [root, ...(realDirectory(path.join(root, 'labels')) ? entries(path.join(root, 'labels')) : []).filter(e => e.isDirectory() && labelOK(e.name)).map(e => path.join(root, 'labels', e.name))];
export { scopes as siteMemoryScopes };
const realDirectory = dir => { try { return lstatSync(dir).isDirectory(); } catch { return false; } };
// MEM29: a page origin the engine acts on — https, or http on any host (the exact-control memory keeps a plain-http page's
// origin too, so that page's entries are listed and forgotten with it). The other kinds keep the canonical origin.
const webOrigin = value => { try { const url = new URL(value); return /^https?:$/u.test(url.protocol) && url.origin === value && url.hostname !== '' ? value : null; } catch { return null; } };
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.mtimeMs === b.mtimeMs && a.size === b.size;
function releaseClaim(file, fd) {
  try { if (sameFile(fstatSync(fd), lstatSync(file))) unlinkSync(file); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  finally { closeSync(fd); }
}
// Serialize recovery of the exact abandoned inode, including a crashed recovery.
// A recoverer can never unlink the next owner's newly acquired claim.
function reclaim(file, depth = 0) {
  if (depth > 8) return false;
  let info;
  try { info = lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return true; throw error; }
  if (!info.isFile()) return false;
  const record = json(file);
  // A claim is held only for one synchronous registration or forget, well under a second. Past 30 s it is
  // abandoned even when its process number is alive again (reused), so a crash can never wedge every start.
  if (Number.isSafeInteger(record?.pid) && record.pid > 0) {
    if (browserProcessAlive(record.pid) && Date.now() - info.mtimeMs < 30000) return false;
  } else if (Date.now() - info.mtimeMs < 30000) return false; // unpublished claim
  const generation = createHash('sha256').update(JSON.stringify([info.dev, info.ino, info.mtimeMs, info.size])).digest('hex');
  const recovery = `${file}.recover-${generation}`;
  let fd;
  try { fd = openSync(recovery, 'wx', 0o600); }
  catch (error) { if (error.code !== 'EEXIST') throw error; reclaim(recovery, depth + 1); return false; }
  try {
    writeFileSync(fd, JSON.stringify({ pid: process.pid }));
    try { if (sameFile(info, lstatSync(file))) unlinkSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    return true;
  } finally { releaseClaim(recovery, fd); }
}
function admission(root, waitMs = 0) {
  mkdirSync(root, { recursive: true });
  const file = path.join(root, '.site-memory-admission.lock'), until = Date.now() + waitMs;
  let fd;
  for (;;) {
    try { fd = openSync(file, 'wx', 0o600); break; }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (reclaim(file)) continue;
      if (Date.now() >= until) throw Error('Site memory is busy; no files were removed.');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  }
  try { writeFileSync(fd, JSON.stringify({ pid: process.pid })); }
  catch (error) { releaseClaim(file, fd); throw error; }
  return () => releaseClaim(file, fd);
}
// An entry buried under its tombstone (MEM29 fix round 6: `<pre>.gone` beside it, carrying the generation of a removal that
// could not land; the entry's generation at or below it, or a tombstone that cannot be read) is gone: the store removes both on sight.
export function siteMemoryBuried(siteDir, name, record) {
  const stone = path.join(siteDir, `${name.slice(0, 16)}.gone`);
  let info;
  try { info = lstatSync(stone); } catch (error) { return error?.code !== 'ENOENT'; }
  const gen = info.isFile() && info.size <= 64 ? json(stone)?.gen : undefined;
  return !(Number.isSafeInteger(gen) && Number.isSafeInteger(record?.gen) && record.gen > gen);
}
// A lifetime lease is intentionally stronger than a page-only check: an owner
// may retain knowledge after navigating away. New starts serialize with forget.
export function registerSiteMemoryOwner(stateRoot) {
  const release = admission(stateRoot, 2000);
  const directory = path.join(stateRoot, '.site-memory-owners');
  let file;
  try {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (!realDirectory(directory)) throw Error('Site memory owner directory must not be a link.');
    file = path.join(directory, `${process.pid}-${randomUUID()}.json`);
    writeFileSync(file, JSON.stringify({ pid: process.pid, label: labelOK(process.env.APC_SESSION_LABEL ?? 'default') ? process.env.APC_SESSION_LABEL ?? 'default' : 'default' }), { flag: 'wx', mode: 0o600 });
  } finally { release(); }
  process.once('exit', () => { try { unlinkSync(file); } catch {} });
}
// A label keeps its own cached files. A PID alone is not a lifetime identity:
// after the first minute the lease must agree with that label's live registry.
export function siteMemoryOpenLabels({ stateRoot, sessionsRoot, now = Date.now() }, { forDisplay = false } = {}) {
  const live = new Set(), registries = new Map();
  for (const entry of entries(sessionsRoot)) {
    if (!entry.isFile() || !entry.name.endsWith('.session.json')) continue;
    const label = entry.name.slice(0, -13), row = json(path.join(sessionsRoot, entry.name));
    if (!labelOK(label) || row?.label !== label || !browserProcessAlive(row.pid)) continue;
    const began = Date.parse(row.startedAt);
    let sameProcess = false;
    if (Number.isFinite(began) && process.platform !== 'win32') {
      try {
        const actual = Date.parse(execFileSync('ps', ['-o', 'lstart=', '-p', String(row.pid)], { encoding: 'utf8', timeout: 1000, env: { ...process.env, LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'ignore'] }).trim());
        // The registry is published after browser startup; a reused PID starts
        // after the old owner's registry time, never before it.
        sameProcess = Number.isFinite(actual) && actual <= began + 1000;
      } catch {
        // A passive snapshot must not depend on being able to authorize deletion. Forget
        // still checks under admission and fails closed on an uncertain process identity.
        if (!forDisplay) throw Error('Session process identity is unavailable; refresh before forgetting.');
        // A non-leader cannot be the registered owner. Otherwise show it as kept.
        sameProcess = !isNonLeaderThread(row.pid);
      }
    } else sameProcess = now - lstatSync(path.join(sessionsRoot, entry.name)).mtimeMs < 60000;
    if (sameProcess) { live.add(label); registries.set(label, row.pid); }
  }
  const ownerRoot = path.join(stateRoot, '.site-memory-owners');
  if (entries(stateRoot).some(entry => entry.name === '.site-memory-owners' && !entry.isDirectory())) throw Error('Owner leases are uncertain; refresh before forgetting.');
  for (const entry of entries(ownerRoot)) {
    const file = path.join(ownerRoot, entry.name), owner = entry.isFile() ? json(file) : null;
    const age = now - lstatSync(file).mtimeMs;
    if (labelOK(owner?.label) && browserProcessAlive(owner.pid)
      && (age < 60000 || registries.get(owner.label) === owner.pid)) live.add(owner.label);
    // Pre-label leases are only a startup guard; registry labels protect older live owners.
    else if (!labelOK(owner?.label) && age < 60000 && (!owner?.pid || browserProcessAlive(owner.pid))) {
      for (const scope of scopes(stateRoot)) live.add(scope === stateRoot ? 'default' : path.basename(scope));
    }
  }
  return [...live].sort();
}
// (`memoryRoot`, KNOWLEDGE32: the base of the learned stores' scopes. Absent, the state root; null, nothing to list.)
export function siteMemoryInventory({ stateRoot, memoryRoot = stateRoot, settingsOptions = {}, lastUsed = new Map(), knowledgeLastUsed = new Map(), includeEntryHints = false }) {
  const rows = new Map(), counted = new Set();
  const rowFor = (origin, accept = canonicalSiteOrigin) => {
    if (typeof origin !== 'string' || accept(origin) !== origin) return null;
    if (!rows.has(origin)) rows.set(origin, { kind: 'site-memory', id: origin, origin, label: origin,
      hasSavedSiteMap: false, knowledge: 0, knowledgeLastUsed: knowledgeLastUsed.get(origin) ?? null, procedures: 0, rule: null, lastUsed: lastUsed.get(origin) ?? null, files: [] });
    return rows.get(origin);
  };
  for (const scope of memoryRoot === null ? [] : scopes(memoryRoot)) {
    const label = scope === memoryRoot ? 'default' : path.basename(scope);
    for (const [kind, name] of [['knowledge', 'capability-store']]) {
      const dir = path.join(scope, name); if (!realDirectory(dir)) continue;
      for (const entry of entries(dir)) {
        if (!entry.isFile() || !/\.json(?:\.bak|\.corrupt-\d+)?$/u.test(entry.name) || entry.name.startsWith('_')) continue;
        const file = path.join(dir, entry.name), record = json(file), row = rowFor(record?.origin);
        if (!row) continue;
        row.files.push({ kind, file, label });
        const key = `${kind}:${file.replace(/\.bak$|\.corrupt-\d+$/u, '')}`;
        if (!counted.has(key)) { counted.add(key); row[kind]++; }
      }
    }
    // MEM29: the exact-control memory of confirmations (one small file per act and page under its site's directory, the
    // page's origin inside, http or https) is site knowledge too: listed and forgotten with it, a write's leftover temporary
    // file with its origin among the files (never counted); a file without a readable origin belongs to no site. A linked
    // directory is no directory here, and the store refuses it too. An entry buried under its tombstone (see
    // `siteMemoryBuried`) is neither listed nor counted. Tombstone temporary files have no origin and are not inventory leftovers.
    const memory = path.join(scope, 'confirm-memory');
    if (realDirectory(memory)) for (const tree of entries(memory).filter(e => e.isDirectory() && /^[a-f0-9]{64}$/u.test(e.name))) {
      const siteDir = path.join(memory, tree.name);
      for (const entry of entries(siteDir)) {
        const leftover = /^\.[a-f0-9]{16}\.json\.[0-9a-f-]{36}\.tmp$/u.test(entry.name);
        if (!entry.isFile() || !leftover && !/^[a-f0-9]{16}\.json$/u.test(entry.name)) continue;
        const file = path.join(siteDir, entry.name), record = json(file);
        if (!leftover && siteMemoryBuried(siteDir, entry.name, record)) continue;
        const row = rowFor(record?.origin, webOrigin);
        if (!row) continue;
        row.files.push({ kind: 'knowledge', file, label }); if (!leftover) row.knowledge++;
      }
    }
    // ENTRYHINTS1112: a site's map (src/apc-site-map.mjs: one file a registrable site under site-map/) is site knowledge
    // too. It is listed under every origin of its site that it names (the origins the engine stood on, those of its
    // entries; the site's own https origin when it names none), so forgetting any one of them forgets the site's map. A
    // write's leftover temporary file is listed with it and never counted.
    const maps = path.join(scope, 'site-map');
    if (realDirectory(maps)) for (const entry of entries(maps)) {
      const leftover = /^\.[a-f0-9]{64}\.json\.[0-9a-f-]{36}\.tmp$/u.test(entry.name);
      if (!entry.isFile() || !leftover && !/^[a-f0-9]{64}\.json$/u.test(entry.name)) continue;
      const file = path.join(maps, entry.name), record = siteMapJson(file);
      if (record?.schema !== 'apc-site-map.v1' || typeof record.site !== 'string' || record.site === '') continue;
      // Report saved map presence separately from knowledge counts and forget-only leftovers.
      const saved = !leftover && entry.name === siteMapFileName(record.site) && siteMapValid(record);
      const entries = Object.keys(record.entries !== null && typeof record.entries === 'object' ? record.entries : {});
      const origins = new Set(), hintCounts = new Map();
      const mapOrigin = address => siteOfAddress(address) === record.site ? new URL(address).origin : null;
      for (const address of Array.isArray(record.origins) ? record.origins : []) {
        const origin = mapOrigin(address); if (origin) origins.add(origin);
      }
      for (const address of entries) {
        const origin = mapOrigin(address);
        if (origin) { origins.add(origin); if (saved && includeEntryHints) hintCounts.set(origin, (hintCounts.get(origin) ?? 0) + 1); }
      }
      if (origins.size === 0) origins.add(`https://${record.site}`);
      for (const origin of origins) {
        const row = rowFor(origin, webOrigin);
        if (!row) continue;
        row.files.push({ kind: 'knowledge', file, label }); if (!leftover) row.knowledge++;
        if (saved) {
          row.hasSavedSiteMap = true;
          if (includeEntryHints) row.savedEntryHints = (row.savedEntryHints ?? 0) + (hintCounts.get(origin) ?? 0);
        }
      }
    }
    const dir = path.join(scope, 'procedure-store'); if (!realDirectory(dir)) continue;
    // A family claim can outlive an interrupted replacement of its old
    // envelope. Explicit forgetting still knows its site and recording.
    for (const marker of entries(dir)) {
      if (!marker.isFile() || !/^\.warm-active-[a-f0-9]{64}$/u.test(marker.name)) continue;
      const file = path.join(dir, marker.name), data = json(file);
      if (!/^recipe-[a-f0-9]{24}$/u.test(data?.id) || !/^[a-f0-9-]{36}$/u.test(data?.claim)) continue;
      const row = rowFor(data.origin, webOrigin);
      if (row) row.files.push({ kind: 'procedures', file, label, procedureId: data.id });
    }
    // Rule set 6: a task family's re-teach count names its site, so forgetting the site forgets the count with it.
    for (const marker of entries(dir)) {
      if (!marker.isFile() || !/^\.warm-drift-[a-f0-9]{64}$/u.test(marker.name)) continue;
      const file = path.join(dir, marker.name), data = json(file);
      if (!Number.isSafeInteger(data?.n)) continue;
      const row = rowFor(data.origin, webOrigin);
      // A site can be left with nothing but such counts (every recording of it forgotten one by one, or removed by the store):
      // the row says how many, so the screens can say why the site is still listed. The key exists only with a count.
      if (row) { row.files.push({ kind: 'procedures', file, label }); row.replayCounts = (row.replayCounts ?? 0) + 1; }
    }
    for (const tree of entries(dir).filter(e => e.isDirectory() && /^[a-f0-9]{64}$/u.test(e.name))) {
      const location = path.join(dir, tree.name);
      for (const entry of entries(location)) {
        if (!entry.isFile() || !/^recipe-[a-f0-9]{24}\.json(?:\.(?:safety-|quarantine-).+)?$/u.test(entry.name)) continue;
        const file = path.join(location, entry.name), record = json(file), row = rowFor(record?.recipe?.origin, webOrigin);
        if (!row) continue;
        const procedureId = entry.name.slice(0, 31);
        row.procedures++;
        for (const suffix of ['counters.json', 'slots.json', ...warmSidecars]) {
          const sidecar = path.join(location, `${procedureId}.${suffix}`);
          try {
            if (!lstatSync(sidecar).isFile()) continue;
            row.files.push({ kind: 'procedures', file: sidecar, label, procedureId });
            if (suffix === 'counters.json') {
              const at = json(sidecar)?.lastCompletedAt;
              if (Number.isSafeInteger(at)) row.lastUsed = Math.max(row.lastUsed ?? 0, at);
            }
          } catch (error) { if (error.code !== 'ENOENT') throw error; }
        }
        // Remove the identifying envelope last so a failed forget can still
        // discover and remove all remaining sidecars on its next attempt.
        row.files.push({ kind: 'procedures', file, label, procedureId });
      }
    }
  }
  for (const rule of loadApcSettings(settingsOptions).engine.sites ?? []) { const row = rowFor(rule.origin); if (row) row.rule = rule; }
  return [...rows.values()].sort((a, b) => a.origin.localeCompare(b.origin));
}
// WARM RECORDING (release A), R13: every forget that reaches procedures bumps one generation under the state root,
// before any file is removed, whether or not a live session keeps its files. A running owner reads it at a task's
// finish and again when it would publish that task's recording: a change in between throws the recording away.
const FORGET_GENERATION = '.site-memory-forget.json';
export function readSiteMemoryForgetGeneration(stateRoot) {
  const value = json(path.join(stateRoot, FORGET_GENERATION))?.generation;
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}
// ENTRYHINTS1112 (ruling 211): a forget that reaches site knowledge moves a second count in the same file. The site-map
// store holds changes it has not written yet and drops them when this count moves, so a forgotten site's addresses are
// never written back. The procedures' generation above is not moved by it (a recording is not thrown away for it).
export function readSiteKnowledgeForgetGeneration(stateRoot) {
  const value = json(path.join(stateRoot, FORGET_GENERATION))?.knowledge;
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}
function bumpForgetGeneration(stateRoot, { procedures = true, knowledge = false } = {}) {
  const file = path.join(stateRoot, FORGET_GENERATION), temporary = `${file}.${randomUUID()}.tmp`;
  const known = readSiteKnowledgeForgetGeneration(stateRoot) + (knowledge ? 1 : 0);
  writeFileSync(temporary, JSON.stringify({ generation: readSiteMemoryForgetGeneration(stateRoot) + (procedures ? 1 : 0), ...(known > 0 ? { knowledge: known } : {}) }), { flag: 'wx', mode: 0o600 });
  renameSync(temporary, file);
}
// (`designatedRoot`, KNOWLEDGE32: the active knowledge root as the caller resolved it, or null; the guard follows it, never a comparison of paths.)
export function forgetSiteMemory({ stateRoot, memoryRoot = stateRoot, designatedRoot = null, sessionsRoot, settingsOptions = {}, origin, kind, all = false, procedure = null }) {
  if (!['knowledge', 'procedures', 'rule', 'everything', 'both'].includes(kind) || (all && !['knowledge', 'procedures', 'both'].includes(kind))
    || (!all && (typeof origin !== 'string' || (kind === 'rule' ? canonicalSiteOrigin(origin) : webOrigin(origin)) !== origin))
    || (procedure && (kind !== 'procedures' || all || !labelOK(procedure.label) || !/^recipe-[a-f0-9]{24}$/u.test(procedure.id)))) throw Error('Choose a site and a kind of memory.');
  // KNOWLEDGE32: no memory root means this state root lies inside a root that was refused or that this run may not touch.
  // Refused before admission: not even the transient lock is written there.
  if (memoryRoot === null) throw Error('Site memory custody is refused; no files were removed.');
  const release = admission(stateRoot);
  try {
    const open = new Set(siteMemoryOpenLabels({ stateRoot, sessionsRoot }));
    const rows = siteMemoryInventory({ stateRoot, memoryRoot, settingsOptions }).filter(row => all || row.origin === origin);
    // Inventory, owner check and unlinks stay synchronous under admission.
    // Open labels retain their files; other labels can be forgotten now.
    if (['rule', 'everything'].includes(kind) && canonicalSiteOrigin(origin) === origin) {
      const settings = loadApcSettings(settingsOptions);
      setEngineSettings({ sites: (settings.engine.sites ?? []).filter(row => row.origin !== origin) }, settingsOptions);
    }
    const selected = rows.flatMap(row => row.files.filter(item =>
      (['everything', 'both'].includes(kind) || item.kind === kind)
      && (!procedure || (item.label === procedure.label && item.procedureId === procedure.id))));
    const keptLabels = [...new Set(selected.filter(item => open.has(item.label)).map(item => item.label))].sort();
    if (['knowledge', 'procedures', 'both', 'everything'].includes(kind)) bumpForgetGeneration(stateRoot, { procedures: kind !== 'knowledge', knowledge: kind !== 'procedures' });
    const files = [...new Set(selected.filter(item => !open.has(item.label)).map(item => item.file))];
    // KNOWLEDGE32: under a knowledge root, every directory a forget reaches into goes through the one opener first.
    if (designatedRoot !== null) for (const file of files) {
      try { openKnowledgeDirectory(designatedRoot, path.relative(designatedRoot, path.dirname(file))); } catch { throw Error('Site memory custody is refused; no files were removed.'); }
    }
    for (const file of files) {
      if (!lstatSync(file).isFile()) throw Error('Site memory changed; refresh before forgetting.');
      unlinkSync(file);
    }
    const procedureDirs = new Set(selected.filter(item => item.kind === 'procedures' && !open.has(item.label)).map(item => path.dirname(item.file)));
    for (const dir of procedureDirs) {
      try { rmdirSync(dir); } catch (error) { if (!['ENOTEMPTY', 'EEXIST', 'ENOENT'].includes(error.code)) throw error; }
    }
    return { ok: true, removed: files.length, keptLabels };
  } finally { release(); }
}
