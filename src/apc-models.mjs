// MODELS0108: the engine's model sets, installed as ONE bundle (owner's directive, 28 Nov 2026; design and rulings:
// Project Support/.../engine-0105-2026-11-17/MODEL-BUNDLE-0108.md, -VERDICT.md, -RULINGS.md, -INTERFACE.md).
//
// A SET is data: one manifest file shipped in the engine package (vendor/models/<set>.json, schema apc-models.v1) that
// pins, for each platform, every file of the set: its path, that it is a regular file, its bytes, its sha256, its mode.
// This module knows nothing of what a set is for.
//
// On disk, per set, under <stateRoot>/models/<set>/:
//   current                 a small regular file naming the selected generation (and the one before it)
//   generations/<id>/...    the manifest's files, exactly; never changed after publication
//   .stage-<id>/            private staging (discarded by the next install)
//   .writer                 the per-set writer lock
// Installing is OFFLINE (B0): from the sealed tar that ships beside the engine package (or one given), never from a
// network. A set is published by staging it whole, verifying it, renaming the stage to a new generation, and replacing
// `current` with ONE rename; whatever fails before that rename leaves the selection that was there.
//
// A reader calls resolveSet(name) on every load (cheap when nothing changed) and uses the folder it answers for the whole
// operation; it never installs or repairs.
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { readerPlatform } from './apc-document-pins.mjs';
import { canonicalJson } from './canonical-json.mjs';

const PACKAGE_ROOT = path.resolve(import.meta.dirname, '..');
const MANIFEST_DIR = path.join(PACKAGE_ROOT, 'vendor', 'models');
const SELECTOR_MAX = 4_096, CHUNK = 1 << 20;
const READ_FLAGS = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const said = error => `${error?.code ?? error?.message ?? error}`.slice(0, 200);

// ONE platform resolver for every set (musl and an unknown C library are named for what they are: no set has pins for them).
export const modelsPlatform = () => readerPlatform();

// ---- where the store is ----

export async function modelsStateRoot({ env = process.env, stateRoot = null } = {}) {
  if (stateRoot) return path.resolve(stateRoot);
  const explicit = env.EXP239_STATE_ROOT ?? env.APC_STATE_ROOT;
  if (explicit) return path.resolve(explicit);
  const [{ resolveApcPaths }, { loadApcSettings }] = await Promise.all([import('./apc-paths.mjs'), import('./apc-settings.mjs')]);
  return resolveApcPaths({ env, settings: () => loadApcSettings({ env }) }).stateRoot;
}
const setFolder = (root, name) => path.join(root, 'models', name);

// ---- a set's manifest, as the package ships it ----

const SAFE_NAME = /^[a-z][a-z0-9-]{0,40}$/u;
const pathParts = value => (typeof value === 'string' && !/[\\\0]/u.test(value) ? value.split('/') : [null]);
const normalPath = value => { const parts = pathParts(value); return parts.length > 0 && parts.every(part => part && part !== '.' && part !== '..'); };
// The sets this engine needs whether or not their manifests can be listed: a missing or unreadable manifest of one of
// these is a set that is incomplete, never a set that does not exist.
const REQUIRED_SETS = Object.freeze(['scan']);
// MODELS0108 + NEMOTRONLANE (round 2, M5): the vendor dir now carries manifests of more than one kind — the
// bundle sets' (apc-models.v1) and the table-reader lane's component pin (apc-nemotron-vendor.v1, read by
// src/apc-document-nemotron-install.mjs). Only a file of the bundle schema names a set here; the lane's own
// manifest is the installer's, never a set's.
const isBundleManifest = name => {
  try { return JSON.parse(fs.readFileSync(path.join(MANIFEST_DIR, `${name}.json`), 'utf8'))?.schema === 'apc-models.v1'; } catch { return false; }
};
export function knownSets() {
  let listed = [];
  try { listed = fs.readdirSync(MANIFEST_DIR).filter(entry => entry.endsWith('.json')).map(entry => entry.slice(0, -5)).filter(name => SAFE_NAME.test(name) && isBundleManifest(name)); }
  catch { /* the required sets are still named */ }
  return [...new Set([...REQUIRED_SETS, ...listed])].sort();
}
// { name, feature, digest (of the manifest file's bytes), platform, target | null, why (when this platform cannot use it) }
function readManifest(name) {
  if (!SAFE_NAME.test(`${name}`)) throw Object.assign(new Error(`no such model set: ${name}`), { code: 'usage_error' });
  let bytes;
  try { bytes = fs.readFileSync(path.join(MANIFEST_DIR, `${name}.json`)); }
  catch { throw Object.assign(new Error(`this engine ships no pins for the model set "${name}" (vendor/models/${name}.json)`), { code: 'manifest_missing' }); }
  const doc = JSON.parse(bytes.toString('utf8'));
  if (doc?.schema !== 'apc-models.v1' || doc.set !== name || !doc.platforms || typeof doc.platforms !== 'object') throw Object.assign(new Error(`vendor/models/${name}.json is not an apc-models.v1 manifest for "${name}"`), { code: 'manifest_invalid' });
  const platform = modelsPlatform(), target = doc.platforms[platform] ?? null, base = { name, feature: `${doc.feature ?? name}`, digest: sha256(bytes), platform };
  if (name === 'scan') {
    const { release, ...pins } = doc;
    base.pinSetSha256 = sha256(canonicalJson(pins));
  }
  if (target === null) return { ...base, target: null, why: `this release has no ${name} model set for ${platform}` };
  if (target.nodeAbi != null && `${target.nodeAbi}` !== process.versions.modules) return { ...base, target: null, why: `the ${name} model set is built for Node ABI ${target.nodeAbi}; this Node is ABI ${process.versions.modules}` };
  const files = new Map();
  for (const pin of Array.isArray(target.files) ? target.files : []) {
    const mode = /^(?:0644|0755)$/u.test(`${pin?.mode}`) ? Number.parseInt(pin.mode, 8) : null;
    if (!normalPath(pin?.path) || pin.type !== 'file' || !Number.isSafeInteger(pin.bytes) || pin.bytes < 0 || !/^[0-9a-f]{64}$/u.test(`${pin.sha256}`) || mode === null || files.has(pin.path))
      throw Object.assign(new Error(`vendor/models/${name}.json pins an entry this engine does not accept: ${`${pin?.path}`.slice(0, 120)}`), { code: 'manifest_invalid' });
    files.set(pin.path, { bytes: pin.bytes, sha256: pin.sha256, mode });
  }
  if (files.size === 0) throw Object.assign(new Error(`vendor/models/${name}.json pins no file for ${platform}`), { code: 'manifest_invalid' });
  return { ...base, target: { files }, why: null };
}

// ---- the selector ----

// Before 0.10.11 a scan selector recorded only the digest of the manifest, including its release label.
const LEGACY_SCAN_MANIFESTS = new Set([
  '59c55ef28e17cb345fbcdb983eac87393a2c937fab1e0ad9f98fc55ae85a508e', // 0.10.8
  '395c3711e1d0c729bdf7b5bedf30772f71207d58ddd4d19f566050eaf17945c8', // 0.10.9
  '39043e30996e89d6d2ce090e3092b9b01cbfc1c44716cc39f7ec7f7d1ce2f187', // 0.10.10
]);
const LEGACY_SCAN_PINS = '030579bbc6445cbb7cc04af0f042d621e64d976808cd1cabf9ab50fbcd936c56';

function selectorMatches(current, manifest) {
  if (current.manifest === manifest.digest) return true;
  if (manifest.name !== 'scan' || !/^[0-9a-f]{64}$/u.test(current.manifest)) return false;
  if (current.pinSetSha256 !== undefined) return current.pinSetSha256 === manifest.pinSetSha256;
  return LEGACY_SCAN_MANIFESTS.has(current.manifest) && manifest.pinSetSha256 === LEGACY_SCAN_PINS;
}

// { absent: true } | { bad: why } | { generation, previous, manifest, pinSetSha256? }
function readCurrent(folder, name) {
  let fd;
  try { fd = fs.openSync(path.join(folder, 'current'), READ_FLAGS); }
  catch (error) { return error?.code === 'ENOENT' ? { absent: true } : { bad: `its selection cannot be opened (${said(error)})` }; }
  try {
    const seen = fs.fstatSync(fd);
    if (!seen.isFile() || seen.size > SELECTOR_MAX) return { bad: 'its selection is not a small regular file' };
    const room = Buffer.alloc(SELECTOR_MAX), got = fs.readSync(fd, room, 0, SELECTOR_MAX, 0);
    const doc = JSON.parse(room.subarray(0, got).toString('utf8'));
    if (doc?.schema !== 'apc-models-current.v1' || doc.set !== name || !/^[0-9a-f]{12}$/u.test(`${doc.generation}`)) return { bad: 'its selection is not one this engine wrote' };
    return { generation: doc.generation, previous: /^[0-9a-f]{12}$/u.test(`${doc.previous}`) ? doc.previous : null, manifest: `${doc.manifest}`, pinSetSha256: doc.pinSetSha256 };
  } catch (error) { return { bad: `its selection cannot be read (${said(error)})` }; }
  finally { try { fs.closeSync(fd); } catch { /* closed */ } }
}

// ---- verification of one generation against its pins ----

// Every entry under `dir`, by its own kind (no link is followed): { files: Map(rel -> lstat), other: why | null }. A
// file with a second name somewhere (a hard link) is not a file of the generation's own: another name could change it.
function walk(dir) {
  const files = new Map();
  let other = null;
  const visit = (at, base) => {
    for (const entry of fs.readdirSync(at, { withFileTypes: true })) {
      const leaf = `${entry.name}`, rel = base ? `${base}/${leaf}` : leaf, full = path.join(at, leaf);
      const seen = fs.lstatSync(full, { bigint: true });
      if (seen.isDirectory()) visit(full, rel);
      else if (seen.isFile() && seen.nlink === 1n) files.set(rel, seen);
      else other ??= seen.isFile() ? `${rel} is a hard link` : `${rel} is not a regular file`;
    }
  };
  visit(dir, '');
  return { files, other };
}
// The store's own folders, from `<stateRoot>/models` down to `dir`: each a real folder (not a link) of this user. What
// lies above the store is the person's choice of place and is not judged. null, or why not.
function storeChainFault(root, dir) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const base = path.join(root, 'models'), rel = path.relative(base, dir);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return 'the folder is not inside the model store';
  let at = base;
  for (const part of ['', ...rel.split(path.sep).filter(Boolean)]) {
    at = part ? path.join(at, part) : at;
    let seen;
    // (the reason first, then the path: a long path must never cut the reason off a bounded message)
    try { seen = fs.lstatSync(at); } catch (error) { return error?.code === 'ENOENT' ? null : `a store folder cannot be read (${said(error)}): ${at}`; }
    if (!seen.isDirectory()) return `a link or a file stands where a store folder of its own must be: ${at}`;
    if (uid !== null && seen.uid !== uid) return `a store folder belongs to another user: ${at}`;
  }
  return null;
}
const identityOf = seen => `${seen.dev}:${seen.ino}:${seen.size}:${seen.mtimeNs}:${seen.ctimeNs}:${seen.mode}`;
// Reads at most the pinned bytes and one more through ONE no-follow descriptor whose own word on kind, size and mode is
// checked first; the hash is of what was read.
async function fileMatches(full, pin, packageStat) {
  let handle = null;
  try {
    handle = await fs.promises.open(full, READ_FLAGS);
    const seen = await handle.stat({ bigint: true });
    if (!seen.isFile()) return 'is not a regular file';
    if (seen.nlink !== 1n) return 'is a hard link';
    if (seen.size !== BigInt(pin.bytes)) return `is ${seen.size} bytes, not the pinned ${pin.bytes}`;
    const mode = Number(seen.mode & 0o777n);
    if (packageStat) {
      if (identityOf(seen) !== identityOf(packageStat)) return 'changed while it was being checked';
      if (mode & 0o002) return `has mode ${mode.toString(8)}: anyone can change it`;
      if (!(mode & 0o444)) return `has mode ${mode.toString(8)}: it has no read permission`;
    } else if (mode !== pin.mode) return `has mode ${mode.toString(8)}, not the pinned ${pin.mode.toString(8)}`;
    const hash = createHash('sha256'), room = Buffer.allocUnsafe(Math.min(CHUNK, pin.bytes + 1));
    let got = 0;
    for (;;) {
      const { bytesRead } = await handle['read'](room, 0, Math.min(room.length, pin.bytes - got + 1), got);
      if (bytesRead === 0) break;
      got += bytesRead;
      if (got > pin.bytes) return 'is longer than its pin';
      hash.update(room.subarray(0, bytesRead));
    }
    if (got !== pin.bytes) return 'is shorter than its pin';
    return hash.digest('hex') === pin.sha256 ? null : 'does not have the pinned sha256';
  } catch (error) { return `cannot be read (${said(error)})`; }
  finally { await handle?.close().catch(() => {}); }
}
// Check membership before consulting the cache. Keep the identities of the directory and every file,
// so a package replaced during an asynchronous hash is checked again before being handed to a reader.
function directorySnapshot(dir, manifest, packaged) {
  const label = packaged ? 'its package folder' : 'its generation';
  try {
    const top = fs.lstatSync(dir, { bigint: true });
    if (!top.isDirectory()) return { why: `${label} is not a folder` };
    const { files, other } = walk(dir);
    if (other !== null) return { why: other };
    for (const rel of manifest.target.files.keys()) if (!files.has(rel)) return { why: `${rel} is missing` };
    for (const rel of files.keys()) if (!manifest.target.files.has(rel)) return { why: `${rel} is not one of the set's files` };
    const identities = [identityOf(top)];
    for (const rel of manifest.target.files.keys()) identities.push(identityOf(files.get(rel)));
    return { files, identity: identities.join('\n') };
  } catch (error) { return { why: `${label} cannot be read (${said(error)})` }; }
}

const verified = new Map();
async function generationFault(dir, manifest, { rehash = false, key = null, packaged = false } = {}) {
  const snapshot = directorySnapshot(dir, manifest, packaged);
  if (snapshot.why) return snapshot.why;
  if (!rehash && key !== null && verified.get(key) === snapshot.identity) return null;
  verified.delete(key);
  for (const [rel, pin] of manifest.target.files) {
    const fault = await fileMatches(path.join(dir, rel), pin, packaged ? snapshot.files.get(rel) : null);
    if (fault !== null) return `${rel} ${fault}`;
  }
  if (packaged) {
    const folder = packagedScanDirectory();
    if (!folder || folder.why) return folder?.why ?? 'its package folder disappeared while it was being checked';
    const after = directorySnapshot(dir, manifest, packaged);
    if (after.why || after.identity !== snapshot.identity) return after.why ?? 'its package changed while it was being checked';
  }
  if (key !== null) verified.set(key, snapshot.identity);
  return null;
}

// ---- what a READER calls ----

// The installer uses only the store, including its checks on either side of publication.
async function resolveStoreSet(name, { env = process.env, stateRoot = null, rehash = false } = {}, manifest = readManifest(name)) {
  const row = { set: name, feature: manifest.feature, platform: manifest.platform, ...(name === 'scan' ? { source: 'store' } : {}) };
  if (manifest.target === null) return { ...row, state: 'unsupported', generation: null, dir: null, why: manifest.why };
  const folder = setFolder(await modelsStateRoot({ env, stateRoot }), name), current = readCurrent(folder, name);
  if (current.absent) return { ...row, state: 'missing', generation: null, dir: null, why: `the ${name} model set is not installed (apc models install)` };
  if (current.bad) return { ...row, state: 'damaged', generation: null, dir: null, why: current.bad };
  const dir = path.join(folder, 'generations', current.generation), found = { ...row, generation: current.generation, dir };
  const chain = storeChainFault(path.dirname(path.dirname(folder)), dir);
  if (chain !== null) return { ...found, state: 'damaged', dir: null, why: chain };
  if (!selectorMatches(current, manifest)) return { ...found, state: 'damaged', dir: null, why: `the installed ${name} model set is not the one this engine pins (apc models install)` };
  const fault = await generationFault(dir, manifest, { rehash, key: `${folder}|${manifest.digest}|${current.generation}` });
  return fault === null ? { ...found, state: 'ready', why: null } : { ...found, state: 'damaged', dir: null, why: fault };
}

// Only a genuinely absent directory permits falling through to the store. Do not follow a link even in the
// package-owned parents of scan/. The install prefix above this package belongs to the package manager.
// 1.0.0 (the owner, 16 Dec 2026: the models come with the release): one portable package carries each supported
// platform's set in its own folder, scan-<platform>/, chosen by this machine's platform. A platform packet's scan/ is
// still preferred; the same absent-only rule applies to each candidate in turn.
export const packagedScanCandidates = (platform = modelsPlatform()) => ['scan', `scan-${platform}`];
function packagedScanDirectory() {
  for (const name of packagedScanCandidates()) {
    const found = packagedScanAt(path.join(MANIFEST_DIR, name));
    if (found !== null) return found;
  }
  return null;
}
function packagedScanAt(dir) {
  for (const folder of [path.dirname(MANIFEST_DIR), MANIFEST_DIR, dir]) {
    try {
      if (!fs.lstatSync(folder).isDirectory()) return { dir, why: `${folder} is not a regular directory` };
    } catch (error) {
      if (error?.code === 'ENOENT') return null;
      return { dir, why: `its package folder cannot be inspected (${said(error)}): ${folder}` };
    }
  }
  return { dir, why: null };
}

// The scan reader and commands select the same verified source. A named root keeps the legacy verifier's
// package scope, generation binding and diagnostics. Only store selections have generation IDs.
export async function resolveSet(name, { env = process.env, stateRoot = null, rehash = false, scanPlatform } = {}) {
  const options = { env, stateRoot, rehash };
  if (name !== 'scan') return resolveStoreSet(name, options);
  const named = env.APC_SCAN_MODEL_ROOT || env.APC_TEST_SCAN_MODEL_ROOT;
  if (named) {
    const platform = scanPlatform ?? modelsPlatform();
    const row = { set: name, feature: 'document-scan', platform, source: 'named', generation: null, dir: null };
    const { resolveNamedScanModel } = await import('./apc-document-scan-host.mjs');
    const result = await resolveNamedScanModel(named, platform, { rehash });
    if (result.dir) return { ...row, ...result, state: 'ready', why: null };
    const state = result.code === 'absent' ? 'missing' : result.code === 'unsupported' ? 'unsupported' : 'damaged';
    return { ...row, ...result, state, why: result.said };
  }
  const packaged = packagedScanDirectory();
  const source = packaged ? 'package' : 'store';
  let manifest;
  try { manifest = readManifest(name); }
  catch (error) {
    return { set: name, feature: 'document-scan', platform: modelsPlatform(), source, generation: null,
      state: 'damaged', dir: null, why: said(error) };
  }
  if (source === 'store') return resolveStoreSet(name, options, manifest);
  const row = { set: name, feature: manifest.feature, platform: manifest.platform, source, generation: null, dir: null };
  if (!manifest.target) return { ...row, state: 'unsupported', why: manifest.why };
  const { dir } = packaged;
  const fault = packaged.why ?? await generationFault(dir, manifest, { rehash, key: `package|${dir}|${manifest.digest}`, packaged: true });
  return fault === null ? { ...row, dir, state: 'ready', why: null } : { ...row, state: 'damaged', why: fault };
}

// ---- the sealed bundle ----

const packageVersion = () => JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, 'package.json'), 'utf8')).version;
export const bundleName = (platform = modelsPlatform()) => `apc-models-${platform}.tar`;
function adjacentBundle() {
  const beside = path.dirname(PACKAGE_ROOT), platform = modelsPlatform();
  const stable = path.join(beside, bundleName(platform));
  try { fs.lstatSync(stable); return stable; }
  catch (error) { if (error?.code !== 'ENOENT') return stable; }
  const legacy = path.join(beside, `apc-models-${packageVersion()}-${platform}.tar`);
  return fs.existsSync(legacy) ? legacy : stable;
}
function fileSha256(file) {
  const fd = fs.openSync(file, 'r'), hash = createHash('sha256'), room = Buffer.allocUnsafe(CHUNK);
  try { for (;;) { const got = fs.readSync(fd, room, 0, CHUNK, null); if (got === 0) break; hash.update(room.subarray(0, got)); } }
  finally { fs.closeSync(fd); }
  return hash.digest('hex');
}
// The tar's own seal, where a SHA256SUMS beside it lists it: its line must be the tar's hash.
function sealFault(tar) {
  let sums;
  try { sums = fs.readFileSync(path.join(path.dirname(tar), 'SHA256SUMS'), 'utf8'); } catch { return null; }
  const line = sums.split('\n').map(row => /^([0-9a-f]{64})\s+\*?(.+)$/u.exec(row.trim())).find(found => found && found[2] === path.basename(tar));
  if (!line) return null;
  return fileSha256(tar) === line[1] ? null : 'the bundle is not the file its SHA256SUMS line names';
}
const KIND = { 1: 'a hard link', 2: 'a symbolic link', 3: 'a device', 4: 'a device', 5: 'a folder entry', 6: 'a FIFO' };
// One set's members out of a plain ustar file into `stage`, bounded by its pins: a member the set does not pin, one that
// is not a regular file, a path that is not written the way it is pinned, a second copy, a size other than the pinned
// one, a body cut short or a hash other than the pinned one is refused, and nothing of it is trusted.
function stageFromTar(tar, name, manifest, stage) {
  const fd = fs.openSync(tar, 'r'), head = Buffer.alloc(512), room = Buffer.allocUnsafe(CHUNK), done = new Set();
  try {
    for (let at = 0; ; ) {
      const got = fs.readSync(fd, head, 0, 512, at);
      if (got === 0) break;
      if (got < 512) throw new Error('the bundle is cut short');
      if (head.every(byte => byte === 0)) break;
      const text = (from, to) => { const cut = head.subarray(from, to), end = cut.indexOf(0); return cut.subarray(0, end < 0 ? cut.length : end).toString('utf8'); };
      const prefix = text(345, 500), member = prefix ? `${prefix}/${text(0, 100)}` : text(0, 100);
      const size = Number.parseInt(text(124, 136).trim() || '0', 8), kind = text(156, 157) || '0';
      if (!Number.isSafeInteger(size) || size < 0) throw new Error('the bundle has a member of no readable size');
      const body = at + 512;
      at = body + Math.ceil(size / 512) * 512;
      if (!member.startsWith(`${name}/`)) continue;
      const rel = member.slice(name.length + 1);
      if (kind !== '0') throw new Error(`${member} is ${KIND[kind] ?? 'not a regular file'}`);
      if (!normalPath(rel)) throw new Error(`${member} is not written as a plain path`);
      const pin = manifest.target.files.get(rel);
      if (!pin) throw new Error(`${rel} is not one of the set's files`);
      if (done.has(rel)) throw new Error(`${rel} comes twice`);
      if (size !== pin.bytes) throw new Error(`${rel} is ${size} bytes in the bundle, not the pinned ${pin.bytes}`);
      const full = path.join(stage, rel), hash = createHash('sha256');
      fs.mkdirSync(path.dirname(full), { recursive: true, mode: 0o700 });
      const out = fs.openSync(full, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, pin.mode);
      try {
        for (let left = size; left > 0; ) {
          const piece = fs.readSync(fd, room, 0, Math.min(CHUNK, left), body + (size - left));
          if (piece === 0) throw new Error(`${rel} is cut short in the bundle`);
          hash.update(room.subarray(0, piece));
          writeAll(out, room.subarray(0, piece), size - left);
          left -= piece;
        }
        fs.fchmodSync(out, pin.mode);
        fs.fsyncSync(out);
      } finally { fs.closeSync(out); }
      if (hash.digest('hex') !== pin.sha256) throw new Error(`${rel} does not have the pinned sha256`);
      done.add(rel);
    }
  } finally { fs.closeSync(fd); }
  for (const rel of manifest.target.files.keys()) if (!done.has(rel)) throw new Error(`${rel} is missing from the bundle`);
}
// The same from a FOLDER laid out as the set is (its pinned paths directly beneath it): the legacy source of the scan alias.
// Every entry under a source folder, by its own kind (no link followed): the regular files' paths, or a fault when the
// folder holds a link, a special file, a hard-linked file, or a file that is not one of `wanted`, or misses one of them.
export function sourceMembership(source, wanted) {
  const found = new Set();
  const visit = (at, base) => {
    for (const entry of fs.readdirSync(at, { withFileTypes: true })) {
      const leaf = `${entry.name}`, rel = base ? `${base}/${leaf}` : leaf, seen = fs.lstatSync(path.join(at, leaf));
      // (what a nested folder holds is judged as strictly as the top: its fault is the source's fault)
      if (seen.isDirectory()) { const inner = visit(path.join(at, leaf), rel); if (inner) return inner; continue; }
      if (!seen.isFile()) return `${rel} in the source is not a regular file`;
      if (seen.nlink !== 1) return `${rel} in the source is a hard link`;
      if (!wanted.has(rel)) return `${rel} in the source is not one of the set's files`;
      found.add(rel);
    }
    return null;
  };
  let fault;
  try {
    const top = fs.lstatSync(source);
    if (!top.isDirectory()) return `the source ${source} is not a folder`;
    fault = visit(source, '');
  } catch (error) { return `the source cannot be read (${said(error)})`; }
  if (fault) return fault;
  for (const rel of wanted) if (!found.has(rel)) return `${rel} is missing from the source`;
  return null;
}
function stageFromFolder(source, manifest, stage) {
  const fault = sourceMembership(source, new Set(manifest.target.files.keys()));
  if (fault !== null) throw new Error(fault);
  for (const [rel, pin] of manifest.target.files) {
    const from = path.join(source, rel), full = path.join(stage, rel);
    let fd;
    try { fd = fs.openSync(from, READ_FLAGS); } catch (error) { throw new Error(`${rel} cannot be read from the source (${said(error)})`); }
    try {
      const seen = fs.fstatSync(fd);
      if (!seen.isFile() || seen.size !== pin.bytes) throw new Error(`${rel} in the source is not the pinned file`);
      const bytes = Buffer.allocUnsafe(pin.bytes + 1);
      let got = 0;
      for (;;) { const piece = fs.readSync(fd, bytes, got, bytes.length - got, got); if (piece === 0) break; got += piece; if (got === bytes.length) break; }
      if (got !== pin.bytes || sha256(bytes.subarray(0, got)) !== pin.sha256) throw new Error(`${rel} in the source does not have the pinned sha256`);
      fs.mkdirSync(path.dirname(full), { recursive: true, mode: 0o700 });
      const out = fs.openSync(full, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, pin.mode);
      try { writeAll(out, bytes.subarray(0, got)); fs.fchmodSync(out, pin.mode); fs.fsyncSync(out); } finally { fs.closeSync(out); }
    } finally { fs.closeSync(fd); }
  }
}

// ---- publication ----

// Every byte of `bytes` written at `fd` from position 0, or an error: a write that came back short is written on, and
// one that wrote nothing fails. Nothing is linked or renamed into place before its file was written whole.
function writeAll(fd, bytes, at = 0) {
  for (let done = 0; done < bytes.length; ) {
    const wrote = fs.writeSync(fd, bytes, done, bytes.length - done, at + done);
    if (!(wrote > 0)) throw Object.assign(new Error('a write stopped short'), { code: 'EIO' });
    done += wrote;
  }
}
// A folder's entries made durable. An error the file system gives (EIO, ENOSPC, a read-only volume) is thrown; a file
// system that has no such operation for folders (EINVAL, ENOTSUP) is not an error.
const NO_FOLDER_SYNC = new Set(['EINVAL', 'ENOTSUP', 'EOPNOTSUPP', 'EISDIR', 'EBADF']);
function syncFolder(dir) {
  if (process.platform === 'win32') return;
  let fd;
  try { fd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY); fs.fsyncSync(fd); }
  catch (error) { if (!NO_FOLDER_SYNC.has(error?.code)) throw error; }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } } }
}
// A folder made with every missing parent, each one made durable in ITS parent as it is made (mkdir -p alone leaves new
// folders that a power loss can take away with what is put in them).
// `base`: the highest folder that is the store's own (models/): from it down to `dir`, the parent of every folder is
// synced on EVERY call, not only when this call made the folder (a retry after a sync that failed must not report a
// durable install it cannot know is one).
function makeDurableFolder(dir, base = dir) {
  const made = fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  // (from `base`, or from the highest folder this call made if that is above it, e.g. the state root itself on a
  // first install: the parent of each of those is synced too)
  const top = typeof made === 'string' && path.resolve(made).length < path.resolve(base).length ? path.resolve(made) : path.resolve(base);
  const chain = [];
  for (let at = path.resolve(dir); at.length >= top.length; at = path.dirname(at)) chain.push(at);
  for (const at of chain.reverse()) syncFolder(path.dirname(at));
}
// A small record read through one descriptor that follows no link and does not wait on a pipe, never more than `max`
// bytes: null when it is not there, not a regular file, too long, or unreadable.
function readSmall(file, max = 4_096) {
  let fd;
  try {
    fd = fs.openSync(file, READ_FLAGS);
    const seen = fs.fstatSync(fd);
    if (!seen.isFile() || seen.size > max) return null;
    const room = Buffer.alloc(max), got = fs.readSync(fd, room, 0, max, 0);
    return room.subarray(0, got).toString('utf8');
  } catch { return null; }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } } }
}
const alive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error?.code !== 'ESRCH'; } };
// The moment a process began, as the system tells it (what tells a writer from another process that was later given its
// pid); null where that cannot be learned.
function bornOf(pid) {
  try {
    if (process.platform === 'linux') { const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'); return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] ?? null; }
    if (process.platform === 'darwin') return execFileSync('ps', ['-o', 'lstart=', '-p', `${pid}`], { encoding: 'utf8', timeout: 5_000, stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null;
  } catch { /* not known */ }
  return null;
}
// A name in the set's folder taken WITH its record, in one step: the record is written to a file of this claim's own and
// LINKED to the name (a link fails where the name is taken), so the name never stands with no record. true when taken,
// false when it is taken already; throws on anything else.
function claimName(folder, name, text) {
  const claim = path.join(folder, `.claim-${randomBytes(8).toString('hex')}`);
  // (removed afterwards only when THIS call made it: a name that was somehow taken already is never removed)
  let made = false;
  try {
    const fd = fs.openSync(claim, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    made = true;
    try { writeAll(fd, Buffer.from(text, 'utf8')); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    try { fs.linkSync(claim, name); return true; }
    catch (error) { if (error?.code === 'EEXIST') return false; throw error; }
  } finally { if (made) { try { fs.unlinkSync(claim); } catch { /* gone */ } } }
}
// A writer's record as it stands under a name: { id, pid, born } | null (no such file, or not a record).
function writerAt(name) {
  try {
    const text = readSmall(name);
    if (text === null) return null;
    const held = JSON.parse(text);
    return held !== null && typeof held === 'object' && /^[0-9a-f]{12}$/u.test(`${held.id}`) && Number.isSafeInteger(held.pid) && held.pid > 0 ? held : null;
  } catch { return null; }
}
// Gone only on a confirmed answer: no such process, or that pid began at another moment than the record says.
function writerGone(held) {
  if (!alive(held.pid)) return true;
  const born = bornOf(held.pid);
  return typeof held.born === 'string' && born !== null && born !== held.born;
}
const writerRecord = () => JSON.stringify({ id: randomBytes(6).toString('hex'), pid: process.pid, born: bornOf(process.pid) });
// A DEAD writer's lock is removed by ONE process: whoever takes the takeover name made for that dead writer (no second
// process can, for that writer, ever). The winner removes the lock only while it still is that writer's. A takeover
// whose own maker died is taken over the same way, one name deeper.
function takeOverLock(folder, lock, dead) {
  const names = [];
  let chain = dead.id;
  // (Each turn either wins a name, finds a LIVE reclaimer at work, or passes one dead reclaimer's name: it ends.)
  for (;;) {
    const token = path.join(folder, `.writer-takeover-${chain.length <= 150 ? chain : sha256(chain)}`);
    names.push(token);
    let won;
    try { won = claimName(folder, token, writerRecord()); } catch { return; }
    if (!won) {
      const other = writerAt(token);
      if (other === null || !writerGone(other)) return;   // a live reclaimer is at work (or has just finished)
      chain = `${chain}-${other.id}`;
      continue;
    }
    try { if (writerAt(lock)?.id === dead.id) fs.unlinkSync(lock); }
    catch { /* the next try says what stands there */ }
    finally { for (const name of names.reverse()) { try { fs.unlinkSync(name); } catch { /* gone */ } } }
    return;
  }
}
// The per-set writer lock: the name `.writer`, taken with its record ({ id, pid, born }) in one step. Resolves a release
// function, or throws when the lock is still held after `waitMs`.
async function writerLock(folder, waitMs = 60_000) {
  const lock = path.join(folder, '.writer'), until = Date.now() + waitMs, mine = writerRecord();
  for (;;) {
    if (claimName(folder, lock, mine)) return () => { try { if (readSmall(lock) === mine) fs.unlinkSync(lock); } catch { /* gone */ } };
    const released = !fs.existsSync(lock), held = released ? null : writerAt(lock);
    if (held !== null && writerGone(held)) takeOverLock(folder, lock, held);
    if (Date.now() >= until) throw new Error(held !== null || released ? 'another install of this model set is still running' : `the model set's lock (${lock}) names no install; remove it if none is running`);
    await new Promise(resolve => { setTimeout(resolve, released ? 0 : 100); });
  }
}
// Installs ONE set from `source` ({ tar } or { folder }): 'already' when what is selected is verified; else staged,
// verified, made durable, published, read back. Throws with one sentence when it cannot; the selection that stood then
// still stands. A publication whose last step (the set folder's own sync) the file system refused is reported as
// installed but `unconfirmed`: it may not survive a power loss.
async function installSet(name, manifest, root, source) {
  const key = { env: {}, stateRoot: root };
  const folder = setFolder(root, name);
  const readyRow = found => ({ state: 'already', generation: found.generation, dir: found.dir });
  const first = await resolveStoreSet(name, key);
  if (first.state === 'ready') return readyRow(first);
  // The store's own folders are checked BEFORE anything is made in them (a linked models folder never receives a new
  // set folder), again once they are made, and again under the lock. Folders the store needs are durable in their
  // parents on every install: a selection must not survive a power loss whose own folder did not.
  const generationsPath = path.join(folder, 'generations');
  const early = storeChainFault(root, generationsPath);
  if (early !== null) throw new Error(early);
  makeDurableFolder(folder, path.join(root, 'models'));
  const chain = storeChainFault(root, generationsPath);
  if (chain !== null) throw new Error(chain);
  const release = await writerLock(folder);
  try {
    // (looked at again under the lock: another install may have finished it)
    const again = await resolveStoreSet(name, key);
    if (again.state === 'ready') return readyRow(again);
    const before = readCurrent(folder, name), id = randomBytes(6).toString('hex');
    const generations = path.join(folder, 'generations'), stage = path.join(folder, `.stage-${id}`), generation = path.join(generations, id);
    // Nothing is removed that this run did not make (routing seat's ruling, 28 Nov 2026, round 5): no published
    // generation, no earlier run's stage or selection. A generation a reader resolved a moment ago is therefore never taken
    // from under it, and a store that is not what it should be is never cleaned into shape. Older generations stay; a later
    // release prunes them. (The only removals: this run's own stage when it fails, and this run's own unpublished generation
    // when its selection could not be put in place.)
    // The store's own folders are checked before anything is written into them, the generations folder included.
    const generationsChain = storeChainFault(root, generations);
    if (generationsChain !== null) throw new Error(generationsChain);
    fs.mkdirSync(stage, { mode: 0o700 });
    let renamed = false;
    try {
      if (source.tar) stageFromTar(source.tar, name, manifest, stage); else stageFromFolder(source.folder, manifest, stage);
      const fault = await generationFault(stage, manifest, { rehash: true });
      if (fault !== null) throw new Error(fault);
      // Durable in publication order: every file was synced as it was written; then every folder of the stage, deepest
      // first, the stage itself, and only then is it renamed into place and the folder holding it synced.
      const dirs = new Set([stage]);
      for (const rel of manifest.target.files.keys()) for (let at = path.dirname(path.join(stage, rel)); at.length > stage.length; at = path.dirname(at)) dirs.add(at);
      for (const dir of [...dirs].sort((a, b) => b.length - a.length)) syncFolder(dir);
      makeDurableFolder(generations, path.join(root, 'models'));
      fs.renameSync(stage, generation);
      renamed = true;
      syncFolder(generations);
    } catch (error) {
      // (this run's own work, and only it: the stage, or, once renamed, the unpublished generation it became)
      fs.rmSync(renamed ? generation : stage, { recursive: true, force: true });
      throw error;
    }
    const selector = path.join(folder, 'current'), fresh = path.join(folder, `.current-${id}`);
    const text = `${JSON.stringify({ schema: 'apc-models-current.v1', set: name, generation: id, previous: before.generation ?? null, manifest: manifest.digest, pinSetSha256: manifest.pinSetSha256 })}\n`;
    let freshMade = false;
    try {
      const fd = fs.openSync(fresh, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
      freshMade = true;
      try { writeAll(fd, Buffer.from(text, 'utf8')); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      // (the selection is read back BEFORE it replaces the one that stands: a selection cut short never does)
      if (readSmall(fresh) !== text) throw new Error('the new selection did not read back whole');
      fs.renameSync(fresh, selector);
    } catch (error) {
      // (Not published: the selection that stood still stands, and the generation nobody names is taken away again. The
      // temporary selection is removed only when this run made it: a name taken already is someone else's file.)
      if (freshMade) fs.rmSync(fresh, { force: true });
      fs.rmSync(generation, { recursive: true, force: true });
      throw error;
    }
    let unconfirmed = null;
    try { syncFolder(folder); } catch (error) { unconfirmed = `the file system did not confirm the new selection is durable (${said(error)}); it is in use, and may not survive a power loss: run apc models verify after a restart`; }
    // Read back before anything is reported: what is selected is what was just published, and it verifies.
    if (readSmall(selector) !== text) throw new Error('the selection read back is not the one just published');
    const after = await resolveStoreSet(name, { ...key, rehash: true });
    if (after.state !== 'ready') throw new Error(after.why ?? 'the published set does not verify');
    return { state: 'installed', generation: id, dir: after.dir, ...(unconfirmed ? { unconfirmed: true, why: unconfirmed } : {}) };
  } finally { release(); }
}

// ---- install / verify / status ----

const rowOf = found => ({ set: found.set, feature: found.feature, state: found.state, ...(found.source ? { source: found.source } : {}), generation: found.generation ?? null, ...(found.why ? { why: found.why } : {}) });
// { ok, platform, sets: [{ set, feature, state: 'installed' | 'already' | 'failed' | 'unsupported', generation, error? }], incomplete: [...] }
// (`flat`: `from` is a folder that holds ONE set's files directly, as a generation does; else a folder is laid out as the tar is.)
export async function installSets({ from = null, env = process.env, stateRoot = null, sets = null, flat = false } = {}) {
  const root = await modelsStateRoot({ env, stateRoot }), platform = modelsPlatform(), names = sets ?? knownSets();
  let source = null, bundleFault = null;
  const given = from ? path.resolve(from) : adjacentBundle();
  try { source = fs.statSync(given).isDirectory() ? { folder: given } : { tar: given }; }
  catch { bundleFault = from ? `the model bundle ${given} cannot be read` : `no model bundle was found beside the engine (${given}); give one with --from <the apc-models .tar>`; }
  if (source?.tar) bundleFault = sealFault(source.tar);
  const rows = [];
  for (const name of names) {
    let manifest;
    try { manifest = readManifest(name); } catch (error) { rows.push({ set: name, feature: name, state: 'failed', generation: null, error: said(error) }); continue; }
    if (manifest.target === null) { rows.push({ set: name, feature: manifest.feature, state: 'unsupported', generation: null, why: manifest.why }); continue; }
    try {
      if (bundleFault !== null) {
        // (a set that is already installed and verified needs no bundle)
        const found = await resolveStoreSet(name, { env: {}, stateRoot: root });
        if (found.state !== 'ready') throw new Error(bundleFault);
        rows.push({ set: name, feature: manifest.feature, state: 'already', generation: found.generation, dir: found.dir });
        continue;
      }
      rows.push({ set: name, feature: manifest.feature, ...await installSet(name, manifest, root, source.folder ? { folder: flat ? source.folder : path.join(source.folder, name) } : source) });
    // (a row's reason carries the path it is about: bounded more widely than a short diagnostic, so a deep install folder
    // never cuts the reason or the path off)
    } catch (error) { rows.push({ set: name, feature: manifest.feature, state: 'failed', generation: readCurrent(setFolder(root, name), name).generation ?? null, error: `${error?.code ?? error?.message ?? error}`.slice(0, 600) }); }
  }
  const incomplete = rows.filter(row => row.state === 'failed').map(row => row.set);
  return { ok: incomplete.length === 0, platform, sets: rows, incomplete, ...(bundleFault !== null && incomplete.length > 0 ? { error: bundleFault } : {}) };
}
// Each set looked at afresh (`rehash`: every byte hashed again) or from what is already known.
async function lookSets({ env, stateRoot, sets, rehash }) {
  const rows = [];
  for (const name of sets ?? knownSets()) {
    try { rows.push(rowOf(await resolveSet(name, { env, stateRoot, rehash }))); }
    catch (error) { rows.push({ set: name, feature: name, state: 'damaged', generation: null, why: said(error) }); }
  }
  const incomplete = rows.filter(row => row.state === 'missing' || row.state === 'damaged').map(row => row.set);
  return { ok: incomplete.length === 0, platform: modelsPlatform(), sets: rows, incomplete };
}
export const verifySets = ({ env = process.env, stateRoot = null, sets = null } = {}) => lookSets({ env, stateRoot, sets, rehash: true });
// Whether a set is INSTALLED, and, beside it and apart from it, whether the feature that uses it can run here now
// (`readiness`: the feature's own answer; a verified set on a host that cannot run the feature says both).
const FEATURE_READINESS = {
  'document-scan': async options => { const found = await (await import('./apc-document-scan-host.mjs')).scanReadiness(options); return found === null ? { ready: true } : { ready: false, code: found.code, said: found.said }; },
};
export async function statusSets({ env = process.env, stateRoot = null, sets = null } = {}) {
  const report = await lookSets({ env, stateRoot, sets, rehash: false });
  for (const row of report.sets) {
    const ask = FEATURE_READINESS[row.feature];
    if (!ask || row.state === 'unsupported') continue;
    // (the feature is asked about the same store the set was looked for in)
    try { row.readiness = await ask({ env, stateRoot }); } catch (error) { row.readiness = { ready: false, code: 'unknown', said: said(error) }; }
  }
  return report;
}
// A set as the installer side sees it: { name, feature, files(), install({ from }), verify(), status(), resolve() }.
export function defineSet({ name }) {
  const feature = () => { try { return readManifest(name).feature; } catch { return name; } };
  return { name, get feature() { return feature(); },
    files: () => { const { target } = readManifest(name); return target === null ? [] : [...target.files].map(([file, pin]) => ({ path: file, type: 'file', bytes: pin.bytes, sha256: pin.sha256, mode: `0${pin.mode.toString(8)}` })); },
    install: options => installSets({ ...options, sets: [name] }), verify: options => verifySets({ ...options, sets: [name] }),
    status: options => statusSets({ ...options, sets: [name] }), resolve: options => resolveSet(name, options) };
}

// ---- apc models install | verify | status ----

// MODELS0108, unchanged for the bundle sets; NEMOTRONLANE (round 2, M5) adds the one name that is not a set:
// `nemotron` — the optional table-reader component (~9 GB, consent-first: --dry-run states the size, --yes
// consents to the fetch; without it the command asks and installs nothing). Bundle verbs keep their shape
// (verify and status take no name, exactly as before; only install names what it installs).
// 1.0.5: `apc models install` alone installs the default models (scan set and challenge solver).
const USAGE = 'usage: apc models install [set | nemotron] [--from <the apc-models .tar>] [--dry-run] [--yes] [--json] | apc models verify [--json] | apc models status [--json]';
export async function runModelsCli(argv, { write = text => process.stdout.write(text), warn = text => process.stderr.write(text), env = process.env } = {}) {
  const [verb, ...rest] = argv, json = rest.includes('--json'), dry = rest.includes('--dry-run'), yes = rest.includes('--yes');
  const at = rest.indexOf('--from'), from = at >= 0 ? rest[at + 1] : null;
  const words = rest.filter((word, k) => word !== '--json' && word !== '--dry-run' && word !== '--yes' && word !== '--from' && !(at >= 0 && k === at + 1));
  const name = words[0] ?? null, strange = words.slice(1);
  if (!['install', 'verify', 'status'].includes(verb) || strange.length > 0 || (at >= 0 && !from) || (verb !== 'install' && (at >= 0 || name !== null))
    || (dry && (verb !== 'install' || name !== 'nemotron')) || (yes && (verb !== 'install' || name !== 'nemotron')) || (dry && yes)) { warn(`${USAGE}\n`); return 2; }
  // (the one name that is not a set: the optional table-reader component, its own installer and words)
  if (name === 'nemotron') {
    if (verb !== 'install' || from !== null) { warn(`${USAGE}\n`); return 2; }
    const inst = await import('./apc-document-nemotron-install.mjs');
    const root = inst.nemotronComponentRoot(env);
    if (dry || !yes) {
      const said = await inst.installNemotron({ root, dryRun: true });
      write(`${said.said}\n`);
      write(dry ? `destination: ${root} (nothing is fetched or written by a dry run)\n`
        : `pass --yes to install it into ${root}; nothing is fetched without it\n`);
      return 0;
    }
    const fetcher = inst.nemotronFetcher({ log: line => write(`${line}\n`) });
    if (fetcher === null) { warn(`this engine pins no vendor manifest for the second table reader (vendor/models/nemotron.json is absent or not the compiled pin in apc-document-pins.mjs), so nothing may be fetched into it\n`); return 1; }
    const report = await inst.installNemotron({ root, consent: true, fetcher, log: line => write(`${line}\n`) });
    if (report?.ok === true) { write(`nemotron: installed (${report.files} files, ${(report.bytes / 1024 / 1024 / 1024).toFixed(1)} GiB, ${report.venv})\n`); return 0; }
    warn(`nemotron: not installed: ${report?.error ?? 'unknown refusal'}\n`);
    return 1;
  }
  let report;
  // 1.0.5: `apc models install` with no name and no bundle is the default install, fetched: the scan set and the challenge
  // solver (src/apc-default-models.mjs), each kept only on its pins. --from keeps the offline bundle install as before.
  if (verb === 'install' && name === null && from === null) {
    const { installDefaultModels, DEFAULT_MODELS_SIZE, NEMOTRON_OFFER } = await import('./apc-default-models.mjs');
    write(`Installing the default models (${DEFAULT_MODELS_SIZE}): the document scan set and the challenge solver.\n`);
    const done = await installDefaultModels({ env, log: line => write(`${line}\n`) });
    if (json) write(`${JSON.stringify(done)}\n`);
    else for (const row of done.sets) write(`${row.set}: ${row.state}${row.error ? `: ${row.error}` : row.why ? `: ${row.why}` : ''}\n`);
    write(`${NEMOTRON_OFFER}\n`);
    return done.ok ? 0 : 1;
  }
  // (verify and status take no name — install is the verb that names what it installs)
  try { report = verb === 'install' ? await installSets({ from, env, ...(name !== null ? { sets: [name] } : {}) }) : verb === 'verify' ? await verifySets({ env }) : await statusSets({ env }); }
  catch (error) { report = { ok: false, platform: modelsPlatform(), sets: [], incomplete: [], error: said(error) }; }
  // (status carries the optional table-reader component as one more row — its absence is a normal state,
  // never an incomplete one, so it never touches the report's ok or exit code)
  if (verb === 'status') {
    // 1.0.5: the challenge solver's store is a default set too; its row says the classifiers in use.
    try {
      const solver = (await import('./apc-default-models.mjs')).solverStatusRow({ env });
      report.sets.push(solver);
      if (solver.state !== 'ready') { report.ok = false; report.incomplete.push('solver'); }
    } catch { /* its own row, or none */ }
    try {
      const nemotron = (await import('./apc-document-nemotron-install.mjs')).nemotronStatus({ env });
      report.sets.push(nemotron.state === 'missing' ? { ...nemotron, why: 'optional, not installed by default (~9.4 GB with its Python environment): apc models install nemotron states its size and asks first' } : nemotron);
    } catch { /* its own row, or none */ }
  }
  if (json) write(`${JSON.stringify(report)}\n`);
  else {
    for (const row of report.sets) {
      const more = row.error ?? (row.models ? [`classifier ${row.models.grid ?? row.models.clip}`, row.why].filter(Boolean).join('; ') : null) ?? row.why ?? (row.readiness && row.readiness.ready === false ? `installed; the feature cannot run here now: ${row.readiness.said ?? row.readiness.code}` : '');
      write(`${row.set}: ${row.state}${row.source ? ` from ${row.source}` : ''}${row.generation ? ` (${row.generation})` : ''}${more ? `: ${more}` : ''}\n`);
    }
    if (report.error) warn(`${report.error}\n`);
    if (!report.ok && report.incomplete.length > 0) warn(`not complete: ${report.incomplete.join(', ')}\n`);
  }
  return report.ok ? 0 : 1;
}
