// DOCREAD0108: what this release pins for the document readers, as data. Two things, each per platform:
// - the native binding each reader's process must have loaded (the platform package's own build, by version and sha256):
//   both library wrappers fall back silently to a loose binary of another build when their platform package fails to
//   load, so each process checks what it actually mapped before it parses anything (REV2 part 1, 2a, 2b);
// - the scan model's files (the engine's own manifest: the vendor's has no hashes), checked before the model is loaded
//   (REV2 part 3). The model's files differ by platform (its runtime library and its table model).
// Figures: linux-x64-gnu from the worker's clean install (docread-tier3-spike/W5-MEASURES.md, w5/raw/*-sha256.txt);
// darwin-arm64 from the Mac's (SPIKE.md). darwin-x64 has no recorded install yet: its text reader runs unpinned, as it
// did, and it has no scan reader in this release.
import { closeSync, openSync, readFileSync, readSync } from 'node:fs';
import { open } from 'node:fs/promises';
import path from 'node:path';

export const PARSER_BINDINGS = Object.freeze({
  'linux-x64-gnu': Object.freeze({
    text: Object.freeze({ version: '2.19.0', sha256: '937a8fe5fc7e3aa8132adaa923d643b9934cf06d983366e32041b45c64b0a3a4' }),
    scan: Object.freeze({ version: '2.21.4', sha256: 'ec8d60285d56e0cd311528296f097f034a98ca0ed45492479391bdc36942902a' }) }),
  'darwin-arm64': Object.freeze({
    text: Object.freeze({ version: '2.19.0', sha256: '8c173da26303d7b0d74cc830021eb18038e19e5067c8813534ad0543e7e65350' }),
    scan: Object.freeze({ version: '2.21.4', sha256: 'b2f9a9246091d2da9688477eff36bb939b7b5f2524f6badbc0bec13e7ac750f1' }) }),
});

// The scan model's files for each platform it is pinned for:
//   { schema: 'apc-scan-model-manifest.v1', package, version, platform, files: { '<name>': { sha256, bytes } } }.
// ONE source (MODELS0108): the scan set's manifest in the engine package (vendor/models, the file named for the set), whose
// paths are '<package>/<name>'. It is read when a manifest is first asked for: a text reader's process never asks.
let scanManifests = null;
function scanManifestsNow() {
  if (scanManifests !== null) return scanManifests;
  const out = Object.create(null);
  try {
    const doc = JSON.parse(readFileSync(path.join(import.meta.dirname, '..', 'vendor', 'models', ['scan', 'json'].join('.')), 'utf8'));
    for (const [platform, target] of Object.entries(doc?.platforms ?? {})) {
      const files = {};
      let pkg = null, whole = Array.isArray(target?.files) && target.files.length > 0;
      for (const pin of whole ? target.files : []) {
        const cut = `${pin?.path}`.indexOf('/'), top = cut > 0 ? pin.path.slice(0, cut) : null;
        if (top === null || (pkg !== null && pkg !== top) || !/^[0-9a-f]{64}$/u.test(`${pin.sha256}`) || !Number.isSafeInteger(pin.bytes)) { whole = false; break; }
        pkg = top;
        files[pin.path.slice(cut + 1)] = Object.freeze({ sha256: pin.sha256, bytes: pin.bytes });
      }
      // (a platform whose pins are not all of one package's files has no scan reader, rather than part of one)
      if (whole) out[platform] = Object.freeze({ schema: 'apc-scan-model-manifest.v1', package: pkg, version: `${target.model?.version ?? '1.0.0'}`, platform, files: Object.freeze(files) });
    }
  } catch { /* no manifest in this package: no platform has a scan reader */ }
  return scanManifests = out;
}
export const SCAN_MODEL_MANIFESTS = new Proxy({}, {
  get: (_, key) => scanManifestsNow()[key],
  has: (_, key) => key in scanManifestsNow(),
  ownKeys: () => Reflect.ownKeys(scanManifestsNow()),
  getOwnPropertyDescriptor: (_, key) => { const value = scanManifestsNow()[key]; return value === undefined ? undefined : { value, enumerable: true, configurable: true, writable: false }; },
});

// The optional table-reader lane's component (round 2, MUST-FIX 5): unlike the scan set, its weights never ship in
// the engine package — they are fetched, with consent, at install time — so the pin sits one link further out. The
// vendor manifest (vendor/models/nemotron.json, schema apc-nemotron-vendor.v1) names every file a fetch may deliver
// (its bytes and sha256) and the venv's hashed lock (pip --require-hashes), and THAT file is pinned here, compiled
// into this one: the installer reads it and refuses anything whose hash is not this, so a component is published
// only from bytes this engine release named — never from a manifest of the fetch's own making.
export const NEMOTRON_COMPONENT_MANIFEST = Object.freeze({
  name: 'vendor/models/nemotron.json',
  sha256: '04b1a14269ad73b88a694f2b5bede3986f7d9b35013edaed615aad80df6ba7fb',
});

// The platform a reader's pins are looked up under. Linux x64 is 'linux-x64-gnu' only where this process really runs on
// glibc: a process that reports no glibc of its own (musl) is named for what it is, so it is never held against a
// GNU build's hash (it has no pin: the text reader runs unpinned there as on any other platform, and there is no scan reader).
let linuxLibc = null;
function linuxFlavour() {
  if (linuxLibc !== null) return linuxLibc;
  // (Node's own report of the process: a glibc process names its glibc; one that names none runs on another C library.)
  let glibc;
  // (No report, or one that fails: the C library is not known, and an unknown one has no pin and no scan reader.)
  if (typeof process.report?.getReport !== 'function') return linuxLibc = 'unknown';
  try { glibc = process.report.getReport()?.header?.glibcVersionRuntime; } catch { return linuxLibc = 'unknown'; }
  return linuxLibc = typeof glibc === 'string' ? 'gnu' : 'musl';
}
export const readerPlatform = () => (process.platform === 'linux' && process.arch === 'x64' ? `linux-x64-${linuxFlavour()}` : `${process.platform}-${process.arch}`);

// The parser binding THIS process has loaded, checked against the pin for its reader ('text' or 'scan'): the one binding
// loaded, its hash, and the version of the platform package it sits in. No pin for the platform: nothing to check.
// A mismatch is an Error with code 'parser_binding' naming what was found.
//
// Which binding was loaded is seen as it happens: watchBindings() is called by a reader's process BEFORE it imports its
// library, and notes every native module the process then opens (the library's wrapper tries its platform package first
// and a loose binary after it: what is noted is the one that opened). The binding is tens of megabytes, so it is hashed a
// piece at a time: a reader's process never holds a second copy of it. (The hash's module is loaded when the check runs,
// not with this file: a reader's start pays nothing for it.)
const refusal = said => Object.assign(new Error(`the document parser's native module is not the one this release pins (${said}): nothing is parsed with it`), { code: 'parser_binding' });
export function watchBindings() {
  const opened = [], dlopen = process.dlopen;
  process.dlopen = function (module, file, ...rest) {
    const result = dlopen.call(this, module, file, ...rest);
    opened.push(`${file}`);
    return result;
  };
  return () => opened.filter(file => /liteparse[^/]*\.node$/u.test(file));
}
function loadedBinding(reader, opened) {
  const pin = PARSER_BINDINGS[readerPlatform()]?.[reader];
  if (!pin) return null;
  const loaded = [...new Set(opened)];
  if (loaded.length !== 1) throw refusal(loaded.length === 0 ? 'no parser binding is loaded' : 'more than one parser binding is loaded');
  const [file] = loaded;
  let version = null;
  try { version = JSON.parse(readFileSync(path.join(path.dirname(file), 'package.json'), 'utf8')).version ?? null; } catch { version = null; }
  return { pin, file, version };
}
function settle({ pin, file, version }, digest) {
  if (digest !== pin.sha256) throw refusal(`its hash does not match; loaded from ${path.basename(path.dirname(file))}`);
  if (version !== pin.version) throw refusal(`platform package ${version ?? 'unknown'}, not ${pin.version}`);
  return { pinned: true, file };
}
// Checked before anything is parsed (the scan reader's process: it parses nothing until this has returned).
export function assertPinnedBinding(reader, opened) {
  const found = loadedBinding(reader, opened);
  if (!found) return { pinned: false };
  let digest = null;
  try {
    const hash = process.getBuiltinModule('node:crypto').createHash('sha256'), piece = Buffer.allocUnsafe(1 << 20), fd = openSync(found.file, 'r');
    try { for (let read = readSync(fd, piece, 0, piece.length, null); read > 0; read = readSync(fd, piece, 0, piece.length, null)) hash.update(piece.subarray(0, read)); }
    finally { closeSync(fd); }
    digest = hash.digest('hex');
  } catch { digest = null; }
  return settle(found, digest);
}
// The same check as a promise, hashed between the event loop's turns (the text reader's process: its first parse runs in
// the library's own threads meanwhile, and nothing it produced is handed back unless this has resolved).
export async function pinnedBinding(reader, opened) {
  const found = loadedBinding(reader, opened);
  if (!found) return { pinned: false };
  let digest = null;
  try {
    const hash = (await import('node:crypto')).createHash('sha256'), piece = Buffer.allocUnsafe(1 << 18);
    const handle = await open(found.file, 'r');
    try { for (let read = (await handle.read(piece, 0, piece.length, null)).bytesRead; read > 0; read = (await handle.read(piece, 0, piece.length, null)).bytesRead) hash.update(piece.subarray(0, read)); }
    finally { await handle.close(); }
    digest = hash.digest('hex');
  } catch { digest = null; }
  return settle(found, digest);
}
