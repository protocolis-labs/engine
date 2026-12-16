// The Nemotron complement lane's installer (Phase C; round 2, MUST-FIX 5: the engine-side pin). The component
// is OPTIONAL: nothing of it is fetched or checked at read time, ever — the lane simply answers "not installed
// here" until this has published a component. What it publishes is one folder — the pinned weights with their
// manifest (schema apc-nemotron-component.v1) — and it publishes in two ways, with ONE pin behind both (round 3,
// ruling 1: one set of pinned bytes, WHATEVER THE ROUTE — a release has exactly one set, as the scan set has):
//
//   OFFLINE (from: a folder): an owner's copy of the real component, verified against the ENGINE's pin exactly
//   as a fetch is and published by ONE rename. The folder's own manifest.json, if it carries one, is DROPPED —
//   the publication's manifest is the ENGINE's word. A folder whose bytes are not the pin's (a manifest of its
//   own making, code nobody pinned) is refused, and an unpinned stray file is refused with it; nothing is
//   published by a refusal.
//
//   FETCHED (consent + fetcher): content the network delivered, and a network's word is worth nothing — the
//   ENGINE's pin governs. vendor/models/nemotron.json (schema apc-nemotron-vendor.v1) names every file a fetch
//   may deliver (its bytes, its sha256) and the venv's hashed lock, and that manifest is itself pinned, compiled
//   into src/apc-document-pins.mjs (NEMOTRON_COMPONENT_MANIFEST — the SCAN_MODEL_MANIFESTS pattern, one link
//   stronger). A fetch is verified against it file by file, a file the pin never named is a refusal, and the
//   manifest the published component carries is written by the ENGINE from the pin — never the fetch's own
//   making. The venv is then built from the lock (pip install --require-hashes): the Python environment is of
//   the machine but of no version anyone chose for it.
//
// The full size is stated FIRST (dry run) because it is large: about 9 GB (the weights, about 3.6 GB, and the
// Python environment the lane runs in, about 5.8 GB — measured on this component version, 3_629_150_581 +
// 5_741_295_524 bytes). A fetcher is injectable and is called ONLY with the owner's consent (consent: true);
// without it, it is never called.
import { createHash, randomUUID } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { NEMOTRON_COMPONENT_MANIFEST } from './apc-document-pins.mjs';
// (round 7: governed by hosted mode, as every reader of the person's folders is: the lane never installs hosted)
import { isHosted, hostedStateRoot } from './apc-hosted.mjs';
const HOSTED_NOT_INSTALLED = 'the second table reader is not part of the hosted platform: it installs and runs only on a person\'s own machine';

const MANIFEST_SCHEMA = 'apc-nemotron-component.v1';
const VENDOR_SCHEMA = 'apc-nemotron-vendor.v1';
export const NEMOTRON_FULL_SIZE_BYTES = 9_400_000_000;
const VENDOR_URL = new URL('../vendor/models/nemotron.json', import.meta.url);

const hashFile = file => new Promise((resolve, reject) => {
  const hash = createHash('sha256'), stream = fs.createReadStream(file);
  stream.on('data', chunk => hash.update(chunk));
  stream.on('error', reject);
  stream.on('end', () => resolve(hash.digest('hex')));
});
const sha256Bytes = bytes => createHash('sha256').update(bytes).digest('hex');
const copyFile = (from, to) => new Promise((resolve, reject) => {
  fs.mkdirSync(path.dirname(to), { recursive: true });
  const out = fs.createWriteStream(to, { mode: 0o644 });
  fs.createReadStream(from).on('error', reject).pipe(out);
  out.on('error', reject).on('finish', resolve);
});
const refuse = (error, extra = {}) => ({ ok: false, error, ...extra });
const walk = dir => {
  // (every file name under a folder, symlinks counted by their name — the hub cache's snapshots are symlinks)
  const out = [];
  const step = (folder, prefix) => {
    for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
      const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory()) step(path.join(folder, entry.name), rel);
      else out.push(rel);
    }
  };
  step(dir, '');
  return out;
};

// The read-side stray walk (round 4, must-fix 1a): the pin's own two trees, weights/ and hub/, hold every
// file the engine pinned — anything ELSE in them is code or bytes the engine never named, and the READ path
// refuses it exactly as this installer's routes refuse a stray (a .pyc planted in a __pycache__ beside the
// pinned sources, a shadow module put where the pinned code imports). Directory symlinks are FOLLOWED (a
// component's weights/ or hub/ may be a link to a real tree, as a test shim's is; the hub cache's own
// snapshot files are symlinks the pin names by name). ONE closed exemption: basename .gitattributes — the
// HF snapshot's git LFS-pointer metadata, present in the real installed component, inert by construction
// (a Python module name cannot start with a dot, and nothing executes git metadata text). The walk never
// leaves weights/ and hub/, so the venv and manifest.json are outside it by construction.
export function componentStrays(root, files) {
  const pinned = new Set(files.map(file => file.path));
  const out = [];
  const step = (folder, prefix) => {
    let entries;
    try { entries = fs.readdirSync(folder, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      const full = path.join(folder, entry.name);
      let isDir = entry.isDirectory();
      if (!isDir && entry.isSymbolicLink()) { try { isDir = fs.statSync(full).isDirectory(); } catch { /* broken link */ } }
      if (isDir) step(full, rel);
      else if (!pinned.has(rel) && path.basename(rel) !== '.gitattributes') out.push(rel);
    }
  };
  for (const top of ['weights', 'hub']) step(path.join(root, top), top);
  return out;
}

// ---- the engine's own pin, read ONCE for every route (round 3, ruling 1: one set of pinned bytes, whatever
// the route — fetch, offline `from`, or the read path's own check). The shipped vendor/models/nemotron.json,
// verified against the compiled sha256 in pins.mjs — or, where APC_NEMOTRON_PIN_FILE names one, a STAGED pin
// of the same vendor schema (a test fixture standing in for the shipped file; no compiled-sha check, for its
// bytes are the fixture's own). A package whose vendor file is missing or not the compiled one, and a staged
// path that is not a pin of the schema, both answer null — and every caller fails closed, never fail open. ----
const pinFilesOk = files => Array.isArray(files) && files.length > 0 && files.every(f =>
  f && typeof f.path === 'string' && !/[\\\0]/u.test(f.path) && !f.path.startsWith('.') && !f.path.split('/').includes('..')
  && Number.isSafeInteger(f.bytes) && /^[0-9a-f]{64}$/u.test(`${f.sha256}`));
let vendorDoc;
const stagedPinDoc = new Map();
export function vendorManifest(env = process.env) {
  const staged = env?.APC_NEMOTRON_PIN_FILE ? path.resolve(String(env.APC_NEMOTRON_PIN_FILE)) : null;
  if (staged !== null) {
    if (!stagedPinDoc.has(staged)) {
      let doc = null;
      try {
        const parsed = JSON.parse(fs.readFileSync(staged, 'utf8'));
        if (parsed?.schema === VENDOR_SCHEMA && pinFilesOk(parsed?.files)) doc = parsed;
      } catch { /* not there, or not one */ }
      stagedPinDoc.set(staged, doc);
    }
    return stagedPinDoc.get(staged);
  }
  if (vendorDoc !== undefined) return vendorDoc;
  let doc = null;
  try {
    const bytes = fs.readFileSync(VENDOR_URL);
    if (sha256Bytes(bytes) === NEMOTRON_COMPONENT_MANIFEST?.sha256) {
      const parsed = JSON.parse(bytes.toString('utf8'));
      if (parsed?.schema === VENDOR_SCHEMA && pinFilesOk(parsed?.files)) doc = parsed;
    }
  } catch { /* not there, or not one */ }
  return (vendorDoc = doc);
}
// The manifest the ENGINE writes into a published component (both routes) and requires of an installed one
// (the read path's check, round 3 ruling 1b): the pin's own files, serialized exactly as the shipped
// component's manifest is (compact, one line) — a publication's manifest is the engine's word, and so is an
// installation's.
export const manifestBytesOf = files => Buffer.from(`${JSON.stringify({ schema: MANIFEST_SCHEMA, files: files.map(f => ({ path: f.path, bytes: f.bytes, sha256: f.sha256 })) })}\n`, 'utf8');

// The component's folder: the same resolution the lane reads (an env override for staged runs, else the engine's
// state root, models/nemotron) — mirrored here because this module must not import the host (a lane-off process
// never pays for it).
export function nemotronComponentRoot(env = process.env) {
  // (round 7: hosted, the session's own state folder, never the account's home; nothing is installed there)
  if (isHosted()) return path.join(hostedStateRoot(), 'models', 'nemotron');
  if (env.APC_NEMOTRON_ROOT) return path.resolve(env.APC_NEMOTRON_ROOT);
  const state = env.APC_STATE_ROOT ?? env.EXP239_STATE_ROOT ?? path.join(env.HOME || os.homedir(), '.local', 'share', 'apc');
  return path.join(state, 'models', 'nemotron');
}

// (verification and publication of one folder against one pin: sizes first — a fast fail before anything is
// copied — then copied to a staging folder beside the destination, every copy hashed against the pin, the
// manifest written by the caller's word, and published by ONE rename; a refusal leaves no publication)
async function publishPinned({ from, root, files, manifestBytes }) {
  for (const file of files) {
    let seen;
    try { seen = fs.statSync(path.join(from, file.path)); } catch { return refuse(`the pinned file ${file.path} is not in the folder, so nothing was installed`, { what: file.path }); }
    if (!seen.isFile() || seen.size !== Number(file.bytes)) {
      return refuse(`the pinned file ${file.path} is ${seen.isFile() ? `${seen.size} bytes, pinned as ${Number(file.bytes)}` : 'not a file'}, so nothing was installed`, { what: file.path });
    }
  }
  const stage = path.join(path.dirname(root), `.apc-nemotron-stage-${randomUUID().slice(0, 8)}`);
  try {
    fs.mkdirSync(stage, { recursive: true });
    let bytes = 0;
    for (const file of files) {
      await copyFile(path.join(from, file.path), path.join(stage, file.path));
      bytes += Number(file.bytes);
    }
    fs.writeFileSync(path.join(stage, 'manifest.json'), manifestBytes);
    for (const file of files) {
      const full = path.join(stage, file.path);
      let seen;
      try { seen = fs.statSync(full); } catch { return refuse(`the staged copy of ${file.path} could not be read, so nothing was installed`, { what: file.path }); }
      if (!seen.isFile() || seen.size !== Number(file.bytes)) {
        return refuse(`the staged copy of ${file.path} is ${seen.isFile() ? `${seen.size} bytes, pinned as ${Number(file.bytes)}` : 'not a file'}, so nothing was installed`, { what: file.path });
      }
      if (await hashFile(full) !== file.sha256) {
        return refuse(`the file ${file.path} does not match its pin (sha256), so nothing was installed`, { what: file.path });
      }
    }
    fs.renameSync(stage, root);
    return { ok: true, root, files: files.length, bytes };
  } finally {
    try { fs.rmSync(stage, { recursive: true, force: true }); } catch { /* gone */ }
  }
}

// ---- the venv, built from the hashed lock the vendor manifest pins (round 2, MUST-FIX 5) ----
// Round 6 (the verify of d841d59b9): no PYTHON* variable of the engine's own environment reaches a Python the lane starts,
// the installer's included (a PYTHONPATH sitecustomize.py would run in the venv build and in pip). The single home of the
// rule; the host imports it.
export const withoutInheritedPython = env => Object.fromEntries(Object.entries(env).filter(([name]) => !/^PYTHON/iu.test(name)));
const runWait = (command, args, { timeoutMs = 0 } = {}) => new Promise(resolve => {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env: withoutInheritedPython(process.env) });
  let tail = '';
  const clock = timeoutMs > 0 ? setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, timeoutMs) : null;
  child.stderr.on('data', chunk => { tail = `${tail}${chunk}`.slice(-4000); });
  child.on('error', error => { clearTimeout(clock); resolve({ error: `${error?.code ?? error?.message}` }); });
  child.on('close', code => { clearTimeout(clock); resolve(code === 0 ? {} : { error: (tail.trim().split('\n').slice(-2).join(' ').slice(0, 300) || `exit ${code}`) }); });
});
// The python the lock was built for (the vendor manifest names its minor version). PATH first, then this
// machine's uv provider — the one python manager the engine knows may hold the right one when PATH does not.
function findPython(recorded) {
  const want = /^(\d+)\.(\d+)$/u.exec(`${recorded ?? ''}`);
  for (const name of want ? [`python3.${want[2]}`, 'python3'] : ['python3']) {
    try {
      const probe = spawnSync(name, ['-c', 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")'], { encoding: 'utf8', timeout: 20_000,
        env: withoutInheritedPython(process.env) });
      const got = probe.status === 0 ? `${probe.stdout ?? ''}`.trim().split('\n').at(-1) : null;
      if (got !== null && (want === null || got === `${want[1]}.${want[2]}`)) return { command: name };
    } catch { /* not this one */ }
  }
  try {
    const uv = spawnSync('uv', ['python', 'find', want ? `${want[1]}.${want[2]}` : '3'], { encoding: 'utf8', timeout: 60_000,
      env: withoutInheritedPython(process.env) });
    const found = uv.status === 0 ? `${uv.stdout ?? ''}`.trim() : '';
    if (found !== '') return { command: found };
  } catch { /* no uv here */ }
  return { error: `no Python ${recorded ?? '3'} on this machine can build the component's environment` };
}
async function buildVenv({ root, vendor, log = () => {} }) {
  const venv = vendor.venv ?? {};
  if (venv.requireHashes !== true || typeof venv.lock?.path !== 'string' || !/^[0-9a-f]{64}$/u.test(`${venv.lock.sha256}`)) {
    return { error: 'the vendor manifest records no hashed venv lock (venv.lock { path, sha256 } with requireHashes)' };
  }
  const lock = fileURLToPath(new URL(`../${venv.lock.path.replace(/^\/+/u, '')}`, import.meta.url));
  let lockBytes;
  try { lockBytes = fs.readFileSync(lock); } catch { return { error: `the pinned lock (${venv.lock.path}) is not in this engine package` }; }
  if (sha256Bytes(lockBytes) !== venv.lock.sha256) return { error: `the lock ${venv.lock.path} is not the one the vendor manifest pins (sha256)` };
  const python = findPython(venv.python);
  if (python.error) return python;
  const target = path.join(root, 'venv');
  log(`building the component's Python environment from the pinned lock (about 5.8 GB from PyPI, pip --require-hashes)`);
  let made = await runWait(python.command, ['-m', 'venv', target]);
  if (!made.error) made = await runWait(path.join(target, 'bin', 'python'), ['-m', 'pip', 'install', '--require-hashes', '--no-cache-dir', '-r', lock], { timeoutMs: 3_600_000 });
  return made;
}

// ---- the real fetcher: the pin's own sources, one file at a time, every byte verified as it lands. The engine
// ships no weights; the pinned files are fetched from the repositories the vendor manifest names, at the pinned
// revisions — the sha256 in the pin is the truth, the revision only the address (a repository that has moved on
// is caught by the hash, never trusted by the address). ----
export function nemotronFetcher({ log = () => {} } = {}) {
  const vendor = vendorManifest();
  if (vendor === null) return null;
  const sources = vendor.source ?? {};
  const urlOf = new Map();
  const snapshotBySha = new Map();
  for (const file of vendor.files) {
    if (file.path.startsWith('weights/')) {
      const repo = sources.weights?.repo, revision = sources.weights?.revision;
      if (repo && revision) urlOf.set(file.path, `https://huggingface.co/${repo}/resolve/${revision}/${file.path.slice(8).split('/').map(encodeURIComponent).join('/')}`);
    } else {
      // (the hub cache's layout: blobs/<sha256> named by content, snapshots/<revision>/<file> the address the
      // repository serves, refs/<name> the revision itself)
      const snapshot = /^hub\/models--([^/-]+)--([^/-]+)\/snapshots\/([^/]+)\/(.+)$/u.exec(file.path);
      if (snapshot) {
        const url = `https://huggingface.co/${snapshot[1]}/${snapshot[2]}/resolve/${snapshot[3]}/${snapshot[4].split('/').map(encodeURIComponent).join('/')}`;
        urlOf.set(file.path, url);
        snapshotBySha.set(file.sha256, url);
      }
    }
  }
  const revisions = new Map();
  for (const file of vendor.files) {
    if (/^hub\/models--[^/]+--[^/]+\/blobs\/[0-9a-f]{64}$/u.test(file.path) && !urlOf.has(file.path)) {
      // (the blob is the snapshot's own content, named by its hash: fetched once, materialized at both paths)
      urlOf.set(file.path, snapshotBySha.get(file.sha256) ?? null);
    }
    const ref = /^hub\/(models--[^/]+--[^/]+)\/refs\/([^/]+)$/u.exec(file.path);
    if (ref) {
      // (refs/<name> holds the revision itself, the one the snapshot paths name — no download for it)
      const snapshot = vendor.files.find(f => f.path.startsWith(`hub/${ref[1]}/snapshots/`));
      const sha = snapshot ? /^hub\/[^/]+\/snapshots\/([^/]+)\//u.exec(snapshot.path)?.[1] : null;
      if (sha) revisions.set(file.path, sha);
    }
  }
  const bySha = new Map();
  return async ({ into }) => {
    let done = 0;
    for (const file of vendor.files) {
      const target = path.join(into, file.path);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const known = bySha.get(file.sha256);
      if (known) {
        // (already fetched: the same content at another pinned path — the hub cache's blob and snapshot)
        await copyFile(known, target);
      } else if (revisions.has(file.path)) {
        fs.writeFileSync(target, `${revisions.get(file.path)}\n`, { mode: 0o644 });
      } else {
        const url = urlOf.get(file.path);
        if (!url) throw new Error(`the vendor manifest names no source for ${file.path}`);
        log(`fetching ${file.path} (${(file.bytes / 1024 / 1024 / 1024).toFixed(2)} GiB)`);
        const answer = await fetch(url);
        if (!answer.ok) throw new Error(`${url} answered ${answer.status}`);
        await new Promise((resolve, reject) => {
          const out = fs.createWriteStream(target, { mode: 0o644 });
          Readable.fromWeb(answer.body).on('error', reject).pipe(out);
          out.on('error', reject).on('finish', resolve);
        });
        bySha.set(file.sha256, target);
      }
      const seen = fs.statSync(target);
      if (!seen.isFile() || seen.size !== file.bytes) throw new Error(`${file.path} landed as ${seen.size} bytes, pinned as ${file.bytes}`);
      if (await hashFile(target) !== file.sha256) throw new Error(`${file.path} does not match its pin (sha256)`);
      done += 1;
    }
    return { files: done };
  };
}

// installNemotron({ from, root, env, dryRun, consent, fetcher, log })
//   dryRun: { sizeBytes, said } — the full size stated first, nothing written.
//   from:   the offline install — a folder holding the pinned files. Verified against the ENGINE's pin
//           exactly as a fetch is (round 3, ruling 1: one set of pinned bytes, whatever the route): the
//           folder's own manifest.json is DROPPED, the publication's manifest is the ENGINE's word, an
//           unpinned stray file is a refusal, and only a folder of the pin's own bytes — an owner's copy
//           of the real component — publishes (by one rename; a refusal leaves no partial publication).
//   consent + fetcher: the fetcher is called ONCE (with the staging folder to fill and the size to
//           expect); only with consent === true, never without it. What it fetched is verified against
//           the ENGINE's pin (vendor/models/nemotron.json, itself pinned in apc-document-pins.mjs): every
//           pinned file present and exact, no file the pin never named, the published manifest written
//           by the engine — and the venv built from the pinned hashed lock. A refusal anywhere leaves
//           no publication at all.
//   env:    where the staged pin seam (APC_NEMOTRON_PIN_FILE) is read from; the process's own by default.
export async function installNemotron({ from = null, root = null, env = process.env, dryRun = false, consent = false, fetcher = null, log = () => {} } = {}) {
  if (isHosted()) return refuse(HOSTED_NOT_INSTALLED);
  if (dryRun) {
    return { sizeBytes: NEMOTRON_FULL_SIZE_BYTES,
      said: `about 9 GB (the second table reader's weights, about 3.6 GB, and the Python environment it runs in, about 5.8 GB), all of it optional: readDocument answers the same without it` };
  }
  if (typeof root !== 'string' || root === '' || !path.isAbsolute(root)) {
    return refuse('the component folder to publish into must be named as an absolute path (root)');
  }
  if (fs.existsSync(root)) {
    return refuse(`a component is already installed at ${root}; remove it first if it is to be replaced`);
  }
  // (the fetch path: the fetcher fills a staging folder of its own, which is then verified and published
  // against the ENGINE's pin — called once, and only with the owner's consent)
  if (from == null) {
    if (consent !== true || typeof fetcher !== 'function') {
      return refuse(`nothing to install: name a component folder (from) holding manifest.json and the pinned files, or pass consent: true with a fetcher (the fetch happens only with the owner's consent, and never at read time)`);
    }
    const vendor = vendorManifest(env);
    if (vendor === null) {
      return refuse(`this engine pins no vendor manifest for the second table reader (vendor/models/nemotron.json is absent or not the compiled pin in apc-document-pins.mjs), so nothing may be fetched into it; nothing was installed`);
    }
    const stage = path.join(path.dirname(root), `.apc-nemotron-fetch-${randomUUID().slice(0, 8)}`);
    try {
      fs.mkdirSync(stage, { recursive: true });
      try {
        await fetcher({ into: stage, expectBytes: NEMOTRON_FULL_SIZE_BYTES });
      } catch (error) {
        return refuse(`the fetch failed (${`${error?.message ?? error}`.slice(0, 200)}); nothing was installed`);
      }
      // (nothing the fetch delivered outside the pin may be published: a file the engine never named is
      // code nobody pinned — the self-pinned manifest's own trick, refused before any copy)
      const pinned = new Set(vendor.files.map(file => file.path));
      const stray = walk(stage).filter(rel => rel !== 'manifest.json' && !pinned.has(rel));
      if (stray.length > 0) {
        return refuse(`the fetch delivered ${stray.length} file${stray.length === 1 ? '' : 's'} this engine never pinned (first: ${stray[0]}), so nothing was installed`, { what: stray[0] });
      }
      const published = await publishPinned({ from: stage, root, files: vendor.files, manifestBytes: manifestBytesOf(vendor.files) });
      if (published?.ok !== true) return published;
      const venv = await buildVenv({ root, vendor, log });
      if (venv.error) {
        try { fs.rmSync(root, { recursive: true, force: true }); } catch { /* gone */ }
        return refuse(`the component's Python environment could not be built from the pinned lock (${venv.error}); nothing was installed`);
      }
      return { ...published, venv: 'built from the pinned lock (pip --require-hashes)' };
    } finally {
      try { fs.rmSync(stage, { recursive: true, force: true }); } catch { /* gone */ }
    }
  }
  // (the offline install, round 3 ruling 1: ONE set of pinned bytes, whatever the route — the folder is
  // verified against the ENGINE's pin exactly as a fetch is. The folder's own manifest.json, if it carries
  // one, is DROPPED: the publication's manifest is the engine's word, so a self-made manifest buys nothing —
  // its bytes either are the pin's (an owner's copy of the real component, which installs) or they are not
  // (code nobody pinned, refused). An unpinned stray file is refused with it, the same one-set rule a fetch
  // answers to; a refusal leaves no publication)
  if (typeof from !== 'string' || from === '' || !path.isAbsolute(from) || !fs.existsSync(from) || !fs.statSync(from).isDirectory()) {
    return refuse(`the component folder to install from must be named as an absolute path (from) holding the pinned files; nothing was installed`);
  }
  const vendor = vendorManifest(env);
  if (vendor === null) {
    return refuse(`this engine pins no vendor manifest for the second table reader (vendor/models/nemotron.json is absent or not the compiled pin in apc-document-pins.mjs), so nothing may be installed into it; nothing was installed`);
  }
  const pinned = new Set(vendor.files.map(file => file.path));
  const stray = walk(from).filter(rel => rel !== 'manifest.json' && !pinned.has(rel));
  if (stray.length > 0) {
    return refuse(`the folder holds ${stray.length} file${stray.length === 1 ? '' : 's'} this engine never pinned (first: ${stray[0]}), so nothing was installed`, { what: stray[0] });
  }
  return await publishPinned({ from, root, files: vendor.files, manifestBytes: manifestBytesOf(vendor.files) });
}

// The optional component's state as ONE row for `apc models status` — a glance, not a verify: the folder read
// the way the lane reads it (round 3, ruling 1b: against the ENGINE's pin, never the folder's own manifest —
// a component that is not the engine's is never "installed"). Its absence is a normal state, never an
// incomplete one; the repair says to remove the folder first, because install refuses over an existing root.
export function nemotronStatus({ env = process.env, stateRoot = null } = {}) {
  if (isHosted()) return { set: 'nemotron', feature: 'document-tables', state: 'missing', why: HOSTED_NOT_INSTALLED };
  const root = stateRoot ? path.join(path.resolve(stateRoot), 'models', 'nemotron') : nemotronComponentRoot(env);
  const row = { set: 'nemotron', feature: 'document-tables', state: 'missing', why: 'not installed (apc models install nemotron)' };
  const removeFirst = 'remove the folder first, then apc models install nemotron';
  const pin = vendorManifest(env);
  let manifest;
  try { manifest = fs.readFileSync(path.join(root, 'manifest.json')); } catch { return row; }
  if (pin === null || Buffer.compare(manifest, manifestBytesOf(pin.files)) !== 0) {
    return { ...row, state: 'damaged', why: `the component is not this engine's pinned component (its manifest is not the engine's); ${removeFirst}` };
  }
  for (const file of pin.files) {
    let seen;
    try { seen = fs.statSync(path.join(root, file.path)); } catch { return { ...row, state: 'damaged', why: `the component is incomplete (${file.path} is missing); ${removeFirst}` }; }
    if (!seen.isFile() || seen.size !== Number(file.bytes)) return { ...row, state: 'damaged', why: `the component is damaged (${file.path} is not the pinned size); ${removeFirst}` };
  }
  // (round 4, must-fix 1a: the read-side stray walk, said at status too — a file the pin does not name
  // beside the pinned bytes means the component is not this engine's pinned one, whatever its manifest
  // says; the same words the read path refuses with)
  const strays = componentStrays(root, pin.files);
  if (strays.length > 0) {
    return { ...row, state: 'damaged', why: `the component is not this engine's pinned component (it holds ${strays[0]}, which this engine never pinned); ${removeFirst}` };
  }
  if (!fs.existsSync(path.join(root, 'venv', 'bin', 'python'))) {
    return { ...row, state: 'missing', why: 'installed without its Python environment; apc models install nemotron' };
  }
  return { set: 'nemotron', feature: 'document-tables', state: 'installed' };
}
