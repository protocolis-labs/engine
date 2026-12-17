// SOLVERINSTALL01431: the challenge solver's models, installed by the engine's own setup (`apc setup`) so a fresh
// install has them, as the owner asked on 4 Dec 2026: "if somebody installs this, those models should also get
// installed." tools/captcha-solver-setup.mjs (the hosted image's build step) runs the same installer.
//
// What it installs, into <stateRoot>/captcha-solver-models (the root the owner reads, never another resolver):
// - the pinned model files (SOLVER_MODEL_PIN): each one checked for its exact bytes and sha256 BEFORE it takes its
//   final name, so a changed or truncated download is never kept or loaded;
// - the runtime packages, with `npm ci` from the shipped lockfile (tools/challenge-solver-store/package-lock.json: every
//   entry carries its registry integrity hash), so npm installs exactly those bytes or fails;
// - the dependency shim the adapter imports, then the manifest LAST: its presence means the store is complete.
// Nothing here runs at engine start, and nothing is fetched during a solve (the adapter is offline once installed).

import { closeSync, constants as fsConstants, copyFileSync, createWriteStream, existsSync, mkdirSync, openSync, readFileSync, readSync,
  renameSync, rmSync, statSync, lstatSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SOLVER_MODEL_MANIFEST, SOLVER_MODEL_PIN, SOLVER_MODEL_SHIM, SOLVER_PACKAGED_ROOT, solverModelStatus, solverStoreRoot }
  from './challenge-solver-models.mjs';
import { SOLVER_MODEL_UPGRADE, solverUpgradePresent, SOLVER_ASSET_BASE, solverAssetName } from './challenge-solver-models.mjs';

const defaultVendorDir = fileURLToPath(new URL('../tools/challenge-solver-store/', import.meta.url));
const LOCK_NAME = '.install.lock';
const NPM_ARGS = Object.freeze(['ci', '--omit=dev', '--no-audit', '--no-fund', '--ignore-scripts', '--workspaces=false']);
// A download that sends nothing for this long is given up (a stalled server must not hang `apc setup`).
const STALL_MS = 60_000;

class SolverSetupError extends Error {
  constructor(code, message) { super(message); this.name = 'SolverSetupError'; this.code = code; }
}
const fail = (code, message) => { throw new SolverSetupError(code, message); };

// The store's own files are written fresh: whatever stood at the name (a planted link included) is removed first and
// the file is created exclusively, so a write never follows a link out of the store (security review, hardening).
function writeFresh(file, text) {
  rmSync(file, { force: true });
  writeFileSync(file, text, { flag: 'wx', mode: 0o644 });
}
function copyFresh(from, to) {
  rmSync(to, { force: true });
  copyFileSync(from, to, fsConstants.COPYFILE_EXCL);
}

export { solverStateRoot } from './challenge-solver-store-path.mjs';

// sha256 and length of a file, read in bounded chunks (the ONNX files are ~155 MB).
function digestFile(file) {
  const hash = createHash('sha256'), chunk = Buffer.allocUnsafe(1 << 20);
  const fd = openSync(file, 'r');
  let bytes = 0;
  try {
    for (let read; (read = readSync(fd, chunk, 0, chunk.length, null)) > 0;) { hash.update(chunk.subarray(0, read)); bytes += read; }
  } finally { closeSync(fd); }
  return { bytes, sha256: hash.digest('hex') };
}

function fileProblem(file, filePin) {
  try {
    if (!statSync(file).isFile()) return 'missing';
    if (statSync(file).size !== filePin.bytes) return 'bytes';
    return digestFile(file).sha256 === filePin.sha256 ? null : 'sha256';
  } catch { return 'missing'; }
}

function pinOf(pin, name, file) {
  const filePin = pin.models[name]?.pins?.[file];
  if (!Number.isSafeInteger(filePin?.bytes) || !/^[0-9a-f]{64}$/u.test(filePin?.sha256 ?? '')) {
    fail('solver_store_invalid', `no pin for ${name} ${file}`);
  }
  return filePin;
}

// Full check of an installed store against the pins (sha256 of every file), plus its manifest and packages.
export function verifySolverStore({ stateRoot, pin = SOLVER_MODEL_PIN } = {}) {
  const storeRoot = solverStoreRoot({ stateRoot });
  const problems = [];
  for (const [name, model] of Object.entries(pin.models)) {
    for (const file of model.files) {
      const problem = fileProblem(path.join(storeRoot, model.repo, file), pinOf(pin, name, file));
      if (problem) problems.push({ model: name, file, problem });
    }
  }
  let manifest = null;
  try { manifest = JSON.parse(readFileSync(path.join(storeRoot, SOLVER_MODEL_MANIFEST), 'utf8')); } catch { /* below */ }
  // The store is whole only with its manifest; the problems list names the pinned files only.
  return { ok: problems.length === 0 && manifest?.schema === pin.schema, problems };
}

function readJson(file) { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } }

// The runtime packages are in place when the store holds the shipped lockfile and the pinned versions.
function packagesPresent(storeRoot, vendorDir, pin) {
  try {
    if (!readFileSync(path.join(storeRoot, 'package-lock.json')).equals(readFileSync(path.join(vendorDir, 'package-lock.json')))) return false;
  } catch { return false; }
  const version = name => readJson(path.join(storeRoot, 'node_modules', ...name.split('/'), 'package.json'))?.version;
  return version('@huggingface/transformers') === pin.packages.transformers && version('sharp') === pin.packages.sharp;
}

function manifestCurrent(storeRoot, pin) {
  const manifest = readJson(path.join(storeRoot, SOLVER_MODEL_MANIFEST));
  if (manifest?.schema !== pin.schema) return false;
  return Object.entries(pin.models).every(([name, model]) => manifest.models?.[name]?.repo === model.repo
    && manifest.models[name].revision === model.revision
    && model.files.every(file => manifest.models[name].files?.[file]?.sha256 === model.pins[file].sha256));
}

const shimText = `${[
  '// Written by the solver installer (src/challenge-solver-setup.mjs); the engine adapter imports',
  '// this file directly from the store. Bare specifiers resolve through the',
  "// store's node_modules, never the engine repository's.",
  "export * from '@huggingface/transformers';",
  "export { default as sharp } from 'sharp';",
].join('\n')}\n`;

function defaultIsAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (error) { return error?.code === 'EPERM'; }
}

// One installer per store at a time; a lock left by a process that is gone is taken over.
// The tokens of this process's installs that are running now: a lock naming our pid with one of these is a live run of
// ours (busy); our pid with any other token is an earlier process that died with our pid number (a container restarted).
const liveRunTokens = new Set();
function takeLock(storeRoot, pid, isAlive) {
  const lock = path.join(storeRoot, LOCK_NAME);
  // A per-run token beside the pid: two installers that share a pid number (containers on one volume) still tell apart.
  const token = randomUUID();
  const mine = `${pid} ${token}`;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(lock, 'wx', 0o600);
      writeFileSync(fd, `${mine}\n`);
      closeSync(fd);
      liveRunTokens.add(token);
      const ours = () => { try { return readFileSync(lock, 'utf8').trim() === mine; } catch { return false; } };
      return { ours, release: () => { liveRunTokens.delete(token); try { if (ours()) unlinkSync(lock); } catch { /* gone */ } } };
    } catch (error) {
      if (error?.code !== 'EEXIST') fail('solver_store_invalid', `cannot lock the model store: ${error?.message ?? error}`);
      let holder = null, holderToken = null;
      try { [holder, holderToken] = readFileSync(lock, 'utf8').trim().split(/\s+/u); holder = Number.parseInt(holder, 10); }
      catch { /* unreadable: treat as stale */ }
      // A live holder keeps the store. Our own pid counts as live only with a token of a run of ours that is going on now;
      // with any other token it is a process that died and left our pid number behind, so its lock is taken over.
      const live = holder === pid ? liveRunTokens.has(holderToken) : isAlive(holder);
      if (Number.isSafeInteger(holder) && holder > 0 && live) {
        fail('solver_busy', `another solver install (process ${holder}) is running on this store`);
      }
      try { unlinkSync(lock); } catch { /* raced: try once more */ }
    }
  }
  return fail('solver_busy', 'the model store lock could not be taken');
}

// One pinned file: streamed to a temporary name, never past its pinned length, kept only when bytes and sha256 match.
// 1.0.4: the GitHub release asset first, then Hugging Face. A source that fails or answers other bytes is set aside and
// the next one is tried; the pin decides what is kept, never the source.
async function fetchPinned(options) {
  const { repo, revision, file, assetBase = SOLVER_ASSET_BASE } = options;
  const sources = [...(assetBase ? [`${assetBase}${solverAssetName(repo, file)}`] : []), `https://huggingface.co/${repo}/resolve/${revision}/${file}`];
  let last;
  for (const url of sources) {
    try { return await fetchPinnedFrom({ ...options, url }); }
    catch (error) { last = error; options.log?.(`${repo} ${file}: ${new URL(url).host} did not give the pinned file (${error?.code ?? 'failed'}); trying the next source.`); }
  }
  throw last;
}
async function fetchPinnedFrom({ fetch, url, repo, file, target, filePin, pid, stallMs = STALL_MS }) {
  const stall = new AbortController();
  const stalled = () => stall.abort(new Error(`no data for ${stallMs / 1000} s`));
  let timer = setTimeout(stalled, stallMs);
  const alive = () => { clearTimeout(timer); timer = setTimeout(stalled, stallMs); };
  try {
  let response;
  // The stall bound holds whatever the fetch does with its signal: a server that never answers loses the race.
  const stalledOut = new Promise((_, reject) => {
    if (stall.signal.aborted) reject(stall.signal.reason);
    stall.signal.addEventListener('abort', () => reject(stall.signal.reason), { once: true });
  });
  stalledOut.catch(() => {});
  try { response = await Promise.race([fetch(url, { redirect: 'follow', signal: stall.signal }), stalledOut]); }
  catch (error) { fail('solver_download_failed', `${repo} ${file}: ${error?.message ?? error}`); }
  if (!response?.ok) fail('solver_download_failed', `${repo} ${file}: the server answered ${response?.status ?? 'nothing'}`);
  mkdirSync(path.dirname(target), { recursive: true });
  const temporary = `${target}.partial-${pid}`;
  const hash = createHash('sha256');
  let bytes = 0;
  try {
    const counter = new Transform({
      transform(chunk, _encoding, done) {
        alive();
        bytes += chunk.length;
        if (bytes > filePin.bytes) { done(new SolverSetupError('solver_pin_mismatch', `${repo} ${file}: longer than its pinned ${filePin.bytes} bytes`)); return; }
        hash.update(chunk); done(null, chunk);
      },
    });
    const source = response.body && typeof response.body.getReader === 'function' ? Readable.fromWeb(response.body)
      : typeof response.arrayBuffer === 'function' ? Readable.from([Buffer.from(await response.arrayBuffer())])
        : fail('solver_download_failed', `${repo} ${file}: the response had no body`);
    try { await pipeline(source, counter, createWriteStream(temporary, { flags: 'wx', mode: 0o644 }), { signal: stall.signal }); }
    catch (error) {
      if (error?.code === 'solver_pin_mismatch') throw error;
      fail('solver_download_failed', `${repo} ${file}: ${error?.message ?? error}`);
    }
    if (bytes !== filePin.bytes || hash.digest('hex') !== filePin.sha256) {
      fail('solver_pin_mismatch', `${repo} ${file}: the download does not match its pinned bytes and sha256`);
    }
    renameSync(temporary, target);
  } finally {
    rmSync(temporary, { force: true });
  }
  } finally { clearTimeout(timer); }
}

// npm is run by its full path beside this Node (never looked up in the store's folder, which cmd.exe would search
// first on Windows: security review R4), through Node itself, with no shell. Elsewhere, npm on PATH with no shell.
function npmCli() {
  const node = path.dirname(process.execPath);
  for (const candidate of process.platform === 'win32'
    ? [path.join(node, 'node_modules', 'npm', 'bin', 'npm-cli.js')]
    : [path.join(node, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'), path.join(node, 'node_modules', 'npm', 'bin', 'npm-cli.js')]) {
    try { if (statSync(candidate).isFile()) return candidate; } catch { /* next */ }
  }
  return null;
}
function defaultRunNpm(args, { cwd }) {
  const cli = npmCli();
  if (cli === null && process.platform === 'win32') return { status: null, stderr: 'npm was not found beside this Node' };
  const result = cli === null
    ? spawnSync('npm', args, { cwd, encoding: 'utf8', shell: false, windowsHide: true })
    : spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8', shell: false, windowsHide: true });
  return { status: result.status, stderr: result.error ? String(result.error.message) : result.stderr };
}

export async function installSolverModels({ stateRoot, fetch = globalThis.fetch, runNpm = defaultRunNpm, log = () => {},
  pin = SOLVER_MODEL_PIN, vendorDir = defaultVendorDir, pid = process.pid, isAlive = defaultIsAlive, stallMs = STALL_MS,
  packagedRoot = SOLVER_PACKAGED_ROOT, assetBase = SOLVER_ASSET_BASE } = {}) {
  let storeRoot;
  try { storeRoot = solverStoreRoot({ stateRoot }); }
  catch (error) { fail('solver_store_invalid', error?.message ?? String(error)); }
  try { mkdirSync(storeRoot, { recursive: true, mode: 0o700 }); }
  catch (error) { fail('solver_store_invalid', `cannot create ${storeRoot}: ${error?.message ?? error}`); }
  const lock = takeLock(storeRoot, pid, isAlive);
  const stillOurs = () => { if (!lock.ours()) fail('solver_busy', 'another solver install took this store over'); };
  try {
    const needed = [];
    for (const [name, model] of Object.entries(pin.models)) {
      for (const file of model.files) {
        const filePin = pinOf(pin, name, file);
        const target = path.join(storeRoot, model.repo, file);
        if (fileProblem(target, filePin) !== null) needed.push({ name, model, file, filePin, target });
      }
    }
    const packagesReady = packagesPresent(storeRoot, vendorDir, pin);
    const shimReady = (() => { try { return readFileSync(path.join(storeRoot, SOLVER_MODEL_SHIM), 'utf8') === shimText; } catch { return false; } })();
    if (needed.length === 0 && packagesReady && shimReady && manifestCurrent(storeRoot, pin)) {
      return { state: 'present', storeRoot, downloaded: [], packages: 'present' };
    }
    // Something is missing or wrong: the store is not complete until the manifest is written again, last.
    rmSync(path.join(storeRoot, SOLVER_MODEL_MANIFEST), { force: true });
    const downloaded = [];
    for (const { name, model, file, filePin, target } of needed) {
      log(`Downloading solver model ${name} ${file} (${filePin.bytes} bytes).`);
      // Whatever stands at the name inside the store (a stray folder included) is cleared, never followed: every folder
      // between the store and the file must be a real folder, not a link that leads out of the store.
      for (let at = path.dirname(target); at.startsWith(storeRoot + path.sep); at = path.dirname(at)) {
        let st = null;
        try { st = lstatSync(at); } catch { continue; }
        if (st.isSymbolicLink()) fail('solver_store_invalid', `a linked folder inside the model store: ${path.relative(storeRoot, at)}`);
      }
      rmSync(target, { force: true, recursive: true });
      // 1.0.0: the release carries the pinned files (vendor/solver-models/<repo>/). One that matches its pin (bytes and
      // SHA-256) is copied into the store instead of downloaded; anything else is downloaded and checked as before.
      const packaged = path.join(packagedRoot, model.repo, file);
      if (fileProblem(packaged, filePin) === null) {
        mkdirSync(path.dirname(target), { recursive: true });
        copyFresh(packaged, target);
        if (fileProblem(target, filePin) !== null) fail('solver_pin_mismatch', `${model.repo} ${file}: the packaged copy changed while it was copied`);
        continue;
      }
      await fetchPinned({ fetch, repo: model.repo, revision: model.revision, file, target, filePin, pid, stallMs, log, assetBase });
      downloaded.push(`${name}/${file}`);
    }
    if (!shimReady) writeFresh(path.join(storeRoot, SOLVER_MODEL_SHIM), shimText);
    let packages = 'present';
    if (!packagesReady) {
      stillOurs();
      copyFresh(path.join(vendorDir, 'package.json'), path.join(storeRoot, 'package.json'));
      copyFresh(path.join(vendorDir, 'package-lock.json'), path.join(storeRoot, 'package-lock.json'));
      log('Installing the solver runtime packages from the pinned lockfile (this can take a minute).');
      let result;
      try { result = await runNpm([...NPM_ARGS], { cwd: storeRoot }); }
      catch (error) { fail('solver_packages_failed', `npm ci: ${error?.message ?? error}`); }
      if (result?.status !== 0) {
        fail('solver_packages_failed', `npm ci exited ${result?.status ?? 'abnormally'}: ${`${result?.stderr ?? ''}`.trim().split('\n').slice(-1)[0] ?? ''}`.trim());
      }
      if (!packagesPresent(storeRoot, vendorDir, pin)) fail('solver_packages_failed', 'npm ci finished without the pinned packages');
      packages = 'installed';
    }
    const manifest = { schema: pin.schema, installedAtMs: Date.now(), packages: pin.packages, models: {} };
    for (const [name, model] of Object.entries(pin.models)) {
      manifest.models[name] = { repo: model.repo, revision: model.revision,
        files: Object.fromEntries(model.files.map(file => [file, { bytes: model.pins[file].bytes, sha256: model.pins[file].sha256 }])) };
    }
    stillOurs();
    writeFresh(path.join(storeRoot, `${SOLVER_MODEL_MANIFEST}.partial-${pid}`), `${JSON.stringify(manifest, null, 2)}\n`);
    renameSync(path.join(storeRoot, `${SOLVER_MODEL_MANIFEST}.partial-${pid}`), path.join(storeRoot, SOLVER_MODEL_MANIFEST));
    return { state: 'installed', storeRoot, downloaded, packages };
  } finally {
    lock.release();
  }
}

// CAPTCHAAUTOSOLVE1612: the optional larger classifier, after the store is complete. Each file is fetched and kept only
// on its pinned bytes and sha256, under the store's lock. Never fails the setup: a miss leaves the pinned classifier in use.
export async function installSolverUpgrade({ stateRoot, fetch = globalThis.fetch, log = () => {}, pid = process.pid,
  isAlive = defaultIsAlive, stallMs = STALL_MS, upgrade = SOLVER_MODEL_UPGRADE.clip, assetBase = SOLVER_ASSET_BASE } = {}) {
  const storeRoot = solverStoreRoot({ stateRoot });
  if (solverUpgradePresent(storeRoot, upgrade)) return { state: 'present' };
  const lock = takeLock(storeRoot, pid, isAlive);
  try {
    for (const file of upgrade.files) {
      const target = path.join(storeRoot, upgrade.repo, file);
      if (fileProblem(target, upgrade.pins[file]) === null) continue;
      for (let at = path.dirname(target); at.startsWith(storeRoot + path.sep); at = path.dirname(at)) {
        let st = null;
        try { st = lstatSync(at); } catch { continue; }
        if (st.isSymbolicLink()) fail('solver_store_invalid', `a linked folder inside the model store: ${path.relative(storeRoot, at)}`);
      }
      log(`Downloading the larger solver classifier ${file} (${upgrade.pins[file].bytes} bytes).`);
      rmSync(target, { force: true, recursive: true });
      await fetchPinned({ fetch, repo: upgrade.repo, revision: upgrade.revision, file, target, filePin: upgrade.pins[file], pid, stallMs, log, assetBase });
    }
    return { state: 'installed' };
  } finally {
    lock.release();
  }
}

// `apc setup`'s step: never throws; a failure comes back as a closed code and one line.
export async function setupSolverStep({ stateRoot, ...deps } = {}) {
  try {
    const result = await installSolverModels({ stateRoot, ...deps });
    // The adapter's own check, as the solver will read the store (it knows only the shipped pins).
    const status = deps.pin === undefined || deps.pin === SOLVER_MODEL_PIN ? solverModelStatus({ stateRoot })
      : { available: verifySolverStore({ stateRoot, pin: deps.pin }).ok, reason: 'pin_mismatch' };
    if (status.available !== true) return { state: 'failed', code: 'solver_store_invalid', message: `the installed store reads as ${status.reason}.` };
    // CAPTCHAAUTOSOLVE1612: the larger classifier, for the shipped pins only, and only where asked for (the default).
    if ((deps.pin === undefined || deps.pin === SOLVER_MODEL_PIN) && deps.upgrade !== false) {
      await installSolverUpgrade({ stateRoot, fetch: deps.fetch, log: deps.log, pid: deps.pid, isAlive: deps.isAlive, stallMs: deps.stallMs, ...(deps.assetBase !== undefined ? { assetBase: deps.assetBase } : {}) })
        .catch(error => deps.log?.(`The larger solver classifier was not installed (${`${error?.message ?? error}`.slice(0, 160)}); the pinned one is in use.`));
    }
    return { state: result.state, storeRoot: result.storeRoot, downloaded: result.downloaded, packages: result.packages };
  } catch (error) {
    const code = typeof error?.code === 'string' && /^solver_[a-z_]+$/u.test(error.code) ? error.code : 'solver_install_failed';
    const message = `${error?.message ?? error}`.replace(/\s+/gu, ' ').trim().slice(0, 300);
    return { state: 'failed', code, message: /[.!?]$/u.test(message) ? message : `${message}.` };
  }
}
