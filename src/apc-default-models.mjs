// 1.0.5 (the owner, 17 Dec 2026): a normal install gives a working engine with no extra steps. The default models are
// the challenge solver's store (with its larger grid classifier) and the document scan set, about 1.3 GB, each kept only
// on its pins; ONE install step brings both: `apc models install` with no name, npm's postinstall, and the first engine
// command or session start in the background (npm 11 does not run a package's postinstall unless it is allowed).
// Nemotron Parse (~9.4 GB with its Python environment) is never part of it: it is offered by name with its size and
// installed only on consent (apc models install nemotron).
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createWriteStream, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { bundleName, installSets, modelsPlatform, modelsStateRoot, statusSets } from './apc-models.mjs';
import { SOLVER_ASSET_BASE, SOLVER_MODEL_UPGRADE, solverModelStatus, solverStoreRoot, solverUpgradePresent } from './challenge-solver-models.mjs';
import { SOLVER_SETUP_TOOL, solverStateRoot } from './challenge-solver-store-path.mjs';

// The models release (tag solver-models-1) holds the solver's files and each platform's scan bundle.
export const MODELS_ASSET_BASE = SOLVER_ASSET_BASE;
// The scan bundles as published (the 0.10.15.33 seal's sets): a download is kept only on these bytes and SHA-256, and
// the bundle's own installer then checks every file in it against vendor/models/scan.json.
export const SCAN_BUNDLE_PINS = Object.freeze({
  'linux-x64-gnu': Object.freeze({ bytes: 59914240, sha256: '366bccfc61db5e3424085d541bdb9f8d6feeb9646ade0e656c577ed031902fed' }),
  'darwin-arm64': Object.freeze({ bytes: 75294720, sha256: '9520514d2aad2e8a62f1c3e911b284d2b9f4c0ee2feef32aab38d9fa755ab4a5' }),
});
export const DEFAULT_MODELS_SIZE = '~1.3 GB';
export const NEMOTRON_OFFER = 'Nemotron Parse, the optional second table reader (~9.4 GB with its Python environment), is not installed by default: apc models install nemotron states its size and asks first.';
const STALL_MS = 60_000;

async function download({ url, target, pin, fetch }) {
  const stall = new AbortController();
  let timer = setTimeout(() => stall.abort(new Error('no data for 60 s')), STALL_MS);
  const alive = () => { clearTimeout(timer); timer = setTimeout(() => stall.abort(new Error('no data for 60 s')), STALL_MS); };
  try {
    const response = await fetch(url, { redirect: 'follow', signal: stall.signal });
    if (!response?.ok) throw new Error(`the server answered ${response?.status ?? 'nothing'}`);
    const hash = createHash('sha256');
    let bytes = 0;
    const counter = new Transform({ transform(chunk, _encoding, done) {
      alive(); bytes += chunk.length;
      if (bytes > pin.bytes) { done(new Error('longer than its pinned size')); return; }
      hash.update(chunk); done(null, chunk);
    } });
    const source = response.body && typeof response.body.getReader === 'function' ? Readable.fromWeb(response.body)
      : Readable.from([Buffer.from(await response.arrayBuffer())]);
    await pipeline(source, counter, createWriteStream(target, { flags: 'wx', mode: 0o600 }), { signal: stall.signal });
    if (bytes !== pin.bytes || hash.digest('hex') !== pin.sha256) throw new Error('the download is not the pinned bundle');
  } finally { clearTimeout(timer); }
}

/** The scan set: already verified, unsupported here, or fetched as this platform's pinned bundle and installed. */
export async function installDefaultScan({ env = process.env, stateRoot = null, fetch = globalThis.fetch, base = MODELS_ASSET_BASE, log = () => {} } = {}) {
  const [row] = (await statusSets({ env, stateRoot, sets: ['scan'] })).sets;
  if (row?.state === 'ready') return { set: 'scan', state: 'already', generation: row.generation ?? null };
  if (row?.state === 'unsupported') return { set: 'scan', state: 'unsupported', why: row.why };
  const platform = modelsPlatform(), pin = SCAN_BUNDLE_PINS[platform];
  if (!pin) return { set: 'scan', state: 'unsupported', why: `no scan bundle is published for ${platform}` };
  const root = await modelsStateRoot({ env, stateRoot });
  mkdirSync(root, { recursive: true });
  const target = path.join(root, `.${bundleName(platform)}.download-${process.pid}`);
  try {
    log(`Downloading the document scan models (${pin.bytes} bytes).`);
    rmSync(target, { force: true });
    await download({ url: `${base}${bundleName(platform)}`, target, pin, fetch });
    const report = await installSets({ from: target, env, stateRoot, sets: ['scan'] });
    const [done] = report.sets;
    return { set: 'scan', state: done?.state ?? 'failed', ...(done?.error ? { error: done.error } : {}), ...(done?.generation ? { generation: done.generation } : {}) };
  } catch (error) {
    return { set: 'scan', state: 'failed', error: `${error?.message ?? error}`.slice(0, 300) };
  } finally { rmSync(target, { force: true }); }
}

/** The default install: the scan set and the challenge solver. Never throws; each set says what happened. */
export async function installDefaultModels({ env = process.env, stateRoot = null, fetch = globalThis.fetch, base = MODELS_ASSET_BASE, log = () => {} } = {}) {
  const rows = [];
  try { rows.push(await installDefaultScan({ env, stateRoot, fetch, base, log })); }
  catch (error) { rows.push({ set: 'scan', state: 'failed', error: `${error?.message ?? error}`.slice(0, 300) }); }
  try {
    const { setupSolverStep } = await import('./challenge-solver-setup.mjs');
    const solverRoot = stateRoot ?? solverStateRoot({ env });
    const result = await setupSolverStep({ stateRoot: solverRoot, fetch, log, assetBase: base });
    const status = solverModelStatus({ stateRoot: solverRoot });
    rows.push({ set: 'solver', state: result.state === 'failed' ? 'failed' : result.state === 'present' ? 'already' : 'installed',
      ...(result.state === 'failed' ? { error: `${result.code}: ${result.message}` } : {}), ...(status.models ? { models: status.models } : {}) });
  } catch (error) { rows.push({ set: 'solver', state: 'failed', error: `${error?.message ?? error}`.slice(0, 300) }); }
  return { ok: rows.every(row => row.state !== 'failed'), sets: rows };
}

/** `apc models status`'s solver row: the store, and the classifiers in use. */
export function solverStatusRow({ env = process.env, stateRoot = null } = {}) {
  try {
    const root = stateRoot ?? solverStateRoot({ env });
    const status = solverModelStatus({ stateRoot: root });
    if (status.available !== true) return { set: 'solver', feature: 'challenge-solver', state: 'missing', why: `not installed (${status.reason}); apc models install brings it` };
    const larger = solverUpgradePresent(solverStoreRoot({ stateRoot: root }), SOLVER_MODEL_UPGRADE.clip);
    return { set: 'solver', feature: 'challenge-solver', state: 'ready', models: status.models,
      ...(larger ? {} : { why: 'the larger grid classifier is not installed yet; apc models install brings it' }) };
  } catch (error) { return { set: 'solver', feature: 'challenge-solver', state: 'damaged', why: `${error?.message ?? error}`.slice(0, 300) }; }
}

export const DEFAULT_MODELS_MARK = 'default-models.autoinstall';
export const DEFAULT_MODELS_EVERY_MS = 6 * 60 * 60 * 1000;

/** An engine command or session start: when a default set is missing, the same install runs in the background, at most
 *  once every six hours (the stores' own locks keep two installs from overlapping). Returns what it did; never throws. */
export async function startDefaultModelsBackground({ env = process.env, stateRoot = null, now = Date.now, run = spawn, ready = null } = {}) {
  try {
    if (env.APC_SKIP_SOLVER_MODELS === '1' || env.APC_SKIP_MODELS === '1' || env.APC_TEST_ISOLATED === '1' || env.NODE_TEST_CONTEXT) return 'skipped';
    const root = stateRoot ?? solverStateRoot({ env });
    const mark = path.join(root, DEFAULT_MODELS_MARK);
    let last = 0;
    try { last = statSync(mark).mtimeMs; } catch { /* never tried */ }
    if (now() - last < DEFAULT_MODELS_EVERY_MS) return 'waiting';
    const isReady = ready ?? (async () => {
      if (solverStatusRow({ env, stateRoot: root }).state !== 'ready' || !solverUpgradePresent(solverStoreRoot({ stateRoot: root }), SOLVER_MODEL_UPGRADE.clip)) return false;
      const [scan] = (await statusSets({ env, sets: ['scan'] })).sets;
      return scan?.state === 'ready' || scan?.state === 'unsupported' || !SCAN_BUNDLE_PINS[modelsPlatform()];
    });
    const present = await isReady();
    mkdirSync(root, { recursive: true });
    writeFileSync(mark, `${new Date(now()).toISOString()}\n`, { mode: 0o600 });
    if (present) return 'present';
    const child = run(process.execPath, [SOLVER_SETUP_TOOL, '--background', '--state-root', root], { detached: true, stdio: 'ignore', env, windowsHide: true });
    child.on?.('error', () => {});
    child.unref?.();
    return 'started';
  } catch { return 'failed'; }
}
