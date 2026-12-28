// Challenge Solver Models — the lazy, offline adapter between the pure
// solver (src/pure/challenge-solver.mjs) and the local model stack. The
// engine's package.json stays dependency-clean: nothing here is imported
// at startup, and the heavy packages (@huggingface/transformers, sharp)
// live INSIDE the model store under the engine's stateRoot, installed by
// `apc setup` (src/challenge-solver-setup.mjs; tools/captcha-solver-setup.mjs
// runs the same installer for images). The store also holds the pinned model
// files (CLIP ViT-B/32 q8 for grid classification, OWL-ViT b32 q8 for
// detection), so a machine without the store runs exactly as before: every
// entry point reports unavailable and the gate treats that as a named
// refusal, never an error state.
//
// Loading is strictly offline once installed: transformers.js is pinned to
// env.allowRemoteModels=false with env.localModelPath inside the store, so
// no model or tokenizer byte ever leaves this machine. Model revisions are
// content-addressed HuggingFace commit SHAs, pinned in SOLVER_MODEL_PIN
// with each file's bytes and sha256, checked by the installer before a
// download is kept; the runtime check re-reads the manifest and re-verifies
// sizes cheaply.
//
// No vendor, site or service names appear in any answer: the models see
// only image crops and the challenge's own instruction words.
//
// 1.0.0 (the owner, 16 Dec 2026: the models come with the release): the release package also carries the pinned model
// files under vendor/solver-models/<repo>/. `apc setup` copies each into the store when it matches its pin (bytes and
// SHA-256) instead of downloading it; the runtime packages stay in the store as before (the engine's own dependency
// closure keeps out the image library's LGPL binaries, which the release licence policy refuses).

import { existsSync, readFileSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export { SOLVER_MODEL_STORE } from './challenge-solver-store-path.mjs';
import { SOLVER_MODEL_STORE } from './challenge-solver-store-path.mjs';
export const SOLVER_MODEL_MANIFEST = 'manifest.json';
export const SOLVER_MODEL_SHIM = 'adapter-deps.mjs';
// The shim's code lines, as every installer version writes them.
export const SOLVER_SHIM_CODE = Object.freeze([
  "export * from '@huggingface/transformers';",
  "export { default as sharp } from 'sharp';",
]);

export const SOLVER_MODEL_PIN = Object.freeze({
  schema: 'apc-challenge-solver-models.v1',
  // The packages the setup tool installs into the store's own node_modules.
  packages: Object.freeze({ transformers: '4.3.2', sharp: '0.35.5' }),
  models: Object.freeze({
    // Grid classification: per-cell zero-shot, positive minus negative.
    clip: Object.freeze({
      repo: 'Xenova/clip-vit-base-patch32', revision: '6b7c523703ae26e39be4b03774966f8571c7f523',
      task: 'zero-shot-image-classification', dtype: 'q8',
      files: Object.freeze(['config.json', 'preprocessor_config.json', 'special_tokens_map.json',
        'tokenizer.json', 'tokenizer_config.json', 'vocab.json', 'merges.txt', 'onnx/model_quantized.onnx']),
      // bytes + sha256 per file, equal to Hugging Face's published values for this revision (the LFS sha256 for the
      // ONNX file, size and git blob id for the rest; cross-checked 4 Dec 2026). Checked BEFORE a download is kept.
      pins: Object.freeze({
        'config.json': Object.freeze({ bytes: 4524, sha256: '493ef57ff783e42d1530c91b53469b7fdf8db8a9c1408e86998fcb7899a4f495' }),
        'preprocessor_config.json': Object.freeze({ bytes: 520, sha256: '6f638fb9401a6d6296feff533ee7efe657b787c49f954f82f5906b36ef2a1b1f' }),
        'special_tokens_map.json': Object.freeze({ bytes: 472, sha256: 'c4864a9376a8401918425bed71fc14fc0e81f9b59ec45c1cf96cccb2df508eac' }),
        'tokenizer.json': Object.freeze({ bytes: 2224119, sha256: 'f7f3b7af117d467b58374797691a6438d3e6b9e9cef800dfd5dced7f697a90cd' }),
        'tokenizer_config.json': Object.freeze({ bytes: 775, sha256: '60ba2912bc6344c94bc16bbdec27fa1209409167b6f2fdf3cfe9e65462ea3967' }),
        'vocab.json': Object.freeze({ bytes: 862328, sha256: '5047b556ce86ccaf6aa22b3ffccfc52d391ea4accdab9c2f2407da5b742d4363' }),
        'merges.txt': Object.freeze({ bytes: 524619, sha256: '9fd691f7c8039210e0fced15865466c65820d09b63988b0174bfe25de299051a' }),
        'onnx/model_quantized.onnx': Object.freeze({ bytes: 153695702, sha256: '0898a3facfdb27f0a041e57649b4989cfd094e4a0040d6ae75ed69917dfc7328' }),
      }),
    }),
    // Point-select and whole-image grid detection.
    owl: Object.freeze({
      repo: 'Xenova/owlvit-base-patch32', revision: 'b75f4e52949639c3bb0b96546ea4149482f6e7ef',
      task: 'zero-shot-object-detection', dtype: 'q8',
      files: Object.freeze(['config.json', 'preprocessor_config.json', 'quantize_config.json',
        'special_tokens_map.json', 'tokenizer.json', 'tokenizer_config.json', 'vocab.json',
        'merges.txt', 'onnx/model_quantized.onnx']),
      // bytes + sha256 per file, equal to Hugging Face's published values for this revision (the LFS sha256 for the
      // ONNX file, size and git blob id for the rest; cross-checked 4 Dec 2026). Checked BEFORE a download is kept.
      pins: Object.freeze({
        'config.json': Object.freeze({ bytes: 583, sha256: 'd64b634b32bcc85f1580d103f731a6949d9cbb9749f19eb75b6e06c86b81eb28' }),
        'preprocessor_config.json': Object.freeze({ bytes: 576, sha256: '7f1386f6b36981b62f76447375ec20470656179fea4e47b6e22e2d896376e8ce' }),
        'quantize_config.json': Object.freeze({ bytes: 1170, sha256: 'b401405c18e8a2030885081b4d0cb1e12b2cf68974756d8b016594273d63c2ed' }),
        'special_tokens_map.json': Object.freeze({ bytes: 460, sha256: 'f118ab3a983206e4f32583448de6bd6aae4ee21869135cef1f5848a753cdaab6' }),
        'tokenizer.json': Object.freeze({ bytes: 2224253, sha256: '50b24e94079fb11cb1503f65fef0ed08044186a1cd118c79683991554d9a5b23' }),
        'tokenizer_config.json': Object.freeze({ bytes: 925, sha256: '2c49c1bc8de9f6f5189fb3e6cbadfe656431174a83064be3aac4f6e0f131f7d0' }),
        'vocab.json': Object.freeze({ bytes: 862328, sha256: '5047b556ce86ccaf6aa22b3ffccfc52d391ea4accdab9c2f2407da5b742d4363' }),
        'merges.txt': Object.freeze({ bytes: 524619, sha256: '9fd691f7c8039210e0fced15865466c65820d09b63988b0174bfe25de299051a' }),
        'onnx/model_quantized.onnx': Object.freeze({ bytes: 155431700, sha256: '06af49bd5db977936bcddad2b45d0031072673517579d15b8cb42bf015a94156' }),
      }),
    }),
  }),
});

// CAPTCHAAUTOSOLVE1612: an optional, larger grid classifier. Installed after the pinned store (the store is complete
// without it); when every one of its pinned files stands at its pinned size, the grid route classifies with it instead
// of ViT-B/32. On 36 hand-labelled real grids: exact answers 20 of 26 (ViT-B/32: 6), live 6 of 6 passed; about 0.3 s a
// tile on CPU. Same task, same prompts, same logit scale (100), so classifyCells answers on the same footing.
export const SOLVER_MODEL_UPGRADE = Object.freeze({
  clip: Object.freeze({
    repo: 'Xenova/clip-vit-large-patch14', revision: 'c307790166907339eed5a9a53a249af534102536',
    task: 'zero-shot-image-classification', dtype: 'q8',
    files: Object.freeze(['config.json', 'preprocessor_config.json', 'special_tokens_map.json',
      'tokenizer.json', 'tokenizer_config.json', 'vocab.json', 'merges.txt', 'onnx/model_quantized.onnx']),
    // bytes + sha256 per file at this revision (the ONNX file's sha256 is Hugging Face's published LFS oid, 17 Dec 2026).
    pins: Object.freeze({
      'config.json': Object.freeze({ bytes: 694, sha256: '99d2f15ccaf4f72c1e4c656dc77ae0fa487696860617ea50626d3a14a018185d' }),
      'preprocessor_config.json': Object.freeze({ bytes: 520, sha256: '6f638fb9401a6d6296feff533ee7efe657b787c49f954f82f5906b36ef2a1b1f' }),
      'special_tokens_map.json': Object.freeze({ bytes: 472, sha256: 'c4864a9376a8401918425bed71fc14fc0e81f9b59ec45c1cf96cccb2df508eac' }),
      'tokenizer.json': Object.freeze({ bytes: 2224081, sha256: '72ed5c96db5729294468543e4bc75fce14ca63f58e37300290189ba1c1e52b85' }),
      'tokenizer_config.json': Object.freeze({ bytes: 775, sha256: '60ba2912bc6344c94bc16bbdec27fa1209409167b6f2fdf3cfe9e65462ea3967' }),
      'vocab.json': Object.freeze({ bytes: 862328, sha256: '5047b556ce86ccaf6aa22b3ffccfc52d391ea4accdab9c2f2407da5b742d4363' }),
      'merges.txt': Object.freeze({ bytes: 524619, sha256: '9fd691f7c8039210e0fced15865466c65820d09b63988b0174bfe25de299051a' }),
      'onnx/model_quantized.onnx': Object.freeze({ bytes: 432090204, sha256: 'f4973d2f6168c5891efeaac887dcc8950a36ee6a8cb90f2238da87ddafdf6ea7' }),
    }),
  }),
});

// 1.0.4 (the owner, 17 Dec 2026: the models come with the engine and are on GitHub): every pinned file is also a release
// asset of protocolis-labs/engine under the tag below, named by its repo and path. The installer takes the packaged copy
// first, then this asset, then Hugging Face; each is kept only on its pinned bytes and sha256, whatever the source.
export const SOLVER_ASSET_BASE = 'https://github.com/protocolis-labs/engine/releases/download/solver-models-1/';
export const solverAssetName = (repo, file) => `${repo}/${file}`.replaceAll('/', '--');

// The upgrade is in use only whole: every pinned file at its pinned size (the installer kept it only on its sha256).
export function solverUpgradePresent(storeRoot, upgrade = SOLVER_MODEL_UPGRADE.clip) {
  try {
    return upgrade.files.every(file => statSync(join(storeRoot, upgrade.repo, file)).size === upgrade.pins[file].bytes);
  } catch { return false; }
}

class SolverModelsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SolverModelsError';
    this.code = code;
  }
}

const fail = (code, message) => { throw new SolverModelsError(code, message); };

export function solverStoreRoot({ stateRoot } = {}) {
  if (typeof stateRoot !== 'string' || !stateRoot) fail('solver_store_invalid', 'the model store needs the engine stateRoot');
  return join(stateRoot, SOLVER_MODEL_STORE);
}

function readManifest(storeRoot) {
  try {
    const manifest = JSON.parse(readFileSync(join(storeRoot, SOLVER_MODEL_MANIFEST), 'utf8'));
    if (manifest?.schema !== SOLVER_MODEL_PIN.schema) return null;
    return manifest;
  } catch { return null; }
}

// Installed and consistent: every pinned file present with the recorded
// byte length (sizes are cheap; full sha256 is the setup tool's job at
// install time), the dependency shim beside the manifest.
// The release's own copy of the pinned model files (1.0.0): `apc setup` takes them from here instead of downloading them.
export const SOLVER_PACKAGED_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', 'vendor', 'solver-models');

export function solverModelStatus({ stateRoot } = {}) {
  const storeRoot = solverStoreRoot({ stateRoot });
  if (!existsSync(storeRoot)) return { available: false, reason: 'not_installed' };
  const manifest = readManifest(storeRoot);
  if (manifest === null) return { available: false, reason: 'manifest_missing' };
  for (const [name, pin] of Object.entries(SOLVER_MODEL_PIN.models)) {
    const recorded = manifest.models?.[name];
    if (recorded?.repo !== pin.repo || recorded?.revision !== pin.revision) {
      return { available: false, reason: 'stale_manifest', model: name };
    }
    for (const file of pin.files) {
      const path = join(storeRoot, pin.repo, file);
      if (!existsSync(path)) return { available: false, reason: 'file_missing', model: name, file };
      const expected = recorded.files?.[file];
      try {
        if (Number.isFinite(expected?.bytes) && statSync(path).size !== expected.bytes) {
          return { available: false, reason: 'file_corrupt', model: name, file };
        }
      } catch { return { available: false, reason: 'file_missing', model: name, file }; }
    }
  }
  if (!existsSync(join(storeRoot, SOLVER_MODEL_SHIM))) return { available: false, reason: 'shim_missing' };
  // SOLVERINSTALL01431 (security review): the shim is imported as code, so it must say exactly what the installer
  // writes (its comment lines aside, which differ between installer versions), nothing more.
  try {
    // Every line ending JavaScript knows (CR, LF, U+2028, U+2029): a comment line cannot hide a code line.
    const code = readFileSync(join(storeRoot, SOLVER_MODEL_SHIM), 'utf8').split(/\r\n|[\n\r\u2028\u2029]/u)
      .map(line => line.trim()).filter(line => line && !line.startsWith('//'));
    if (code.join('\n') !== SOLVER_SHIM_CODE.join('\n')) return { available: false, reason: 'shim_unexpected' };
  } catch { return { available: false, reason: 'shim_missing' }; }
  if (!existsSync(join(storeRoot, 'node_modules', '@huggingface', 'transformers'))) {
    return { available: false, reason: 'packages_missing' };
  }
  return { available: true, storeRoot,
    models: { clip: SOLVER_MODEL_PIN.models.clip.repo, owl: SOLVER_MODEL_PIN.models.owl.repo,
      ...(solverUpgradePresent(storeRoot) ? { grid: SOLVER_MODEL_UPGRADE.clip.repo } : {}) } };
}

// The model store is shared by purpose, but each native pipeline has its own
// cache key. Appearance only needs CLIP; grid and point detection do not pay
// for one another's model. The pipeline options hold the offline pins.
const loaded = new Map();
const pendingLoads = new Map();
const disposing = new Map();
const activeUsers = new Map();
const idleTimers = new Map();
export const SOLVER_IDLE_UNLOAD_MS = 10 * 60_000;

const modelKey = (stateRoot, model) => `${stateRoot}\u0000${model}`;
function clearIdleTimer(key) {
  const timer = idleTimers.get(key);
  if (timer !== undefined) clearTimeout(timer);
  idleTimers.delete(key);
}

async function disposeEntry(entry) {
  const pipelines = [entry?.clip, entry?.gridClip, entry?.owl].filter((pipeline, index, all) => pipeline
    && all.indexOf(pipeline) === index && typeof pipeline.dispose === 'function');
  await Promise.allSettled(pipelines.map(pipeline => pipeline.dispose()));
}

async function unloadIfIdle(key) {
  clearIdleTimer(key);
  if ((activeUsers.get(key) ?? 0) !== 0) return;
  const entry = loaded.get(key);
  if (!entry || disposing.has(key)) return;
  loaded.delete(key);
  const operation = disposeEntry(entry);
  disposing.set(key, operation);
  try { await operation; }
  finally { disposing.delete(key); }
}

function scheduleIdleUnload(key) {
  clearIdleTimer(key);
  if (!loaded.has(key) || (activeUsers.get(key) ?? 0) !== 0) return;
  const timer = setTimeout(() => { void unloadIfIdle(key); }, SOLVER_IDLE_UNLOAD_MS);
  timer.unref?.();
  idleTimers.set(key, timer);
}

export async function loadSolverModels({ stateRoot, model = 'all' } = {}) {
  if (!['all', 'runtime', 'clip', 'grid', 'owl'].includes(model)) fail('solver_model_invalid', `unknown solver model: ${model}`);
  const key = modelKey(stateRoot, model);
  const pendingDispose = disposing.get(key);
  if (pendingDispose) await pendingDispose;
  const cached = loaded.get(key);
  if (cached) { scheduleIdleUnload(key); return cached; }
  const pending = pendingLoads.get(key);
  if (pending) return pending;
  const operation = (async () => {
    const status = solverModelStatus({ stateRoot });
    if (!status.available) fail('solver_models_unavailable', `local solver models are unavailable: ${status.reason}`);
    const storeRoot = status.storeRoot;
    let deps;
    try {
      deps = await import(pathToFileURL(join(storeRoot, SOLVER_MODEL_SHIM)).href);
    } catch (error) {
      fail('solver_models_unavailable', `the solver dependency shim did not load: ${String(error?.message ?? error).slice(0, 120)}`);
    }
    const { pipeline, env, RawImage } = deps;
    if (typeof pipeline !== 'function' || !env || typeof RawImage !== 'function') {
      fail('solver_models_unavailable', 'the solver dependency shim is incomplete');
    }
    // Strictly offline: a solve must never fetch. Backends are the default
    // local onnxruntime the package ships.
    env.allowRemoteModels = false;
    env.allowLocalModels = true;
    env.localModelPath = storeRoot;
    const entry = { storeRoot, sharp: deps.sharp, RawImage };
    const create = async (pin, upgrade = false) => pipeline(pin.task, pin.repo,
      { dtype: pin.dtype, progress_callback: false });
    if (model === 'all' || model === 'clip') entry.clip = await create(SOLVER_MODEL_PIN.models.clip);
    if (model === 'all' || model === 'grid') {
      // CAPTCHAAUTOSOLVE1612: grid alone gets the optional larger classifier;
      // when absent, its base CLIP is still independent of appearance CLIP.
      entry.gridClip = solverUpgradePresent(storeRoot)
        ? await create(SOLVER_MODEL_UPGRADE.clip, true).catch(() => null) : null;
      if (!entry.gridClip) entry.clip = await create(SOLVER_MODEL_PIN.models.clip);
    }
    if (model === 'all' || model === 'owl') entry.owl = await create(SOLVER_MODEL_PIN.models.owl);
    loaded.set(key, entry);
    scheduleIdleUnload(key);
    return entry;
  })();
  pendingLoads.set(key, operation);
  try { return await operation; }
  finally { pendingLoads.delete(key); }
}

export function solverModelLoaded({ stateRoot, model = 'clip' } = {}) {
  return loaded.has(modelKey(stateRoot, model));
}

// A lease keeps one native pipeline alive across concurrent operations. Once
// the last lease is released, the ten-minute idle timer starts; a later check
// reloads the same pinned offline model.
export async function acquireSolverModels({ stateRoot, model = 'all' } = {}) {
  const key = modelKey(stateRoot, model);
  const entry = await loadSolverModels({ stateRoot, model });
  activeUsers.set(key, (activeUsers.get(key) ?? 0) + 1);
  clearIdleTimer(key);
  let released = false;
  return { entry, release: async () => {
    if (released) return;
    released = true;
    const users = Math.max(0, (activeUsers.get(key) ?? 1) - 1);
    if (users === 0) activeUsers.delete(key); else activeUsers.set(key, users);
    scheduleIdleUnload(key);
  } };
}

export async function releaseSolverModels({ stateRoot, model = 'all' } = {}) {
  const key = modelKey(stateRoot, model);
  if ((activeUsers.get(key) ?? 0) !== 0) return false;
  await unloadIfIdle(key);
  return !loaded.has(key);
}

// Start a model before the bounded solve attempt. Releasing the lease keeps
// the loaded pipeline warm for the idle window without holding a fake caller.
export async function warmSolverModel({ stateRoot, model } = {}) {
  const lease = await acquireSolverModels({ stateRoot, model });
  await lease.release();
}

// PNG bytes -> {data, width, height} raw RGBA, the one decode the adapter
// does (sharp, from the store). Every crop is clamped to the decoded plane.
async function decodePng(entry, bytes) {
  const image = entry.sharp(bytes).ensureAlpha();
  const { data, info } = await image.raw().toBuffer({ resolveWithObject: true });
  return { data, width: info.width, height: info.height };
}

async function cropRaw(entry, bytes, crop) {
  const image = entry.sharp(bytes).ensureAlpha()
    .extract({ left: Math.max(0, Math.round(crop.x)), top: Math.max(0, Math.round(crop.y)),
      width: Math.max(1, Math.round(crop.width)), height: Math.max(1, Math.round(crop.height)) });
  const { data, info } = await image.raw().toBuffer({ resolveWithObject: true });
  return new entry.RawImage(new Uint8ClampedArray(data), info.width, info.height, 4);
}

/**
 * GRID route evidence: per-cell zero-shot scores. `crops` are image-space
 * rectangles (pure cellCrops output); `prompts` the pure clipPrompts pair.
 * Returns one {positive, negative} per crop, in order.
 */
// CLIP's learned logit scale (clamped at 100 in training; ViT-B/32 sits at the clamp).
const CLIP_LOGIT_SCALE = 100;

export async function classifyCells({ stateRoot, image, crops, prompts } = {}) {
  if (!Buffer.isBuffer(image) || !Array.isArray(crops) || !prompts?.positive || !prompts?.negative) {
    fail('solver_classify_input_invalid', 'cell classification needs the region capture, crops and prompts');
  }
  const lease = await acquireSolverModels({ stateRoot, model: 'grid' });
  try {
    const { entry } = lease;
    const labels = [prompts.positive, prompts.negative];
    const scores = [];
    for (const crop of crops) {
      const raw = await cropRaw(entry, image, crop);
      const verdict = await (entry.gridClip ?? entry.clip)(raw, labels);
      const byLabel = Object.fromEntries((verdict ?? []).map(row => [row.label, Number(row.score)]));
      // CAPTCHAAUTOSOLVE1612: the pipeline answers a softmax over the two prompts at CLIP's logit scale (100). The policy's
      // threshold is a raw-similarity difference, so each probability goes back to that scale: ln(p) / 100. The pair's
      // difference is then exactly sim(positive) - sim(negative); a probability difference cleared 0.02 on every tile.
      const similarity = label => Math.log(Math.min(1, Math.max(1e-12, byLabel[label] ?? 0))) / CLIP_LOGIT_SCALE;
      scores.push({ positive: similarity(prompts.positive), negative: similarity(prompts.negative) });
    }
    return scores;
  } finally { await lease.release(); }
}

/**
 * POINT/GRID detection evidence: boxes for the keyword's things, in IMAGE
 * pixel coordinates (the pure solver shifts them into page coordinates).
 * `queries` is one or more keyword strings (the challenge's own words).
 */
export async function detectObjects({ stateRoot, image, queries } = {}) {
  if (!Buffer.isBuffer(image) || !Array.isArray(queries) || queries.length < 1 || queries.length > 4) {
    fail('solver_detect_input_invalid', 'detection needs the region capture and one to four queries');
  }
  const lease = await acquireSolverModels({ stateRoot, model: 'owl' });
  try {
    const { entry } = lease;
    const meta = await entry.sharp(image).metadata();
    const raw = await cropRaw(entry, image, { x: 0, y: 0, width: meta.width, height: meta.height });
    const text = queries.join(' ');
    const verdict = await entry.owl(raw, text, { threshold: 0.01 });
    return (verdict ?? []).map(row => ({
      score: Number(row.score),
      label: `${row.label ?? ''}`,
      box: { x: Number(row.box?.xmin), y: Number(row.box?.ymin),
        width: Number(row.box?.xmax) - Number(row.box?.xmin),
        height: Number(row.box?.ymax) - Number(row.box?.ymin) },
    })).filter(row => Number.isFinite(row.box.x) && Number.isFinite(row.box.y)
      && Number.isFinite(row.box.width) && Number.isFinite(row.box.height) && row.box.width > 0);
  } finally { await lease.release(); }
}

/**
 * SLIDER route evidence: the piece's matched home, from the region capture
 * and the piece's own measured box (both crops in IMAGE coordinates — page
 * minus the region origin). Pure geometry on Sobel edge planes; no model.
 */
export async function templateMatchPiece({ stateRoot, image, pieceCrop, searchBand } = {}) {
  if (!Buffer.isBuffer(image) || !pieceCrop || !searchBand) {
    fail('solver_match_input_invalid', 'template matching needs the capture, the piece crop and the search band');
  }
  const lease = await acquireSolverModels({ stateRoot, model: 'runtime' });
  try {
    const { entry } = lease;
    const { toGrayscale, sobel, matchTemplateX } = await import('./pure/challenge-solver.mjs');
    const regionRaw = await decodePng(entry, image);
    const plane = { data: sobel(toGrayscale(regionRaw.data, regionRaw.width, regionRaw.height), regionRaw.width, regionRaw.height),
      width: regionRaw.width, height: regionRaw.height };
    const pieceRaw = await cropRaw(entry, image, pieceCrop);
    const piece = { data: sobel(toGrayscale(pieceRaw.data, pieceRaw.width, pieceRaw.height), pieceRaw.width, pieceRaw.height),
      width: pieceRaw.width, height: pieceRaw.height };
    return matchTemplateX({ plane, template: piece, yBand: searchBand });
  } finally { await lease.release(); }
}

// The sha256 of a store file, for the setup tool's manifest and any future
// full re-verification. Exported because the installer shares the pin.
export function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}
