#!/usr/bin/env node
// captcha-solver-setup — installs the challenge solver's local model stack
// into the engine's stateRoot (never the repository): the pinned model
// files (CLIP ViT-B/32 q8 for grid classification, OWL-ViT b32 q8 for
// detection, content-addressed HuggingFace revisions, each file checked for
// its pinned bytes and sha256 before it is kept), the runtime packages
// (@huggingface/transformers, sharp) with `npm ci` from the shipped lockfile
// in the store's own node_modules, and the dependency shim the adapter
// imports. `apc setup` runs the same installer (src/challenge-solver-setup.mjs);
// this tool is the image build's step and a manual re-check.
//
// Usage:
//   node tools/captcha-solver-setup.mjs [--state-root DIR] [--verify] [--json]
//
//   --state-root DIR  where the engine's live state lives (default: the
//                     owner's own stateRoot, resolved as owner.mjs resolves it)
//   --verify          re-check the installed store against the pins (full
//                     sha256) and exit
//   --json            machine-readable result
//   --postinstall     npm's postinstall (1.0.4): install with the engine, best effort.
//                     Never fails the engine's install; skipped in a source checkout
//                     (not under node_modules) and when APC_SKIP_SOLVER_MODELS=1.
//   --background      the engine's first start: the same install, quietly; the
//                     store's own lock keeps two installs from overlapping.
//
// Offline afterwards: the adapter pins env.allowRemoteModels=false, so no
// solve ever fetches. Installing is the only networked step: huggingface.co
// for the model files and the npm registry for the packages, both pinned.

import { argv, exit } from 'node:process';

const { setupSolverStep, verifySolverStore, solverStateRoot } = await import('../src/challenge-solver-setup.mjs');
const { fileURLToPath } = await import('node:url');
const { solverModelStatus, solverStoreRoot } = await import('../src/challenge-solver-models.mjs');

const args = new Set(argv.slice(2));
const flag = name => args.has(name);
const value = name => {
  const index = argv.indexOf(name);
  return index !== -1 && typeof argv[index + 1] === 'string' && !argv[index + 1].startsWith('--') ? argv[index + 1] : null;
};
const say = line => { if (!flag('--json')) console.log(line); };

// An update from 1.0.18 or older: bring the saved sign-ins over before npm deletes the old package (src/engine-home-rescue.mjs).
if (flag('--postinstall')) {
  const { rescueSavedData } = await import('../src/engine-home-rescue.mjs');
  const saved = rescueSavedData();
  if (saved.copied.length) say('Your saved sign-ins from the older version were kept.');
  if (saved.failed.length) console.error('Some saved sign-ins from the older version could not be copied. You may need to sign in to websites again.');
}

// 1.0.4: an install that comes with the engine's own install never fails it. In a source checkout (a clone running npm ci)
// nothing is fetched: only an installed package is under node_modules.
const packaged = /[\\/]node_modules[\\/]/u.test(fileURLToPath(new URL('..', import.meta.url)));
if (flag('--postinstall') && (!packaged || process.env.APC_SKIP_SOLVER_MODELS === '1' || process.env.APC_SKIP_MODELS === '1')) exit(0);
const quietly = flag('--postinstall') || flag('--background');

let stateRoot = value('--state-root');
if (!stateRoot) {
  try { stateRoot = solverStateRoot(); }
  catch { /* unreadable settings: the owner would not start either; ask for --state-root */ }
}
if (!stateRoot) {
  console.error('no state root: pass --state-root DIR or run from the engine checkout');
  exit(quietly ? 0 : 1);
}

if (flag('--verify')) {
  const verified = verifySolverStore({ stateRoot });
  const { SOLVER_MODEL_PIN } = await import('../src/challenge-solver-models.mjs');
  const models = Object.fromEntries(Object.entries(SOLVER_MODEL_PIN.models).map(([name, model]) => [name,
    { repo: model.repo, revision: model.revision, problems: verified.problems.filter(row => row.model === name) }]));
  const result = { stateRoot, storeRoot: solverStoreRoot({ stateRoot }), ok: verified.ok, models, problems: verified.problems };
  if (flag('--json')) console.log(JSON.stringify(result, null, 2));
  else {
    for (const problem of verified.problems) say(`${problem.model ?? 'store'} ${problem.file}: ${problem.problem}`);
    say(verified.ok ? 'solver model store verified' : 'solver model store incomplete');
  }
  exit(verified.ok ? 0 : 1);
}

const result = { stateRoot, storeRoot: null, models: {}, ok: false };
// 1.0.5: the install that comes with the engine is the default model install: the document scan set and this solver
// store, one step (src/apc-default-models.mjs). Nemotron Parse is never part of it.
if (quietly) {
  const { installDefaultModels, DEFAULT_MODELS_SIZE, NEMOTRON_OFFER } = await import('../src/apc-default-models.mjs');
  if (flag('--postinstall')) say(`Installing the engine's default models (${DEFAULT_MODELS_SIZE}, once). Set APC_SKIP_MODELS=1 to skip; the engine installs them at its first start otherwise.`);
  const report = await installDefaultModels({ log: say });
  for (const row of report.sets) say(`${row.set}: ${row.state}${row.error ? ` (${row.error})` : row.why ? ` (${row.why})` : ''}`);
  if (flag('--postinstall')) say(NEMOTRON_OFFER);
  exit(0);
}
// setupSolverStep: the pinned store, then the larger classifier; it never throws.
const installed = await setupSolverStep({ stateRoot, log: say });
if (installed.state === 'failed') {
  result.reason = installed.code;
  result.message = installed.message;
  if (flag('--json')) console.log(JSON.stringify(result, null, 2));
  else console.error(`installation failed (${result.reason}): ${result.message}${quietly ? ' The engine works without them; challenges go to you, and the next start tries again.' : ''}`);
  exit(quietly ? 0 : 1);
}
result.storeRoot = installed.storeRoot;
result.state = installed.state;
result.downloaded = installed.downloaded;
result.packages = installed.packages;
const status = solverModelStatus({ stateRoot });
result.ok = status.available === true;
result.status = status;
result.models = status.models ?? {};
if (flag('--json')) console.log(JSON.stringify(result, null, 2));
else if (result.ok) say(result.state === 'present' ? 'solver models already installed and verified' : 'solver models installed and verified');
else say(`installation incomplete: ${status.reason}`);
exit(result.ok || quietly ? 0 : 1);
