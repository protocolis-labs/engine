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
//
// Offline afterwards: the adapter pins env.allowRemoteModels=false, so no
// solve ever fetches. Installing is the only networked step: huggingface.co
// for the model files and the npm registry for the packages, both pinned.

import { argv, exit } from 'node:process';

const { installSolverModels, verifySolverStore, solverStateRoot } = await import('../src/challenge-solver-setup.mjs');
const { solverModelStatus, solverStoreRoot } = await import('../src/challenge-solver-models.mjs');

const args = new Set(argv.slice(2));
const flag = name => args.has(name);
const value = name => {
  const index = argv.indexOf(name);
  return index !== -1 && typeof argv[index + 1] === 'string' && !argv[index + 1].startsWith('--') ? argv[index + 1] : null;
};
const say = line => { if (!flag('--json')) console.log(line); };

let stateRoot = value('--state-root');
if (!stateRoot) {
  try { stateRoot = solverStateRoot(); }
  catch { /* unreadable settings: the owner would not start either; ask for --state-root */ }
}
if (!stateRoot) {
  console.error('no state root: pass --state-root DIR or run from the engine checkout');
  exit(1);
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
try {
  const installed = await installSolverModels({ stateRoot, log: say });
  result.storeRoot = installed.storeRoot;
  result.state = installed.state;
  result.downloaded = installed.downloaded;
  result.packages = installed.packages;
} catch (error) {
  result.reason = error?.code ?? 'solver_install_failed';
  result.message = `${error?.message ?? error}`;
  if (flag('--json')) console.log(JSON.stringify(result, null, 2));
  else console.error(`installation failed (${result.reason}): ${result.message}`);
  exit(1);
}
const status = solverModelStatus({ stateRoot });
result.ok = status.available === true;
result.status = status;
result.models = status.models ?? {};
if (flag('--json')) console.log(JSON.stringify(result, null, 2));
else if (result.ok) say(result.state === 'present' ? 'solver models already installed and verified' : 'solver models installed and verified');
else say(`installation incomplete: ${status.reason}`);
exit(result.ok ? 0 : 1);
