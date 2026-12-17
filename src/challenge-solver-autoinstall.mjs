// 1.0.4 (the owner, 17 Dec 2026: the bundled models come with the engine, with no separate step). npm's postinstall
// installs them (the setup tool with --postinstall). Where that did not happen (scripts off, offline, an
// interrupted install), an engine start that finds them missing installs them in the background with the same
// installer, at most once every six hours. A solve never fetches; without the models a challenge goes to the person.
import { spawn } from 'node:child_process';
import { statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { SOLVER_MODEL_UPGRADE, solverModelStatus, solverStoreRoot, solverUpgradePresent } from './challenge-solver-models.mjs';
import { SOLVER_MODEL_STORE, SOLVER_SETUP_TOOL } from './challenge-solver-store-path.mjs';

export const SOLVER_AUTOINSTALL_MARK = `${SOLVER_MODEL_STORE}.autoinstall`;
export const SOLVER_AUTOINSTALL_EVERY_MS = 6 * 60 * 60 * 1000;

/** Starts the background install when the store or the larger classifier is missing. Returns what it did, never throws. */
export function startSolverBackgroundInstall(stateRoot, { env = process.env, now = Date.now, run = spawn, status = solverModelStatus } = {}) {
  try {
    if (env.APC_SKIP_SOLVER_MODELS === '1' || env.APC_TEST_ISOLATED === '1' || env.NODE_TEST_CONTEXT) return 'skipped';
    if (typeof stateRoot !== 'string' || stateRoot === '') return 'skipped';
    const ready = status({ stateRoot }).available === true && solverUpgradePresent(solverStoreRoot({ stateRoot }), SOLVER_MODEL_UPGRADE.clip);
    if (ready) return 'present';
    const mark = path.join(stateRoot, SOLVER_AUTOINSTALL_MARK);
    let last = 0;
    try { last = statSync(mark).mtimeMs; } catch { /* never tried */ }
    if (now() - last < SOLVER_AUTOINSTALL_EVERY_MS) return 'waiting';
    writeFileSync(mark, `${new Date(now()).toISOString()}\n`, { mode: 0o600 });
    const child = run(process.execPath, [SOLVER_SETUP_TOOL, '--background', '--state-root', stateRoot], { detached: true, stdio: 'ignore', env, windowsHide: true });
    child.on?.('error', () => {});
    child.unref?.();
    return 'started';
  } catch { return 'failed'; }
}
