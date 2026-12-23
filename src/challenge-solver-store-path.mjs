// SOLVERINSTALL01431: where the challenge solver's store lives, in one small module with no dynamic import, so the
// download guard (src/apc-download-write.mjs) can name it without pulling the solver adapter into every import closure
// (the warm compiler follows literal imports only).
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { fileURLToPath } from 'node:url';
import { loadEngineSettings } from './apc-settings.mjs';

export const SOLVER_MODEL_STORE = 'captcha-solver-models';
// 1.0.4: the installer's own command, run by npm's postinstall and by an engine start that finds the models missing.
export const SOLVER_SETUP_TOOL = fileURLToPath(new URL('../tools/captcha-solver-setup.mjs', import.meta.url));
const defaultPackageRoot = fileURLToPath(new URL('..', import.meta.url));

// The state root the owner uses (owner.mjs `const stateRoot`): EXP239_STATE_ROOT, else the person's engine.stateRoot
// setting, else <package>/work. The models must land where the solver looks for them.
export function solverStateRoot({ env = process.env, settingsFile, packageRoot = defaultPackageRoot } = {}) {
  let configured = null;
  if (env.EXP239_STATE_ROOT === undefined) {
    configured = loadEngineSettings(settingsFile ? { filePath: settingsFile } : {}).engine.stateRoot ?? null;
  }
  return path.resolve(env.EXP239_STATE_ROOT ?? configured ?? engineHome({ packageRoot: path.resolve(packageRoot), env }));
}
