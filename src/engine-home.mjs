// The one rule for where the engine keeps what it saves when nobody chose a place (EXP239_STATE_ROOT, engine.stateRoot).
//
// An installed package never keeps it in its own folder: npm, pnpm and the others replace that folder at every update, and
// a person's saved sign-ins went with it (1.0.18 and older). It goes to the per-user folder, where the vault already is.
// A source checkout keeps its own work/ folder, as always. A copy that is neither (an unpacked archive, an image) keeps
// work/ when it already has one. Nothing in the engine may name <package>/work itself: see tests/engine-home.test.mjs.
//
// No imports beyond Node's own: the thin client and the compile cache load this before anything else.
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

export const ENGINE_PACKAGE_ROOT = path.resolve(import.meta.dirname, '..');
const toolsFor = platform => platform === 'win32' ? path.win32 : path.posix;

/** Whether this copy of the engine keeps its state in <package>/work. `exists` looks for work/, `git` for .git. */
export function keepsWorkInside({ packageRoot = ENGINE_PACKAGE_ROOT, platform = process.platform, exists = existsSync, git = existsSync } = {}) {
  const tools = toolsFor(platform);
  if (git(tools.join(packageRoot, '.git'))) return true;
  if (/[\\/]node_modules[\\/]/u.test(packageRoot)) return false;
  return exists(tools.join(packageRoot, 'work')) === true;
}

/** The per-user folder: Application Support, LOCALAPPDATA or XDG_STATE_HOME (an absolute one), then apc. */
export function perUserRoot({ env = process.env, platform = process.platform, home = homedir } = {}) {
  const tools = toolsFor(platform);
  const at = () => typeof home === 'function' ? home() : home;
  const chosen = value => typeof value === 'string' && value.trim() && tools.isAbsolute(value) ? value : null;
  if (platform === 'darwin') return tools.join(at(), 'Library', 'Application Support', 'apc');
  if (platform === 'win32') return tools.join(chosen(env.LOCALAPPDATA) ?? tools.join(at(), 'AppData', 'Local'), 'apc');
  return tools.join(chosen(env.XDG_STATE_HOME) ?? tools.join(at(), '.local', 'state'), 'apc');
}

/** Where the engine's state lives by default. */
export function engineHome({ packageRoot = ENGINE_PACKAGE_ROOT, env = process.env, platform = process.platform, home = homedir, exists = existsSync } = {}) {
  return keepsWorkInside({ packageRoot, platform, exists }) ? toolsFor(platform).join(packageRoot, 'work') : perUserRoot({ env, platform, home });
}
