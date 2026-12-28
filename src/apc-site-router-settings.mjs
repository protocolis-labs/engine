// Settings for the browserless site-operation router. Kept in its own file so
// 1.0.24 (which does not know this feature) can continue reading settings.json.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { mkdirSync, writeFileSync, renameSync, appendFileSync } from 'node:fs';
import { isHosted } from './apc-hosted.mjs';

export const SITE_ROUTER_SETTINGS_SCHEMA = 'apc-site-router-settings.v1';
export const SITE_ROUTER_SETTINGS_FILE = 'site-router.json';
export const SITE_ROUTER_DEFAULTS = Object.freeze({ enabled: 'off' });

function settingsFile({ env = process.env, platform = process.platform, home = os.homedir() } = {}) {
  if (typeof env.APC_SITE_ROUTER_SETTINGS_FILE === 'string' && env.APC_SITE_ROUTER_SETTINGS_FILE !== '') return env.APC_SITE_ROUTER_SETTINGS_FILE;
  if (typeof env.APC_SETTINGS_ROOT === 'string' && env.APC_SETTINGS_ROOT !== '') return path.join(env.APC_SETTINGS_ROOT, SITE_ROUTER_SETTINGS_FILE);
  const root = platform === 'darwin' ? path.join(home, 'Library', 'Application Support', 'apc')
    : platform === 'win32' ? path.join(env.APPDATA || home, 'apc')
      : path.join(env.XDG_CONFIG_HOME || path.join(home, '.config'), 'apc');
  return path.join(root, SITE_ROUTER_SETTINGS_FILE);
}
const read = file => { try { const value = JSON.parse(readFileSync(file, 'utf8')); return value && typeof value === 'object' && !Array.isArray(value) ? value : null; } catch { return null; } };
export function siteRouterSettingsPath(options = {}) { return settingsFile(options); }
export function loadSiteRouterSettings(options = {}) {
  if (isHosted()) return { ...SITE_ROUTER_DEFAULTS };
  const saved = read(settingsFile(options));
  return { enabled: saved?.enabled === 'on' ? 'on' : 'off' };
}
export function setSiteRouterSettings(patch, options = {}) {
  if (isHosted()) { const error = new Error('settings are not written on the hosted service'); error.code = 'hosted_refused'; throw error; }
  if (!patch || typeof patch !== 'object' || Array.isArray(patch) || Object.keys(patch).some(key => key !== 'enabled') || !['on', 'off'].includes(patch.enabled)) {
    const error = new Error('enabled is on or off'); error.code = 'settings_invalid'; throw error;
  }
  const file = settingsFile(options), directory = path.dirname(file);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, `${JSON.stringify({ schema: SITE_ROUTER_SETTINGS_SCHEMA, enabled: patch.enabled }, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, file);
  return loadSiteRouterSettings(options);
}
export const siteRouterEnabled = options => loadSiteRouterSettings(options).enabled === 'on';
export function recordSiteRouterFailure(error, options = {}) {
  try {
    const file = path.join(path.dirname(settingsFile(options)), 'site-router-errors.jsonl');
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    appendFileSync(file, `${JSON.stringify({ at: new Date().toISOString(), code: error?.code ?? 'site_router_error', error: String(error?.message ?? error).slice(0, 300) })}\n`, { mode: 0o600 });
  } catch { /* diagnostics never replace the original failure */ }
}
