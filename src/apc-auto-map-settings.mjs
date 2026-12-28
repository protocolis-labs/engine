// Person-only switch for automatic read learning. It is separate from the
// browserless site-operation switch so older installations can ignore it.
import { readFileSync, mkdirSync, writeFileSync, renameSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { isHosted } from './apc-hosted.mjs';

export const AUTO_MAP_SETTINGS_SCHEMA = 'apc-auto-map-settings.v1';
export const AUTO_MAP_SETTINGS_FILE = 'auto-map.json';
export const AUTO_MAP_DEFAULTS = Object.freeze({ enabled: 'off' });

function settingsFile({ env = process.env, platform = process.platform, home = os.homedir(), filePath = null } = {}) {
  if (typeof filePath === 'string' && filePath) return filePath;
  if (typeof env.APC_SETTINGS_ROOT === 'string' && env.APC_SETTINGS_ROOT) return path.join(env.APC_SETTINGS_ROOT, AUTO_MAP_SETTINGS_FILE);
  const root = platform === 'darwin' ? path.join(home, 'Library', 'Application Support', 'apc')
    : platform === 'win32' ? path.join(env.APPDATA || home, 'apc')
      : path.join(env.XDG_CONFIG_HOME || path.join(home, '.config'), 'apc');
  return path.join(root, AUTO_MAP_SETTINGS_FILE);
}
const read = file => { try { const value = JSON.parse(readFileSync(file, 'utf8')); return value && typeof value === 'object' && !Array.isArray(value) ? value : null; } catch { return null; } };
export function autoMapSettingsPath(options = {}) { return settingsFile(options); }
export function loadAutoMapSettings(options = {}) {
  if (isHosted()) return { ...AUTO_MAP_DEFAULTS };
  const saved = read(settingsFile(options));
  return { enabled: saved?.enabled === 'on' ? 'on' : 'off' };
}
export function setAutoMapSettings(patch, options = {}) {
  if (isHosted()) { const error = new Error('settings are not written on the hosted service'); error.code = 'hosted_refused'; throw error; }
  if (!patch || typeof patch !== 'object' || Array.isArray(patch) || Object.keys(patch).some(key => key !== 'enabled') || !['on', 'off'].includes(patch.enabled)) {
    const error = new Error('enabled is on or off'); error.code = 'settings_invalid'; throw error;
  }
  const file = settingsFile(options), directory = path.dirname(file);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, `${JSON.stringify({ schema: AUTO_MAP_SETTINGS_SCHEMA, enabled: patch.enabled }, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, file);
  return loadAutoMapSettings(options);
}
export const autoMapEnabled = options => loadAutoMapSettings(options).enabled === 'on';
