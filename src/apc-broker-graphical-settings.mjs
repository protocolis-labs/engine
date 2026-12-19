import { readFileSync, mkdirSync, openSync, closeSync, fstatSync, constants } from 'node:fs';
import path from 'node:path';
import { apcSettingsPath } from './apc-settings.mjs';
import { acquireVaultFileLock } from './apc-vault-file-lock.mjs';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
import { isHosted } from './apc-hosted.mjs';
import { GRAPHICAL_DEFAULTS, graphicalPatch } from './pure/broker-graphical-settings.mjs';
export const graphicalSettingsPath = options => path.join(path.dirname(apcSettingsPath(options)), 'broker-graphical.json');
const fail = (status, code, message) => Object.assign(new Error(message), { status, code });
export function loadGraphicalSettings(options = {}) {
  if (isHosted()) throw fail(403, 'hosted_refused', 'Graphical settings are local only.');
  let data;
  try {
    const fd = openSync(graphicalSettingsPath(options), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size > 65536) throw new Error('Invalid settings file.');
      data = JSON.parse(readFileSync(fd, 'utf8'));
    } finally { closeSync(fd); }
  }
  catch (error) {
    if (error.code === 'ENOENT') return { ...GRAPHICAL_DEFAULTS };
    throw fail(409, 'graphical_settings_invalid', 'Graphical settings could not be read; bytes preserved.');
  }
  try {
    if (data.schema !== 'broker-graphical.v1' || Object.keys(data).some(k => !['schema', 'values'].includes(k))) throw new Error();
    return { ...GRAPHICAL_DEFAULTS, ...graphicalPatch(data.values) };
  } catch { throw fail(409, 'graphical_settings_invalid', 'Graphical settings are invalid; bytes preserved.'); }
}
export function setGraphicalSettings(patch, options = {}) {
  if (isHosted()) throw fail(403, 'hosted_refused', 'Graphical settings are local only.');
  try { patch = graphicalPatch(patch); }
  catch { throw fail(400, 'invalid_request', 'Invalid graphical settings patch.'); }
  const file = graphicalSettingsPath(options);
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const unlock = acquireVaultFileLock(file + '.lock', () => fail(409, 'graphical_settings_busy', 'Graphical settings are busy. Retry.'));
  try {
    const values = { ...loadGraphicalSettings(options), ...patch };
    writeStateAtomic(file, JSON.stringify({ schema: 'broker-graphical.v1', values }) + '\n', { mode: 0o600, durable: true });
    return values;
  } finally { unlock(); }
}
