// Whether a history of actions is kept, and for how long: two settings, set by a person.
//
//   enabled    'on' or 'off'   the record of every action an agent takes (src/apc-history.mjs)
//   keepDays   1 to 3650, or 'never'   a session's history file older than this is deleted; 'never' deletes none
//
// Like the logs settings they live in a file of their own beside the settings file (an engine from before them
// refuses a settings file that names them). Reading never throws: a missing or damaged file gives the defaults, a
// value that is not valid gives its default, and a name this engine does not know is left alone.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { apcSettingsPath, ApcSettingsError } from './apc-settings.mjs';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
import { isHosted } from './apc-hosted.mjs';

export const HISTORY_SETTINGS_SCHEMA = 'apc-history-settings.v1';
export const HISTORY_SETTINGS_FILE = 'history.json';
export const HISTORY_DEFAULTS = Object.freeze({ enabled: 'on', keepDays: 365 });
export const HISTORY_KEEP_DAYS = Object.freeze({ min: 1, max: 3650 });
export const HISTORY_KEYS = Object.freeze(['enabled', 'keepDays']);

export function validHistoryValue(key, value) {
  if (key === 'enabled') return value === 'on' || value === 'off';
  if (key === 'keepDays') return value === 'never' || (Number.isSafeInteger(value) && value >= HISTORY_KEEP_DAYS.min && value <= HISTORY_KEEP_DAYS.max);
  return false;
}

// Beside the settings file, wherever that is; never the settings file itself.
export function historySettingsPath(options = {}) {
  const settingsFile = typeof options.filePath === 'string' && options.filePath !== '' ? options.filePath : apcSettingsPath(options);
  return path.join(path.dirname(settingsFile), HISTORY_SETTINGS_FILE);
}

const parsed = file => {
  try {
    const value = JSON.parse(readFileSync(file, 'utf8'));
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch { return null; }
};

// The two settings as they stand: { enabled, keepDays }. Never throws. On the hosted service no history is kept.
export function loadHistorySettings(options = {}) {
  const out = { ...HISTORY_DEFAULTS };
  if (isHosted()) return { ...out, enabled: 'off' };
  let saved = null;
  try { saved = parsed(historySettingsPath(options)); } catch { saved = null; }
  if (saved !== null) for (const key of HISTORY_KEYS) if (validHistoryValue(key, saved[key])) out[key] = saved[key];
  return out;
}

// Whether a change is one that would be taken: throws what setHistorySettings would throw, and writes nothing.
export function checkHistoryPatch(patch) {
  if (isHosted()) throw new ApcSettingsError('hosted_refused', 'settings are not written on the hosted service');
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch) || Object.keys(patch).length === 0) {
    throw new ApcSettingsError('settings_invalid', 'a change to the history settings names at least one of enabled and keepDays');
  }
  for (const [key, value] of Object.entries(patch)) {
    if (!validHistoryValue(key, value)) {
      throw new ApcSettingsError('settings_invalid', key === 'enabled' ? 'enabled is on or off'
        : key === 'keepDays' ? `keepDays is a whole number of days from ${HISTORY_KEEP_DAYS.min} to ${HISTORY_KEEP_DAYS.max}, or never`
          : 'the history settings are enabled and keepDays');
    }
  }
}

// A person's change. What the file holds under names this engine does not know is kept as it is.
export function setHistorySettings(patch, options = {}) {
  checkHistoryPatch(patch);
  const file = historySettingsPath(options);
  const next = { ...(parsed(file) ?? {}), schema: HISTORY_SETTINGS_SCHEMA, ...patch };
  writeStateAtomic(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  return loadHistorySettings(options);
}
