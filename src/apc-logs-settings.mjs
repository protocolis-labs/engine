// What the engine keeps of its own logs: three settings, set by a person.
//
//   diagnostics   'off' or 'on'   detailed rows in a session's journal (off: only what the screens and status read)
//   keepDays      1 to 3650, or 'never'   logs of ended sessions older than this are deleted; 'never' deletes nothing
//   maxMiB        10 to 1000000   all sessions' logs together; over it, the oldest go first
//
// They live in a file of their own beside the settings file. An engine from before these settings refuses a settings
// file that holds a key it does not know, and never opens this one. Reading here never throws and never stops the
// engine: a file that is missing or damaged gives the defaults, a value that is not valid gives its default, and a
// name this engine does not know is left alone.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { apcSettingsPath, ApcSettingsError } from './apc-settings.mjs';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
import { isHosted } from './apc-hosted.mjs';

export const LOGS_SETTINGS_SCHEMA = 'apc-logs-settings.v1';
export const LOGS_SETTINGS_FILE = 'logs.json';
export const LOGS_DEFAULTS = Object.freeze({ diagnostics: 'off', keepDays: 14, maxMiB: 200 });
export const LOGS_KEEP_DAYS = Object.freeze({ min: 1, max: 3650 });
export const LOGS_MAX_MIB = Object.freeze({ min: 10, max: 1_000_000 });
export const LOGS_KEYS = Object.freeze(['diagnostics', 'keepDays', 'maxMiB']);

const whole = (value, { min, max }) => Number.isSafeInteger(value) && value >= min && value <= max;
// Whether one value is one this engine takes for one of the three names.
export function validLogsValue(key, value) {
  if (key === 'diagnostics') return value === 'on' || value === 'off';
  if (key === 'keepDays') return value === 'never' || whole(value, LOGS_KEEP_DAYS);
  if (key === 'maxMiB') return whole(value, LOGS_MAX_MIB);
  return false;
}

// Beside the settings file, wherever that is: a caller that names its settings file (`filePath`) gets the logs file
// in the same folder, and never the settings file itself.
export function logsSettingsPath(options = {}) {
  const settingsFile = typeof options.filePath === 'string' && options.filePath !== '' ? options.filePath : apcSettingsPath(options);
  return path.join(path.dirname(settingsFile), LOGS_SETTINGS_FILE);
}

const parsed = file => {
  try {
    const value = JSON.parse(readFileSync(file, 'utf8'));
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch { return null; }
};

// The three settings as they stand: { diagnostics, keepDays, maxMiB }. Never throws.
export function loadLogsSettings(options = {}) {
  const out = { ...LOGS_DEFAULTS };
  if (isHosted()) return out;
  let saved = null;
  try { saved = parsed(logsSettingsPath(options)); } catch { saved = null; }
  if (saved !== null) for (const key of LOGS_KEYS) if (validLogsValue(key, saved[key])) out[key] = saved[key];
  return out;
}

// A person's change to one or more of the three. Anything else in `patch`, or a value that is not valid, is refused
// and nothing is written. What the file holds under names this engine does not know is kept as it is.
export function setLogsSettings(patch, options = {}) {
  checkLogsPatch(patch);
  const file = logsSettingsPath(options);
  const next = { ...(parsed(file) ?? {}), schema: LOGS_SETTINGS_SCHEMA, ...patch };
  writeStateAtomic(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  return loadLogsSettings(options);
}
// Whether a change is one that would be taken: throws what setLogsSettings would throw, and writes nothing.
export function checkLogsPatch(patch) {
  if (isHosted()) throw new ApcSettingsError('hosted_refused', 'settings are not written on the hosted service');
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch) || Object.keys(patch).length === 0) {
    throw new ApcSettingsError('settings_invalid', 'a change to the logs settings names at least one of diagnostics, keepDays and maxMiB');
  }
  for (const [key, value] of Object.entries(patch)) {
    if (!validLogsValue(key, value)) {
      throw new ApcSettingsError('settings_invalid', key === 'diagnostics' ? 'diagnostics is on or off'
        : key === 'keepDays' ? `keepDays is a whole number of days from ${LOGS_KEEP_DAYS.min} to ${LOGS_KEEP_DAYS.max}, or never`
          : key === 'maxMiB' ? `maxMiB is a whole number from ${LOGS_MAX_MIB.min} to ${LOGS_MAX_MIB.max}`
            : 'the logs settings are diagnostics, keepDays and maxMiB');
    }
  }
}

// Whether detailed rows are written: the setting, unless this one run was started with APC_LOGS_DIAGNOSTICS=on or off.
export function logsDiagnosticsOn({ env = process.env, settings } = {}) {
  const asked = typeof env?.APC_LOGS_DIAGNOSTICS === 'string' ? env.APC_LOGS_DIAGNOSTICS.trim().toLowerCase() : '';
  if (asked === 'on' || asked === 'off') return asked === 'on';
  return (settings ?? loadLogsSettings({ env })).diagnostics === 'on';
}
