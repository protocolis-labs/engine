// Host I/O for the pure agent-settings policy. Never opens a vault or browser.
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { loadApcSettings, loadReplaySettings, apcSettingsPath, updateApcSettings } from './apc-settings.mjs';
import { validatedSettings } from './pure/apc-settings-schema.mjs';
import { applyAgentChange, settingsCatalogue } from './pure/agent-settings.mjs';
// HOSTEDSWITCH §3.1 / C3: the settings op and its change log are not on the hosted service; nothing here is read there.
import { isHosted } from './apc-hosted.mjs';
import { loadSiteRouterSettings } from './apc-site-router-settings.mjs';
import { loadAutoMapSettings } from './apc-auto-map-settings.mjs';
const HOSTED_SETTINGS_REFUSAL = Object.freeze({ ok: false, code: 'hosted_refused', error: 'Settings are not available on the hosted service.' });
export function readAgentChanges(options = {}, limit = 5) {
  if (isHosted()) return [];
  const file = path.join(path.dirname(options.filePath ?? apcSettingsPath(options)), 'settings-changes.jsonl');
  try {
    return readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).slice(-limit).map(line => JSON.parse(line));
  } catch (error) { if (error.code === 'ENOENT') return []; throw error; }
}
export function agentSettingsOp(command = {}, { session = 'default', now = Date.now(), journal = () => {}, ...options } = {}) {
  if (isHosted()) return { ...HOSTED_SETTINGS_REFUSAL };
  try {
    const mutation = ['set', 'site', 'idle', 'closeAfter', 'remove', 'forgetAccount'].some(key => Object.hasOwn(command, key));
    if (!mutation) {
      let current;
      try { current = JSON.parse(readFileSync(options.filePath ?? apcSettingsPath(options), 'utf8')); validatedSettings(current); }
      catch (error) {
        if (error instanceof SyntaxError) throw Object.assign(new Error('settings file is not valid JSON — bytes preserved'), { code: 'settings_invalid' });
        if (error.code !== 'ENOENT') throw error; current = loadApcSettings(options);
      }
      const effective = validatedSettings(current);
      const visible = { ...effective, broker: { ...current.broker, ...effective.broker }, engine: { ...effective.engine,
        ...(current.engine.taskDone ? { taskDone: { ...current.engine.taskDone, ...effective.engine.taskDone } } : {}),
      } };
      return { ok: true, catalogue: settingsCatalogue({ ...visible, replay: loadReplaySettings(options) }, { siteRouter: loadSiteRouterSettings(options), autoMap: loadAutoMapSettings(options) }) };
    }
    let result;
    const transaction = { now, session, changed: [] };
    updateApcSettings(current => {
      result = applyAgentChange(current, command, { now });
      if (!result.ok) throw Object.assign(new Error(result.error), { refusal: result });
      transaction.changed = result.changed;
      return result.next;
    }, { ...options, agentTransaction: transaction });
    for (const row of result.changed) journal('settings.agentSet', { ok: true, ...row, session });
    return { ok: true, changed: result.changed };
  } catch (error) { return error.refusal ?? { ok: false, code: error.code ?? 'settings_invalid', error: error.message }; }
}
