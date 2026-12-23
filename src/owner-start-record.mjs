// OWNERSTART0105 B: the start-failure record beside a session (<sessions root>/<label>.start-failure.json). The
// supervisor writes it when it stops for a start that cannot be fixed and removes it on a good start; the CLI reads it
// before it launches anything, so every op answers that reason while the record stands for the same start inputs, for
// up to ten minutes after the stop (src/pure/owner-start.mjs: the fingerprint and the gate).
import { createHash } from 'node:crypto';
import { readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';

import { ownerStartFailureRecord, ownerStartGate, validOwnerStartFailure } from './pure/owner-start.mjs';

const LABEL = /^[A-Za-z0-9._-]{1,48}$/u;
const engineRoot = path.resolve(import.meta.dirname, '..');
export const ownerStartFailurePath = (sessionsRoot, label) => path.join(sessionsRoot, `${label}.start-failure.json`);

// The start inputs, read the same way by the supervisor (its environment is the one the CLI launched it with) and by
// the CLI. Loaded only when a record is written or found: an ordinary start reads none of this.
export async function ownerStartInputs(env) {
  const [{ browserCliPaths }, { resolveEngineChromeExecutable }, { apcSettingsPath }] = await Promise.all([
    import('./apc-browser-session-status.mjs'), import('./browser-kernel-pinned-browser.mjs'), import('./apc-settings.mjs')]);
  const tried = read => { try { return read(); } catch { return null; } };
  return {
    socketPath: tried(() => browserCliPaths({ env, label: env.APC_SESSION_LABEL ?? 'default' }).socketPath),
    browserExecutable: tried(() => resolveEngineChromeExecutable({ root: path.join(engineHome({ env }), 'browser-kernel-b0'), env }).executablePath),
    engineVersion: tried(() => JSON.parse(readFileSync(path.join(engineRoot, 'package.json'), 'utf8')).version),
    settingsSha256: tried(() => createHash('sha256').update(readFileSync(apcSettingsPath({ env }))).digest('hex')),
  };
}

export async function writeOwnerStartFailure({ sessionsRoot, label, env, verdict, nowMs = Date.now() }) {
  if (typeof sessionsRoot !== 'string' || !LABEL.test(label ?? '') || ['.', '..'].includes(label)) return false;
  const file = ownerStartFailurePath(sessionsRoot, label);
  try {
    const record = ownerStartFailureRecord({ label, verdict, inputs: await ownerStartInputs(env), stoppedAtMs: nowMs });
    writeFileSync(`${file}.tmp`, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
    renameSync(`${file}.tmp`, file);
    return true;
  } catch { return false; }
}

export function clearOwnerStartFailure({ sessionsRoot, label }) {
  if (typeof sessionsRoot !== 'string' || !LABEL.test(label ?? '')) return;
  try { rmSync(ownerStartFailurePath(sessionsRoot, label), { force: true }); } catch { /* never stops a start */ }
}

/**
 * The record that still blocks this start, or null. A record whose fingerprint differs from this op's start inputs, or
 * that is ten minutes old, is removed: this op gets one fresh start, and a start that fails again leaves a new one.
 */
export async function standingOwnerStartFailure({ sessionsRoot, label, env, nowMs = Date.now() }) {
  const file = ownerStartFailurePath(sessionsRoot, label);
  let record;
  try { record = validOwnerStartFailure(JSON.parse(readFileSync(file, 'utf8')), label); } catch { return null; }
  if (record === null) return null;
  if (ownerStartGate(record, { inputs: await ownerStartInputs(env), nowMs }) === 'blocked') return record;
  try { rmSync(file, { force: true }); } catch { /* one fresh start either way */ }
  return null;
}
