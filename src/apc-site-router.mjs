// The local, one-way front door for explicitly installed mapped-site operations.
// This module owns the browserless operation route; the switch controls whether it is used.
import { randomUUID } from 'node:crypto';
import { autoMapStateDirectory } from './apc-auto-map-paths.mjs';
import { createSiteRuntime } from './apc-mapped-site-runtime.mjs';
import { loadSiteRouterSettings } from './apc-site-router-settings.mjs';

const stateDirectory = env => autoMapStateDirectory({ env });
const siteName = value => typeof value === 'string' && /^[a-z0-9][a-z0-9-]{0,62}$/u.test(value) ? value : null;

/** A cheap local lookup. It reads only installed map files; no vault, socket, browser or network. */
export function siteOperationOffer(url, { env = process.env, enabled = null } = {}) {
  if (enabled === null ? loadSiteRouterSettings({ env }).enabled !== 'on' : enabled !== true) return null;
  const runtime = createSiteRuntime({ stateDir: stateDirectory(env), environment: env });
  return runtime.offer(url);
}

/** Run one explicitly named operation through the existing mapped-site runtime. */
async function openWriteHistory(command, summary, { env, address = null, action = 'site.run' } = {}) {
  try {
    const { loadHistorySettings } = await import('./apc-history-settings.mjs');
    if (loadHistorySettings({ env }).enabled !== 'on') return null;
    const { historyFolder, openHistory } = await import('./apc-history.mjs');
    address ??= summary.origins?.[0] ?? null;
    if (typeof address !== 'string') return null;
    const scrub = value => String(value).replace(/[?&#].*$/u, '');
    const writer = openHistory({ dir: historyFolder({ env }), session: { id: `site-${Date.now()}-${randomUUID().slice(0, 8)}`, label: env.APC_SESSION_LABEL ?? 'default' },
      agent: { name: env.APC_AGENT_NAME ?? null, model: env.APC_AGENT_MODEL ?? null }, scrub });
    writer.append({ action, phase: 'started', act: 'a1', address, name: command.operation, fields: [], write: true, changed: [] });
    return writer;
  } catch { return null; }
}
const historyOutcome = result => result?.outcome === 'ok' ? ['confirmed', null]
  : result?.outcome === 'unknown' ? ['unclear', 'no_confirmation_seen']
    : ['refused', 'budget', 'login_required'].includes(result?.outcome) ? ['refused', result?.reason ?? null]
      : ['failed', result?.reason ?? null];
function closeWriteHistory(writer, command, summary, result, { env, address = null, action = 'site.run' } = {}) {
  if (!writer) return;
  try {
    const [outcome, reason] = historyOutcome(result);
    writer.append({ action, phase: 'ended', act: 'a1', address: address ?? summary.origins?.[0] ?? null, name: command.operation,
      fields: [], write: true, result: outcome, reason, changed: [] });
  } catch { /* history is best effort, without changing the operation result */ }
  writer.close();
}

export async function runSiteOperation(command, { env = process.env, runtimeFactory = null } = {}) {
  const site = siteName(command?.site);
  const operation = typeof command?.operation === 'string' && command.operation.length <= 128 ? command.operation : null;
  if (!site || operation === null) return { ok: false, code: 'invalid_parameters', error: 'site takes a site and operation name' };
  const input = command?.input === undefined ? {} : command.input;
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_parameters', error: 'site input is an object' };
  const runtime = runtimeFactory
    ? await runtimeFactory({ env })
    : await (await import('./apc-mapped-site-cli.mjs')).openSiteRuntime({ env });
  let history = null, signInHistory = null, summary = null, preflight = null, dispatched = false, agentWrite = null;
  try {
    preflight = runtime.preflight(site, operation, input, { ...(typeof command.login === 'string' ? { login: command.login } : {}) });
    summary = runtime.show(site, { login: typeof command.login === 'string' ? command.login : null });
    if (preflight.operation.kind === 'write') {
      if (typeof runtime.beginAgentWrite === 'function') agentWrite = runtime.beginAgentWrite(site, preflight.chosen, operation, input, { again: command.again === true });
      if (agentWrite?.refused) return { ok: false, site, operation, ...agentWrite.refused };
    }
    if (command.autoSignIn !== false && preflight.installed?.map?.signIn?.steps?.length) {
      const current = runtime.status(site, { login: preflight.chosen });
      if (current.state !== 'signed_in') {
        let signInOrigin = null;
        try { signInOrigin = new URL(preflight.installed.map.signIn.steps[0].request.url).origin; } catch { signInOrigin = preflight.installed.map.credential?.origins?.[0] ?? null; }
        signInHistory = await openWriteHistory({ operation: 'signIn' }, summary, { env, address: signInOrigin, action: 'site.signIn' });
      }
    }
    if (preflight.operation.kind === 'write') history = await openWriteHistory(command, summary, { env, address: preflight.origin });
    dispatched = true;
    const answer = await runtime.run(site, operation, input, {
      ...(typeof command.login === 'string' ? { login: command.login } : {}),
      ...(command.autoSignIn === false ? { autoSignIn: false } : {}),
      guardWrites: true,
      ...(agentWrite?.guard?.token ? { guardToken: agentWrite.guard.token } : {}),
      ...(command.again === true ? { again: true } : {}),
    });
    if (preflight.operation.kind === 'write' && answer.sent === undefined) {
      answer.sent = answer.outcome === 'unknown' ? 'unknown'
        : answer.outcome === 'ok' || Number.isInteger(answer.status) ? 'yes' : 'no';
    }
    if (agentWrite && typeof runtime.settleAgentWrite === 'function') runtime.settleAgentWrite(agentWrite, answer);
    if (history) closeWriteHistory(history, command, summary, answer, { env, address: preflight.origin });
    if (signInHistory) closeWriteHistory(signInHistory, { operation: 'signIn' }, summary, answer, { env, address: preflight.installed.map.credential?.origins?.[0] ?? preflight.origin, action: 'site.signIn' });
    return answer;
  } catch (error) {
    if (agentWrite && typeof runtime.settleAgentWrite === 'function') runtime.settleAgentWrite(agentWrite, { outcome: 'unknown' });
    if (history) closeWriteHistory(history, command, summary ?? { origins: [] }, { outcome: 'unknown', reason: 'no_confirmation_seen' }, { env, address: preflight?.origin });
    if (signInHistory) closeWriteHistory(signInHistory, { operation: 'signIn' }, summary ?? { origins: [] }, { outcome: 'unknown', reason: 'no_confirmation_seen' }, { env, address: preflight?.installed?.map?.credential?.origins?.[0] ?? preflight?.origin, action: 'site.signIn' });
    if (typeof error?.code === 'string') return dispatched
      ? { ok: false, code: error.code, error: error.message, outcome: 'unknown', sent: 'unknown' }
      : { ok: false, code: error.code, error: error.message, outcome: 'refused', sent: 'no' };
    throw error;
  } finally { runtime.close?.(); }
}
