import { getDomain } from 'tldts';
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { browserCliPaths, browserSessionStatus, probe, runningBrowserSessions, requireRequestedReplayMode } from './apc-browser-session-status.mjs';
import { loadEngineSettings, resolveReplayMode } from './apc-settings.mjs';

const DEFAULT_CLAIM_IDLE_MS = 300_000;
const CLAIM_PROBE_MS = 500;
// A session that did not answer the first question in time (a busy computer) is asked once more, with patience.
const SECOND_PROBE_MS = 3_000;
const LABEL_RE = /^[A-Za-z0-9._-]{1,48}$/u;
const ROUTE_SCHEMA = 'apc-session-route.v1';

function addressFacts(address) {
  try {
    const url = new URL(address);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    return {
      origin: url.origin,
      protocol: url.protocol,
      domain: url.protocol === 'https:' ? getDomain(url.hostname, { allowPrivateDomains: true }) ?? url.hostname : null,
    };
  } catch { return null; }
}

export function sameReusableSite(targetUrl, currentOrigin) {
  const target = addressFacts(targetUrl), current = addressFacts(currentOrigin);
  if (!target || !current) return false;
  if (target.origin === current.origin) return true;
  return target.protocol === 'https:' && current.protocol === 'https:' && target.domain !== null && target.domain === current.domain;
}

function claimIdleMs(env) {
  try {
    const value = loadEngineSettings({ env }).engine.claimIdleMs;
    return Number.isSafeInteger(value) ? value : DEFAULT_CLAIM_IDLE_MS;
  } catch { return DEFAULT_CLAIM_IDLE_MS; }
}

function reuseEnabled(env) {
  try { return loadEngineSettings({ env }).engine.useOpenSession !== false; } catch { return true; }
}

function requestedReplayMatches(row, env) {
  if (!Object.hasOwn(env, 'APC_REPLAY')) return true;
  const requested = resolveReplayMode({ env }).mode;
  return row?.replay?.mode === requested;
}

function accountSpecified(command) {
  if (!command || typeof command !== 'object') return false;
  return ['identityId', 'account', 'accountId', 'provider'].some(key => command[key] !== undefined)
    || command.target?.identityId !== undefined;
}

function requestedLogin(command) {
  return typeof command?.login === 'string' && command.login.trim() ? command.login.trim() : null;
}

function loginMatches(auth, login) {
  if (login === null) return true;
  return auth?.accountId === login || auth?.loginTitle === login;
}

export function accountReuseAllowed(rows, login = null) {
  const matches = Array.isArray(rows) ? rows.filter(row => loginMatches(row?.reuse?.auth, login)) : [];
  if (login !== null) return matches.length > 0;
  if (matches.length <= 1) return true;
  const known = matches.every(row => row?.reuse?.auth?.known === true);
  const keys = new Set(matches.map(row => row?.reuse?.auth?.accountKey).filter(key => typeof key === 'string'));
  return known && keys.size === 1;
}

function targetCommand(commands) {
  if (!Array.isArray(commands) || commands[0]?.op !== 'navigate' || typeof commands[0].url !== 'string') return null;
  return commands[0];
}

function freeEnough(row, now, idleMs) {
  if (row?.state !== 'ready' || row.holder !== null || row.queueDepth !== 0 || row.busyMs > 0) return false;
  if (row.reuse?.free === true) return true;
  // An idle timer cannot override a live safety blocker (approval, person
  // control, unresolved write, recording, and so on). Require the owner's
  // explicit empty blocker projection before using the elapsed-time fallback;
  // older owners and incomplete projections fail closed.
  if (!Array.isArray(row.reuse?.blockers) || row.reuse.blockers.length !== 0) return false;
  const last = row.idle?.lastActivityAt;
  return Number.isSafeInteger(last) && now - last >= idleMs;
}

function routePath({ env = process.env, label } = {}) {
  return path.join(browserCliPaths({ env, label }).sessionsRoot, `${label}.route.json`);
}

function validRoute(row, requestedLabel) {
  return row?.schema === ROUTE_SCHEMA && row.requestedLabel === requestedLabel
    && LABEL_RE.test(`${row.targetLabel ?? ''}`) && typeof row.lease === 'string' && row.lease.length > 0
    && typeof row.agent === 'string' && row.agent.length > 0
    && typeof row.id === 'string' && Number.isSafeInteger(row.generation) && Number.isSafeInteger(row.pid);
}

function readRoute({ env = process.env, label } = {}) {
  if (!LABEL_RE.test(`${label ?? ''}`)) return null;
  try {
    const row = JSON.parse(readFileSync(routePath({ env, label }), 'utf8'));
    return validRoute(row, label) ? row : null;
  } catch { return null; }
}

export function clearSessionRoute({ env = process.env, label } = {}) {
  if (!LABEL_RE.test(`${label ?? ''}`)) return;
  try { unlinkSync(routePath({ env, label })); } catch { /* already gone */ }
}

function writeRoute({ env = process.env, requestedLabel, targetLabel, lease, agent, session, announced = true } = {}) {
  if (!LABEL_RE.test(`${requestedLabel ?? ''}`) || !LABEL_RE.test(`${targetLabel ?? ''}`)
    || typeof lease !== 'string' || typeof agent !== 'string' || !session) return false;
  const file = routePath({ env, label: requestedLabel });
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.${randomUUID()}.tmp`;
  const row = { schema: ROUTE_SCHEMA, requestedLabel, targetLabel, lease, agent,
    id: session.id, generation: session.generation, pid: session.pid, announced: announced === true };
  try {
    writeFileSync(temporary, `${JSON.stringify(row)}\n`, { flag: 'wx', mode: 0o600 });
    renameSync(temporary, file);
    return true;
  } catch {
    try { unlinkSync(temporary); } catch { /* best effort */ }
    return false;
  }
}

export async function claimSessionRoute({ requestedLabel, targetLabel, env = process.env, agent = `apc-${process.pid}` } = {}) {
  if (!LABEL_RE.test(`${requestedLabel ?? ''}`) || !LABEL_RE.test(`${targetLabel ?? ''}`) || requestedLabel === targetLabel) return null;
  const paths = browserCliPaths({ env, label: targetLabel });
  const status = await browserSessionStatus(paths, { probeMs: CLAIM_PROBE_MS });
  if (status.state !== 'ready' || !status.session) return null;
  const claimed = await probe(paths.socketPath, CLAIM_PROBE_MS, { op: 'claim', agent,
    expect: { id: status.session.id, generation: status.session.generation } });
  if (claimed.state !== 'answered' || claimed.response?.ok !== true || typeof claimed.response.lease !== 'string') return null;
  const lease = claimed.response.lease;
  if (!writeRoute({ env, requestedLabel, targetLabel, lease, agent: claimed.response.agent ?? agent, session: status.session, announced: false })) {
    await releaseClaim(paths, lease);
    return null;
  }
  return { label: targetLabel, lease, route: true };
}

export function markSessionRouteAnnounced({ env = process.env, label } = {}) {
  const row = readRoute({ env, label });
  if (!row || row.announced !== true) return;
  writeRoute({ env, ...row, announced: false, session: { id: row.id, generation: row.generation, pid: row.pid } });
}

/** Resolve a label saved by an earlier command. The owner ping, not the sidecar,
 * proves that the target identity and current lease still match. */
export async function routeToSession({ label, env = process.env, fresh = false } = {}) {
  if (fresh || !LABEL_RE.test(`${label ?? ''}`)) return null;
  const row = readRoute({ env, label });
  if (!row) return null;
  const paths = browserCliPaths({ env, label: row.targetLabel });
  const status = await browserSessionStatus(paths, { probeMs: CLAIM_PROBE_MS });
  const current = status.session;
  const holder = status.holder;
  if (status.state !== 'ready' || current?.id !== row.id || current?.generation !== row.generation || current?.pid !== row.pid
    || holder?.agent !== row.agent || typeof holder.expiresAt !== 'string' || !requestedReplayMatches(status, env)) {
    clearSessionRoute({ env, label });
    return null;
  }
  try { await requireRequestedReplayMode(status, paths, env); } catch { clearSessionRoute({ env, label }); return null; }
  const leaseCheck = await probe(paths.socketPath, CLAIM_PROBE_MS, { op: 'reuse', lease: row.lease, check: true });
  if (leaseCheck.state !== 'answered' || leaseCheck.response?.ok !== true) {
    clearSessionRoute({ env, label });
    return null;
  }
  return { label: row.targetLabel, lease: row.lease, route: true,
    ...(row.announced === true ? { notice: { session: row.targetLabel, free: true } } : {}) };
}

async function releaseClaim(paths, lease) {
  if (typeof lease !== 'string' || lease.length === 0) return;
  try { await probe(paths.socketPath, CLAIM_PROBE_MS, { op: 'release', lease }); } catch { /* the owner will expire an unconfirmed claim */ }
}

/** Find and reserve a local session. Discovery is passive; the owner claim is
 * the authority and is immediately followed by the owner-local reset. */
export async function acquireReusableSession({ label, commands, targetUrl, env = process.env, fresh = false,
  hosted = false, cloud = false, agent = `apc-${process.pid}` } = {}) {
  if (hosted || cloud || !reuseEnabled(env) || !LABEL_RE.test(`${label ?? ''}`)) return null;
  const command = targetCommand(commands) ?? (typeof targetUrl === 'string' ? { op: 'navigate', url: targetUrl } : null);
  if (fresh || command?.fresh === true || !command || accountSpecified(command)) return null;
  const target = command.url, requested = browserCliPaths({ label, env });
  const initial = await browserSessionStatus(requested, { probeMs: CLAIM_PROBE_MS });
  // A live requested label is normally the old fast path. If another agent
  // holds it, treat that label like a stopped one and look for a free session;
  // never route a command onto an unclaimed session that belongs to its caller.
  const requestedHeld = initial.state === 'ready' && initial.holder?.takenOver === true;
  if (initial.state !== 'stopped' && !requestedHeld) return null;
  let rows;
  let silent = [];
  try {
    rows = await runningBrowserSessions({ env, concurrency: 4, probeMs: CLAIM_PROBE_MS, whose: true, includeUnresponsive: true });
    // One that does not answer may be on this very site, signed in as somebody else. It is never left out without a word.
    const late = rows.filter(row => row.state !== 'ready' && row.label !== label);
    rows = rows.filter(row => row.state === 'ready');
    for (const row of await Promise.all(late.map(item => browserSessionStatus(browserCliPaths({ label: item.label, env }), { probeMs: SECOND_PROBE_MS, whose: true }))))
      if (row.state === 'ready') rows.push(row); else if (row.state !== 'stopped') silent.push(row);
  } catch { return null; }
  const now = Date.now(), idleMs = claimIdleMs(env);
  const login = requestedLogin(command);
  const matches = rows.filter(row => row.label !== label && requestedReplayMatches(row, env)
    && sameReusableSite(target, row.page?.origin) && freeEnough(row, now, idleMs));
  if (matches.length === 0) return null;
  if (login !== null && !matches.some(row => loginMatches(row.reuse?.auth, login))) return null;
  if (!accountReuseAllowed(matches, login) || (login === null && silent.length > 0)) {
    return { conflict: { sessions: [...matches, ...silent].map(row => ({ label: row.label,
      ...(typeof row.reuse?.auth?.loginTitle === 'string' ? { login: row.reuse.auth.loginTitle } : { accountUnknown: true }) })) } };
  }
  const pool = login === null ? matches : matches.filter(row => loginMatches(row.reuse?.auth, login));
  const candidate = [...pool].sort((a, b) => (b.idle?.lastActivityAt ?? 0) - (a.idle?.lastActivityAt ?? 0))[0];
  const paths = browserCliPaths({ label: candidate.label, env });
  try { await requireRequestedReplayMode(candidate, paths, env); } catch { return null; }
  const requestedAgain = await browserSessionStatus(requested, { probeMs: CLAIM_PROBE_MS });
  if (initial.state === 'stopped') {
    if (requestedAgain.state !== 'stopped') return null;
  } else if (requestedAgain.state !== 'ready'
    || requestedAgain.holder?.agent !== initial.holder?.agent
    || typeof requestedAgain.holder?.expiresAt !== 'string') return null;
  const claimed = await probe(paths.socketPath, CLAIM_PROBE_MS, { op: 'reuse', agent,
    expect: { id: candidate.session.id, generation: candidate.session.generation } });
  if (claimed.state !== 'answered' || claimed.response?.ok !== true || typeof claimed.response.lease !== 'string') return null;
  const lease = claimed.response.lease;
  try {
    const checked = await probe(paths.socketPath, CLAIM_PROBE_MS, { op: 'reuse', lease });
    if (checked.state !== 'answered' || checked.response?.ok !== true) { await releaseClaim(paths, lease); return null; }
    const session = candidate.session;
    if (!session || !writeRoute({ env, requestedLabel: label, targetLabel: candidate.label, lease,
      agent: claimed.response.agent ?? agent, session })) { await releaseClaim(paths, lease); return null; }
  } catch {
    await releaseClaim(paths, lease);
    return null;
  }
  return { label: candidate.label, lease, route: true, notice: { session: candidate.label, free: true,
    ...(typeof candidate.reuse?.auth?.loginTitle === 'string' ? { login: candidate.reuse.auth.loginTitle } : {}),
    ...(candidate.reuse?.auth?.known !== true ? { accountUnknown: true } : {}) } };
}

export function stripFreshAndRoute(commands, reuse = null) {
  if (!Array.isArray(commands)) return commands;
  return commands.map((command, index) => {
    if (!command || typeof command !== 'object') return command;
    const next = { ...command };
    if (index === 0 && next.fresh === true) delete next.fresh;
    if (reuse?.lease) next.lease = reuse.lease;
    return next;
  });
}

export const reuseClientNoticeEnv = (env, notice, { markFirstCommand = false } = {}) => ({
  ...env,
  ...(notice ? { APC_SESSION_REUSE_NOTICE: JSON.stringify(notice) } : {}),
  ...(markFirstCommand ? { APC_SESSION_REUSE_COMMAND_MARKER: '1' } : {}),
});
