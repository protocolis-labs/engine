// Passive session discovery and identity checks shared with integrity callers.
// This module never imports capability layers, reads hostfacts or starts owners.
import { createConnection } from 'node:net';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { tmpdir } from 'node:os';
import { createHash, createHmac } from 'node:crypto';
import { APC_REPLAY_MODES, resolveReplayMode } from './apc-settings.mjs';
import { ownerLiveness } from './pure/owner-liveness.mjs';

const repositoryRoot = path.resolve(import.meta.dirname, '..');
const ownerDirectory = path.join(repositoryRoot, 'research/experiments/exp239-warm-session-owner');
const fail = (code, message) => { throw Object.assign(new Error(message), { code, exitCode: code === 'usage_error' ? 2 : 5 }); };
export const browserProcessAlive = pid => { try { if (!Number.isSafeInteger(pid) || pid < 1) return false; process.kill(pid, 0); return true; } catch (error) { return error?.code === 'EPERM'; } };
const alive = browserProcessAlive;

// For passive inventories only: Linux kill(pid, 0) also sees a PID reused as a
// thread of an unrelated process. Unknown identity is not evidence of reuse.
export function isNonLeaderThread(pid) {
  if (process.platform !== 'linux' || !Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    const leader = Number(/^Tgid:\s*(\d+)$/m.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))?.[1]);
    return leader > 0 && leader !== pid;
  } catch { return false; }
}

// A live pid's command line and ps elapsed time, read from the OS: nulls where
// this platform has no reader, or the read did not finish (then the pid alone
// is trusted, as before); an empty command when ps no longer finds the pid.
function processFacts(pid) {
  if (process.platform === 'win32') return { command: null, elapsed: null };
  try {
    const line = execFileSync('ps', ['-ww', '-o', 'etime=', '-o', 'command=', '-p', String(pid)],
      { encoding: 'utf8', timeout: 2_000, env: { ...process.env, LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    const match = /^(\S+)\s+(.+)$/u.exec(line);
    return match === null ? { command: '', elapsed: null } : { elapsed: match[1], command: match[2] };
  } catch (error) {
    return error?.status === 1 && `${error?.stdout ?? ''}`.trim() === '' ? { command: '', elapsed: null } : { command: null, elapsed: null };
  }
}
// Whether the supervisor a session's record names still runs: that process,
// not one that reuses its pid after a crash-loop give-up or a reboot (its
// command line runs supervise.mjs, and it started when the record says;
// src/pure/owner-liveness.mjs, supervisor).
export function browserSupervisorRuns(record, { now = Date.now } = {}) {
  const pid = record?.supervisorPid;
  if (!Number.isSafeInteger(pid) || pid < 2) return false;
  const running = alive(pid);
  const startedAtMs = Number.isSafeInteger(record.supervisorStartedAtMs) && record.supervisorStartedAtMs > 0
    ? record.supervisorStartedAtMs : null;
  return ownerLiveness({ op: 'supervisor', alive: running, ...(running ? processFacts(pid) : {}), nowMs: now(), startedAtMs,
    toleranceMs: 5_000 }).running === true;
}

export function browserCliPaths({ env = process.env, root = repositoryRoot, label = env.APC_SESSION_LABEL ?? 'default' } = {}) {
  if (typeof label !== 'string' || !/^[A-Za-z0-9._-]{1,48}$/u.test(label) || ['.', '..'].includes(label)) {
    fail('usage_error', 'Session labels use 1–48 letters, digits, dots, underscores or hyphens; dot paths are not labels.');
  }
  const sessionsRoot = path.resolve(env.EXP239_SESSIONS_ROOT ?? path.join(engineHome({ packageRoot: root, env }), 'warm-sessions'));
  const preferred = path.join(sessionsRoot, `${label}.sock`);
  const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\apc-${label}`
    : Buffer.byteLength(preferred) < 100 ? preferred
      : path.join(tmpdir(), `apc-${createHash('sha256').update(sessionsRoot).digest('hex').slice(0, 8)}-${label}.sock`);
  return { label, sessionsRoot, registry: path.join(sessionsRoot, `${label}.session.json`),
    socketPath, lock: path.join(sessionsRoot, `${label}.launch.lock`), log: path.join(sessionsRoot, `${label}.supervisor.log`) };
}

export function probe(socketPath, timeoutMs = 1500, command = { op: 'ping' }) {
  return new Promise(resolve => {
    let buffer = '', settled = false;
    const socket = createConnection(socketPath);
    const done = result => { if (settled) return; settled = true; clearTimeout(timer); socket.destroy(); resolve(result); };
    const timer = setTimeout(() => done({ state: 'unreachable' }), timeoutMs);
    socket.setEncoding('utf8');
    socket.once('connect', () => socket.write(`${JSON.stringify(command)}\n`));
    socket.on('data', chunk => {
      buffer += chunk;
      if (Buffer.byteLength(buffer) > 65536) { done({ state: 'unreachable' }); return; }
      const newline = buffer.indexOf('\n');
      if (newline < 0) return;
      try { done({ state: 'answered', response: JSON.parse(buffer.slice(0, newline)) }); }
      catch { done({ state: 'unreachable' }); }
    });
    socket.once('error', error => done({ state: ['ENOENT', 'ECONNREFUSED'].includes(error.code) ? 'stopped' : 'unreachable' }));
    socket.once('end', () => done({ state: 'unreachable' }));
  });
}

export async function browserSessionStatus(paths, { onVerified } = {}, closeWaits = 0) {
  let record;
  try { record = JSON.parse(readFileSync(paths.registry, 'utf8')); }
  catch (error) { return { label: paths.label, state: error?.code === 'ENOENT' ? 'stopped' : 'invalid_registry' }; }
  if (record?.schema !== 'apc-warm-session-registry.v1' || record.label !== paths.label
    || record.socketPath !== paths.socketPath || typeof record.id !== 'string' || !Number.isSafeInteger(record.generation)
    || !Number.isSafeInteger(record.pid) || record.pid < 1) {
    return { label: paths.label, state: 'invalid_registry' };
  }
  // (A caller waiting on a busy owner gives its probe longer: { probeMs }.)
  const probeMs = Number.isSafeInteger(arguments[1]?.probeMs) && arguments[1].probeMs > 0 ? arguments[1].probeMs : 1500;
  // `whose`: asked by a caller that looks for a session to go on in; only then does the owner look whose login it is.
  const ask = arguments[1]?.whose === true ? { op: 'ping', whose: true } : { op: 'ping' };
  let result = await probe(record.socketPath, probeMs, ask);
  // An owner gone while its supervisor runs is being replaced (restarting);
  // one alive that did not answer in time under a supervisor that runs is one
  // the supervisor keeps, or replaces once it is hung (busy): both are waited
  // for (src/pure/owner-liveness.mjs, session).
  if (result.state !== 'answered') {
    const ownerAlive = alive(record.pid);
    // B2 close race (DIAG-WARM-APPLY-B2-PROOF-FLAKES.md B): an owner that ended the probe while exiting (a close in
    // progress) and is gone when its pid is read is probed once more. Something answering now is a newer owner not yet
    // named (between owners, no identity); nothing answering is read as stopped (the record's owner cannot answer).
    if (result.state === 'unreachable' && !ownerAlive) {
      result = await probe(record.socketPath, probeMs, ask);
      if (result.state === 'answered') return { label: paths.label, state: 'restarting' };
      if (result.state === 'unreachable') result = { state: 'stopped' };
    }
    const asks = (result.state === 'stopped' && !ownerAlive) || (result.state === 'unreachable' && ownerAlive);
    const supervisor = !Number.isSafeInteger(record.supervisorPid) ? 'none'
      : asks && browserSupervisorRuns(record) ? 'running' : 'gone';
    // B2 close race: an owner that runs, does not answer, and has no supervisor that runs is, right after a close, one on
    // its way out. Its exit is waited for (2 s, reading its pid only: no signal); once gone the session is read again, at
    // most once. One that still runs stays unreachable, as before.
    if (result.state === 'unreachable' && ownerAlive && supervisor !== 'running' && closeWaits === 0) {
      for (let waits = 0; waits < 20 && alive(record.pid); waits++) await new Promise(resolve => setTimeout(resolve, 100));
      if (!alive(record.pid)) return browserSessionStatus(paths, arguments[1], 1);
    }
    const step = ownerLiveness({ op: 'session', probe: result.state, ownerAlive, supervisor });
    // Keep the identity from the registry we actually probed. The Sessions UI
    // needs it to bind a graceful close to this owner even when ping times out.
    // This is registry metadata, not a successful ping or permission to launch.
    const session = { label: record.label, id: record.id, generation: record.generation, pid: record.pid,
      ...(typeof record.startedAt === 'string' ? { startedAt: record.startedAt } : {}) };
    return { label: paths.label, state: step.state ?? result.state, session, ...(ownerAlive ? { ownerAlive: true } : {}) };
  }
  const reply = result.response;
  if (reply?.ok !== true || reply.session?.label !== paths.label || reply.session?.id !== record.id
    || reply.session?.generation !== record.generation || reply.session?.pid !== record.pid) {
    // REGLAG29 (FC-0235, 29 Oct 2026): an owner answers on its label's socket from its listen, and names itself in
    // the registry a moment later (after its relay, its host binding and its identity's durable write). A probe in
    // between reads the record of the owner before it: the same session, an older generation, another process. That
    // session is between owners and is waited for like a restart, never answered as ready. A launcher that took it
    // for a mismatch stopped the owner it had just started (3 of 12 starts after a close, measured): the first
    // start after a close that failed once. It carries no identity: the record's names the owner before, and an
    // action bound to it (a Sessions tab close) would reach the newer one. Anything else, a generation bumped under
    // the same process included, stays a mismatch.
    const next = reply?.ok === true && reply.session?.label === paths.label && reply.session?.id === record.id
      && Number.isSafeInteger(reply.session?.generation) && reply.session.generation > record.generation
      && Number.isSafeInteger(reply.session?.pid) && reply.session.pid !== record.pid;
    if (next) return { label: paths.label, state: 'restarting' };
    return { label: paths.label, state: 'identity_mismatch' };
  }
  // CLOSEWAIT29 (FC-0238, 29 Oct 2026): an owner that has answered close still answers pings until it exits (it closes
  // its browser first). A command handed to it then failed with the driver's "browser has been closed". It is a session
  // between owners, as a newer one not yet published is (above): waited for, with no identity to act on, never ready.
  if (reply.closing === true) return { label: paths.label, state: 'restarting' };
  await onVerified?.(record);
  return { label: paths.label, state: 'ready', session: reply.session,
    holder: reply.holder ?? null, queueDepth: reply.queueDepth ?? null, busyMs: Number.isFinite(reply.busyMs) ? reply.busyMs : null,
    ...(reply.page ? { page: reply.page } : {}), ...(reply.idle ? { idle: reply.idle } : {}),
    ...(reply.lane ? { lane: reply.lane } : {}),
    ...(reply.reuse && typeof reply.reuse === 'object' ? { reuse: reply.reuse } : {}),
    browser: reply.chrome ?? null, relay: relayStatus(record),
    // CARDPOPUP1017: that a host started this session to ask its own person about saved cards, and its secret's name.
    ...(reply.cardApproval?.by === 'host' ? { cardApproval: { by: 'host', ...(typeof reply.cardApproval.key === 'string' && /^[a-f0-9]{64}$/u.test(reply.cardApproval.key) ? { key: reply.cardApproval.key } : {}) } } : {}),
    ...(validReplayStatus(reply.replay) ? { replay: { mode: reply.replay.mode, source: reply.replay.source } } : {}) };
}

export const validReplayStatus = value => value && APC_REPLAY_MODES.includes(value.mode)
  && ['env', 'settings', 'default'].includes(value.source);

/** Passive bounded registry probes for the settings panel; never starts owners. */
export async function runningBrowserSessions({ env = process.env, includeUnresponsive = false, concurrency = 4, probeMs = 1500, whose = false } = {}) {
  const paths = browserCliPaths({ env });
  let labels = [];
  try { labels = readdirSync(paths.sessionsRoot).filter(name => name.endsWith('.session.json'))
    .map(name => name.slice(0, -13)).filter(name => /^[A-Za-z0-9._-]{1,48}$/u.test(name) && !['.', '..'].includes(name)).slice(0, includeUnresponsive ? undefined : 64); }
  catch { /* no sessions */ }
  const rows = [];
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(4, Math.max(1, concurrency), labels.length) }, async () => {
    while (next < labels.length) { const label = labels[next++]; rows.push(await browserSessionStatus(browserCliPaths({ label, env }), { probeMs, whose })); }
  }));
  return rows.filter(row => row.state === 'ready' || includeUnresponsive &&
    (['busy', 'restarting'].includes(row.state) || (row.ownerAlive && !isNonLeaderThread(row.session?.pid))))
    .sort((a, b) => a.label.localeCompare(b.label));
}

// Whether this session's owner serves the terminal relay (apc relay), and if
// it started without one, why. Paths are not repeated here.
export function relayStatus(record) {
  if (typeof record.relaySocketPath === 'string' && record.relaySocketPath.length > 0) return { available: true };
  const reason = typeof record.relayUnavailable === 'string' && /^relay_[a-z_]{1,64}$/u.test(record.relayUnavailable)
    ? record.relayUnavailable : 'relay_not_registered';
  return { available: false, reason,
    note: 'This session started without its terminal relay; apc relay cannot approve its transfers. Restart it with a shorter TMPDIR.' };
}


// CARDPOPUP1017: a host that asks its own person before a saved card is used (APC_CARD_APPROVAL=host, with its secret)
// never has a command run in a session that would not hold a card for it: one started without the switch (there the
// person's own payment setting decides, and unset means the agent pays), or by another secret (there its yes could
// never be given). Nothing is sent; the host closes that session and runs the command again, which starts its own.
// The name is the one the session program gives its secret (hostCardApprovalKeyName in src/apc-broker-private-transfer.mjs;
// this module imports no capability layer, so the one line is said here too and a row holds the two equal).
export const hostCardSessionKeyName = token => createHmac('sha256', Buffer.from(String(token), 'utf8')).update('apc-card-approval/session/v1\n').digest('hex');
export function requireHostCardSession(current, paths, env) {
  if (env?.APC_CARD_APPROVAL !== 'host') return current;
  const token = env.APC_CARD_APPROVAL_TOKEN;
  const wanted = typeof token === 'string' && /^[a-f0-9]{64}$/u.test(token) ? hostCardSessionKeyName(token) : null;
  if (wanted === null || current?.cardApproval?.by !== 'host' || current.cardApproval.key !== wanted) {
    fail('card_approval_mismatch', `Session ${paths.label} was not started by this host to ask before a saved card is used. Nothing was sent. Close that session, then run the command again.`);
  }
  return current;
}

export async function requireRequestedReplayMode(current, paths, env) {
  requireHostCardSession(current, paths, env); // every place a launcher takes a ready session passes here
  if (!Object.hasOwn(env, 'APC_REPLAY')) return current;
  // browserSessionStatus already verified the ping's complete owner identity.
  const replay = current.replay;
  const requested = resolveReplayMode({ env });
  if (!validReplayStatus(replay) || replay.mode !== requested.mode) {
    const mode = validReplayStatus(replay) ? replay.mode : 'unreported';
    fail('replay_mode_mismatch', `Session ${paths.label} runs replay mode ${mode}; stop the session before restarting it with the requested APC_REPLAY mode.`);
  }
  return { ...current, replay: { mode: replay.mode, source: replay.source } };
}

export function browserClientArgv(socketPath, { flags = [], texts = [], stdinText = null } = {}) {
  return [path.join(ownerDirectory, 'client.mjs'), socketPath, ...flags,
    ...(stdinText === null ? texts : ['-'])];
}

// NODE_USE_SYSTEM_CA, set by whatever launched this process, has Node read the
// system's certificates on a thread from startup, and its exit waits for that
// thread: on a loaded Mac, 5 to 42 s after the reply was already printed. The
// client only speaks to a local socket, so it starts without the setting and,
// where the platform can, takes this process's place, leaving no exit here to
// wait through. Drive also scrubs its own process before loading its provider.
export function clientEnvironment(env) {
  if (env.NODE_USE_SYSTEM_CA === undefined) return env;
  const { NODE_USE_SYSTEM_CA: unused, ...rest } = env;
  return rest;
}

