// EXP239 — the warm-session owner's external watchdog.
//
// Under the default driver (patchright), a Chrome renderer crash that lands
// while the driver is creating its utility world hangs the owner's whole Node
// process (4 of 4 kills taken right after a navigation). The owner's own
// recovery (health(), recoverPage(), its kernel supervisor) cannot help: the
// process that would run it is the one that is hung. So this process stands
// OUTSIDE the owner: it starts owner.mjs with the environment it was itself
// given, asks it `ping` every 5 s on the session's socket, and replaces an
// owner that stops answering or dies. A restart loses nothing an agent
// depends on — the session's identity, cookie jar and wall knowledge live
// beside its state, and the generation in every reply says it was restarted.
// A clean close (the owner exits 0: the close op, or a signal it handled)
// stays closed, and a crash loop stops after five restarts in ten minutes.
// OWNERSTART0105: an owner that cannot start (a failure before it ever answered, the same start failure twice in a
// row, a refusal it said itself, or three restarts in a row without a good start) is not retried: the supervisor
// stops, says why, and leaves the reason beside the session; every op answers it while the start's fingerprint stands,
// for up to ten minutes (src/owner-start-record.mjs).
//
// The owner's lines are forwarded marked `[owner]` (its ready line still on
// stdout); the supervisor's own lines go to stderr as `SUPERVISOR ...`.
// usage: node supervise.mjs   (every EXP239_* and APC_* variable reaches the owner)
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { createConnection } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { engineHome } from '../../../src/engine-home.mjs';

import { ownerLiveness } from '../../../src/pure/owner-liveness.mjs';
import { createOwnerStartLedger, startErrorLineOf, startRefusalOf } from '../../../src/pure/owner-start.mjs';
import { clearOwnerStartFailure, writeOwnerStartFailure } from '../../../src/owner-start-record.mjs';
// DAEMONSCOPE01419: first, out of the starter's control group (Linux with a systemd user manager; elsewhere nothing), so the
// end of the command or terminal that started this session (a a reviewer thread's scope, stopped after its turn) does not stop it;
// the owner and its browser start afterwards, inside this scope. Loaded here, before anything starts, and guarded: a
// supervisor copied into a tree without the helper (the supervisor's own test trees) runs exactly as before.
try {
  const { enterOwnScope } = await import('../../../src/apc-daemon-scope.mjs');
  enterOwnScope({ kind: 'warm-session', key: `${process.env.EXP239_SESSIONS_ROOT ?? ''}:${process.env.APC_SESSION_LABEL ?? ''}` });
} catch { /* no helper here: as before */ }

const ownerPath = path.join(import.meta.dirname, 'owner.mjs');
// COLDSTART (0.10.3): the owner loads its modules through the engine's private compile cache
// (src/owner-compile-cache.mjs), preloaded before owner.mjs; a tree without that file starts the owner as before.
const compileCachePreload = new URL('../../../src/owner-compile-cache-preload.mjs', import.meta.url);
const compileCacheFlags = existsSync(compileCachePreload) ? [`--import=${compileCachePreload.href}`] : [];
// ping reads no page and touches no browser, but it shares the owner's one
// thread with the driver's traffic: on a page that starves the machine
// (16 Oct, dev-ca946b99: three browsers on one 4-core worker) an owner that
// runs answers in seconds, and two owners there went silent together for
// 18 s and answered again. A 2 s bound with three misses called that hung,
// and the restart cost the session its page and 35-56 s. So an owner is hung
// only when it has answered nothing for HUNG_SILENCE_MS since the first ping it
// left unanswered (src/pure/owner-liveness.mjs): any answer, however late,
// proves it runs; a process that has stopped answering never gives one.
const PING_EVERY_MS = 5_000;
const HUNG_SILENCE_MS = 20_000;
// A tick this much later than its cadence: the supervisor itself was not
// running (a sleep, a starved machine); the silence clock starts again.
const TICK_LAG_SLACK_MS = 2_000;
const TERM_GRACE_MS = 3_000;
// An owner that never becomes ready is as hung as one that stops answering.
const READY_TIMEOUT_MS = 60_000;
const LOOP_RESTARTS = 5;
const LOOP_WINDOW_MS = 600_000;
const STOP_GRACE_MS = 10_000;
// FREEZETRAIL (17 Oct 2026, dev-ca946b99): an owner froze 2.4 s into a search (its pings unanswered from then on, the
// other owners answering on the beat) and was killed with nothing said of where it stood. A hung owner is first asked
// for a Node diagnostic report (its JavaScript stack, native stack and handles: --report-on-signal, without its
// environment or network interfaces), given REPORT_WAIT_MS to write it, then stopped as before. The report goes to
// the sessions root (EXP239_SESSIONS_ROOT, else the system's temporary directory). Node writes it from its event
// loop: an owner whose loop still turns (one that stopped answering its socket, one that never became ready) writes
// it in milliseconds; one frozen inside JavaScript writes none (measured, Node 22.23) — the owner's own op-phases.log
// (each op's start and phase, written as it goes) says where that one stood. Not on Windows (no signal reports). The
// patience before calling an owner hung is unchanged; the report's wait is short, so a restart is hardly later.
const REPORT_SIGNAL = 'SIGUSR2';
const REPORT_WAIT_MS = 600;
const REPORTS = process.platform !== 'win32';
const reportDirectory = process.env.EXP239_SESSIONS_ROOT ?? os.tmpdir();
const reportFlags = name => (REPORTS ? ['--report-on-signal', `--report-signal=${REPORT_SIGNAL}`, '--report-exclude-env',
  '--report-exclude-network', `--report-directory=${reportDirectory}`, `--report-filename=${name}`] : []);

// A log reader that goes away must not take the watchdog down with it.
for (const stream of [process.stdout, process.stderr]) stream.on('error', () => {});
const say = line => process.stderr.write(`SUPERVISOR ${line}\n`);
// CONSENT27: learned only from our owner over private IPC, never guessed from
// host settings. Retained across replacements so terminal exit can clean up
// even when the final owner was killed before it could end its own session.
let windowConsentFilePath = null;
function clearWindowConsent() {
  if (windowConsentFilePath === null) return;
  for (const filePath of [windowConsentFilePath, `${windowConsentFilePath}.bak`]) {
    try {
      const record = JSON.parse(readFileSync(filePath, 'utf8'));
      if (record?.supervisorPid === OWNER_ENV.EXP239_SUPERVISOR_PID
        && record.supervisorStartedAtMs === OWNER_ENV.EXP239_SUPERVISOR_STARTED_AT_MS) rmSync(filePath, { force: true });
    } catch { /* absent, unreadable or no longer ours: a fresh owner still invalidates it */ }
  }
}
// Pipe writes are asynchronous on macOS, so the last lines are flushed before
// the exit — bounded, so a reader that stopped reading cannot hold it.
function exit(code) {
  clearWindowConsent();
  process.exitCode = code;
  let open = 2;
  const flushed = () => { open -= 1; if (open === 0) process.exit(code); };
  process.stdout.write('', flushed);
  process.stderr.write('', flushed);
  setTimeout(() => process.exit(code), 2_000).unref();
}

// The owner's output, a whole line at a time, marked as its own.
function forward(stream, sink, onLine = () => {}) {
  let pending = '';
  stream.setEncoding('utf8');
  stream.on('data', chunk => {
    pending += chunk;
    let newline;
    while ((newline = pending.indexOf('\n')) >= 0) {
      const line = pending.slice(0, newline);
      pending = pending.slice(newline + 1);
      sink.write(`[owner] ${line}\n`);
      onLine(line);
    }
  });
  stream.on('end', () => { if (pending.length > 0) sink.write(`[owner] ${pending}\n`); });
}

// One ping on its own connection, the way an agent asks: answered or not,
// waited on for as long as the owner may be silent.
function ping(socketPath) {
  return new Promise(resolve => {
    const socket = createConnection(socketPath);
    let buffer = '';
    const settle = answered => { clearTimeout(timer); socket.destroy(); resolve(answered); };
    const timer = setTimeout(() => settle(false), HUNG_SILENCE_MS);
    socket.setEncoding('utf8');
    socket.once('connect', () => socket.write('{"op":"ping"}\n'));
    socket.on('data', chunk => {
      buffer += chunk;
      const newline = buffer.indexOf('\n');
      if (newline < 0) return;
      try { JSON.parse(buffer.slice(0, newline)); settle(true); } catch { settle(false); }
    });
    socket.on('error', () => settle(false));
  });
}

// Everything under the owner — its Chrome or camoufox and their helpers —
// found by parent pid, never by name, while it is still the owner's: once the
// owner is gone its children are re-parented and can no longer be told apart.
function descendantsOf(rootPid) {
  let rows;
  try {
    rows = execFileSync('ps', ['-A', '-o', 'pid=', '-o', 'ppid='], { encoding: 'utf8', timeout: 5_000 })
      .trim().split('\n').map(row => row.trim().split(/\s+/u).map(Number));
  } catch { return []; }
  const found = [];
  const walk = pid => {
    for (const [child, parent] of rows) if (parent === pid && child !== pid) { found.push(child); walk(child); }
  };
  walk(rootPid);
  return found;
}
const gone = child => child.exitCode !== null || child.signalCode !== null;
const exitedWithin = (child, ms) => new Promise(resolve => {
  if (gone(child)) { resolve(true); return; }
  const timer = setTimeout(() => resolve(false), ms);
  child.once('exit', () => { clearTimeout(timer); resolve(true); });
});
// SIGTERM first — an owner that can still run its handler saves the session's
// cookies and closes its browser — then SIGKILL for it and for everything that
// was under it, since a wedged browser may never notice its owner is gone. An
// owner already gone is left alone: its pid may belong to someone else by now.
async function terminate(child, graceMs, { replacement = false } = {}) {
  if (gone(child)) return;
  const under = new Set(descendantsOf(child.pid));
  // CONSENT27: SIGTERM ends a session; replacement retains its consent only
  // through the private parent channel and this supervisor's exact epoch.
  const signalEnd = () => { if (!gone(child)) child.kill('SIGTERM'); };
  if (replacement && child.connected) {
    try {
      child.send({ type: 'apc.windowConsent.replaceOwner', supervisorPid: OWNER_ENV.EXP239_SUPERVISOR_PID,
        supervisorStartedAtMs: OWNER_ENV.EXP239_SUPERVISOR_STARTED_AT_MS }, error => { if (error) signalEnd(); });
    } catch { signalEnd(); }
  } else signalEnd();
  if (!(await exitedWithin(child, graceMs))) {
    for (const pid of descendantsOf(child.pid)) under.add(pid);
    child.kill('SIGKILL');
  }
  for (const pid of under) try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
}

let current = null;
let stopping = false;
// OWNERSTART0105 B: a start a restart cannot fix (a failure before the owner ever answered, the same start failure twice
// in a row, a refusal the owner said itself, or too many restarts in a row without a good start) stops here, and its
// reason is left beside the session for every op that follows (src/owner-start-record.mjs).
const startLedger = createOwnerStartLedger({ readyTimeoutMs: READY_TIMEOUT_MS });
const startRecord = { sessionsRoot: process.env.EXP239_SESSIONS_ROOT ?? path.join(engineHome(), 'warm-sessions'),
  label: process.env.APC_SESSION_LABEL ?? 'default' };
// When each restart was called for, inside the crash-loop window.
const failures = [];

// The owner's tunnel looks up every host its browser reaches; a page asks for
// a hundred at once. Node's pool for those lookups is four threads unless the
// process starts with more (it cannot be raised later): 64, unless set.
// The owner names its supervisor in the session's record (EXP239_SUPERVISOR_PID),
// and when it started: a client that finds the socket gone waits for a restart
// only while this process runs, never for one that reuses its pid.
// 0.10.14 item 4: the vault's variables (a launcher that did not go through apc's own start path may set them) leave this
// process's environment here, before it starts anything; they stay in memory and reach only the owners it starts.
// (inline, as src/apc-owner-env.mjs takes them in the owner: this file imports only what it is staged with)
const vaultVariables = {};
for (const name of ['APC_BROKER_PASSPHRASE', 'APC_BROKER_KEYFILE', 'APC_BROKER_VAULT']) {
  if (!Object.hasOwn(process.env, name)) continue;
  const value = process.env[name];
  delete process.env[name];
  if (typeof value === 'string' && value.length > 0) vaultVariables[name] = value;
}
const OWNER_ENV = { UV_THREADPOOL_SIZE: '64', ...process.env, ...vaultVariables, EXP239_SUPERVISOR_PID: String(process.pid),
  EXP239_SUPERVISOR_STARTED_AT_MS: String(Math.round(Date.now() - process.uptime() * 1_000)) };

function start(restart = null) {
  // A replacement knows it is one (EXP239_RESTART_REASON): it reopens the page
  // its session was on, and its first answer says so.
  const reportName = `owner-hung-report-${Date.now().toString(36)}-${process.pid}.json`;
  const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', ...reportFlags(reportName), ...compileCacheFlags, ownerPath],
    { env: { ...OWNER_ENV, ...(restart === null ? {} : { EXP239_RESTART_REASON: restart.reason }) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
  child.on('message', message => {
    if (current?.child !== child || message?.type !== 'apc.windowConsent.record'
      || typeof message.filePath !== 'string' || !path.isAbsolute(message.filePath)
      || path.basename(message.filePath) !== 'window-consent.json') return;
    windowConsentFilePath = message.filePath;
  });
  const owner = { child, socketPath: null, pinger: null, unansweredSince: null, lastTick: null, hungAt: null, ended: false,
    reportPath: path.join(reportDirectory, reportName), refusal: null, errorLine: null };
  current = owner;
  const readyTimer = setTimeout(() => declareHung(owner), READY_TIMEOUT_MS);
  forward(child.stderr, process.stderr, line => { if (owner.socketPath === null) owner.errorLine ??= startErrorLineOf(line); });
  // The ready line is the first JSON line on stdout that names the socket.
  forward(child.stdout, process.stdout, line => {
    if (owner.socketPath !== null) return;
    owner.refusal ??= startRefusalOf(line);
    let ready = null;
    try { ready = JSON.parse(line); } catch { return; }
    if (typeof ready?.socketPath !== 'string') return;
    clearTimeout(readyTimer);
    owner.socketPath = ready.socketPath;
    startLedger.ready();
    clearOwnerStartFailure(startRecord);
    if (restart !== null) {
      say(`restarted owner (reason: ${restart.reason}) in ${Date.now() - restart.at} ms, generation ${ready.generation}`);
    }
    owner.pinger = setInterval(() => {
      const now = Date.now();
      const step = ownerLiveness({ op: 'supervise', nowMs: now, lastTickAtMs: owner.lastTick, tickEveryMs: PING_EVERY_MS,
        unansweredSinceMs: owner.unansweredSince, hungAfterMs: HUNG_SILENCE_MS, lagSlackMs: TICK_LAG_SLACK_MS });
      owner.lastTick = now;
      owner.unansweredSince = step.unansweredSinceMs ?? null;
      if (step.verdict === 'hung') { declareHung(owner); return; }
      owner.unansweredSince ??= now;
      void ping(owner.socketPath).then(answered => { if (answered) owner.unansweredSince = null; });
    }, PING_EVERY_MS);
  });
  const unwatch = () => { clearTimeout(readyTimer); clearInterval(owner.pinger); };
  const ended = (code, signal) => {
    if (owner.ended) return;
    owner.ended = true;
    unwatch();
    ownerEnded(owner, code, signal);
  };
  // Decided once its last lines are read ('close'), or a second after its exit
  // should something it started still hold its output open.
  child.once('close', ended);
  child.once('exit', (code, signal) => { unwatch(); setTimeout(() => ended(code, signal), 1_000); });
  // A spawn that fails reports only an error, and may never report an exit.
  child.once('error', () => { if (child.pid === undefined) ended(1, null); });
}

// A hung owner's report, asked for once and waited on briefly (written by the process itself, so a process frozen
// in native code may write none: then it is stopped all the same).
async function requestReport(owner) {
  if (!REPORTS || gone(owner.child)) return;
  try { mkdirSync(reportDirectory, { recursive: true }); owner.child.kill(REPORT_SIGNAL); } catch { return; }
  const until = Date.now() + REPORT_WAIT_MS;
  while (Date.now() < until && !existsSync(owner.reportPath) && !gone(owner.child)) {
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  const written = existsSync(owner.reportPath);
  // (A moment for the rest of it: the file is created as the report begins.)
  if (written) await new Promise(resolve => setTimeout(resolve, 200));
  say(written ? `hung owner's diagnostic report: ${owner.reportPath}` : `hung owner wrote no diagnostic report within ${REPORT_WAIT_MS} ms`);
}

function declareHung(owner) {
  if (owner.ended || gone(owner.child) || owner.hungAt !== null || stopping) return;
  owner.hungAt = Date.now();
  clearInterval(owner.pinger);
  void requestReport(owner).finally(() => terminate(owner.child, TERM_GRACE_MS, { replacement: true }));
}

function ownerEnded(owner, code, signal) {
  if (stopping) { exit(code === 0 || signal === 'SIGTERM' ? 0 : 1); return; }
  // A clean close stays closed; an exit 0 that answers our SIGTERM to a hung owner is not one.
  if (owner.hungAt === null && code === 0) { exit(0); return; }
  const reason = owner.hungAt !== null ? 'hung' : signal !== null ? `signal ${signal}` : `exited ${code}`;
  const verdict = startLedger.ended({ ready: owner.socketPath !== null, reason, detail: owner.errorLine, refusal: owner.refusal });
  if (verdict.action === 'stop') {
    say(`stopped: the owner cannot start: ${verdict.reason}; restarts made: ${verdict.restarts} (at most ${verdict.maxRestarts} in a row)`);
    // The record (with the fingerprint of this start's inputs) is written before the exit the CLI waits on.
    void Promise.resolve().then(() => writeOwnerStartFailure({ ...startRecord, env: process.env, verdict })).catch(() => {}).finally(() => exit(1));
    return;
  }
  const now = Date.now();
  while (failures.length > 0 && now - failures[0] >= LOOP_WINDOW_MS) failures.shift();
  failures.push(now);
  if (failures.length >= LOOP_RESTARTS) {
    say(`giving up: ${failures.length} restarts in ${Math.round((now - failures[0]) / 1_000)} s; last reason: ${reason}`);
    return exit(1);
  }
  start({ reason, at: owner.hungAt ?? now });
}

// Stopping the supervisor stops the owner the way a person would — SIGTERM,
// so it saves what it earned — and waits for it, but not forever.
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => {
    if (stopping) return;
    stopping = true;
    if (current === null || current.ended) { exit(0); return; }
    clearInterval(current.pinger);
    void terminate(current.child, STOP_GRACE_MS);
  });
}

start();
