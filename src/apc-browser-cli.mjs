// AGENTEFFORT36 BEGIN
import { agentEffortFacts, agentEffortHelpLine } from './pure/gearbox.mjs';
// AGENTEFFORT36 END
import { clearBrowserProfileLock, prepareBrowserProfileLock } from './apc-browser-profile-lock.mjs';
import { configuredProxyStatus } from './apc-proxy-cli.mjs';
import { parseCommandText } from './pure/command-text.mjs';
import { appendClientFailure } from './apc-failure-client.mjs';
import { agentSettingsOp } from './apc-agent-settings.mjs';
import { cloudRoute, runCloudCommands, cloudHelp, cloudStatus } from './apc-cloud-route.mjs';
import { prepareAgentCommand } from './apc-agent-command.mjs';
// The installed front door to the existing warm owner. Startup is serialized;
// commands are sent once by the existing client, never retried here.
import { spawn } from 'node:child_process';
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { setTimeout as delay } from 'node:timers/promises';
import { ownerCannotStartMessage, socketPathRefusal } from './pure/owner-start.mjs';
import { standingOwnerStartFailure } from './owner-start-record.mjs';
import { readCapabilityStatus } from './apc-capability-status.mjs';
import { browserCliPaths, browserSessionStatus, probe, runningBrowserSessions, validReplayStatus, browserProcessAlive as alive, browserClientArgv, clientEnvironment, requireRequestedReplayMode } from './apc-browser-session-status.mjs';
import { acquireReusableSession, claimSessionRoute, routeToSession, markSessionRouteAnnounced, clearSessionRoute, stripFreshAndRoute, reuseClientNoticeEnv } from './apc-session-reuse.mjs';
export { browserCliPaths, browserSessionStatus, runningBrowserSessions, browserClientArgv, clientEnvironment } from './apc-browser-session-status.mjs';
import { agentHelp, fastHelpLine } from './apc-agent-command.mjs';
import { loadApcSettings, loadEngineSettings, readFastSettings, readStealth, resolveReplayMode } from './apc-settings.mjs';
import { ownerEnvWithStealth } from './pure/stealth.mjs';
import { loadSiteRouterSettings } from './apc-site-router-settings.mjs';
import { isHosted } from './apc-hosted.mjs';
import { loadBinding, loadLockRecordsNote } from './apc-broker-binding.mjs';
import { loadBrokerReviewStartupConfig } from './apc-broker-review-config.mjs';
// CLIFAST (0.10.3): the identity kernel (and the page modules behind it) is loaded only by the status path that reads it;
// an ordinary session command no longer compiles it on every call.
import { resolveEngineChromeExecutable } from './browser-kernel-pinned-browser.mjs';

const repositoryRoot = path.resolve(import.meta.dirname, '..');
const ownerDirectory = path.join(repositoryRoot, 'research/experiments/exp239-warm-session-owner');
export const READINESS_CONTINUATION_ENV = 'APC_READINESS_CONTINUATION';
const readinessWindowMs = 60_000;
const canCarryReadiness = state => state === 'busy' || state === 'restarting' || state === 'unreachable';

const fail = (code, message) => { throw Object.assign(new Error(message), { code, exitCode: code === 'usage_error' ? 2 : 5 }); };
// STATEDOP (0.10.4): whether any command with no op is something other than a statement (loaded only when one has no op).
const notStatements = async rows => { const { statementCommand } = await import('./pure/stated-ask.mjs'); return rows.some(row => typeof row.op !== 'string' && statementCommand(row) === null); };

export function browserHelp(topic = '', { full = false, replay = true } = {}) {
  // The same answer the owner gives: an op's parameters above its entry's
  // start, or (full) the whole entry.
  const help = agentHelp(readFileSync(path.join(ownerDirectory, 'AGENT-REFERENCE.md'), 'utf8'), topic, { full: full === true, replay });
  if (help.missing) return { ok: false, code: 'help_topic_missing', topics: help.topics };
  return help.text === undefined ? { ok: true, topics: help.topics } : { ok: true, text: help.text };
}

// The index leads with the fast-mode line as the person set it (Engine settings), in its text and its JSON, as the
// owner's help does; a topic's help, a missing topic and Standard are left as they are.
function withFastLine(help, env = process.env) {
  if (!help.ok || help.text !== undefined) return help;
  let mode = null;
  try { mode = readFastSettings({ env }).mode; } catch { /* unreadable settings: none */ }
  const line = fastHelpLine(mode);
  return line ? { ok: true, text: `${line}\n\n${help.topics.join('\n')}`, topics: help.topics, fast: mode } : help;
}

// MODELRULES32: the index says, after its topics, the model rules in force for this caller, in one line. A caller that
// declares no model costs nothing and asks nothing of an owner: the same bytes by the same path. Otherwise the session
// code reads this caller's own declaration, whatever this shell's APC_MODEL_RULES says, since the switch that counts is
// the owner's. A rule found, a running owner is asked (hello, as any client opens): it alone knows its environment and
// its view of this caller. With no owner, this shell's environment is the next session's. Passive: it starts nothing,
// and a failure leaves the help as it was.
async function withModelRulesLine(help, paths, env = process.env, consumerIdOverride = undefined) {
  if (!help.ok || !help.topics) return help;
  try {
    const { capabilityEnvelope } = await import('./apc-capability-envelope.mjs');
    let settings = {};
    try { settings = loadEngineSettings({ env }).engine; } catch { /* unreadable declaration abstains */ }
    const envelope = capabilityEnvelope(env, paths.label, settings, { consumerIdOverride });
    if (!envelope.environmentModel && !envelope.settingsModel && !envelope.hostfacts) return help;
    const { createCapabilitySession } = await import('./apc-capability-session.mjs');
    const { helpWithModelRules, parseModelRulesSwitch } = await import('./apc-capability-model-rules.mjs');
    const inForce = sessionEnv => createCapabilitySession({ sessionLabel: paths.label, env: sessionEnv }).begin(envelope, { op: 'help' }).modelRules;
    const { APC_MODEL_RULES: ownSwitch, ...everyRule } = env;
    if (!inForce(everyRule).length) return help;
    if ((await browserSessionStatus(paths)).state === 'ready') {
      const asked = await probe(paths.socketPath, 1500, { ...envelope, op: 'hello' });
      if (asked.state === 'answered') return helpWithModelRules(help, asked.response?.modelRules ?? [], { ruleSwitch: asked.response?.modelRuleSwitch });
    }
    return helpWithModelRules(help, inForce(env), { ruleSwitch: parseModelRulesSwitch(ownSwitch).journal });
  } catch { return help; }
}

// Standalone help never starts an owner. An explicit override selects the
// documentation; otherwise a verified running owner takes precedence over
// next-session settings, so changing replay.json cannot misdescribe it.
async function passiveHelpMode(paths, env = process.env, topic = '', full = false) {
  if (Object.hasOwn(env, 'APC_REPLAY')) return resolveReplayMode({ env }).mode;
  const local = browserHelp(topic, { full, replay: true });
  // Index and missing-topic help use only locally determined settings.
  if (!String(topic).trim() || local.topics) return resolveReplayMode({ env }).mode;
  // If either mode produces the same bytes, no running-owner state is needed.
  if (JSON.stringify(local)
    === JSON.stringify(browserHelp(topic, { full, replay: false }))) return 'off';
  const running = await browserSessionStatus(paths);
  if (running.state === 'ready' && validReplayStatus(running.replay)) return running.replay.mode;
  return resolveReplayMode({ env }).mode;
}

function launchLockStatus(file) {
  let fd;
  try {
    fd = openSync(file, 'r');
    const bytes = Buffer.alloc(1025);
    const count = readSync(fd, bytes, 0, bytes.length, 0);
    const row = count <= 1024 ? JSON.parse(bytes.subarray(0, count).toString('utf8')) : null;
    return Number.isSafeInteger(row?.pid) && row.pid > 0
      ? { path: file, state: alive(row.pid) ? 'live' : 'orphaned', pid: row.pid }
      : { path: file, state: 'invalid' };
  } catch (error) { return error?.code === 'ENOENT' ? null : { path: file, state: 'invalid' }; }
  finally { if (fd !== undefined) closeSync(fd); }
}

// The registry record names an owner whose process has exited (a session closed cleanly leaves its record behind).
function recordNamesGoneOwner(paths) {
  try { const record = JSON.parse(readFileSync(paths.registry, 'utf8')); return Number.isSafeInteger(record?.pid) && record.pid > 0 && !alive(record.pid); }
  catch { return false; }
}

export async function ensureBrowserSession(paths, { env = process.env, timeoutMs = 60000, onVerified, launch = spawn, seen = null } = {}, continuation) {
  // The caller has just seen it ready: it is not asked a second time.
  if (seen?.state === 'ready') return requireRequestedReplayMode(seen, paths, env);
  // OWNERSTART0105 A: a socket path this system cannot hold is refused before anything is made or launched.
  const socketRefused = socketPathRefusal({ socketPath: paths.socketPath, platform: process.platform, temporaryDirectory: tmpdir(), label: paths.label });
  if (socketRefused !== null) fail(socketRefused.code, socketRefused.error);
  // OWNERSTART0105 B: a start its supervisor stopped as one a restart cannot fix answers its reason while its fingerprint
  // stands, for up to ten minutes (then, or when the fingerprint differs, one fresh start).
  const startRecord = { sessionsRoot: paths.sessionsRoot, label: paths.label,
    env: { ...env, APC_SESSION_LABEL: paths.label, EXP239_SESSIONS_ROOT: paths.sessionsRoot } };
  const cannotStart = async () => {
    const standing = await standingOwnerStartFailure(startRecord);
    if (standing !== null) fail('owner_cannot_start', ownerCannotStartMessage(standing, { log: paths.log }));
  };
  if (!canCarryReadiness(continuation?.state)) continuation = undefined;
  const deadline = (continuation?.startedAtMs ?? Date.now()) + timeoutMs;
  let lockFd, child, waited = null, probeMs = 1500, mismatchRechecked = false;
  mkdirSync(paths.sessionsRoot, { recursive: true, mode: 0o700 });
  try {
    while (continuation || Date.now() < deadline) {
      const carried = continuation;
      continuation = undefined;
      const current = carried ?? await browserSessionStatus(paths, { probeMs, ...(onVerified ? { onVerified } : {}) });
      if (current.state === 'ready') return requireRequestedReplayMode(current, paths, env);
      // Its supervisor is replacing the owner: waited for, never replaced.
      // Its owner runs but did not answer in time, under a supervisor that
      // keeps it (a starved machine) or replaces it once hung: waited for its
      // answer, for as long as an answer may take, never replaced.
      if (current.state === 'busy' || current.state === 'restarting') {
        waited = current.state;
        const observedAt = carried ? carried.startedAtMs + carried.probeMs : Date.now();
        if (waited === 'busy') probeMs = Math.max(1, Math.min(10_000, deadline - observedAt));
        const pause = waited === 'busy' ? 100 : 250;
        // Node startup has already used part (or all) of the first pause.
        const remaining = carried ? Math.min(pause, observedAt + pause - Date.now()) : pause;
        if (remaining > 0) await delay(remaining);
        continue;
      }
      if (current.state !== 'stopped') fail('browser_session_unavailable', `Session ${paths.label} is ${current.state}; it was not replaced. Use apc status --json.`);
      await cannotStart();
      try {
        lockFd = openSync(paths.lock, 'wx', 0o600);
        writeFileSync(lockFd, JSON.stringify({ pid: process.pid }));
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        // Reclaimers serialize separately, and read the lock only AFTER
        // winning that guard. A delayed contender can never unlink a newly
        // acquired live launch lock based on an older dead owner's bytes.
        let reclaimFd;
        try {
          reclaimFd = openSync(`${paths.lock}.reclaim`, 'wx', 0o600);
          writeFileSync(reclaimFd, JSON.stringify({ pid: process.pid }));
          const lock = JSON.parse(readFileSync(paths.lock, 'utf8'));
          if (Number.isSafeInteger(lock.pid) && lock.pid > 0 && !alive(lock.pid)) unlinkSync(paths.lock);
        } catch (reclaimError) {
          if (reclaimFd === undefined && reclaimError?.code === 'EEXIST') {
            let guard = launchLockStatus(`${paths.lock}.reclaim`);
            // Creation and PID publication are separate writes. Allow that
            // tiny window before diagnosing an incomplete/malformed guard.
            if (guard?.state === 'invalid') { await delay(100); guard = launchLockStatus(`${paths.lock}.reclaim`); }
            if (['orphaned', 'invalid'].includes(guard?.state)) {
              fail('browser_session_recovery_required', `An interrupted launch recovery left ${paths.lock}.reclaim. `
                + `Inspect apc status --session ${paths.label} --json and the lock owners; remove only this orphaned recovery guard when no launcher is live.`);
            }
          }
          // Another launcher/reclaimer owns the race; malformed locks stay.
        }
        finally {
          if (reclaimFd !== undefined) { closeSync(reclaimFd); try { unlinkSync(`${paths.lock}.reclaim`); } catch { /* gone */ } }
        }
        await delay(100);
      }
    }
    if (lockFd === undefined && waited === 'restarting') fail('browser_session_restarting', `Session ${paths.label} is restarting (its supervisor is replacing the owner). `
      + 'next: wait a few seconds, describe, then navigate again if the page is blank.');
    if (lockFd === undefined && waited === 'busy') fail('browser_session_busy', `Session ${paths.label} is busy: its owner runs but did not answer in time `
      + '(its supervisor keeps it while it answers, and restarts it if it stops). next: wait a few seconds, then describe.');
    if (lockFd === undefined) fail('browser_session_start_busy', `Session ${paths.label} is still starting. Use apc status --json. `
      + `If no launcher is live, inspect ${paths.lock} and its .reclaim guard; malformed files are preserved for recovery.`);
    const current = await browserSessionStatus(paths, onVerified ? { onVerified } : undefined);
    if (current.state === 'ready') return requireRequestedReplayMode(current, paths, env);
    if (current.state !== 'stopped') fail('browser_session_unavailable', `Session ${paths.label} is ${current.state}; it was not replaced.`);
    const stateRoot = path.resolve(env.EXP239_STATE_ROOT
      ?? loadEngineSettings({ env }).engine.stateRoot ?? engineHome());
    prepareBrowserProfileLock(path.join(stateRoot, ...(paths.label === 'default' ? [] : ['labels', paths.label]), 'chrome-profile'),
      { label: paths.label, log: row => appendFileSync(paths.log, `${JSON.stringify(row)}\n`, { mode: 0o600 }) });
    // A missing executable must not create a diagnostic log.
    let probeLogFd, browser;
    try {
      browser = resolveEngineChromeExecutable({ root: path.join(engineHome(), 'browser-kernel-b0'), env,
        stderr: executablePath => existsSync(executablePath)
          ? (probeLogFd ??= openSync(paths.log, 'a', 0o600)) : 'pipe' });
    } finally { if (probeLogFd !== undefined) closeSync(probeLogFd); }
    if (!browser.executablePath || !existsSync(browser.executablePath)) {
      fail('browser_binary_unavailable', 'No Chrome executable is available. Run apc setup (it downloads the pinned browsers), install Chrome, or configure the engine browser; use apc status --json.');
    }
    // STEALTHSWITCH1612: with stealth features off in Settings, the new session's owner starts the stock driver.
    const childEnv = ownerEnvWithStealth({ ...env, APC_SESSION_LABEL: paths.label, EXP239_SESSIONS_ROOT: paths.sessionsRoot },
      readStealth({ env }));
    // A long-lived supervisor must not retain a one-shot vault passphrase.
    delete childEnv.APC_BROKER_PASSPHRASE;
    delete childEnv[READINESS_CONTINUATION_ENV];
    const logFd = openSync(paths.log, 'a', 0o600);
    let spawnError = null;
    try {
      const entry = path.join(ownerDirectory, 'supervise.mjs');
      const platform = `${process.platform}-${process.arch}`;
      const native = `vendor/bin/${platform}/apc-supervisor`;
      // Packet assembly lists this executable explicitly only for a qualified platform.
      let useNative = false;
      if (['darwin-arm64', 'linux-x64'].includes(platform)) {
        try {
          const files = JSON.parse(readFileSync(path.join(repositoryRoot, 'package.json'), 'utf8')).files;
          useNative = Array.isArray(files) && files.includes(native);
        } catch { /* Without a readable packet declaration, launch the stock JS supervisor. */ }
      }
      const onSpawnError = error => {
        spawnError = error;
        if (useNative) {
          try { appendFileSync(paths.log, `Native supervisor launch failed (${error.code ?? 'spawn error'})\n`, { mode: 0o600 }); }
          catch { /* Keep the original startup failure if the log is unavailable. */ }
        }
      };
      try {
        child = launch(useNative ? path.join(repositoryRoot, native) : process.execPath,
          useNative ? ['--node', process.execPath, '--entry', entry] : ['--disable-warning=ExperimentalWarning', entry],
          { cwd: repositoryRoot, env: childEnv, detached: true, stdio: ['ignore', logFd, logFd] });
      } catch (error) {
        if (!useNative) throw error;
        onSpawnError(error);
      }
      if (child) {
        child.once('error', onSpawnError);
        child.unref();
      }
    } finally { closeSync(logFd); }
    while (Date.now() < deadline) {
      if (spawnError || child.exitCode !== null || child.signalCode !== null) break;
      const ready = await browserSessionStatus(paths, onVerified ? { onVerified } : undefined);
      if (ready.state === 'ready') return requireRequestedReplayMode(ready, paths, env);
      // B2 start race (DIAG-WARM-APPLY-B2-PROOF-FLAKES.md A): after a CLEAN close the closed owner's record stays, and the
      // owner this launch started (another session id, generation 1) answers from its listen before it names itself. While
      // the record names an owner that has exited, that is not a mismatch yet: polled on to the same deadline, never used
      // (ready still needs the answering owner to equal the record). A record read twice (the probe's, then here) that
      // changed in between is looked at once more. At the deadline the start fails as before; only our child is stopped.
      if (ready.state === 'identity_mismatch' && (recordNamesGoneOwner(paths) || !mismatchRechecked)) {
        if (!recordNamesGoneOwner(paths)) mismatchRechecked = true;
        await delay(25);
        continue;
      }
      if (['invalid_registry', 'identity_mismatch'].includes(ready.state)) break;
      // COLDSTART (0.10.3): looked at every 25 ms (it was 100): the command waits for a ready owner by about 12 ms
      // instead of 50; a look before the owner is ready reads one absent or old registry file and refuses a connect.
      await delay(25);
    }
    // Only our child is stopped; an existing owner is never signalled.
    if (child?.pid && child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    await cannotStart();
    fail('browser_session_start_failed', `Session ${paths.label} did not become ready. Diagnostic log: ${paths.log}`);
  } finally {
    if (lockFd !== undefined) { closeSync(lockFd); try { unlinkSync(paths.lock); } catch { /* already gone */ } }
  }
}

export async function currentApcStatus({ label, env = process.env, capability = false } = {}) {
  const paths = browserCliPaths({ label, env });
  const engineSettings = loadEngineSettings({ env });
  let settings, brokerSettingsUnreadable = null;
  try { settings = loadApcSettings({ env }); }
  catch (error) {
    const message = error?.message ?? '';
    const field = /^broker\.([A-Za-z][A-Za-z0-9]*)/u.exec(message)?.[1]
      ?? /^unexpected broker settings field: (.+)$/u.exec(message)?.[1]
      ?? 'broker';
    brokerSettingsUnreadable = `broker settings unreadable: ${field}`;
  }
  const binding = loadBinding();
  const reviewer = loadBrokerReviewStartupConfig({ env });
  const { transferMode, sobrietyPolicy, sobrietyEscalation } = settings?.broker ?? {};
  const allReviews = transferMode === 'approval' || (transferMode === 'sobriety' && sobrietyPolicy === 'model');
  const riskyReviews = transferMode === 'sobriety' && sobrietyPolicy === 'tiered'
    && ['model', 'model-or-human'].includes(sobrietyEscalation);
  // Routing only: availability needs an owner health probe, never this passive
  // status request. Explicit projection excludes key bytes and key env names.
  const reviewerChain = reviewer.enabled ? (reviewer.reviewers ?? [reviewer]).map(route => ({
    provider: route.provider ?? 'openai', model: route.model,
    endpoint: route.endpoint, timeoutMs: route.timeoutMs,
  })) : [];
  const { readIdentityKernelStatus } = await import('./apc-identity-kernel.mjs');
  const identities = await readIdentityKernelStatus({ timeoutMs: 1500 });
  let labels = [];
  try { labels = readdirSync(paths.sessionsRoot).filter(name => name.endsWith('.session.json'))
    .map(name => name.slice(0, -13)).filter(name => /^[A-Za-z0-9._-]{1,48}$/u.test(name) && !['.', '..'].includes(name)).slice(0, 64); } catch { /* no sessions */ }
  const sessions = await Promise.all([...new Set([paths.label, ...labels])].map(async name => {
    let projection = [];
    const status = await browserSessionStatus(browserCliPaths({ label: name, env }), {
      ...(capability ? { onVerified: async record => { projection = await readCapabilityStatus(record.sessionDirectory); } } : {}),
    });
    return capability && status.state === 'ready' ? { ...status, capability: projection } : status;
  }));
  let browser;
  try {
    const resolved = resolveEngineChromeExecutable({ root: path.join(engineHome(), 'browser-kernel-b0'), env });
    browser = { available: !!resolved.executablePath && existsSync(resolved.executablePath),
      source: resolved.source, version: resolved.version };
  } catch { browser = { available: false }; }
  return { schema: 'apc-runtime-status.v1', ok: true, scope: 'current_engine', engineRoot: repositoryRoot,
// AGENTEFFORT36 BEGIN
    ...agentEffortFacts(),
// AGENTEFFORT36 END
    proxy: configuredProxyStatus({ env }).proxy, proxyApplies: 'next session start',
    platform: process.platform, selectedSession: paths.label, state: sessions[0].state, sessions, browser,
    ...(sessions[0].replay ? { replay: sessions[0].replay } : {}),
    ...(capability ? { capability: sessions[0].capability ?? [] } : {}),
    launch: { lock: launchLockStatus(paths.lock), recoveryGuard: launchLockStatus(`${paths.lock}.reclaim`) },
    stateRoot: env.EXP239_STATE_ROOT ?? engineSettings.engine.stateRoot ?? engineHome(),
    broker: { vaultBound: !!binding.vaultPath, vaultExists: !!binding.vaultPath && existsSync(binding.vaultPath),
      writable: binding.writable, ...(brokerSettingsUnreadable === null ? { transferMode, sobrietyPolicy, sobrietyEscalation } : {}),
      reviewScope: allReviews ? 'all_transfers' : riskyReviews ? 'risky_transfers' : 'none',
      reviewRequired: allReviews || (riskyReviews && sobrietyEscalation === 'model'),
      reviewerConfigured: reviewer.enabled, reviewerChain,
      ...(reviewer.enabled ? { reviewerModel: reviewerChain[0].model } : { reviewerReason: reviewer.reason }),
      // Variable names only (never values): which APC_BROKER_REVIEW_* entries
      // replaced broker-review.json without forming a complete override.
      ...(reviewer.environmentKeys ? { reviewerEnvironmentKeys: [...reviewer.environmentKeys] } : {}),
      reviewerAvailability: 'not_probed', vaultUnlock: 'not_checked',
      // 0.10.14 item 6: entries held to their saved site because their lock record could not be read, as counted when a
      // session last opened the vault (this status never opens it).
      ...(() => { const note = binding.vaultPath ? loadLockRecordsNote({ vaultPath: binding.vaultPath }, { env }) : null;
        return note ? { lockRecordsUnreadable: note.unreadable, lockRecordsCheckedAt: note.checkedAt } : { lockRecordsUnreadable: 'not_checked' }; })(),
      ...(brokerSettingsUnreadable === null ? {} : { settingsUnreadable: brokerSettingsUnreadable }) },
    accounts: { online: identities.online, identities: identities.identities.map(row => ({ identityId: row.id,
      provider: row.provider, savedState: row.state, browser: row.browser, lastVerifiedAt: row.lastVerifiedAt ?? null,
      authenticationNow: 'not_checked' })) },
    usage: 'apc --session LABEL \'{"op":"navigate","url":"https://example.org/","then":"describe"}\'',
    researchDiagnostics: 'apc doctor and apc broker status describe historical/reference contracts, not current account availability.' };
}

// Closed parse details only; logging cannot change the public refusal.
function commandParseFailure(detail, message) {
  try { appendClientFailure({ op: 'unknown', detail, ms: 0 }); } catch { /* diagnostic only */ }
  fail('usage_error', message);
}
const commandSourceHint = 'Pass a JSON command, e.g. apc \'{"op":"help"}\', or apc - with commands on stdin.';

export async function readBrowserCommandStdin(input = process.stdin, { timeoutMs } = {}) {
  if (input.isTTY) fail('usage_error', 'For apc -, pipe the commands, or pass them as arguments.');
  if (timeoutMs !== undefined && (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600000)) {
    fail('usage_error', 'Command timeout must be 1–600000 milliseconds.');
  }
  const chunks = [];
  let bytes = 0;
  const idleMs = timeoutMs ?? 5000, totalMs = timeoutMs ?? 30000;
  const totalDeadline = Date.now() + totalMs;
  let idleDeadline = Date.now() + idleMs;
  const readFailure = 'Could not read commands on stdin; pipe the commands, or pass them as arguments.';
  // An iterator's return() can itself wait on a stalled next(). Listen directly
  // so a bound settles independently of EOF, then stop reading and clear ports.
  const errorMessage = await new Promise(resolve => {
    let timer, done = false;
    const finish = (message = null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      input.pause();
      input.off('data', data);
      input.off('end', end);
      if (message && !input.closed) {
        // A pending read error may arrive after the bound. Keep its sink until
        // close, while destroying without an error releases the pipe handle.
        input.destroy();
      } else {
        input.off('error', error);
        input.off('close', close);
      }
      resolve(message);
    };
    const expired = () => {
      const now = Date.now();
      if (now < Math.min(totalDeadline, idleDeadline)) return false;
      const boundMs = totalDeadline <= idleDeadline ? totalMs : idleMs;
      finish(`no complete JSON command arrived on stdin within ${boundMs / 1000} s`);
      return true;
    };
    const arm = () => {
      clearTimeout(timer);
      timer = setTimeout(() => { if (!expired()) arm(); }, Math.max(0, Math.min(totalDeadline, idleDeadline) - Date.now()));
    };
    const data = chunk => {
      if (done || expired()) return;
      try {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        bytes += buffer.length;
        if (bytes > 1024 * 1024) { finish('Commands on stdin exceed 1 MiB.'); return; }
        if (buffer.length) {
          chunks.push(buffer);
          idleDeadline = Date.now() + idleMs;
          arm();
        }
      } catch { finish(readFailure); }
    };
    const end = () => { if (!expired()) finish(); };
    const error = () => finish(readFailure);
    const close = () => { input.off('error', error); finish(readFailure); };
    input.once('end', end);
    input.on('error', error);
    input.once('close', close);
    if (input.readableEnded) { finish(); return; }
    if (input.destroyed) { finish(readFailure); return; }
    arm();
    input.on('data', data);
  });
  if (errorMessage) fail('usage_error', errorMessage);
  return Buffer.concat(chunks).toString('utf8');
}

// A native execve failure aborts rather than throws, so it is only tried where
// it can work: not on Windows, and not with an argument list the system may refuse.
const CLIENT_EXEC_ARGV_BYTES = 128 * 1024;

export function replaceWithClient(clientArgv, { env = process.env, execPath = process.execPath, root = repositoryRoot,
  platform = process.platform, execve = typeof process.execve === 'function' ? (...call) => process.execve(...call) : null,
  chdir = directory => process.chdir(directory) } = {}) {
  if (env.NODE_USE_SYSTEM_CA === undefined || execve === null || platform === 'win32') return false;
  if (clientArgv.reduce((bytes, one) => bytes + Buffer.byteLength(one), 0) > CLIENT_EXEC_ARGV_BYTES) return false;
  try {
    chdir(root);
    execve(execPath, [execPath, ...clientArgv], clientEnvironment(env));
    return true;
  } catch {
    return false;
  }
}

export async function runBrowserCli(argv, { siteRuntimeFactory = null, stdout = process.stdout } = {}) {
  let continuation = takeReadinessContinuation();
  const args = [...argv];
  const index = args.indexOf('--session');
  let label = process.env.APC_SESSION_LABEL ?? 'default';
  if (index >= 0) {
    if (typeof args[index + 1] !== 'string' || args[index + 1].startsWith('--')) fail('usage_error', 'Pass a label after --session.');
    label = args[index + 1]; args.splice(index, 2);
    if (args.includes('--session')) fail('usage_error', 'Pass --session only once.');
  }
  let paths = browserCliPaths({ label });
  const reuseFinder = typeof acquireReusableSession === 'function' ? acquireReusableSession : async () => null;
  const routeFinder = typeof routeToSession === 'function' ? routeToSession : async () => null;
  const markRoute = typeof markSessionRouteAnnounced === 'function' ? markSessionRouteAnnounced : () => {};
  const clearRoute = typeof clearSessionRoute === 'function' ? clearSessionRoute : () => {};
  const routeReuse = typeof stripFreshAndRoute === 'function' ? stripFreshAndRoute
    : (rows, held = null) => rows.map((row, index) => {
      const next = { ...row };
      if (index === 0 && next.fresh === true) delete next.fresh;
      if (held?.lease) next.lease = held.lease;
      return next;
    });
  const reuseNoticeEnv = typeof reuseClientNoticeEnv === 'function' ? reuseClientNoticeEnv : (env => env);
  if (args[0] === 'clear-profile-lock') {
    if (index < 0 || args.length !== 1) fail('usage_error', 'Use apc clear-profile-lock --session LABEL.');
    const stateRoot = path.resolve(process.env.EXP239_STATE_ROOT
      ?? loadEngineSettings().engine.stateRoot ?? engineHome());
    const profile = path.join(stateRoot, ...(label === 'default' ? [] : ['labels', label]), 'chrome-profile');
    mkdirSync(paths.sessionsRoot, { recursive: true, mode: 0o700 });
    let guard;
    try {
      try { guard = openSync(paths.lock, 'wx', 0o600); }
      catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        fail('browser_session_start_busy', `Session ${label} has a launch lock; profile locks were preserved.`);
      }
      writeFileSync(guard, JSON.stringify({ pid: process.pid }));
      const current = await browserSessionStatus(paths);
      if (current.state !== 'stopped') fail('browser_session_unavailable', `Session ${label} is ${current.state}; profile locks were preserved. Stop the session first.`);
      const cleared = clearBrowserProfileLock(profile,
        { log: row => appendFileSync(paths.log, `${JSON.stringify(row)}\n`, { mode: 0o600 }) });
      if (!cleared) fail('browser_profile_lock_unverified', 'The profile lock changed during inspection; files were preserved.');
      process.stdout.write(`${JSON.stringify({ ok: true, session: label, profile, cleared: true })}\n`);
      return 0;
    } finally {
      if (guard !== undefined) { closeSync(guard); unlinkSync(paths.lock); }
    }
  }
  if (args[0] === 'settings') {
    if (args.slice(1).some(arg => arg !== '--json')) fail('usage_error', 'Use apc settings [--json] or a settings JSON op.');
    const result = agentSettingsOp({}, { session: label });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`); return result.ok ? 0 : 2;
  }
  // APC Cloud (Engine settings → Where APC runs, with a saved key): status, help and page commands answer from there.
  const cloud = cloudRoute();
  if (cloud && args[0] === 'status') return cloudStatus({ route: cloud, label, pretty: !args.includes('--json') });
  if (cloud && args[0] === 'help') return cloudHelp({ route: cloud, topic: args[1] ?? '', asJson: args.includes('--json') });
  if (args[0] === 'status') {
    if (args.slice(1).some(arg => !['--json', '--capability'].includes(arg)) || new Set(args).size !== args.length) fail('usage_error', 'Use apc status [--session LABEL] [--json] [--capability].');
    const status = await currentApcStatus({ label, capability: args.includes('--capability') });
    process.stdout.write(`${JSON.stringify(status, null, args.includes('--json') ? 0 : 2)}\n`);
    return 0;
  }
  if (args[0] === 'help') {
    // (full: an op's whole entry, where its short help points.)
    const full = args.length === 3 && ['full', '--full'].includes(args[2]);
    if (args.length > 3 || (args.length === 3 && !full)) fail('usage_error', 'Use apc help [topic] [full].');
    const help = await withModelRulesLine(withFastLine(browserHelp(args[1] ?? '', { full, replay: await passiveHelpMode(paths, process.env, args[1] ?? '', full) !== 'off' })), paths);
// AGENTEFFORT36 BEGIN
    const effortLine = agentEffortHelpLine();
    if (effortLine && help.ok && (!args[1] || args[1] === 'status') && !help.text?.includes(effortLine)) help.text = `${help.text ?? help.topics.join('\n')}\n${effortLine}`;
// AGENTEFFORT36 END
    process.stdout.write(`${help.text ?? help.topics.join('\n')}\n`);
    return help.ok ? 0 : 2;
  }
  // WARM RECORDING (release A) R19/R27: `apc compact [--status] [--json]` is the engine's own command (it publishes
  // what automatic recording staged and reports it), sent to the running session as its JSON op.
  if (args[0] === 'compact') {
    const rest = args.slice(1);
    if (rest.some(arg => !['--status', '--json'].includes(arg)) || new Set(rest).size !== rest.length) fail('usage_error', 'Use apc compact [--status] [--session LABEL] [--json].');
    args.splice(0, args.length, JSON.stringify({ op: 'compact', ...(rest.includes('--status') ? { status: true } : {}) }), ...rest.filter(arg => arg === '--json'));
  }
  const commands = [], flags = [], texts = [], seenFlags = new Set();
  let timeoutMs;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (['--json', '--verbose', '--keep-going', '--timeout-ms'].includes(arg)) {
      if (seenFlags.has(arg)) fail('usage_error', `Pass ${arg} only once.`);
      seenFlags.add(arg);
    }
    if (['--json', '--verbose', '--keep-going'].includes(arg)) { flags.push(arg); continue; }
    if (arg === '--timeout-ms') {
      if (!/^[1-9][0-9]*$/u.test(args[i + 1] ?? '') || Number(args[i + 1]) > 600000) fail('usage_error', 'Command timeout must be 1–600000 milliseconds.');
      timeoutMs = Number(args[i + 1]);
      flags.push(arg, args[++i]); continue;
    }
    texts.push(arg);
  }
  const fromStdin = texts.includes('-');
  if (fromStdin && texts.length !== 1) fail('usage_error', 'Use - as the only command source; do not mix stdin and positional JSON.');
  const stdinText = fromStdin ? await readBrowserCommandStdin(undefined, { timeoutMs }) : null;
  if (fromStdin) {
    const parsed = parseCommandText(stdinText);
    if (parsed.refused) commandParseFailure(parsed.refused,
      parsed.refused === 'not_json' ? commandSourceHint : 'Each command needs an op.');
    commands.push(...parsed.commands);
  } else {
    for (const text of texts) {
      let parsed;
      try { parsed = JSON.parse(text); } catch { commandParseFailure('not_json', commandSourceHint); }
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      if (!rows.length || rows.some(row => !row || typeof row !== 'object' || Array.isArray(row))) {
        commandParseFailure('not_object', 'Each command needs an op.');
      }
      // Keep positional validation order: a missing op is not a client detail.
      if (rows.some(row => typeof row.op !== 'string') && await notStatements(rows)) fail('usage_error', 'Each command needs an op.');
      commands.push(...rows);
    }
  }
  if (!commands.length) commandParseFailure('not_object', 'Pass at least one JSON command.');
  // STATEDOP (0.10.4): a statement sent with no op ({"stated":[...]}, src/pure/stated-ask.mjs statementCommand) is the one
  // command that needs none: the owner hears it. It is handed on as the command it is, {"op":"stated", ...}, the batch as
  // one text. Any other command with no op is refused as before; a batch where every command has its op takes none of this.
  let sentStdin = stdinText;
  // LEANNOSCAN (0.10.5): `facetsUnread` is the drive's own word on its describes (src/apc-drive-cli.mjs, which sends through the
  // client, never through this door). A caller's command never carries it: taken off here, so its describe scans as any does.
  if (commands.some(row => Object.hasOwn(row, 'facetsUnread'))) {
    for (const row of commands) delete row.facetsUnread;
    if (fromStdin) sentStdin = JSON.stringify(commands);
    else texts.splice(0, texts.length, JSON.stringify(commands));
  }
  if (commands.some(row => typeof row.op !== 'string')) {
    if (await notStatements(commands)) fail('usage_error', 'Each command needs an op.');
    const { STATED_KEY } = await import('./pure/stated-ask.mjs');
    for (const [at, row] of commands.entries()) if (typeof row.op !== 'string') commands[at] = { op: STATED_KEY, ...row };
    if (fromStdin) sentStdin = JSON.stringify(commands);
    else texts.splice(0, texts.length, JSON.stringify(commands));
  }
  // SCANAFTER (0.10.5): `facetsAfter`, the drive's word on its own lower-gear look, is taken off here as `facetsUnread` is.
  if (commands.some(row => Object.hasOwn(row, 'facetsAfter'))) {
    for (const row of commands) delete row.facetsAfter;
    if (fromStdin) sentStdin = JSON.stringify(commands);
    else texts.splice(0, texts.length, JSON.stringify(commands));
  }
  // REQUEST33: a pair runs in the coordinator; `request` wakes no owner and never leaves this computer.
  if (commands.some(row => row.op === 'request')) {
    if (commands.length !== 1) fail('usage_error', 'request runs alone.');
    const { runAgentRequest } = await import('./apc-request-op.mjs');
    let answer;
    try { answer = await runAgentRequest(commands[0]); } catch (error) { answer = { ok: false, code: typeof error?.code === 'string' ? error.code : 'request_failed', message: 'The request did not start.' }; }
    process.stdout.write(`${JSON.stringify(answer)}\n`);
    return answer.ok ? 0 : 2;
  }
  // S1: mapped-site operations are handled at the front door, before
  // readiness/session startup. A browserless hit starts no session, Chrome or
  // account browser.
  if (!isHosted() && loadSiteRouterSettings({ env: process.env }).enabled === 'on' && commands.some(command => command.op === 'site')) {
    if (cloud) {
      stdout.write(`${JSON.stringify({ ok: false, code: 'site_unavailable_cloud', error: 'mapped-site operations run on this computer, not APC Cloud' })}\n`);
      return 2;
    }
    if (commands.length !== 1) {
      stdout.write(`${JSON.stringify({ ok: false, code: 'invalid_parameters', error: 'site operations run alone; send one site command' })}\n`);
      return 2;
    }
    if (commands[0].op !== 'site') throw new Error('site operation position');
    const prepared = prepareAgentCommand(commands[0]);
    if (prepared.error) { stdout.write(`${JSON.stringify(prepared.error)}\n`); return 2; }
    try {
      const router = await import('./apc-site-router.mjs');
      const siteOptions = { env: process.env, ...(siteRuntimeFactory ? { runtimeFactory: siteRuntimeFactory } : {}) };
      let answer = await router.runSiteOperation(prepared.command, siteOptions);
      const canHandOff = answer?.ok === false && answer.outcome === 'login_required' && answer.reason === 'browser_sign_in'
        && typeof answer.browserStart === 'string' && answer.browserStart.length > 0 && answer.requests === 0;
      if (canHandOff) {
        // S2 is deliberately a dynamic import: the off path and every ordinary
        // browser command keep the S1 router's load and behavior unchanged.
        const { BROWSER_HANDOFF_IDLE_MS, mappedSiteOperationKind, mappedSiteSessionState, runMappedSiteAfterHandoff, runMappedSiteBrowserHandoff, withMappedSiteBrowserHandoffLock } = await import('./apc-site-browser-handoff.mjs');
        const firstFailure = { outcome: answer.outcome, reason: answer.reason, requests: answer.requests };
        let operationKind;
        try { operationKind = mappedSiteOperationKind(prepared.command, { env: process.env }); }
        catch { answer = { ok: false, outcome: 'refused', reason: 'operation_kind_unavailable', requests: 0, initial: firstFailure }; }
        if (['read', 'write'].includes(operationKind)) {
          const handoffLabel = `site-signin-${process.pid}-${Date.now().toString(36)}`;
          const handoffPaths = browserCliPaths({ label: handoffLabel });
          let signInLogin = prepared.command.login ?? null;
          const continuation = () => ({
            session: handoffLabel,
            commands: [
              { op: 'signIn', ...(signInLogin ? { login: signInLogin } : {}) },
              { op: 'siteAdopt', site: prepared.command.site, ...(prepared.command.login ? { login: prepared.command.login } : {}) },
              { ...prepared.command, autoSignIn: false },
            ],
          });
          answer = await withMappedSiteBrowserHandoffLock({ site: prepared.command.site, login: prepared.command.login ?? null, env: process.env,
            work: async () => {
              const current = mappedSiteSessionState(prepared.command, { env: process.env });
              if (current === 'signed_in') {
                if (operationKind === 'read') return router.runSiteOperation({ ...prepared.command, autoSignIn: false }, siteOptions);
                return { ok: true, outcome: 'signed_in', site: prepared.command.site, operation: prepared.command.operation,
                  sent: 'no', signIn: { browser: true, reused: true, openForMs: 0 },
                  next: { ...prepared.command, autoSignIn: false } };
              }
              return runMappedSiteAfterHandoff({
                command: prepared.command, initial: answer, operationKind,
                runSiteOperation: command => router.runSiteOperation(command, siteOptions),
                runHandoff: () => runMappedSiteBrowserHandoff({
              site: prepared.command.site, login: prepared.command.login ?? null, signInLogin: () => signInLogin,
              adoptLogin: prepared.command.login ?? null, browserStart: answer.browserStart,
              label: handoffLabel, continuation, openForMs: BROWSER_HANDOFF_IDLE_MS,
              start: async () => {
                await ensureBrowserSession(handoffPaths);
                const limited = await probe(handoffPaths.socketPath, 30_000, { op: 'session', idle: BROWSER_HANDOFF_IDLE_MS });
                if (limited.state !== 'answered' || limited.response?.ok !== true) throw Error('browser lifetime could not be limited');
                const match = /^keevault:\/\/([A-Za-z0-9_-]{22})$/u.exec(`${prepared.command.login ?? ''}`);
                if (match) {
                  const id = `${match[1].replace(/-/gu, '+').replace(/_/gu, '/')}==`;
                  const listed = await probe(handoffPaths.socketPath, 30_000, { op: 'brokerList', limit: 64 });
                  const title = listed.state === 'answered' && listed.response?.ok === true
                    ? listed.response.entries?.find(entry => entry?.id === id)?.title : null;
                  if (typeof title === 'string' && title) signInLogin = title;
                }
              },
              request: async command => {
                const result = await probe(handoffPaths.socketPath, 60_000, command);
                return result.state === 'answered' ? result.response
                  : { ok: false, outcome: 'unavailable', reason: ['stopped', 'unreachable'].includes(result.state) ? 'browser_crash' : 'browser_unavailable' };
              },
              close: async () => {
                const result = await probe(handoffPaths.socketPath, 30_000, { op: 'close' });
                if (result.state !== 'answered' || result.response?.ok !== true) throw Error('browser close failed');
                const deadline = Date.now() + 30_000;
                while (Date.now() < deadline) {
                  if ((await browserSessionStatus(handoffPaths)).state === 'stopped') return;
                  await delay(100);
                }
                throw Error('browser close was not observed');
                },
              }),
              });
            },
          });
        } else if (answer.outcome === 'login_required' && answer.reason === 'browser_sign_in') {
          answer = { ok: false, outcome: 'refused', reason: 'operation_kind_unavailable', requests: 0, initial: firstFailure };
        }
      }
      stdout.write(`${JSON.stringify(answer)}\n`);
      return answer.ok === true ? 0 : 2;
    } catch (error) {
      if (error?.code === 'ERR_MODULE_NOT_FOUND') {
        stdout.write(`${JSON.stringify({ ok: false, code: 'invalid_command', error: 'site operations are not available in this package' })}\n`);
        return 2;
      }
      try { const { recordSiteRouterFailure } = await import('./apc-site-router-settings.mjs'); recordSiteRouterFailure(error, { env: process.env }); } catch { /* preserve original failure */ }
      throw error;
    }
  }
  // S1: with no owner for this label, offer installed operations before the
  // normal ensureBrowserSession path. The offer is local and value-free.
  if (!isHosted() && loadSiteRouterSettings({ env: process.env }).enabled === 'on' && commands[0]?.op === 'navigate'
    && commands[0].page !== true && commands[0].identityId === undefined && typeof commands[0].url === 'string' && !cloud
    && !isHosted()) {
    try {
      const router = await import('./apc-site-router.mjs');
      const offer = router.siteOperationOffer(commands[0].url, { env: process.env, enabled: true });
      if (offer?.operations?.length && (await browserSessionStatus(paths)).state !== 'ready') {
        process.stdout.write(`${JSON.stringify({ ok: true, opened: false, site: offer.site,
          operations: offer.operations, browserless: true, ...(offer.loginRequired ? { loginRequired: true, loginOptions: offer.loginOptions } : {}),
          next: { op: 'navigate', url: commands[0].url, ...(commands[0].task !== undefined ? { task: commands[0].task } : {}), page: true },
          ...(commands.length > 1 ? { notRun: commands.slice(1).map(command => command.op ?? null) } : {}) })}\n`);
        return 0;
      }
    } catch (error) {
      if (error?.code !== 'ERR_MODULE_NOT_FOUND') {
        try { const { recordSiteRouterFailure } = await import('./apc-site-router-settings.mjs'); recordSiteRouterFailure(error, { env: process.env }); } catch { /* diagnostics are best effort */ }
        // A broken optional offer must not prevent the normal browser path.
      }
    }
  }
  // Settings ops stay with this computer's settings; everything else goes to APC Cloud when it is the route.
  if (cloud && !commands.every(command => command.op === 'settings')) return runCloudCommands({ route: cloud, label, commands, flags });
  // When the requested label is stopped, reserve the one matching free
  // local session before the normal start path. Hosted, cloud and explicit
  // fresh commands never inspect or take another session.
  const requestedLabel = label;
  let reuse = null;
  let reuseConflictNotice = null;
  let requestedHeld = false;
  let requestedReady = null; // the running session this command is for, as already seen: it is asked once, not again below
  let fallbackLabel = null;
  // (help looks nothing up in a session, and asks none)
  if (!cloud && !isHosted() && !commands.every(command => command.op === 'help')) {
    const requestedBefore = await browserSessionStatus(paths, { probeMs: 500 });
    // Only a session that was taken over sends its earlier agent elsewhere. One that somebody reserved the ordinary way,
    // and a caller that shows its own lease, go on as ever: the owner answers.
    requestedHeld = requestedBefore.state === 'ready' && requestedBefore.holder?.takenOver === true
      && !commands.some(command => typeof command?.lease === 'string');
    if (commands[0]?.fresh === true) clearRoute({ env: process.env, label: requestedLabel });
    reuse = await routeFinder({ label: requestedLabel, env: process.env, fresh: commands[0]?.fresh === true });
    // Another session is looked for only when the requested one does not run, or was taken over.
    if (!reuse && (requestedBefore.state === 'stopped' || requestedHeld)) reuse = await reuseFinder({ label: requestedLabel, commands, env: process.env, hosted: false, cloud: false,
      fresh: commands[0]?.fresh === true });
    if (reuse?.conflict?.sessions) {
      const names = reuse.conflict.sessions.map(row => `${row.login ?? row.label}${row.login ? '' : ' (account not known)'}`);
      reuseConflictNotice = { message: `${names.length === 2 ? 'Two' : names.length} sessions are open here: ${names.length === 2 ? names.join(' and ') : names.join(', ')}. A new session was opened.` };
      reuse = null;
    }
    // A concurrent caller may have won the claim and published the sidecar
    // while this call was discovering; honor that winner before starting b.
    if (!reuse) reuse = await routeFinder({ label: requestedLabel, env: process.env, fresh: commands[0]?.fresh === true });
    const movedCommand = commands[0]?.op !== 'navigate' && !['status', 'help', 'settings', 'sessions', 'hello', 'ping', 'journal', 'taskReport', 'compact'].includes(commands[0]?.op);
    if (requestedHeld && !reuse && commands[0]?.fresh !== true && movedCommand) {
      process.stdout.write(`${JSON.stringify({ ok: false, code: 'session_moved', error: 'This session is in use by another agent. Open your page again: you get a session of your own.' })}\n`);
      return 2;
    }
    if (!reuse && !requestedHeld && requestedBefore.state === 'ready') requestedReady = requestedBefore;
    if (!reuse && requestedHeld) {
      const suffix = `-new-${process.pid}-${Date.now().toString(36)}`;
      fallbackLabel = `${requestedLabel.slice(0, Math.max(1, 48 - suffix.length))}${suffix}`;
      label = fallbackLabel;
      paths = browserCliPaths({ label });
    }
    if (reuse) {
      label = reuse.label; paths = browserCliPaths({ label });
      const selected = await browserSessionStatus(paths, { probeMs: 500 });
      if (selected.state !== 'ready') {
        clearRoute({ env: process.env, label: requestedLabel });
        reuse = null; label = requestedLabel; paths = browserCliPaths({ label });
      }
    }
    const terminal = commands.some(command => ['finish', 'close', 'release'].includes(command?.op));
    if (terminal) clearRoute({ env: process.env, label: requestedLabel });
    else if (reuse?.notice) markRoute({ env: process.env, label: requestedLabel });
    const rewrite = reuse !== null || commands[0]?.fresh === true;
    const routed = routeReuse(commands, reuse);
    commands.splice(0, commands.length, ...routed);
    if (fromStdin && rewrite) sentStdin = JSON.stringify(commands);
    else if (!fromStdin) texts.splice(0, texts.length, ...commands.map(command => JSON.stringify(command)));
  } else {
    const rewrite = commands[0]?.fresh === true;
    const routed = routeReuse(commands, null);
    commands.splice(0, commands.length, ...routed);
    if (fromStdin && rewrite) sentStdin = JSON.stringify(commands);
    else if (!fromStdin) texts.splice(0, texts.length, ...commands.map(command => JSON.stringify(command)));
  }
  if (commands.length === 1 && commands[0].op === 'help') {
    const topic = typeof commands[0].topic === 'string' ? commands[0].topic : '', full = commands[0].full === true;
    const help = await withModelRulesLine(withFastLine(browserHelp(topic, { full, replay: await passiveHelpMode(paths, process.env, topic, full) !== 'off' })), paths, process.env, commands[0].consumerId);
    process.stdout.write(`${args.includes('--json') ? JSON.stringify(help) : help.text ?? help.topics.join('\n')}\n`);
    return help.ok ? 0 : 2;
  }
  const passiveSettings = commands.every(command => command.op === 'settings');
  // Rust hands over settings-only batches before its readiness probe.
  if (passiveSettings) continuation = undefined;
  if (passiveSettings && (await browserSessionStatus(paths)).state !== 'ready') {
    let ok = true;
    for (const command of commands) {
      const prepared = prepareAgentCommand(command);
      const result = prepared.error ?? agentSettingsOp(prepared.command, { session: label });
      process.stdout.write(`${JSON.stringify(result)}\n`); ok &&= result.ok;
      if (!result.ok && !args.includes('--keep-going')) break;
    }
    return ok ? 0 : 2;
  }
  if (passiveSettings || commands.some(command => command.op === 'session')) {
    const state = continuation ?? await browserSessionStatus(paths);
    if (state.state !== 'ready') {
      process.stdout.write(`${JSON.stringify({ ok: false, code: 'session_not_running', error: `session ${label} is not running; no browser was launched` })}\n`);
      return 2;
    }
  } else if (continuation) {
    await ensureBrowserSession(paths, undefined, continuation);
  } else if (requestedReady !== null && paths.label === requestedLabel) await ensureBrowserSession(paths, { seen: requestedReady });
  else await ensureBrowserSession(paths);
  // If the caller's original label is still held by another agent, the
  // fallback owner has a fresh label. Claim it before the first command and
  // publish the original-label route so later one-command invocations stay on
  // that owner without touching the held session.
  if (fallbackLabel !== null && reuse === null) {
    reuse = await claimSessionRoute({ requestedLabel, targetLabel: fallbackLabel, env: process.env, agent: `apc-${process.pid}` });
    if (reuse) {
      const routed = routeReuse(commands, reuse);
      commands.splice(0, commands.length, ...routed);
      if (fromStdin) sentStdin = JSON.stringify(commands);
      else texts.splice(0, texts.length, ...commands.map(command => JSON.stringify(command)));
    }
  }
  const clientArgv = browserClientArgv(paths.socketPath, { flags, texts, stdinText: fromStdin ? sentStdin : stdinText });
  const clientEnv = reuseNoticeEnv(clientEnvironment(process.env), reuse?.notice ?? reuseConflictNotice, { markFirstCommand: reuse !== null });
  const baseFallbackCommands = commands.map(({ lease: _lease, ...command }) => command);
  const runClient = ({ socketPath, argv, env, input = null, capture = false }) => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, argv, {
      cwd: repositoryRoot, env,
      stdio: input === null ? (capture ? ['ignore', 'pipe', 'pipe'] : 'inherit') : ['pipe', capture ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit'],
    });
    const diagnostics = [], output = [];
    if (capture) {
      child.stdout.on('data', chunk => output.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8')));
      child.stderr.on('data', chunk => diagnostics.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8')));
    }
    if (input !== null) {
      child.stdin.on('error', error => { if (error.code !== 'EPIPE') reject(error); });
      child.stdin.end(input);
    }
    child.once('error', reject);
    child.once('exit', code => {
      const text = diagnostics.join('');
      resolve({ code: code ?? 1, marker: text.includes('APC_REUSE_CALLER_COMMAND_SENT'), preAdmissionRefused: text.includes('APC_REUSE_PRE_ADMISSION_REFUSED'), text, output: output.join('') });
    });
  });
  // A reused owner can disappear after the readiness read but before the
  // caller's first command. The client marker is emitted immediately before
  // that command is written; only an unmarked transport failure is safe to
  // recover, so an uncertain command is never replayed.
  if (reuse !== null) {
    const first = await runClient({ socketPath: paths.socketPath, argv: clientArgv, env: clientEnv,
      input: fromStdin ? sentStdin : null, capture: true });
    const diagnostics = first.text.replace(/^APC_REUSE_CALLER_COMMAND_SENT\s*$/gmu, '');
    if ((first.code === 0 && !first.preAdmissionRefused) || first.marker && !first.preAdmissionRefused) {
      if (first.output) process.stdout.write(first.output);
      if (diagnostics) process.stderr.write(diagnostics);
      return first.code;
    }
    clearRoute({ env: process.env, label: requestedLabel });
    const retryReuse = first.preAdmissionRefused
      ? await reuseFinder({ label: requestedLabel, commands, env: process.env, hosted: false, cloud: false })
      : null;
    const fallbackSelected = retryReuse?.label ?? fallbackLabel ?? requestedLabel;
    const fallbackPaths = browserCliPaths({ label: fallbackSelected });
    await ensureBrowserSession(fallbackPaths);
    const fallbackCommands = retryReuse ? routeReuse(commands, retryReuse) : baseFallbackCommands;
    const fallbackTexts = fallbackCommands.map(command => JSON.stringify(command));
    const fallbackInput = fromStdin ? JSON.stringify(fallbackCommands) : null;
    const fallbackArgv = browserClientArgv(fallbackPaths.socketPath, { flags, texts: fallbackTexts,
      stdinText: fallbackInput });
    const fallback = await runClient({ socketPath: fallbackPaths.socketPath, argv: fallbackArgv,
      env: reuseClientNoticeEnv(clientEnvironment(process.env), retryReuse?.notice, { markFirstCommand: retryReuse !== null }), input: fallbackInput, capture: false });
    return fallback.code;
  }
  if (!fromStdin) replaceWithClient(clientArgv, { env: clientEnv });
  const result = await runClient({ socketPath: paths.socketPath, argv: clientArgv, env: clientEnv,
    input: fromStdin ? sentStdin : null, capture: false });
  return result.code;
}

// Only a non-ready observation can cross the exec boundary. Starting or using
// an owner always requires a fresh status read on this side.
function takeReadinessContinuation() {
  const raw = process.env.APC_READINESS_CONTINUATION;
  if (raw === undefined) return;
  delete process.env[READINESS_CONTINUATION_ENV];
  let value;
  try { value = JSON.parse(raw); } catch { return; }
  if (value === null || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== 3
    || !['startedAtMs', 'state', 'probeMs'].every(key => Object.hasOwn(value, key))) return;
  const { startedAtMs, state, probeMs } = value;
  const now = Date.now();
  if (!Number.isSafeInteger(startedAtMs) || startedAtMs > now || now - startedAtMs > readinessWindowMs
    || !Number.isSafeInteger(probeMs) || probeMs < 0 || probeMs > 1500
    || !canCarryReadiness(state)) return;
  return { startedAtMs, state, probeMs };
}
