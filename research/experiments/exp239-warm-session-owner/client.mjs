import { warmDriveContext, warmDriveContextFor, warmLookOrdinal, encodeWarmDriveRequest, decodeWarmDriveReply } from '../../../src/apc-warm-drive-transport.mjs';
// Commands to a warm-session owner, for agents and people (AGENT-GUIDE.md).
import { flushCliOutput } from '../../../src/apc-cli-output.mjs';
import { projectDriveHello } from '../../../src/apc-capability-status.mjs';
import { isDriveStartBatch, heldDriveState, driveStartMetadata, startSuffixAdmitted } from '../../../src/apc-drive-handshake.mjs';
import { configuredProxyStatus } from '../../../src/apc-proxy-cli.mjs';
import { decodeFinalFinishWire, isFinalFinishWire, finishMissingReadContext, finalFinishPrivateRecord, finalFinishNativeContext, encodeFinalFinishRequest, finalFinishOwnerMatches, finalFinishOwnerChangeMatches } from '../../../src/final-finish-transport.mjs';
import { decodeTaskReply } from '../../../src/task-reply-codec.mjs';
// usage: client.mjs <label|socketPath> '<json command>' ['<json command>' …]
//        client.mjs <label|socketPath> '[<json command>, …]'
//        client.mjs <label|socketPath> -          (commands on stdin: a JSON array, or one per line)
// flags: --json (each answer as the owner gave it), --verbose (keep timing,
//        session and the request's wall time), --keep-going (do not stop at
//        the first ok:false), --timeout-ms N (per command; by default a page
//        op's limit and 10 s more — 55 s for most: the owner answers by its
//        limit, and stops a page op whose client gave up — and 3 min for any
//        op the owner puts no limit on: a flow, a gate, an account's page or
//        sign-in, a transfer a person approves).
//
// A label is resolved through the session registry the owner writes
// (EXP239_SESSIONS_ROOT, else work/warm-sessions under the repository): the
// socket belongs to the session, so it survives owner restarts. Commands run
// in order; each answer is printed compactly (client-render.mjs) — one line
// per thing, no envelope — and a batch stops at the first ok:false. Exit 0
// when every command was answered (read each answer's ok), 1 when the owner
// cannot be reached or a command is not JSON, 2 on the time bound.
import { createWriteStream, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import path from 'node:path';
import { engineHome } from '../../../src/engine-home.mjs';
import { randomUUID } from 'node:crypto';

import { expandThen, renderAnswer, renderReplayStep, thenChained, REPLAY_GAP_CONTINUATION } from './client-render.mjs';
import { clientTimeoutMs, opLimitMs, CLIENT_MARGIN_MS } from '../../../src/apc-op-bounds.mjs';
import { prepareAgentCommand } from '../../../src/apc-agent-command.mjs';
import { loadEngineSettings } from '../../../src/apc-settings.mjs';
import { capabilityEnvelope, stripCapabilityEnvelope } from '../../../src/apc-capability-envelope.mjs';
import { ownerLiveness } from '../../../src/pure/owner-liveness.mjs';
import { browserSupervisorRuns } from '../../../src/apc-browser-session-status.mjs';
import { isPrivateLaneOp } from '../../../src/pure/once-per-reader.mjs';

// Gear 3 reads verified reply structure on a private pipe while the native
// compact stdout, presentation negotiation and invocation identity stay unchanged.
// Keep synchronous exits immediate when neither stream has queued bytes.
let candidateAtExit = null;
async function exitClient(code) {
  if (code === 0 && candidateAtExit) {
    // fd 6 belongs to the parent drive. Await the actual write before explicit exit.
    await new Promise(resolve => {
      const output = createWriteStream(null, { fd: 6, autoClose: false });
      output.once('error', resolve);
      output.end(JSON.stringify(candidateAtExit) + '\n', resolve);
    });
  }
  if (process.stdout.writableLength || process.stderr.writableLength) await flushCliOutput();
  process.exit(code);
}

const agentReplyPipe = process.env.APC_AGENT_REPLY_FD === '3';
// fd4 is supplied by the native drive, never parsed from a model command.
let finalFinishContext = null;
if (agentReplyPipe && process.env.APC_FINAL_FINISH_FD === '4') {
  try { finalFinishContext = finalFinishNativeContext(JSON.parse(readFileSync(4, 'utf8'))); } catch {}
}

let warmContext = null, warmCommands = null;
if (process.env.APC_WARM_DRIVE_FD === '5') {
  try {
    const input = JSON.parse(readFileSync(5, 'utf8'));
    warmContext = warmDriveContext(input.context ?? input);
    if (warmContext && ['admit', 'step', 'handback'].includes(warmContext.kind) && Array.isArray(input.commands) && input.commands.length === 1)
      warmCommands = input.commands;
  } catch {}
}
let agentOutputLength = 0;
if (agentReplyPipe) {
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, ...rest) => {
    agentOutputLength += typeof chunk === 'string' ? chunk.length : chunk.toString('utf8').length;
    return write(chunk, ...rest);
  };
}

const args = process.argv.slice(2);
const flag = name => {
  const at = args.indexOf(name);
  if (at < 0) return false;
  args.splice(at, 1);
  return true;
};
const bound = args.indexOf('--timeout-ms');
// null: each command's own (clientTimeoutMs).
const timeoutMs = bound >= 0 ? Number(args.splice(bound, 2)[1]) : null;
const asJson = flag('--json');
const verbose = flag('--verbose');
const keepGoing = flag('--keep-going');
const [target, ...given] = args;
if (!target || given.length === 0 || (timeoutMs !== null && (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0))) {
  console.error('usage: client.mjs <label|socketPath> \'<json command>\' [\'<json command>\' …] | \'[…]\' | - [--json] [--verbose] [--keep-going] [--timeout-ms N]');
  await exitClient(1);
}

// Read's cap, as the owner validates it (owner.mjs, case 'read'); pinned by
// tests/read-clamp-client.test.mjs.
const READ_LIMIT_MAX = 16_384;

// The whole-text parse of a single positional command text (never stdin, never
// the one-per-line fallback): what the agent wrote, before expandThen.
let whole = null;
const commands = (() => {
  if (warmCommands) return warmCommands;
  const texts = given.length === 1 && given[0] === '-' ? [readFileSync(0, 'utf8')] : given;
  const out = [];
  for (const text of texts) {
    const trimmed = text.trim();
    if (trimmed.length === 0) continue;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
      if (given.length === 1 && given[0] !== '-') whole = parsed;
    } catch {
      // Several commands, one per line.
      for (const line of trimmed.split('\n').map(item => item.trim()).filter(Boolean)) {
        try {
          out.push(JSON.parse(line));
        } catch (error) {
          return { refused: 'not_json', line: line.slice(0, 120), message: error.message };
        }
      }
      continue;
    }
    if (Array.isArray(parsed)) out.push(...parsed);
    else out.push(parsed);
  }
  if (out.length === 0 || out.some(command => command === null || typeof command !== 'object' || Array.isArray(command))) {
    return { refused: 'not_object' };
  }
  return expandThen(out);
})();
if (commands.refused) {
  try { await (await import('../../../src/apc-failure-client.mjs')).appendClientFailure({ op: 'unknown', detail: commands.refused, ms: 0, env: process.env }); } catch { /* never changes the client failure */ }
  if (commands.refused === 'not_json') console.error(`not JSON: ${commands.line} (${commands.message})`);
  else console.error('each command is a JSON object, e.g. {"op":"describe"}');
  await exitClient(1);
}


// F-1 (A-4): an invocation that originally is only {op:"read", limit} over the
// cap is sent once as the legal read at the cap, and says so first. Everything
// else is untouched: the owner's reply (ok, truncated, text) is rendered as
// given, and the client claims nothing about completeness.
const clamp = (() => {
  if (whole === null || typeof whole !== 'object' || Array.isArray(whole)) return null;
  const keys = Object.keys(whole);
  if (keys.length !== 2 || !Object.hasOwn(whole, 'op') || !Object.hasOwn(whole, 'limit')) return null;
  if (whole.op !== 'read' || !Number.isSafeInteger(whole.limit) || whole.limit <= READ_LIMIT_MAX) return null;
  // The expanded list is the original, alone: no then, chain or batch.
  if (commands.length !== 1 || commands[0] !== whole) return null;
  return { asked: whole.limit, served: READ_LIMIT_MAX };
})();
const clampLine = clamp && `clamped=${JSON.stringify(clamp)} (by the client: read takes a limit of at most ${READ_LIMIT_MAX})`;
let reuseNotice = null;
try {
  const parsedNotice = JSON.parse(process.env.APC_SESSION_REUSE_NOTICE ?? 'null');
  if (parsedNotice && typeof parsedNotice.message === 'string') reuseNotice = { message: parsedNotice.message };
  else if (parsedNotice && typeof parsedNotice.session === 'string' && parsedNotice.free === true) reuseNotice = { session: parsedNotice.session, free: true, ...(typeof parsedNotice.login === 'string' ? { login: parsedNotice.login } : {}), ...(parsedNotice.accountUnknown === true ? { accountUnknown: true } : {}) };
} catch { /* no reuse notice */ }
let reuseNoticePrinted = false;
let reuseCallerCommandSent = process.env.APC_SESSION_REUSE_COMMAND_MARKER === '1';
const REUSE_COMMAND_MARKER = 'APC_REUSE_CALLER_COMMAND_SENT';
// A copy; `commands` is never mutated.
let sent = clamp ? [{ op: 'read', limit: clamp.served }] : commands;
// In text modes the provenance is the first stdout line, whatever follows (the
// answer, a time-out, an unreachable owner). Under --json it is the record's
// first key (_client), and goes aside before an error or a non-record answer.
if (clampLine && !asJson) process.stdout.write(`${clampLine}\n`);
const clampAside = () => { if (clampLine && asJson) console.error(clampLine); };

// The ordinary client never loads the executor or its page-address parser.
const replayCapable = commands.some(command => command.op === 'replay');
const { actedAnywhere, isReadOnlyCommand, replayCompletionMatches, runReplay } = replayCapable
  ? await import('../../../src/apc-recipe-replay.mjs') : {};

const sessionsRoot = process.env.EXP239_SESSIONS_ROOT
  ?? path.join(engineHome(), 'warm-sessions');
// The label's record, when a label was given (else found by its socket below).
let labelRecordPath = null;
const socketPath = (() => {
  if (path.isAbsolute(target) || path.win32.isAbsolute(target) || target.includes('/') || target.endsWith('.sock')) return target;
  const root = sessionsRoot;
  try {
    labelRecordPath = path.join(root, `${target}.session.json`);
    return JSON.parse(readFileSync(labelRecordPath, 'utf8')).socketPath;
  } catch {
    return { refused: 'no_session', root };
  }
})();
if (socketPath?.refused === 'no_session') {
  try { await (await import('../../../src/apc-failure-client.mjs')).appendClientFailure({ op: commands[0]?.op === 'identityPage' ? commands[0]?.action : commands[0]?.op, detail: 'no_session', ms: 0, env: process.env }); } catch { /* never changes the client failure */ }
  clampAside();
  console.error(`no session "${target}" under ${socketPath.root}: start one (AGENT-GUIDE.md) or pass its socket path`);
  await exitClient(1);
}

// One command, one connection, one answer line. The bound is the caller's
// (--timeout-ms), else the command's own, as the owner will run it (its
// prepared form: an account's op, a view's wait): the owner answers a page op
// by its limit (the one its hello said), so a client that waits past it only
// waits on a wedged owner.
let ownerLimitMs;
const limits = () => (ownerLimitMs ? { defaultMs: ownerLimitMs } : {});
const asRun = command => prepareAgentCommand(command).command ?? command;

// A supervised restart (the supervisor replaces an owner that stopped
// answering or died) takes the session's socket away for as long as the new
// owner takes to start — 35-56 s measured on a loaded worker. A client that
// failed on the first refused connect left its agent nothing to do but give
// up. So while the session's record names a supervisor that runs, the client
// connects again (src/pure/owner-liveness.mjs, reconnect): a command that was
// not sent, or one that only reads, is sent to the new owner; any other is
// never repeated, and its answer says the browser restarted while it ran.
const RESTART_WAIT_MS = 60_000;
const RESTART_RETRY_MS = 500;
const RESENDABLE_OPS = new Set(['hello', 'ping', 'sessions', 'status', 'describe', 'read', 'find', 'screenshot', 'image', 'help', 'waitFor']);
// A socket path names its label (<label>.sock beside the record; apc-<root
// digest>-<label>.sock under the temporary directory; \\.\pipe\apc-<label>):
// the record is read by that name, beside the socket or in the sessions root.
// Only a socket named otherwise is looked for among the records, once.
function labelsOf(socket) {
  const base = path.win32.basename(path.basename(socket)).replace(/\.sock$/u, '');
  const named = /^apc-(?:[0-9a-f]{8}-)?([A-Za-z0-9._-]{1,48})$/u.exec(base)?.[1];
  return [...new Set([base, ...(named ? [named] : [])])].filter(label => /^[A-Za-z0-9._-]{1,48}$/u.test(label) && !['.', '..'].includes(label));
}
function sessionRecord() {
  const read = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
  const mine = file => { const record = read(file); return record?.socketPath === socketPath ? record : null; };
  if (labelRecordPath !== null) return mine(labelRecordPath);
  const directories = [...new Set([path.dirname(socketPath), sessionsRoot])];
  for (const directory of directories) {
    for (const label of labelsOf(socketPath)) {
      const record = mine(path.join(directory, `${label}.session.json`));
      if (record !== null) { labelRecordPath = path.join(directory, `${label}.session.json`); return record; }
    }
  }
  for (const directory of directories) {
    let names = [];
    try { names = readdirSync(directory).filter(name => name.endsWith('.session.json')); } catch { continue; }
    for (const name of names) {
      const record = mine(path.join(directory, name));
      if (record !== null) { labelRecordPath = path.join(directory, name); return record; }
    }
  }
  return null;
}
// Retirement is permanent for this batch and is returned privately to the
// long-lived sender. A selected capsule must never become an ordinary action.
const finalFinishResumeSelected = !!finalFinishContext?.continuation;
let finalFinishRetired = false;
function retireFinalFinishContext() {
  if (!finalFinishContext) return;
  finalFinishContext = null; finalFinishRetired = true;
  try { writeFileSync(3, '{"finalFinishRetired":true}\n'); } catch {}
}
let missingReadSupported = false;
function checkFinalFinishOwner() {
  if (finalFinishContext) {
    const registry = sessionRecord();
    if (!finalFinishOwnerMatches(finalFinishContext, registry, socketPath)) retireFinalFinishContext();
    missingReadSupported = !!finalFinishContext && registry?.finishMissingReadProtocol === 1;
  }
  return !(finalFinishResumeSelected && finalFinishRetired);
}
const finalFinishLost = () => Object.assign(new Error('native continuation owner changed; command not resumed'), { code: 1 });
// That session's supervisor, verified (never a process reusing its pid).
const supervisorRuns = () => { try { return browserSupervisorRuns(sessionRecord()); } catch { return false; } };
const RESTART_NEXT = 'next: wait a few seconds, describe, then navigate again if the page is blank';
// RESTARTRESEND (17 Oct 2026, dev-ca946b99: 9 turns and 96 s after one restart): an op that may have acted is never sent
// again blindly. Once the new owner answers, its read-only status says where its page is (it answers after the restart's
// reopen, which queues first); an op that lands on a page or reads it, on a reopened page where it started, is sent
// again once (src/pure/owner-liveness.mjs, reconnect: back); any other answer says what the status proved.
const RESTART_STATUS_MS = 40_000;
// Once the owner is back, its status and the op sent again share one bound (the op's own): the op sent again keeps at
// least RESEND_FLOOR_MS of it (or its whole bound, when that is less). One call then takes at most the restart's
// window and one bound more.
const RESEND_FLOOR_MS = 15_000;
// The last address this invocation's replies named: where its next op starts. The latest a reply says: the view after
// the op (a describe's model), the op's own page, where it landed, a status's.
let lastSeenUrl = null;
const addressOfAnswer = answer => {
  if (answer === null || typeof answer !== 'object') return null;
  const said = [answer.view?.model?.page?.url, answer.view?.model?.url, answer.view?.page?.url, answer.model?.page?.url,
    answer.model?.url, answer.page?.url, answer.landed?.url, answer._landed?.url, answer.alive === true ? answer.url : undefined];
  return said.find(url => typeof url === 'string' && /^https?:\/\//iu.test(url)) ?? null;
};
// Whether a status after a restart says the page was reopened (the restart's note rides on the first answer after it).
const reopenedBy = status => {
  const restored = status?.restored ?? status?.recovered?.restored ?? null;
  if (restored?.status === 'reopened') return true;
  if (status?.recovered?.failed || /could not be reopened|not reopened/u.test(`${status?.restarted ?? ''}`)) return false;
  return /^the page was reopened at /u.test(`${status?.restarted ?? ''}`);
};

const batchLookId = warmContext ? randomUUID() : null;
const lookParts = new WeakMap();
function ask(command, boundMs = timeoutMs ?? clientTimeoutMs(asRun(command), limits()), signal, replayAsk = false) {
  return new Promise((resolve, reject) => {
    const startedAt = performance.now();
    let sent = false;
    const fail = error => reject(replayAsk ? Object.assign(error, { replayBeforeSend: !sent }) : error);
    if (signal?.aborted) { fail(signal.reason ?? new Error('replay aborted')); return; }
    let socket = null;
    let settled = false;
    let timer = null;
    let retryTimer = null;
    let ownerChangeRetried = false;
    let ownerChangeDeadline = null;
    const ownerChangeExpired = () => ownerChangeRetried
      && (performance.now() - startedAt >= boundMs || Date.now() >= ownerChangeDeadline);
    // A command sent before the owner went away, that may have acted: the
    // client waits for the owner to be back, asks its status, then sends it
    // again once or says what the status proved.
    let awaitingOwner = false;
    let resent = false;
    let restartSaid = null;
    // When the owner was back (its status and the op sent again share one bound from then).
    let backAt = null, restartNegotiated = false;
    const clean = () => {
      settled = true;
      clearTimeout(timer);
      clearTimeout(retryTimer);
      signal?.removeEventListener('abort', abort);
    };
    const abort = () => {
      if (settled) return;
      clean();
      socket?.destroy();
      fail(signal.reason ?? new Error('replay aborted'));
    };
    // The time an answer may take, from the moment the command went out.
    const armTimer = (ms = boundMs) => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (settled) return;
        clean();
        socket?.destroy();
        // The owner stops the op its client left: a page op at once, any other
        // at its next step (one it began may still be finishing).
        const stopped = opLimitMs(asRun(command), limits()) !== null;
        fail(Object.assign(new Error(`no answer within ${ms} ms${resent ? ' (sent again after a restart)' : ''} (${stopped ? 'the owner stops this op now that its client left'
          : 'the owner stops this op at its next step now that its client left; a step it began may still be finishing'}: read or describe before retrying)`), { code: 2, failureDetail: resent ? 'no_answer.resent' : 'no_answer.first', failureMs: ms }));
      }, ms);
    };
    armTimer();
    signal?.addEventListener('abort', abort, { once: true });
    // A connection that failed (stage: nothing sent, or sent and unanswered):
    // connect again while the session's supervisor restarts its owner, or
    // fail as a client always has.
    const lost = (stage, error) => {
      if (settled) return;
      // Any interrupted private exchange loses continuation custody, even if
      // the registry has not published its replacement yet. Ordinary recovery
      // keeps its historical route; a selected continuation never replays.
      retireFinalFinishContext();
      if (finalFinishResumeSelected && finalFinishRetired) { clean(); fail(finalFinishLost()); return; }
      // A pre-admission retry is the whole recovery allowance for this ask.
      // A lost retry cannot enter the wider historical supervisor machinery.
      if (ownerChangeRetried) { clean(); socket?.destroy(); fail(finalFinishLost()); return; }
      // (A session with no running supervisor fails as a client always has.)
      const step = replayAsk || !supervisorRuns() ? { action: 'fail', reason: 'unsupervised' } : ownerLiveness({ op: 'reconnect', stage,
        errorCode: error?.code ?? 'closed', supervised: true, resendable: RESENDABLE_OPS.has(command?.op),
        elapsedMs: Math.round(performance.now() - startedAt), boundMs, restartBoundMs: RESTART_WAIT_MS, retryEveryMs: RESTART_RETRY_MS });
      if (step.action === 'retry' || step.action === 'wait') {
        if (step.action === 'wait') awaitingOwner = true;
        clearTimeout(timer);
        retryTimer = setTimeout(attempt, step.delayMs);
        return;
      }
      if (step.reason === 'restart_timeout') {
        clean();
        fail(Object.assign(new Error(`cannot reach the owner at ${socketPath}: the browser is restarting and was not back within `
          + `${Math.round(step.windowMs / 1_000)} s${awaitingOwner ? ` (it restarted while ${command.op} ran: it may or may not have acted)` : ''}. ${RESTART_NEXT}`), { code: 1, failureDetail: 'restart_timeout', failureMs: Math.round(performance.now() - startedAt) }));
        return;
      }
      // As before: an error fails at once; a connection closed without an
      // answer fails a replay's step, and any other command waits its bound.
      // A refused or missing socket with no supervisor running for it is a
      // session that is gone, said so (unlike the restart messages above).
      if (error) {
        clean();
        const gone = !replayAsk && step.reason === 'unsupervised' && ['ECONNREFUSED', 'ENOENT'].includes(error.code);
        fail(Object.assign(new Error(`cannot reach the owner at ${socketPath}: ${error.message}`
          + `${gone ? ' (the session is gone: nothing serves it and no supervisor runs for it)' : ''}`), { code: 1 }));
      } else if (replayAsk) {
        clean();
        fail(Object.assign(new Error('owner closed without an answer'), { code: 1 }));
      }
    };
    const attempt = () => {
      if (settled) return;
      if (ownerChangeExpired()) { clean(); fail(finalFinishLost()); return; }
      if (!checkFinalFinishOwner()) { clean(); fail(finalFinishLost()); return; }
      const negotiatedForAttempt = restartNegotiated;
      restartNegotiated = false;
      const connection = createConnection(socketPath);
      socket = connection;
      let wrote = false;
      let over = false;
      let sentContext = null;
      const end = (stage, error) => { if (over) return; over = true; lost(stage, error); };
      connection.setEncoding('utf8');
      let buffer = '';
      // Back after a restart: the read-only status first (its own connection).
      let probing = false;
      const afterRestart = async status => {
        // (The status took the restart's note: it is said here or nowhere.)
        const restartNote = typeof status?.restarted === 'string' && status.restarted.trim() ? status.restarted.slice(0, 2_000) : null;
        const step = ownerLiveness({ op: 'reconnect', stage: 'back', command: `${command?.op ?? ''}`.slice(0, 64) || 'the op', resent,
          page: { url: typeof status?.url === 'string' ? status.url : null, reopened: reopenedBy(status) }, startUrl: lastSeenUrl, restartNote });
        // Even a liveness verdict that forbids replay has a new owner. Its
        // routing reply must replace the previous one before returning that verdict.
        if (status && process.env.APC_DRIVE_NEGOTIATE === '1') {
          try {
            if (!await refreshDriveOwner(step.action === 'resend')) {
              clean(); connection.end();
              resolve({ answer: { ok: false, code: 'owner_revoked' }, ms: Math.round(performance.now() - startedAt) });
              return;
            }
            restartNegotiated = true;
          } catch (error) { clean(); connection.destroy(); fail(error); return; }
          if (settled) return;
        }
        if (step.action === 'resend') {
          awaitingOwner = false;
          resent = true;
          restartSaid = step.say;
          armTimer(Math.max(Math.min(boundMs, RESEND_FLOOR_MS), Math.round(boundMs - (performance.now() - (backAt ?? performance.now())))));
          attempt();
          return;
        }
        clean();
        fail(Object.assign(new Error(step.say ?? `the browser restarted while ${command.op} ran: it may or may not have acted. ${RESTART_NEXT}`),
          { code: 1 }));
      };
      connection.on('connect', async () => {
        if (settled || over) return;
        if (!checkFinalFinishOwner()) { clean(); connection.destroy(); fail(finalFinishLost()); return; }
        if (awaitingOwner) {
          // Back: where its page is now, before anything is sent again.
          probing = true;
          wrote = true;
          backAt ??= performance.now();
          clearTimeout(timer);
          timer = setTimeout(() => {
            if (settled || over) return;
            over = true;
            connection.destroy();
            afterRestart(null);
          }, Math.min(RESTART_STATUS_MS, boundMs));
          connection.write(`${JSON.stringify({ op: 'status' })}\n`);
          return;
        }
        if (retryTimer !== null && !negotiatedForAttempt && command?.op !== 'hello' && process.env.APC_DRIVE_NEGOTIATE === '1') {
          try {
            if (!await refreshDriveOwner()) {
              clean(); connection.end();
              resolve({ answer: { ok: false, code: 'owner_revoked' }, ms: Math.round(performance.now() - startedAt) });
              return;
            }
          } catch (error) { clean(); connection.destroy(); fail(error); return; }
          if (settled || over) { connection.destroy(); return; }
        }
        if (!checkFinalFinishOwner()) { clean(); connection.destroy(); fail(finalFinishLost()); return; }
        if (ownerChangeExpired()) { clean(); connection.destroy(); fail(finalFinishLost()); return; }
        if (reuseCallerCommandSent && command?.op !== 'hello') {
          process.stderr.write(`${REUSE_COMMAND_MARKER}\n`);
          reuseCallerCommandSent = false;
        }
        sent = true;
        wrote = true;
        if (retryTimer !== null && !resent) armTimer();
        // The mark is the client's own (the owner lets the op sent again alone past its gate): never the caller's.
        const { resentAfterRestart: _theirs, ...wire } = command ?? {};
        sentContext = resent ? null : finishMissingReadContext(finalFinishContext, wire.op, missingReadSupported);
        if (resent && ['admit', 'step', 'handback'].includes(warmContext?.kind)) {
          clean(); connection.end(); resolve({ answer: { ok: false, code: 'owner_revoked' }, ms: 0 }); return;
        }
        const wireText = encodeFinalFinishRequest(resent ? { ...wire, resentAfterRestart: true } : wire, sentContext);
        connection.write(`${encodeWarmDriveRequest(wireText, resent ? null : warmDriveContextFor(warmContext, wire, lookParts.get(command)))}\n`);
      });
      connection.on('data', chunk => {
        if (settled || over) return;
        buffer += chunk;
        const index = buffer.indexOf('\n');
        if (index < 0) return;
        over = true;
        if (probing) {
          connection.end();
          let status = null;
          try { status = JSON.parse(buffer.slice(0, index)); } catch { /* an unreadable status proves nothing */ }
          afterRestart(status);
          return;
        }
        const wireReply = buffer.slice(0, index);
        const warmFrame = decodeWarmDriveReply(wireReply);
        const replyText = warmFrame ? warmFrame.wire : wireReply;
        const privateFrame = decodeFinalFinishWire(replyText);
        if (privateFrame?.ownerChanged) {
          connection.end();
          if (!finalFinishOwnerChangeMatches(privateFrame.ownerChanged, sentContext) || ownerChangeRetried) {
            clean(); fail(finalFinishLost()); return;
          }
          retireFinalFinishContext();
          if (sentContext.continuation) { clean(); fail(finalFinishLost()); return; }
          const remaining = Math.min(boundMs - (performance.now() - startedAt), sentContext.deadlineAtMs - Date.now());
          if (!(remaining > 0)) { clean(); fail(finalFinishLost()); return; }
          ownerChangeRetried = true;
          ownerChangeDeadline = sentContext.deadlineAtMs;
          // Shorten to the original ask/run deadlines; never renew either.
          armTimer(remaining);
          attempt();
          return;
        }
        clean();
        const ms = Math.round((performance.now() - startedAt) * 10) / 10;
        connection.end();
        try {
          let answer = privateFrame ? privateFrame.answer : JSON.parse(replyText);
          answer = answer?.schema === 'task-reply.v2' ? decodeTaskReply(answer) : answer;
          // Sent again once after a restart: its answer says so (first, in the owner's compact text too; a note of the
          // owner's own beside it).
          if (restartSaid !== null && answer && typeof answer === 'object' && !Array.isArray(answer)) {
            answer = { ...answer, restarted: typeof answer.restarted === 'string' && answer.restarted ? `${restartSaid}\n${answer.restarted}` : restartSaid,
              ...(typeof answer._presentation?.text === 'string'
                ? { _presentation: { ...answer._presentation, text: `${restartSaid}\n${answer._presentation.text}` } } : {}) };
          }
          lastSeenUrl = addressOfAnswer(answer) ?? lastSeenUrl;
          resolve({ answer, ms, ...(!resent && lookParts.has(command) ? { lookPart: lookParts.get(command), warmCandidate: warmFrame?.candidate } : {}), ...(privateFrame?.continuation ? { continuation: privateFrame.continuation } : {}),
            ...(sentContext?.missingRead === 1 && privateFrame?.missingRead ? { missingRead: privateFrame.missingRead } : {}) });
        } catch {
          resolve({ answer: warmFrame || isFinalFinishWire(replyText)
            ? { ok: false, error: 'invalid native continuation reply' } : buffer.slice(0, index), ms });
        }
      });
      connection.on('error', error => end(wrote ? 'sent' : 'connect', error));
      connection.on('close', () => end(wrote ? 'sent' : 'connect', null));
    };
    attempt();
  });
}

// An owner can outlive its client binary.  Negotiate presentation once per
// invocation so a new client remains useful against an owner that predates
// compact replies. Explicit consumer ids take precedence over shared markers.
// Read settings in the CALLER process; the warm owner's env is not this caller.
let callerSettings = {};
try { callerSettings = loadEngineSettings({ env: process.env }).engine; } catch { /* unreadable declaration abstains */ }
const callerSessionLabel = path.isAbsolute(target) || path.win32.isAbsolute(target) || target.includes('/') || target.endsWith('.sock')
  ? process.env.APC_SESSION_LABEL ?? target : target;
const driveStartBatch = process.env.APC_DRIVE_NEGOTIATE === '1' && isDriveStartBatch(sent);
const driveStartPrefix = driveStartBatch ? 1 + Number(sent[1]?.op === 'status') : 0;
const driveNavigate = sent[driveStartPrefix]?.op === 'navigate';
const firstDriveLook = driveStartPrefix + Number(driveNavigate);
const drivePageBatch = sent.length === firstDriveLook + 2 && sent[firstDriveLook]?.op === 'describe'
  && sent[firstDriveLook].full === true && sent[firstDriveLook].links === 300
  && sent[firstDriveLook + 1]?.op === 'read' && sent[firstDriveLook + 1].limit === 60
  && (!driveNavigate || ['drive', 'drive-run'].includes(sent[driveStartPrefix].taskBy));
const callerEnvelope = capabilityEnvelope(process.env, callerSessionLabel, callerSettings,
  { consumerIdOverride: commands[0].consumerId });
function refreshCallerEnvelope(command) {
  // A long batch can span a host switch. Read exactly this caller's file on
  // every ingress and drop stale/removed facts rather than caching the prior one.
  const refreshed = capabilityEnvelope(process.env, callerSessionLabel, callerSettings,
    { consumerIdOverride: command.consumerId });
  for (const key of Object.keys(callerEnvelope)) delete callerEnvelope[key];
  Object.assign(callerEnvelope, refreshed);
  if (process.env.APC_DRIVE_NEGOTIATE === '1') {
    const declaration = commands[0];
    if (declaration.complexity !== undefined || declaration.driveMode !== undefined) {
      delete callerEnvelope.complexity;
      delete callerEnvelope.driveMode;
      if (declaration.complexity !== undefined) callerEnvelope.complexity = declaration.complexity;
      if (declaration.driveMode !== undefined) callerEnvelope.driveMode = declaration.driveMode;
    }
    if (declaration.agentModel !== undefined) {
      callerEnvelope.environmentModel = declaration.agentModel;
    }
    if (declaration.driveExpectedMode !== undefined) callerEnvelope.driveExpectedMode = declaration.driveExpectedMode;
  }
}
refreshCallerEnvelope(commands[0]);
let driveCompleted = 0;
const driveRoutingRevoked = commands[0]._driveRoutingRevoked === true;
// fix-r9: every hello reply this start batch's process receives, and whether publishDriveHello saw a
// mismatch on one of them, feed the one gate (startSuffixAdmitted) below.
const driveStartHellos = [];
let driveHelloMismatch = false;
let driveRunningMode = callerEnvelope.driveExpectedMode
  ?? (['standard', 'fast', 'ultrafast', 'auto'].includes(commands[0].driveExpectedMode) ? commands[0].driveExpectedMode : null);
let capabilitySupported = false;
let capabilityV3 = false;
let replaySupported = false;
let compactSupported = false;
let consumerSupported = false;
let invocationSupported = false;
let landedSiteSupported = false;
// ONCE PER READER: only the drive (APC_DRIVE_NEGOTIATE=1) asks, and stamps only an owner whose hello said it reads the stamp.
let readerSupported = false;
async function negotiateOwner(reconnecting = false) {
  // hello never waits behind the page: 15 s (or the caller's bound).
  // Availability acknowledgements must reach BOTH the implicit negotiation
  // and the requested hello, including wrappers that snapshot their environment.
  const availability = typeof commands[0].driveAvailable === 'boolean' ? { driveAvailable: commands[0].driveAvailable }
    : drivePageBatch && process.env.APC_DRIVE_CHOOSER_READY === '1' ? { driveAvailable: true } : {};
  refreshCallerEnvelope(commands[0]);
  const askReader = process.env.APC_DRIVE_NEGOTIATE === '1';
  const helloRequest = {  ...callerEnvelope, ...availability,
    ...(driveRunningMode ? { driveExpectedMode: driveRunningMode } : {}),
    ...(process.env.APC_DRIVE_NEGOTIATE === '1' && (callerEnvelope.driveMode === 'auto' || callerEnvelope.gearbox === 'shadow') ? { drive: true } : {}),
    ...(driveRoutingRevoked ? { driveRoutingRevoked: true } : {}),
    ...(commands[0].lease !== undefined ? { lease: commands[0].lease } : {}),
    ...(callerEnvelope.consumerId === undefined && commands[0].consumerId !== undefined ? { consumerId: commands[0].consumerId } : {}), op: 'hello', ...(replayCapable ? { replayCapable: true } : {}) };
  // An owner that does not know the stamp ignores it (a warning on this hello only) and does not say it reads it: nothing is stamped.
  let hello = await ask(askReader ? { ...helloRequest, reader: 'drive' } : helloRequest, timeoutMs ?? 15_000, undefined, reconnecting);
  readerSupported = askReader && hello.answer?.ok === true && hello.answer.readsReader === true;
  if (hello.answer?.ok === false && hello.answer.code === 'invalid_parameters'
    && /^unknown parameters?(?:;| )/u.test(`${hello.answer.error ?? ''}`)) {
    hello = await ask({ op: 'hello' }, timeoutMs ?? 15_000, undefined, reconnecting);
    replaySupported = false;
  } else replaySupported = hello.answer?.ok === true && hello.answer.replay?.version === 1;
  capabilitySupported = hello.answer?.capabilityContext >= 2;
  capabilityV3 = hello.answer?.capabilityContext >= 3;
  const presentation = hello.answer?.presentation;
  const said = hello.answer?.limits?.opMs;
  if (Number.isSafeInteger(said) && said > 0 && said <= 600_000) ownerLimitMs = said;
  compactSupported = Array.isArray(presentation?.modes) && presentation.modes.includes('compact-v1');
  consumerSupported = compactSupported && presentation?.consumerId === true;
  invocationSupported = compactSupported && presentation?.invocationId === true;
  landedSiteSupported = compactSupported && presentation?.landedSite === true;
  return hello;
}
function publishDriveHello(hello, mayStop = true) {
  if (process.env.APC_DRIVE_NEGOTIATE !== '1') return true;
  // All routing consumers share this validated view of the reply, including
  // initial batch routing below. Transport negotiation alone uses the answer.
  const projection = hello.driveHello ??= projectDriveHello(hello.answer);
  const choice = projection.ok ? projection.modeChoice : null;
  const metadata = asJson ? process.stdout : process.stderr;
  metadata.write(`${JSON.stringify({ _driveHello: projection })}\n`);
  const expected = driveRunningMode;
  // Explicit caller modes retain main's old-owner semantics.
  const actual = choice?.mode ?? callerEnvelope.driveMode;
  if (mayStop && !driveRoutingRevoked && expected && expected !== actual) {
    metadata.write(`${JSON.stringify({ _driveStopped: true, completed: driveCompleted })}\n`);
    return false;
  }
  // Only an owner's choice arms the next handshake's revocation guard.
  // A configured mode runs main's drive; it does not own routing.
  driveRunningMode ??= choice?.mode ?? null;
  return true;
}
async function refreshDriveOwner(mayStop = true) {
  // With no routed handshake to revoke, retries keep main's transport path.
  if (!driveRunningMode && !driveRoutingRevoked) return true;
  refreshCallerEnvelope(commands[0]);
  const hello = await negotiateOwner(true);
  if (driveStartBatch) driveStartHellos.push(hello.answer);
  return publishDriveHello(hello, mayStop);
}
try {
  const hello = await negotiateOwner();
  if (driveStartBatch) driveStartHellos.push(hello.answer);
  // Drive consumes this existing negotiation reply alongside its first page
  // batch. No extra hello/status is issued, and ordinary clients print nothing.
  if (process.env.APC_DRIVE_NEGOTIATE === '1') {
    if (!publishDriveHello(hello)) await exitClient(2);
    const mode = hello.driveHello.ok ? hello.driveHello.modeChoice?.mode : null;
    if (!driveRoutingRevoked && drivePageBatch && ['standard', 'fast', 'ultrafast'].includes(mode)) {
      sent = sent.map((command, index) => {
        let operation = command;
        if (driveNavigate && index === driveStartPrefix) operation = { ...operation, taskBy: mode === 'ultrafast' ? 'drive-run' : 'drive' };
        // B3 (prototype): the Standard start's own extra look (no navigate in its batch, a route-capable owner) keeps its links.
            if (index === firstDriveLook && mode === 'standard' && (driveNavigate || !warmContext)) {
          const { links: ignoredLinks, ...look } = operation;
          return look;
        }
        return operation;
      });
    }
  }
} catch (error) {
  try { await (await import('../../../src/apc-failure-client.mjs')).appendClientFailure({ op: commands[0]?.op === 'identityPage' ? commands[0]?.action : commands[0]?.op, detail: error.failureDetail ?? 'unreachable', ms: error.failureMs ?? 0, env: process.env }); } catch { /* never changes the client failure */ }
  clampAside();
  console.error(error.message);
  await exitClient(error.code ?? 1);
}
const legacyEnvelope = capabilityEnvelope(process.env,
  path.isAbsolute(target) || path.win32.isAbsolute(target) || target.includes('/') || target.endsWith('.sock')
    ? process.env.APC_SESSION_LABEL ?? target : target, callerSettings, { legacy: true });
const configuredConsumerId = capabilityEnvelope(process.env, callerSessionLabel, callerSettings).consumerId;
const consumerId = configuredConsumerId ?? (capabilitySupported && !capabilityV3 ? legacyEnvelope.consumerId : null) ?? null;

// Shared by every command (including expanded views) in this CLI invocation.
const invocationId = ((!asJson && !verbose) || driveStartBatch) && invocationSupported ? randomUUID() : null;
let commandIndex = 0;
let outputPrefix = '';

// `counted: false`: a command of the client's own (the settle before a step
// placed after a landing still under way), not one of the agent's batch.
async function askCommand(command, { counted = true, look = null } = {}) {
  if (warmContext && ['admit', 'step', 'handback'].includes(warmContext.kind) && command.op === 'warmRoute') {
    const held = consumerId ? { ...command, consumerId } : command;
    return ask(held, undefined, undefined, true);
  }
  refreshCallerEnvelope(command);
  const received = reply => {
    if (command.op === 'hello' && process.env.APC_DRIVE_NEGOTIATE === '1') {
      if (driveStartBatch) driveStartHellos.push(reply.answer);
      if (!publishDriveHello(reply) && driveStartBatch) driveHelloMismatch = true;
    }
    return reply;
  };
  const compact = !asJson && !verbose && compactSupported;
  // Only client configuration supplies these two channels. JSON declarations
  // use agentModel (self-reported); they cannot impersonate settings/environment.
  const { environmentModel: ignoredEnvironment, settingsModel: ignoredSettings, clientAgentId: ignoredClientAgentId, reader: ignoredReader,
    _driveRoutingRevoked: ignoredRoutingRevoked, _driveConfiguredMode: ignoredConfiguredMode, agentEffort: ignoredEffort, hostfacts: ignoredHostfacts, metaDropped: ignoredDropped, metadataReasons: ignoredReasons, ...sessionCommand } = command;
  // Agent-issued hello stays main-identical unless a model/envelope was explicitly supplied.
  const commandEnvelope = command.op === 'hello' && !command.agentModel
    && !command.complexity && !command.driveMode && !callerEnvelope.complexity && !callerEnvelope.driveMode
    && !callerEnvelope.environmentModel && !callerEnvelope.settingsModel ? {} : callerEnvelope;
  const invocation = command.invocationId ?? invocationId;
  const enriched = capabilityV3 ? { ...sessionCommand, ...commandEnvelope, outputPrefix,
    ...(command.op === 'hello' && process.env.APC_DRIVE_NEGOTIATE === '1' && driveRunningMode ? { driveExpectedMode: driveRunningMode } : {}),
    ...(command.complexity !== undefined ? { complexity: command.complexity } : {}),
    ...(command.driveMode !== undefined ? { driveMode: command.driveMode } : {}),
    ...(command.driveAvailable !== undefined ? { driveAvailable: command.driveAvailable } : {}),
    ...(invocation ? { invocationId: invocation } : {}),
    ...(counted && invocation && commandIndex < commands.length ? { batchIndex: commandIndex++, batchSize: commands.length } : {}) }
    : capabilitySupported ? { ...legacyEnvelope, ...sessionCommand } : sessionCommand;
  // An abstaining owner leaves this drive on main's path. Page retries must
  // not install a new automatic route through declarations on the replacement.
  if (process.env.APC_DRIVE_NEGOTIATE === '1' && command.op !== 'hello'
    && !driveRunningMode && !driveRoutingRevoked && !callerEnvelope.driveMode && !command.driveMode) {
    delete enriched.complexity;
    delete enriched.driveAvailable;
  }
  // ONCE PER READER: the drive's mark, only to an owner whose hello said it reads it, never on a hello or an account-lane op.
  if (readerSupported && process.env.APC_DRIVE_NEGOTIATE === '1' && command.op !== 'hello' && !isPrivateLaneOp(command)) enriched.reader = 'drive';
  const wire = compact ? { ...enriched, presentation: 'compact-v1',
    ...(consumerSupported && consumerId !== null ? { consumerId } : {}),
    ...(invocationId !== null ? { invocationId } : {}) } : capabilityV3 ? { ...enriched, presentation: asJson ? 'raw-v1' : 'verbose-v1' } : enriched;
  if (look) lookParts.set(wire, look);
  const reply = await ask(wire);
  // A mixed-version owner can be restarted between hello and this call.  Its
  // ingress refusal occurs before the operation, so retrying without optional
  // presentation keys cannot duplicate an action.
  // Old capability-v3 owners refuse these modes before execution. Preserve
  // the declaration/identity while falling back to their noncompact seam.
  if (!compact && capabilityV3 && reply.answer?.ok === false && reply.answer.code === 'invalid_parameters'
    && /^invalid presentation mode(?:;|$)/u.test(`${reply.answer.error ?? ''}`)) {
    if (process.env.APC_DRIVE_NEGOTIATE === '1' && !await refreshDriveOwner())
      return { answer: { ok: false, code: 'owner_revoked' }, ms: reply.ms };
    const { presentation: ignoredMode, ...legacy } = enriched;
    return received(await ask(legacy));
  }
  if ((compact || capabilitySupported) && reply.answer?.ok === false && reply.answer.code === 'invalid_parameters'
    && /^unknown parameters?(?:;| )/u.test(`${reply.answer.error ?? ''}`)) {
    if (process.env.APC_DRIVE_NEGOTIATE === '1' && !await refreshDriveOwner())
      return { answer: { ok: false, code: 'owner_revoked' }, ms: reply.ms };
    const { _driveRoutingRevoked: ignoredRoutingRevoked, _driveConfiguredMode: ignoredConfiguredMode, ...operation } = command;
    return received(await ask(stripCapabilityEnvelope(operation)));
  }
  return received(reply);
}

// Replay keeps raw owner replies: a compact describe diff cannot substitute for
// the full live evidence this procedure promises. Ordinary command presentation
// and its history remain unchanged.
async function askReplay(command) {
  refreshCallerEnvelope(command);
  const startedAt = performance.now();
  let landed = false;
  const result = answer => ({ answer, landed, ms: Math.round((performance.now() - startedAt) * 10) / 10 });
  if (!replaySupported) return result({ ok: false, code: 'replay_unsupported', fix: 'replay is off for this session: turn it on in apc settings (replay.mode) or start the session with APC_REPLAY=on-request' });
  if (typeof command.id !== 'string' || !command.id || !command.slots || typeof command.slots !== 'object'
    || Array.isArray(command.slots) || Object.keys(command).some(key => !['op', 'id', 'slots', 'from', 'lookFirst', 'allow', 'consumerId', 'lease', 'agentModel', 'hostCtx', 'invocationId'].includes(key))
    || command.from !== undefined && (!Number.isSafeInteger(command.from) || command.from < 1)
    || command.lookFirst !== undefined && typeof command.lookFirst !== 'boolean'
    // REPLAYDESIGN27: the one permission a replay can carry, forwarded to the owner's setup as given.
    || command.allow !== undefined && command.allow !== 'landing-writes') {
    return result({ ok: false, code: 'replay_invalid' });
  }
  const { id, slots, from } = command;
  const replayEnvelope = capabilityV3 ? { ...callerEnvelope,
    ...(callerEnvelope.consumerId === undefined && command.consumerId !== undefined ? { consumerId: command.consumerId } : {}),
    ...(command.agentModel ? { agentModel: command.agentModel } : {}),
    ...(command.lease ? { lease: command.lease } : {}),
    ...(command.invocationId ?? invocationId ? { invocationId: command.invocationId ?? invocationId } : {}) } : {};
  const setup = await ask({ ...replayEnvelope, op: 'recipe', id, slots,
    ...(from !== undefined ? { from } : {}), ...(command.lookFirst !== undefined ? { lookFirst: command.lookFirst } : {}),
    ...(command.allow !== undefined ? { allow: command.allow } : {}) }, Math.min(timeoutMs ?? 15_000, 110_000), undefined, true);
  if (setup.answer?.ok !== true) return result(replayResult(setup.answer, command));
  const { run, steps, lookFirst, gap, send } = setup.answer;
  let unsentRequest;
  let answer = await runReplay({ run, steps, from, lookFirst, gap, send,
    capMs: Math.max(1, 110_000 - (performance.now() - startedAt)),
    ...(ownerLimitMs ? { stepBoundMs: ownerLimitMs } : {}),
    ask: async (request, { signal, timeoutMs: boundMs }) => {
      // The runner's abort still enforces the overall cap. Leave the ordinary
      // transport margin for the owner's own deadline receipt to arrive.
      const socketBound = boundMs + (request.complete ? 0 : CLIENT_MARGIN_MS);
      let reply;
      try {
        reply = (await ask({ ...request, ...replayEnvelope }, timeoutMs === null ? socketBound : Math.min(socketBound, timeoutMs), signal, true)).answer;
      } catch (error) {
        if (error.replayBeforeSend) unsentRequest = request;
        throw error;
      }
      if (!request.complete && (reply?._landed || request.op === 'navigate' && reply?.ok === true
        || [true, 'unknown'].includes(actedAnywhere(reply)))) landed = true;
      return reply;
    },
    onStep: ({ k, total, reply }) => {
      (asJson ? process.stderr : process.stdout).write(`${renderReplayStep(k, total, steps[k - 1].command.op, reply)}\n`);
    },
  });
  // I1 reserves 10s twice for completion. If that alone stopped the runner,
  // use one bounded owner handshake in the remaining cap; never retry a sent
  // handshake or replay an input. The owner alone certifies the full prefix.
  if (answer.replay?.phase === 'completion' && answer.calls.completion.length === 0) {
    const remaining = () => 110_000 - (performance.now() - startedAt);
    const bound = Math.min(10_000, timeoutMs ?? Infinity, remaining());
    if (bound > 0) {
      const request = { op: 'recipe', run, complete: true };
      const call = { command: request };
      answer.calls.completion.push(call);
      try {
        const receipt = (await ask({ ...request, ...replayEnvelope }, bound, undefined, true)).answer;
        if (remaining() <= 0) call.error = 'cap';
        else {
          call.reply = receipt;
          answer.reply = receipt;
          if (receipt?.ok === true && receipt.status === 'procedure_completed'
            && replayCompletionMatches(receipt, steps) && completionSettled(receipt)) {
            const { reads, verdicts, calls } = answer;
            answer = { ok: true, status: receipt.status, stepsVerified: receipt.stepsVerified,
              ...(receipt.agentSteps?.length ? { agentSteps: [...receipt.agentSteps] } : {}),
              taskVerified: false, reads, verdicts, calls, owner: receipt };
          }
        }
      } catch { call.error = 'transport'; }
    }
  }
  // Only an unsent next step may use a client-derived resume (§13.3/8).
  // A socket write is conservatively sent, even if no reply ever arrives.
  const stop = answer.replay;
  let unsentResume;
  if (!answer.reply && stop?.phase === 'step') {
    const started = [...answer.calls.step, ...answer.calls.retry].filter(call => call.command.replay.k === stop.step);
    if (stop.reason === 'budget' && answer.code === 'replay_cap' && started.length === 0
      && !answer.calls.look.some(call => call.error)) unsentResume = answer.resume;
    if (stop.reason === 'transport' && unsentRequest?.replay?.k === stop.step
      && started.every(call => call.command === unsentRequest)) {
      unsentResume = { from: stop.step, ...(unsentRequest.replay.lookFirst ? { lookFirst: true } : {}) };
      stop.acted = false;
    }
  }
  // A new setup must still satisfy an earlier uncertain step's mandatory look,
  // even when this invocation already looked before its unsent budget stop.
  if (unsentResume && lookFirst) unsentResume = { ...unsentResume, lookFirst: true };
  replayResult(answer, command, unsentResume);
  // A barrier's manual step ends the procedure, unless the owner offered to continue after the agent's send.
  if (answer.code === 'replay_barrier' && answer.replay) {
    const k = answer.replay.step, send = answer.send;
    if (answer.next && send?.k === k && send.resume?.from === k + 1 && send.resume.lookFirst === true) {
      answer.continueAfter = { op: 'replay', id, slots, from: k + 1, lookFirst: true };
      answer.fix = `step ${k} is yours to do: issue next yourself, exactly as given; then continueAfter continues the procedure from step ${k + 1}`;
    } else if (!answer.fix) answer.fix = `step ${k} is yours to do (send, secret or your step); the procedure ends there`;
  }
  delete answer.send;
  if (answer.reads) answer.reads = answer.reads.map(read => ({ ...read,
    op: read.lookFirst ? 'describe' : steps[read.k - 1]?.command?.op }));
  return result(answer);
}

// Same fail-closed completion facts as I1: unknown input and unsettled views
// cannot certify a procedure, including when nested in a receipt wrapper.
function completionSettled(value) {
  if (actedAnywhere(value) === 'unknown') return false;
  const settled = item => {
    if (typeof item === 'string') return !/^(?:pending|loading|searching|fetching|please wait)(?:\s*(?:\.{1,3}|…))?$/iu.test(item.normalize('NFKC').replace(/\s+/gu, ' ').trim());
    if (!item || typeof item !== 'object') return true;
    const pending = item.pending;
    if (item.settled === false || item.unsettled === true || item.loading === true
      || pending === true || typeof pending === 'string' && pending.trim().length > 0
      || pending && typeof pending === 'object' && Object.keys(pending).length > 0) return false;
    return Object.values(item).every(settled);
  };
  return settled(value);
}

// Adapt the owner's protocol additions without changing the pure runner's
// verdicts or inventing resume indices. Setup refusals use the same projection.
function replayResult(answer, { id, slots }, unsentResume) {
  if (!answer || typeof answer !== 'object') return answer;
  if (answer.ok === true && answer.status === 'procedure_completed' && Array.isArray(answer.owner?.verdicts)) {
    answer.verdicts = answer.owner.verdicts;
  }
  const owner = answer.reply ?? answer;
  // A runner stop is not an owner authorization to continue. Setup refusals
  // are owner replies themselves; handbacks carry that reply separately.
  const resume = answer.reply ? owner.resume : answer.calls ? answer.gap?.resume ?? unsentResume : owner.resume;
  if (typeof owner.reason === 'string') {
    answer.reason = owner.reason;
    if (answer.replay) answer.replay.reason = owner.reason;
  }
  if (answer.replay && [true, false, 'unknown'].includes(owner.acted)) answer.replay.acted = owner.acted;
  else if (answer.replay?.phase === 'completion' && answer.reply) delete answer.replay.acted;
  if (typeof owner.fix === 'string') answer.fix = owner.fix;
  delete answer.resume;
  if (['replay_safety_stop', 'replay_uncertifiable'].includes(owner.code)) {
    answer.code = owner.code;
    answer.message = owner.code === 'replay_safety_stop' ? 'safety stop: do not resume this procedure'
      : 'remaining steps verified; procedure cannot be certified after an uncertain step';
    if (owner.stepsVerified !== undefined) answer.stepsVerified = owner.stepsVerified;
  }
  // §14: the owner supplies a resume only when changing the resume point
  // resolves the stop. Other refusals carry a fix; reason names are not policy.
  // REPLAYDESIGN27: a step refused for want of the agent's permission resumes with that permission in the command,
  // so continuing is one call; the refusal's fix says what it allows. The first offer never carries it.
  if (resume) answer.resume = { op: 'replay', id, slots, ...resume, ...(owner.reason === 'landing_writes' ? { allow: 'landing-writes' } : {}) };
  if (answer.code === 'replay_paused') answer.fix = answer.resume ? REPLAY_GAP_CONTINUATION : 'continue by hand';
  return answer;
}

const batch = sent.length > 1;
const AFTER_LANDING = new Set(['describe', 'read', 'extract', 'find', 'scan', 'waitFor', 'finish', 'verify', 'help', 'screenshot', 'image', 'navigate']);
// A step placed on the page it reaches — by the page's words (clickPhrase,
// check, hover, fill) or by the page's own controls (its search box, its
// filters, its scroll, what is in the way, its history) — still runs after a
// command that took the page elsewhere on the same site: where that page does
// not show its words its own answer says so (ok:false, with what the page does
// show) and the batch stops there as at any other. A step bound to the page
// the agent saw — an index into the candidates it was shown, a program
// written for that page, a key into the focus it had, a drag, an upload — and
// one that sends or commits beyond the page (a composer's submit, a key, a
// dialog answered in advance, a download) waits for a look.
const placedByWords = command => {
  const words = value => typeof value === 'string' && value.trim() !== '';
  if (!command || typeof command !== 'object' || Number.isSafeInteger(command.pick)
    || command.dialog !== undefined || command.download !== undefined) return false;
  switch (command.op) {
    case 'clickPhrase': case 'check': case 'hover': return words(command.phrase);
    case 'fill': return words(command.label);
    case 'search': case 'refine': case 'scroll': case 'dismiss': case 'back': case 'forward': return true;
    default: return false;
  }
};
// A failed command's own then, as the view it names (the owner's forms, owner.mjs
// thenOf: a view's words beside it, {"find":"words"}, {"query":"words"}, an op of
// a view); a waitFor is not run after a failure (the words it waits for may never
// come), and an extract turns no page there.
const THEN_VIEW_KEYS = { describe: ['links', 'query', 'full'], read: ['limit', 'frame', 'show'],
  extract: ['what', 'limit', 'links', 'fields', 'sort', 'show'], find: ['text', 'around', 'frame', 'show'],
  scan: ['query', 'frame', 'interactive', 'limit', 'offset', 'text'] };
// What a look after a miss shares with the command it follows: the page that
// command acted on (an account's own page, `identityId`) and the holder it ran
// as (`lease`) — else the look reads the session's own page instead.
const THEN_VIEW_ROUTE = ['identityId', 'lease'];
const routeOf = command => Object.fromEntries(THEN_VIEW_ROUTE.filter(key => command?.[key] !== undefined).map(key => [key, command[key]]));
const thenViewOf = command => {
  const spec = command?.then;
  if (spec === undefined || spec === null || !command || typeof command !== 'object') return null;
  const keep = (source, keys) => Object.fromEntries(keys.filter(key => source?.[key] !== undefined).map(key => [key, source[key]]));
  const beside = name => keep(command, THEN_VIEW_KEYS[name].filter(key => !(command.op === 'refine' && key === 'sort')));
  if (spec === 'describe' || spec === 'read' || spec === 'extract' || spec === 'scan') return { op: spec, ...beside(spec) };
  if (spec === 'find') return typeof command.text === 'string' ? { op: 'find', ...beside('find') } : null;
  if (typeof spec !== 'object' || Array.isArray(spec)) return null;
  if (typeof spec.op === 'string' && Object.hasOwn(THEN_VIEW_KEYS, spec.op)) {
    return spec.op !== 'find' || typeof spec.text === 'string' ? { op: spec.op, ...keep(spec, THEN_VIEW_KEYS[spec.op]) } : null;
  }
  if (typeof spec.find === 'string') return { op: 'find', text: spec.find, ...keep(spec, ['around', 'frame', 'show']) };
  if (spec.find !== null && typeof spec.find === 'object' && typeof spec.find.text === 'string') return { op: 'find', ...keep(spec.find, THEN_VIEW_KEYS.find) };
  if (typeof spec.query === 'string') return { op: 'describe', query: spec.query };
  if (spec.extract !== undefined) return { op: 'extract', ...keep(spec.extract, THEN_VIEW_KEYS.extract) };
  if (spec.describe !== undefined) return { op: 'describe', ...keep(spec.describe, THEN_VIEW_KEYS.describe) };
  if (spec.read !== undefined) return { op: 'read', ...keep(spec.read, THEN_VIEW_KEYS.read) };
  if (spec.scan !== undefined) return { op: 'scan', ...keep(spec.scan, THEN_VIEW_KEYS.scan) };
  return null;
};
// What the batch has done to the page so far: once a command took it
// elsewhere (`seen`), every later step meets the landing rule, not only the
// next — a look between does not show the agent the page; a replay's landing
// (`replay`) or one that left the site (`crossed`; a navigate's address is the
// agent's own) lets only looks run; `pending`: the last landing was still
// under way.
const landing = { seen: false, replay: false, crossed: false, pending: false };
// After a command's ok:false the acts written after it wait for a look, as
// before; the reads written after it — describe, read, find, scan, an extract
// that turns no page, help, screenshot, status — still run, on the page as it
// is: the look the agent asked for comes in this reply instead of a call of its
// own (cfinal1, 100 runs: 109 of 165 stopped batches left only reads unrun, and
// 62 were followed by a call that only looked). A failed command's own then (a
// view) runs as such a read, after any failure but a refused command. A browser
// that is restarting answers nothing more here, as before.
const READS_AFTER_FAILURE = new Set(['describe', 'read', 'find', 'scan', 'extract', 'help', 'screenshot', 'image', 'status']);
const readAfterFailure = command => {
  const run = asRun(command);
  return !!run && typeof run === 'object' && READS_AFTER_FAILURE.has(run.op)
    && !(run.op === 'extract' && Number.isSafeInteger(run.pages) && run.pages > 1);
};
const restarting = answer => answer?.restarting === true || answer?.restarted === true
  || (typeof answer?.restarted === 'string' && answer.restarted.trim() !== '');
let heldWarmCandidate = null;
const printAnswer = (op, reply, prefix) => {
  const answer = op === 'hello' && reply.answer?.ok === true
    ? { ...reply.answer, ...configuredProxyStatus() } : reply.answer;
  const { ms } = reply;
  if (answer?.code === 'lease_expired' && answer?.acted !== true) process.stderr.write('APC_REUSE_PRE_ADMISSION_REFUSED\\n');
  if (asJson) {
    const record = typeof answer === 'object' && answer !== null;
    if (!record) clampAside();
    const notice = reuseNotice && !reuseNoticePrinted ? { reusedSession: reuseNotice } : {};
    process.stdout.write(`${JSON.stringify(!record ? answer : clamp ? { _client: { clamped: clamp, ms, ...notice }, ...answer } : { ...answer, _client: { ms, ...notice } })}\n`);
  } else {
    if (reuseNotice && !reuseNoticePrinted) process.stdout.write(`${reuseNotice.message ?? `Using session ${reuseNotice.session}${reuseNotice.login ? `, signed in with your login '${reuseNotice.login}'` : reuseNotice.accountUnknown ? ', account not known' : ''}; it was free.`}\n`);
    process.stdout.write(`${prefix}${renderAnswer(op, answer, { verbose })}${verbose ? `\n(${ms} ms)` : ''}\n`);
  }
  if (reuseNotice && !reuseNoticePrinted) reuseNoticePrinted = true;
  if (warmContext) {
    const part = reply.lookPart;
    const candidate = heldWarmCandidate && answer?.ok === true && part?.lookPart === 'read'
      && heldWarmCandidate.index + 1 === part.lookIndex && heldWarmCandidate.id === part.lookId
      ? heldWarmCandidate.candidate : null;
    heldWarmCandidate = answer?.ok === true && part?.lookPart === 'describe' && reply.warmCandidate
      ? { candidate: reply.warmCandidate, index: part.lookIndex, id: part.lookId } : null;
    candidateAtExit = candidate;
  }
  if (agentReplyPipe) { try { writeFileSync(3, `${JSON.stringify(finalFinishPrivateRecord(answer, agentOutputLength, reply.continuation, reply.missingRead))}\n`); } catch { /* no fd 3: an inherited variable; stdout stands */ } }
};
const stopNotice = count => (asJson ? process.stderr : process.stdout)
  .write(`(stopped: ${count} command${count === 1 ? '' : 's'} not run)\n`);
let failedAt = null;
let notRun = 0;
// FRAMES19 (two-brains, 19 Oct 2026): one picture per command inside a batch, for a harness whose judge reads frames.
// Only when the harness asks (APC_FRAMES_DIR, an absolute directory of the run's own): after every command of the batch but
// the last — the recorder's own capture after the call covers that one — the page as the command left it goes to
// <dir>/<index>.png through the owner's screenshot op, with a sidecar <index>.json of the op and the url its answer named.
// An uncounted client command (no batchIndex), like the settle; it never changes the page; a failure to take it never
// stops the agent's batch.
const framesDir = typeof process.env.APC_FRAMES_DIR === 'string' && path.isAbsolute(process.env.APC_FRAMES_DIR.trim())
  ? process.env.APC_FRAMES_DIR.trim() : null;
const FRAMELESS_OPS = new Set(['screenshot', 'image', 'status', 'help', 'hello', 'settle', 'ping', 'recipe']);
async function frameAfter(index, command, answer) {
  if (!framesDir || sent.length < 2 || index >= sent.length - 1 || FRAMELESS_OPS.has(command?.op)) return;
  const stem = path.join(framesDir, String(index).padStart(2, '0'));
  try {
    // The picture of the page the command acted on: an account-lane command's route goes with it (never the default page).
    const route = { ...(typeof command?.identityId === 'string' ? { identityId: command.identityId } : {}),
      ...(typeof command?.lease === 'string' ? { lease: command.lease } : {}) };
    const shot = await askCommand({ op: 'screenshot', path: `${stem}.png`, ...route }, { counted: false });
    const url = typeof answer?.page?.url === 'string' ? answer.page.url : typeof answer?.url === 'string' ? answer.url : null;
    writeFileSync(`${stem}.json`, JSON.stringify({ index, op: command.op, url, ok: shot?.answer?.ok === true,
      bytes: shot?.answer?.bytes ?? null, at: Date.now() }));
  } catch { /* evidence for the harness, never a reason to stop the batch */ }
}
// fix-r13 (Sol r5 P1-2): the invocation id askCommand's wire WILL carry for this command, from askCommand's own
// attachment and overwrite, never the queued field's truthiness: compact transport replaces whatever the agent typed
// with this client's id (askCommand's `wire`); otherwise capability v3 attaches `command.invocationId ?? invocationId`
// when truthy and else forwards the agent's field as typed (sessionCommand), as does every older owner. undefined
// means the wire carries no invocationId key. ('' / 0 / false / null / whitespace / an object are each either
// replaced by this client's UUID or forwarded and refused at ingress, so each counts as carried.)
const wireInvocationOf = command => {
  if (!asJson && !verbose && compactSupported && invocationId !== null) return invocationId;
  const invocation = command.invocationId ?? invocationId;
  return capabilityV3 && invocation ? invocation : command.invocationId;
};
let startupMetadata = null;
let startSuffix = null;
for (const [index, queued] of sent.entries()) {
  // fix-r9: the only way past a start batch's prefix is the one gate below having admitted it.
  if (driveStartBatch && index >= driveStartPrefix && startSuffix !== true) {
    if (startSuffix === null) (asJson ? process.stdout : process.stderr).write(`${JSON.stringify({ _driveStartTrimmed: true })}\n`);
    break;
  }
  // fix-r11/r12 (core): the drive-start stamp {gear, decider} is the client's own envelope, never an agent's
  // JSON: the owner derives a start's taskBy only for a navigate that travels with an invocation id and a
  // batchIndex (src/apc-capability-session.mjs:312, :329–330), and both of those are attached by this client
  // (askCommand, :594/:601), so a gear on such a navigate is transport metadata only this client produces.
  // The drop is therefore unconditional for every navigate forwarded with an invocation id (the client's own
  // or an agent-typed one), whatever precedes it: replay-led, read-led, hello-led, a single command, --json,
  // --keep-going, or a fact left open by another process. Beside a leading hello (fix-r11) every later command
  // drops them too. Only the admitted start suffix carries the client's stamp (startupMetadata, set by the one
  // gate below). The drive process's own per-step gear rides on --json sends with no invocation id (or on
  // describe/read looks), which the derivation never reads, so it passes through as on main.
  const own = queued && typeof queued === 'object' && (Object.hasOwn(queued, 'gear') || Object.hasOwn(queued, 'decider'))
    && (index > 0 && sent[0]?.op === 'hello' || queued.op === 'navigate' && wireInvocationOf(queued) !== undefined)
    ? (({ gear: ignoredGear, decider: ignoredDecider, ...operation }) => operation)(queued) : queued;
  const command = driveStartBatch && index >= driveStartPrefix ? { ...own, ...startupMetadata } : own;
  if (failedAt !== null && !readAfterFailure(command)) { notRun += 1; continue; }
  outputPrefix = batch ? `[${index + 1}] ${command.op}: ` : '';
  let reply;
  try {
    const part = batchLookId && !driveRoutingRevoked /* B3 (prototype): Standard too; the drive decides eligibility */
      && ['ordinary', 'register'].includes(warmContext.kind) && warmLookOrdinal(sent, index);
    const look = part && { lookId: batchLookId, lookIndex: index, lookPart: part };
    reply = command.op === 'replay' ? await askReplay(command) : await askCommand(command, { look });
  } catch (error) {
    try { await (await import('../../../src/apc-failure-client.mjs')).appendClientFailure({ op: command?.op === 'identityPage' ? command?.action : command?.op, detail: error.failureDetail ?? 'unreachable', ms: error.failureMs ?? 0, env: process.env }); } catch { /* never changes the client failure */ }
    clampAside();
    console.error(error.message);
    await exitClient(error.code ?? 1);
  }
  const answer = reply.answer;
  if (answer?.code !== 'owner_revoked') driveCompleted = index + 1;
  printAnswer(command.op, reply, outputPrefix);
  // (FINISH REPORT: nothing follows an accepted report, the harness's own frame included.)
  if (!(command.op === 'finish' && answer?.ok === true && answer.end === 'finish_reported')) await frameAfter(index, command, answer);
  // The explicit hello is the latest owner snapshot in this invocation. A held
  // Standard continuation cannot ask the chooser, so no page read follows it.
  if (driveStartBatch && !driveNavigate && ['hello', 'status'].includes(command.op)
    && heldDriveState(answer)) {
    // Closed transport metadata: the consumer reads this decision, not a
    // second independently evaluated continuation predicate.
    (asJson ? process.stdout : process.stderr).write(`${JSON.stringify({ _driveHeld: true })}\n`);
    break;
  }
  // fix-r9: the one gate, evaluated once after the last hello of this process (the implicit
  // transport hello and the requested one). Only an admitted start acts on the page here; any other
  // outcome stops before the page suffix and the drive then runs main's own path.
  if (driveStartBatch && index === driveStartPrefix - 1) {
    startSuffix = startSuffixAdmitted({ hellos: driveStartHellos, revoked: driveRoutingRevoked || driveHelloMismatch,
      available: (commands[0].driveAvailable ?? callerEnvelope.driveAvailable) !== false });
    startupMetadata = startSuffix ? driveStartMetadata(driveStartHellos.at(-1)) : null;
    if (!startSuffix) {
      (asJson ? process.stdout : process.stderr).write(`${JSON.stringify({ _driveStartTrimmed: true })}\n`);
      break;
    }
  }
  const terminalReplay = command.op === 'replay' && ['replay_safety_stop', 'replay_uncertifiable'].includes(answer?.code);
  if ((terminalReplay || !keepGoing && command.op === 'replay' && answer?.ok !== true) && index < sent.length - 1) {
    // Under --json every stdout line is an answer; the notice goes aside.
    stopNotice(sent.length - index - 1);
    break;
  }
  // FINISH REPORT (R-5): an accepted report ends the task on the engine's record of one act. Nothing after it in the batch
  // is sent, under keepGoing too: a write after the end would belong to no task.
  if (command.op === 'finish' && answer?.ok === true && answer.end === 'finish_reported') {
    if (index < sent.length - 1) stopNotice(sent.length - index - 1);
    break;
  }
  if (!keepGoing && command.op !== 'replay' && answer?.ok === false) {
    if (restarting(answer)) {
      if (index < sent.length - 1) { stopNotice(sent.length - index - 1); break; }
      continue;
    }
    const missed = asRun(command);
    const own = answer?.code === 'invalid_parameters' ? null : thenViewOf(missed);
    const view = own && { ...own, ...routeOf(command), ...routeOf(missed) };
    if (view) {
      outputPrefix = batch ? `[${index + 1}] then ${view.op}: ` : `then ${view.op}: `;
      let look;
      try {
        look = await askCommand(view, { counted: false });
      } catch (error) {
        try { await (await import('../../../src/apc-failure-client.mjs')).appendClientFailure({ op: view?.op === 'identityPage' ? view?.action : view?.op, detail: error.failureDetail ?? 'unreachable', ms: error.failureMs ?? 0, env: process.env }); } catch { /* never changes the client failure */ }
        clampAside();
        console.error(error.message);
        await exitClient(error.code ?? 1);
      }
      printAnswer(view.op, look, outputPrefix);
    }
    if (index < sent.length - 1) failedAt = index;
    continue;
  }
  // A command that took the page elsewhere (or is still taking it) ends the
  // batch before an act bound to the page the agent saw: a look at the new
  // page, finish, verify, a navigate of its own address and, on the same site,
  // a step placed on the page it reaches still run, and so does an act the
  // command's own then named (one step the agent wrote).
  if (answer && typeof answer === 'object' && (answer._landed || reply.landed)) {
    landing.seen = true;
    if (command.op === 'replay') landing.replay = true;
    // An owner that does not say a landing was on another site (one started
    // before it did) cannot rule one out: nothing is placed after its
    // landings, as before.
    if (!landedSiteSupported || (answer._landedSite === 'other' && command.op !== 'navigate')) landing.crossed = true;
    landing.pending = answer._landed === 'pending';
  }
  const left = sent.length - index - 1;
  const next = sent[index + 1];
  if (!keepGoing && left > 0 && landing.seen) {
    const look = landing.replay ? isReadOnlyCommand(next) || ['finish', 'verify', 'help', 'screenshot', 'image'].includes(next?.op)
      : AFTER_LANDING.has(next?.op) || thenChained.has(next);
    let placed = !look && !landing.replay && !landing.crossed && placedByWords(asRun(next));
    // A landing still under way is waited out first (the owner's settle, not
    // a step of the agent's): a step is placed only on the page that arrived.
    if (placed && landing.pending) {
      const settled = (await askCommand({ op: 'settle', ms: 5_000, ...routeOf(command) }, { counted: false }).catch(() => null))?.answer;
      if (settled?._landedSite === 'other') landing.crossed = true;
      landing.pending = settled?._landed === 'pending';
      placed = settled?.ok === true && !landing.pending && !landing.crossed;
    }
    if (!look && !placed) {
      (asJson ? process.stderr : process.stdout)
        .write(`(stopped: the page changed — ${left} command${left === 1 ? '' : 's'} not run: look at it first)\n`);
      break;
    }
  }
}
if (failedAt !== null && notRun > 0) stopNotice(notRun);
await exitClient(0);
