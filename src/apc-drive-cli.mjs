import { createWarmDrive, warmRouteFields } from './apc-warm-drive.mjs';
import { attachWarmDriveCandidate, warmDriveCandidate } from './apc-warm-drive-transport.mjs';
import { createFinalFinishRun, withFinalFinishRun } from './final-finish-run.mjs';
import { finalFinishCollectedReply, finalFinishNativeContext, finalFinishOwnerMatches, finalFinishRetirementRecord } from './final-finish-transport.mjs';
// AGENTEFFORT36 BEGIN
import { agentEffortReceipt } from './pure/gearbox.mjs';
// AGENTEFFORT36 END
// UF24: `apc drive [--session LABEL] [--url URL] [--max-steps N] [--time-limit SECONDS] [--no-finish] [--json] [--via EXECUTABLE] [--] TASK`
// (APC Ultra Fast Mode; apc-fast-drive.mjs runs the steps). Off unless the host names a chooser in the environment
// (apc-fast-provider.mjs fastConfig): then it answers {ok:false, code:'fast_mode_off'} and runs nothing.
// Each step goes to APC the way `apc '<json>'` sends it: the session's validated socket through its client (the
// session is started first, as the CLI does); `--via` names another executable that takes `--json` and the commands as
// arguments (a harness's own apc wrapper, so each step is one recorded invocation). Text output: what ran, why the drive
// handed over, and the page as apc prints it (describe + read); --json: the drive's record.
import { projectDriveHandshake, projectDriveHello } from './apc-capability-status.mjs';
import { projectGearboxHandshake } from './pure/gearbox-handshake.mjs';
import { documentGate, documentIdentityOf } from './pure/look-skip.mjs';
import { drivePageOriginProof, sameDriveOwner, sameDrivePage, consistentDriveDocuments, proofTransport, freshPageAdmission } from './apc-drive-page-admission.mjs';
import { DRIVE_POLICY_REASONS } from './apc-lever-policy.mjs';
import { spawn } from 'node:child_process';
import { randomUUID, createHash } from 'node:crypto';
import { inProcessClient, runInProcess } from './apc-drive-client.mjs';
import { accessSync, constants, readFileSync } from 'node:fs';
import path from 'node:path';
import { browserCliPaths, browserClientArgv, browserSessionStatus, clientEnvironment, requireRequestedReplayMode } from './apc-browser-session-status.mjs';
import { acquireReusableSession, claimSessionRoute, routeToSession, markSessionRouteAnnounced, clearSessionRoute, reuseClientNoticeEnv } from './apc-session-reuse.mjs';
import { fastConfig, fastAvailability, fastSettingsSnapshot, compactWriterOf, agentModeConfig, recordedModel, agentEffortLevels,
  agentStageRoute, selectHandbackModel } from './apc-fast-provider.mjs';
import { inheritRoute } from './pure/route-provenance.mjs';
import { originalDriveEnvironment } from './apc-drive-process.mjs';
import { cloudRoute, runCloudDrive } from './apc-cloud-route.mjs';
import { runFastDrive, AGENT_LOOK, LOOK } from './apc-fast-drive.mjs';
import { capabilityEnvelope } from './apc-capability-envelope.mjs';
import { prepareAgentCommand, isAgentReadOnlyOp, automaticCheck, finishExceedsCountOnly } from './apc-agent-command.mjs';
import { normalizeComplexity, normalizeDriveMode } from './apc-capability-profile.mjs';
import { readAgentModeSettings, readFastSettings } from './apc-settings.mjs';
import { readAgentCard } from './apc-agent-help.mjs';
import { runAgentLoop } from './apc-agent-loop.mjs';
import { readyCallOf, createReadyCalls, readyCallLine, readyLanded, carriesOffers } from './apc-drive-ready-call.mjs'; // PIECES1
import { taskInView, TASK_IN_VIEW_LEAD } from './apc-task-in-view.mjs'; // HANDBACKFRONT0104 (item 5)
import { isPrivateLaneOp } from './pure/private-lane.mjs'; // STATEDJOIN: no statement rides on a private-lane command
import { windowStateAct, windowStateSeed } from './apc-agent-window-state.mjs'; // NEWTABAGENT36
import { validAgentEffortMode } from './apc-agent-effort.mjs';
import { configuredFamilyPolicyTable, resolveFamilyPolicy } from './apc-agent-family-policy.mjs';
import { expandedAgentCapability } from './apc-agent-family-taxonomy.mjs';
// GEAR 3: the kit's effort table through the gearbox dispatcher (no static import of an AGENTEFFORT36 export; an absent entry → default).
import { gearbox as gearboxEntry } from './pure/gearbox.mjs';
import { plainMarked } from './pure/fast-choice.mjs'; // PLAINMARK0105
// CONVERGE36: what is known of the task's shape before the first call (the one gate's known half).
import { knownTaskShape } from './pure/gearbox.mjs';
// WAYBACK0104: the router's way-back rule (src/apc-way-back.mjs is loaded only for a stage it can reach).
import { gearStart, gearWayBack, DRIVE_STATE_READS } from './pure/gearbox.mjs';
import { finishTaskWords, boundTaskWords, answerPastReadBound, ANSWER_CHECKED_WORDS, ANSWER_NOT_CHECKED_WORDS } from './pure/finish-push.mjs';
import { compactHandbackTable } from './pure/gearbox.mjs'; // HANDBACKFRONT0104: the hand-back budget a recovered stage gets
import { expandThen, renderAnswer } from '../research/experiments/exp239-warm-session-owner/client-render.mjs';
// TOOLASK (0.10.4): the one text of the ask for a task's conditions (pure; no finish-check module is loaded for it).
import { askDay, toolAsk } from './pure/stated-ask.mjs';
// DRIVEDEADLINE0104: the caller's time limit (src/pure/drive-time-limit.mjs).
import { parseTimeLimit, timeLimitEnd, createStepClock, replyWall, STEP_PRIOR_MS, TIME_LIMIT_SHORT, TIME_LIMIT_USAGE, TIME_LIMIT_WORDS } from './pure/drive-time-limit.mjs';
import { chooserFaultFinishedLine } from './pure/chooser-fault-words.mjs'; // DRIVESAYSWHY

const repositoryRoot = path.resolve(import.meta.dirname, '..');
// HANDBACKTIER36 D7: the fast stage's turn cap (AUTONR1105 autonr hand-backs: max 15, p95 11 turns, so 15 + 2) and the
// least agent time left for the one fallback to the declared model.
const FAST_STAGE_TURNS = 17, FALLBACK_MIN_MS = 60_000;
const STEP_TIMEOUT_MS = 150_000;
// TASKSTATEJOINS (ruling): with no --url, a drive whose task differs from the one bound on the session runs as it always did, on
// the page as it stands; its hand-back to an outside agent says this once, in one true line.
export const BOUND_TASK_LINE = 'The task bound on this session differs from this instruction: the finish checks follow the bound task; apc drive --url URL -- TASK registers a new one.';
// TOOLASK (0.10.4): a hand-back to the outside agent (tool mode) carries the one ask for the task's conditions, the own
// agent's ask's text, when nothing was stated in this run (the engine's own agent, when one ran, stated nothing); never a
// run that ends with its answer. One line in the text, one field (`statedAsk`) in the record.
// (Today from `new Date()`: the drive's own clock reads, Date.now, are counted by its harnesses and stay the base's.)
// STATEDJOIN: and never when the owner holds a statement for the task (one given by --stated, by an outside agent earlier,
// or by the own agent): `held` is the run's record of that (src/apc-drive-ready-call.mjs ownerHolds).
const statedAskOf = (record, held = false) => held || Number(record?.gears?.agent?.finishConditions?.declared?.times) > 0 ? null : toolAsk(askDay(new Date()));
// The most stated conditions one task holds (the declaration route's maximum, DECLARED_MAX of the one parser; the drive
// loads no finish-check module, so the number is said here).
const STATED_MAX = 12;
// GEAR 3: codes in the opening look that mean the session or owner is unusable (no turn could act), so gear 3 does not start.
// Every other failed reply in that look is page-level and goes to the model like any later turn's reply.
const TERMINAL_LOOK_CODES = new Set(['agent_run_error', 'client_gone', 'drive_transport', 'session_leased', 'session_changed',
  'session_deadline', 'lane_deadline', 'page_restore_failed', 'page_restore_limit', 'invalid_command', 'invalid_parameters']);
export const DRIVE_HELP = `apc drive [--session LABEL] [--url URL] [--max-steps N] [--time-limit SECONDS] [--no-finish] [--json] [--via EXECUTABLE] [--stated JSON] [--] TASK

Adaptive drive (off unless configured): a chooser model the host names runs the task's steps on APC's compiled page;
APC runs and verifies each one; the drive stops on done, a refusal, doubt or its cap, and prints what ran and the page.
The agent then checks the page and writes the answer. With --url it navigates first; else it starts on the current page.
Configure in APC Engine settings (an API key; Drive: Standard or Adaptive), or by environment:
Auto: --mode auto; request DONE confirmation with --done-to-agent on|off (APC_GEARBOX_DONE_TO_AGENT).
--stated JSON: what the task states, as the agent's own statement takes it (at most 12 entries; given twice, the lists join),
e.g. [{"kind":"facet","name":"color","want":"green"}]. A page control that verifiably sets a stated condition is applied by
APC itself, once, before any model is asked; nothing else is applied without a model. Needs --url (it is held for the
task with the navigate that binds it, as an outside agent's own statement is). Local only.
Lean: --mode lean (APC_DRIVE_MODE=lean, or Engine settings Drive) is the fast unverified mode: the ultrafast chooser drive
alone (no writer, no agent, no hand-back); its answer is not checked on the page and every record says lean:true verified:false.
APC_FAST_URL + APC_FAST_MODEL (an OpenAI-compatible chat route; APC_FAST_API=ollama for Ollama), or
APC_FAST_API=typesafe + APC_FAST_URL (its System One endpoint) + APC_FAST_KEY_FILE (+ APC_FAST_WRITER_URL/MODEL for
the text it cannot write). Keys are read from
files and never printed. APC_FAST_MIN_CONFIDENCE (0.5), APC_FAST_ACTION_CONFIDENCE (0.5), APC_FAST_DONE_CONFIDENCE (0.9), APC_FAST_MAX_STEPS (14), APC_FAST_TIMEOUT_MS (8000).
One key: a chooser on openrouter.ai (or api.x.ai) also gets a compact hand-back writer on the same key — APC_FAST_HANDBACK_MODEL names its
model (default deepseek/deepseek-v4.1-flash-1017; grok-4.20-0309-non-reasoning on api.x.ai). APC_FAST_ROUTE and APC_FAST_WRITER_ROUTE
(openrouter | xai | other) declare a route's kind for a proxied base. APC_AGENT_MODE (on | off) and APC_AGENT_MODE_MODEL are read and
enable gear 3 on a supported keyed chat route. Standard starts with the agent; Adaptive uses chooser → compact hand-back → agent.
APC_AGENT_MODE_URL, APC_AGENT_MODE_KEY_FILE and APC_AGENT_MODE_ROUTE (openrouter | xai | other) are a host override;
unset, the agent uses the writer's route and the ONE engine key. Keys are read only from files.
Native Agent reasoning: --agent-effort auto|legacy|default|low|medium|high|xhigh
(APC_AGENT_REASONING_EFFORT; default auto). Auto requests low, raises effort only after repeated planning
difficulty, and caps elevated logical turns at four per loop. Browser failures do not escalate effort.
Legacy keeps the initial task-shape policy; a fixed level makes every turn reproducible. Model/key unchanged.

With Engine settings → Where APC runs = APC Cloud, drive submits the task to the saved cloud origin
and polls its run ID. Tasks use the hosted agent; no local model/key is configured.
Use apc cloud models/status/settings to inspect that service. Cloud --url is an explicit first-page instruction
to the hosted agent; unsupported local-only options refuse before submission.

--time-limit SECONDS (30 to 86400): the caller's own limit for this drive. The drive ends inside it (5 s are kept to print
and exit) with what it has: its answer when it holds one, else its reason (out of time, or blocked by a site's check or
block page), as an ordinary reply, exit 0. A new step or agent turn starts only while the time left is at least the longest
step the drive has taken so far (25 s before one is measured), so a step is never cut. The agent's deadline is the smaller
of this and the engine's own (1200 s). Under 30 s the limit is refused.`;

function usage(message) {
  const error = new Error(message);
  error.code = 'usage_error';
  throw error;
}

export function parseDriveArgs(argv, { allowCloudLean = false } = {}) {
  const out = { session: process.env.APC_SESSION_LABEL ?? 'default', url: null, maxSteps: null, fastFinish: true, json: false,
    via: null, task: null, help: false };
  const words = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') { words.push(...argv.slice(i + 1)); break; }
    if (arg === '--help' || arg === '-h') { out.help = true; continue; }
    if (arg === '--json') { out.json = true; continue; }
    if (arg === '--no-finish') { out.fastFinish = false; continue; }
    if (['--session', '--url', '--max-steps', '--time-limit', '--via', '--agent-model', '--agent-effort', '--complexity', '--mode', '--done-to-agent', '--stated'].includes(arg)) {
      const value = argv[++i];
      if (typeof value !== 'string' || value.startsWith('--')) usage(`missing value for ${arg}`);
      if (arg === '--session') out.session = value;
      // R1 / STATEDJOIN (0.10.4): what the caller STATES the task asks, in the one declaration route's entry shape. The drive
      // checks its SHAPE only (a list, or one entry, of objects naming a `kind`) and sends it to the owner on the navigate that
      // binds the task; the OWNER reads it with the one parser (the own agent's) and holds it as the task's one statement.
      // Given twice, the lists join (each entry once); more than STATED_MAX in all is refused, never cut.
      else if (arg === '--stated') {
        let given;
        try { given = JSON.parse(value); } catch { given = undefined; }
        if (given !== null && typeof given === 'object' && !Array.isArray(given)) given = [given];
        if (!Array.isArray(given) || given.some(entry => entry === null || typeof entry !== 'object' || Array.isArray(entry) || typeof entry.kind !== 'string'))
          usage(STATED_USAGE);
        const joined = [...(out.stated ?? [])];
        for (const entry of given) if (!joined.some(one => JSON.stringify(one) === JSON.stringify(entry))) joined.push(entry);
        if (joined.length > STATED_MAX) usage(`--stated takes at most ${STATED_MAX} stated conditions in all`);
        out.stated = joined;
      }
      else if (arg === '--agent-model') out.agentModel = value;
      else if (arg === '--agent-effort') {
        if (!validAgentEffortMode(value)) usage('--agent-effort takes auto, legacy, default, low, medium, high or xhigh');
        out.agentEffort = value;
      }
      else if (arg === '--done-to-agent') out.doneToAgent = value;
      else if (arg === '--complexity') {
        if (!normalizeComplexity(value)) usage('--complexity takes short, medium, long or multi-step');
        out.complexity = normalizeComplexity(value);
      } else if (arg === '--mode') {
        if (!normalizeDriveMode(value) && !(allowCloudLean && value === 'lean')) usage('--mode takes standard, auto (Adaptive) or lean (Lean)');
        out.driveMode = value;
      }
      else if (arg === '--url') {
        if (!/^https?:\/\/\S+$/u.test(value)) usage('--url takes an http(s) address');
        out.url = value;
      } else if (arg === '--max-steps') {
        if (!/^[1-9][0-9]?$/u.test(value) || Number(value) > 40) usage('--max-steps is 1 to 40');
        out.maxSteps = Number(value);
      } else if (arg === '--time-limit') {
        const limit = parseTimeLimit(value);
        if (limit.short) throw Object.assign(new Error(TIME_LIMIT_SHORT), { code: 'time_limit_too_short' });
        if (limit.usage) usage(TIME_LIMIT_USAGE);
        out.timeLimit = limit.seconds;
      } else {
        if (!path.isAbsolute(value)) usage('--via takes an absolute path to an executable');
        out.via = value;
      }
      continue;
    }
    if (arg.startsWith('--')) usage(`unknown argument: ${arg}`);
    words.push(arg);
  }
  // (Code-mode 1 Dec 17:40Z: the drive trims and registers its task exactly as 0.10.14.2 does; release B keys on that.)
  out.task = words.join(' ').trim() || null;
  if (!out.help && !out.task) usage('give the task: apc drive [options] -- TASK');
  // (STATEDJOIN: the statement rides on the navigate that binds the task; with no --url there is none to carry it)
  if (!out.help && out.stated !== undefined && !out.url) usage('--stated needs --url: the statement rides on the navigate that binds the task');
  return out;
}

// HANDSHAKE35 fix-r8: one stdout reader. The resolved result is built from the whole output exactly as before;
// with `onLine` (JSON only) each complete line is also reported as it arrives, in order: `{ hello }` for a
// `_driveHello` record, `{ index, reply }` for the index-th answer line (the same index it gets in `replies`).
// Other reserved records are not reported. A throwing listener never changes the transport.
function run(argv0, args, { json, env: given = process.env, socketOnly = false, onLine = null, timeoutMs = STEP_TIMEOUT_MS, agentReplies = false, finalFinishContext = null, onFinalFinishRetired = null, warmDriveContext = null, warmCommands = null }) {
  const privateContext = agentReplies ? finalFinishNativeContext(finalFinishContext) : null;
  // (Core lens) an inherited reply-pipe variable never reaches a child when the pipe is off (env unchanged when it is absent).
  const env = !agentReplies && Object.hasOwn(given ?? {}, 'APC_AGENT_REPLY_FD')
    ? Object.fromEntries(Object.entries(given).filter(([name]) => name !== 'APC_AGENT_REPLY_FD')) : given;
  return new Promise(resolve => {
    const startedAt = Date.now();
    const childEnv = { ...env };
    delete childEnv.APC_FINAL_FINISH_FD;
    delete childEnv.APC_WARM_DRIVE_FD;
    if (warmDriveContext) childEnv.APC_WARM_DRIVE_FD = '5';
    if (agentReplies) childEnv.APC_AGENT_REPLY_FD = '3';
    if (privateContext) childEnv.APC_FINAL_FINISH_FD = '4';
    const child = spawn(argv0, args, { cwd: repositoryRoot,
      env: socketOnly ? clientEnvironment(originalDriveEnvironment(childEnv)) : originalDriveEnvironment(childEnv),
      stdio: warmDriveContext ? ['ignore', 'pipe', 'pipe', agentReplies ? 'pipe' : 'ignore', privateContext ? 'pipe' : 'ignore', 'pipe', 'pipe']
        : privateContext ? ['ignore', 'pipe', 'pipe', 'pipe', 'pipe']
        : agentReplies ? ['ignore', 'pipe', 'pipe', 'pipe'] : ['ignore', 'pipe', 'pipe'] });
    let candidateWire = '';
    if (warmDriveContext) {
      child.stdio[5].on('error', () => {});
      child.stdio[5].end(JSON.stringify(warmCommands ? { context: warmDriveContext, commands: warmCommands } : warmDriveContext));
      child.stdio[6].setEncoding('utf8');
      child.stdio[6].on('data', chunk => { if (candidateWire.length <= 100000) candidateWire += chunk; });
    }
    if (privateContext) {
      child.stdio[4].on('error', () => {}); // child failure never logs private input
      child.stdio[4].end(JSON.stringify(privateContext));
    }
    let out = '', diagnostics = '', pending = '', answered = 0, agentWire = '';
    if (agentReplies) {
      child.stdio[3].setEncoding('utf8');
      child.stdio[3].on('data', chunk => { agentWire += chunk; });
    }
    const stream = line => {
      let record;
      try { record = JSON.parse(line); } catch { return; }
      if (env.APC_DRIVE_NEGOTIATE === '1' && Object.hasOwn(record, '_driveHello')) { onLine({ hello: record._driveHello }); return; }
      if (env.APC_DRIVE_NEGOTIATE === '1' && (record._driveHeld === true || record._driveStartTrimmed === true || record._driveStopped === true)) return;
      if (line.trim().startsWith('{')) onLine({ index: answered++, reply: record });
    };
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      out += chunk;
      if (!onLine || !json) return;
      pending += chunk;
      const lines = pending.split('\n');
      pending = lines.pop();
      for (const line of lines) { try { stream(line); } catch { /* the listener's failure is its own */ } }
    });
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => { diagnostics += chunk; });
    const timer = setTimeout(() => child.kill('SIGKILL'), Math.min(STEP_TIMEOUT_MS, timeoutMs));
    const end = exit => {
      clearTimeout(timer);
      let hello, driveStopped = false, driveCompleted = 0, driveHeld = false, driveStartTrimmed = false;
      const hellos = [];
      const metadata = line => {
        try {
          const record = JSON.parse(line);
          if (env.APC_DRIVE_NEGOTIATE === '1' && Object.hasOwn(record, '_driveHello')) { hello = record._driveHello; hellos.push(hello); return true; }
          if (env.APC_DRIVE_NEGOTIATE === '1' && record._driveHeld === true) { driveHeld = true; return true; }
          if (env.APC_DRIVE_NEGOTIATE === '1' && record._driveStartTrimmed === true) { driveStartTrimmed = true; return true; }
          if (env.APC_DRIVE_NEGOTIATE === '1' && record._driveStopped === true) { driveStopped = true; driveCompleted = Number.isSafeInteger(record.completed) ? record.completed : 0; return true; }
        } catch { /* ordinary client output */ }
        return false;
      };
      // Text page content is untrusted. Its routing metadata uses stderr;
      // JSON's reserved records stay on the existing structured stdout lane.
      if (!json) diagnostics.split('\n').forEach(metadata);
      const lines = out.split('\n').filter(line => !json || !metadata(line));
      const text = lines.join('\n');
      let replies = json ? lines.map(line => line.trim()).filter(line => line.startsWith('{'))
        .flatMap(line => { try { return [JSON.parse(line)]; } catch { return []; } }) : [];
      let nativeTexts;
      if (agentReplies) {
        // fd 3 is private transport data; stdout stays byte-for-byte native compact
        // output. Wait for close (all pipes drained), then split at client boundaries.
        try {
          let offset = 0;
          const entries = agentWire.split('\n').filter(Boolean).map(line => JSON.parse(line)).filter(entry => {
            if (!finalFinishRetirementRecord(entry)) return true;
            try { onFinalFinishRetired?.(); } catch {} // private custody only
            return false;
          });
          nativeTexts = entries.map(entry => {
            if (!Number.isSafeInteger(entry.end) || entry.end < offset || entry.end > text.length
              || !Object.hasOwn(entry, 'answer')) throw new Error('agent_reply_shape');
            const part = text.slice(offset, entry.end); offset = entry.end; return part;
          });
          if (nativeTexts.length) nativeTexts[nativeTexts.length - 1] += text.slice(offset);
          replies = entries.map(finalFinishCollectedReply);
        } catch { replies = []; nativeTexts = []; }
      }
      let warmCandidate = null;
      if (exit === 0 && candidateWire.trim()) { try { warmCandidate = JSON.parse(candidateWire.trim().split('\n').at(-1)); } catch {} }
      resolve(attachWarmDriveCandidate({ replies, text, ...(nativeTexts ? { nativeTexts } : {}), ...(driveHeld ? { driveHeld: true } : {}), ...(driveStartTrimmed ? { driveStartTrimmed: true } : {}),...(hellos.length ? { hello, hellos } : {}), ...(driveStopped ? { driveStopped, driveCompleted } : {}),
        ...(diagnostics.includes('APC_REUSE_CALLER_COMMAND_SENT') ? { reuseCallerCommandSent: true } : {}),
        ...(diagnostics.includes('APC_REUSE_PRE_ADMISSION_REFUSED') ? { preAdmissionRefused: true } : {}), ms: Date.now() - startedAt, exit }, warmCandidate));
    };
    child.once('error', () => end(null));
    if (!agentReplies && !warmDriveContext) child.once('exit', code => end(code));
    else child.once('exit', code => {
      // (Core lens) settle on exit, then drain stdout and fd 3 for at most 2 s: a detached owner started by a wrapper can inherit
      // fd 3, so waiting for `close` could never end and the wall would not hold.
      // (Core lens) stderr joins the drain, so a revocation record on stderr is never missed.
      const streams = [child.stdout, child.stderr, child.stdio[3], child.stdio[6]].filter(stream => stream && !stream.readableEnded);
      let left = streams.length, settled = false;
      const settle = () => { if (settled) return; settled = true; clearTimeout(grace); end(code); };
      const grace = setTimeout(settle, 2_000);
      if (!left) return settle();
      for (const stream of streams) stream.once('end', () => { if (--left === 0) settle(); });
    });
  });
}

// sender(options) → send(commands, {json}) for the session's socket or the --via executable.
export async function sender({ session, via, url, task, env = process.env, finalFinishRun = null, warmDriveRun = null }) {
  if (via) {
    accessSync(via, constants.X_OK);
    return (commands, { json = true, timeoutMs, agentReplies = false } = {}, { onLine = null } = {}) => run(via, [...(json ? ['--json'] : []), ...commands.map(c => JSON.stringify(c))], { json, env, onLine, timeoutMs, agentReplies });
  }
  const requestedLabel = session;
  let verifiedOwner = null;
  // The session of this name is asked once. Another one is looked for only when it does not run, or was taken over.
  const requested = await browserSessionStatus(browserCliPaths({ label: requestedLabel, env }), { onVerified: record => { verifiedOwner = record; } });
  const requestedHeld = requested.state === 'ready' && requested.holder?.takenOver === true;
  let reuse = await routeToSession({ label: requestedLabel, env });
  if (!reuse && url && (requested.state === 'stopped' || requestedHeld)) {
    reuse = await acquireReusableSession({ label: requestedLabel, targetUrl: url, env, agent: `drive-${process.pid}` });
    if (!reuse) reuse = await routeToSession({ label: requestedLabel, env });
  }
  let fallbackLabel = null;
  if (!reuse && requestedHeld) {
    const suffix = `-new-${process.pid}-${randomUUID().slice(0, 8)}`;
    fallbackLabel = `${requestedLabel.slice(0, Math.max(1, 48 - suffix.length))}${suffix}`;
  }
  let selectedSession = reuse?.label ?? fallbackLabel ?? requestedLabel;
  let paths = browserCliPaths({ label: selectedSession, env });
  let current = requested;
  if (selectedSession !== requestedLabel) {
    verifiedOwner = null;
    current = await browserSessionStatus(paths, { onVerified: record => { verifiedOwner = record; } });
  }
  if (reuse && current.state !== 'ready') {
    clearSessionRoute({ env, label: requestedLabel });
    reuse = null; selectedSession = requestedLabel; paths = browserCliPaths({ label: selectedSession, env }); verifiedOwner = null;
    current = await browserSessionStatus(paths, { onVerified: record => { verifiedOwner = record; } });
  }
  let reuseNotice = reuse?.notice ?? null;
  if (reuseNotice) markSessionRouteAnnounced({ env, label: requestedLabel });
  if (current.state === 'ready') await requireRequestedReplayMode(current, paths, env);
  else {
    const { ensureBrowserSession } = await import('./apc-browser-cli.mjs');
    // ADAPTIVEROUTE0104: a mode the drive resolved for itself (APC_DRIVE_MODE_RESOLVED) is this run's declaration, never the
    // environment default of an owner this run starts.
    const ownerEnv = originalDriveEnvironment(env);
    if (ownerEnv.APC_DRIVE_MODE_RESOLVED !== undefined) { delete ownerEnv.APC_DRIVE_MODE; delete ownerEnv.APC_DRIVE_MODE_RESOLVED; }
    await ensureBrowserSession(paths, { env: ownerEnv, onVerified: record => { verifiedOwner = record; } });
  }
  if (!reuse && fallbackLabel !== null) {
    reuse = await claimSessionRoute({ requestedLabel, targetLabel: fallbackLabel, env, agent: `drive-${process.pid}` });
  }
  // Only the already verified owner's registry can select this native protocol.
  // Startup forwards the same callback through its existing readiness probes;
  // legacy owners retain the ordinary path, with no extra page/status operation.
  let context = verifiedOwner?.finalFinishProtocol === 1 && finalFinishRun
    ? finalFinishNativeContext({ protocol: 1, ...finalFinishRun,
      owner: { id: verifiedOwner.id, generation: verifiedOwner.generation, pid: verifiedOwner.pid } }) : null;
  let warmOwner = warmDriveRun && verifiedOwner?.warmRouteProtocol === 2
    ? { id: verifiedOwner.id, generation: verifiedOwner.generation, pid: verifiedOwner.pid } : null;
  let registerWarm = Boolean(warmOwner);
  const transport = (commands, { json = true, timeoutMs, agentReplies = false, finalFinishContinuation = null, warmRouteKind = 'ordinary', warmEligible = true } = {}, { onLine = null } = {}) => {
    const terminal = commands.some(command => ['finish', 'close', 'release'].includes(command?.op));
    if (terminal) clearSessionRoute({ env, label: requestedLabel });
    const routedCommands = reuse?.lease ? commands.map(command => ({ ...command, lease: reuse.lease })) : commands;
    // Read only the existing registry: losing the original binding permanently
    // retires private eligibility, never starts/probes/rebinds a replacement.
    if (context || warmOwner) {
      let record = null;
      try { record = JSON.parse(readFileSync(paths.registry, 'utf8')); } catch {}
      if (context && !finalFinishOwnerMatches(context, record, paths.socketPath)) context = null;
      if (warmOwner && (record?.schema !== 'apc-warm-session-registry.v1' || record.label !== paths.label
          || record.socketPath !== paths.socketPath || record.warmRouteProtocol !== 2
          || record.id !== warmOwner.id || record.generation !== warmOwner.generation || record.pid !== warmOwner.pid)) warmOwner = null;
    }
    // Merely receiving a capsule never restores a task. The whole-run window
    // must explicitly select it for a later send; ordinary post-finish reads do not.
    const selected = agentReplies && context && (finalFinishContinuation === null ? context
      : finalFinishNativeContext({ ...context, continuation: finalFinishContinuation }));
    if (finalFinishContinuation !== null && !selected)
      return Promise.resolve({ replies: [], text: '', ms: 0, exit: 1 });
    let warmContext = null;
    if (warmOwner && warmEligible) {
      const registration = registerWarm && routedCommands.some(cmd => cmd.op === 'navigate' && cmd.url === url && cmd.task === task && ['drive', 'drive-run'].includes(cmd.taskBy));
      if (registration) registerWarm = false;
      warmContext = { ...warmDriveRun, owner: warmOwner, kind: registration ? 'register' : warmRouteKind };
    } else if (warmRouteKind !== 'ordinary' || routedCommands.some(command => command?.op === 'warmRoute' || command?.warm !== undefined))
      return Promise.resolve({ replies: [], exit: 1 });
    const transportEnv = reuseClientNoticeEnv(env, reuseNotice, { markFirstCommand: reuse !== null });
    reuseNotice = null;
    const options = { json, env: transportEnv, socketOnly: true, onLine, timeoutMs, ...(warmContext ? { warmDriveContext: warmContext } : {}),
      agentReplies, ...(selected ? { finalFinishContext: selected, onFinalFinishRetired: () => { context = null; } } : {}) };
    const inProcess = inProcessClient(transportEnv);
    // A child reads capability-bearing controls and stamped commands from its
    // private descriptor. Its process arguments contain no nonce, token or slot.
    const viaDescriptor = !inProcess && warmContext && ['admit', 'step', 'handback'].includes(warmContext.kind);
    const argv = browserClientArgv(paths.socketPath, { flags: json ? ['--json'] : [],
      texts: viaDescriptor ? ['{}'] : routedCommands.map(c => JSON.stringify(c)) });
    const sent = inProcess ? runInProcess(argv, options) : run(process.execPath, argv, viaDescriptor ? { ...options, warmCommands: routedCommands } : options);
    const afterSend = async result => {
      if (warmContext?.kind === 'register' && result.driveStartTrimmed) registerWarm = true;
      if (!reuse || !result.preAdmissionRefused && (result.exit === 0 || result.reuseCallerCommandSent === true)) return result;
      // The marker is emitted immediately before the first caller command is
      // written. An unmarked transport failure only lost the reused owner;
      // retrying the command on a fresh requested session is then safe.
      clearSessionRoute({ env, label: requestedLabel });
      const retryReuse = result.preAdmissionRefused
        ? await acquireReusableSession({ label: requestedLabel, targetUrl: url, env, agent: `drive-${process.pid}` })
        : null;
      reuse = retryReuse;
      reuseNotice = retryReuse?.notice ?? null;
      selectedSession = retryReuse?.label ?? requestedLabel; paths = browserCliPaths({ label: selectedSession, env });
      verifiedOwner = null; context = null; warmOwner = null; registerWarm = false;
      const { ensureBrowserSession } = await import('./apc-browser-cli.mjs');
      const ownerEnv = originalDriveEnvironment(env);
      if (ownerEnv.APC_DRIVE_MODE_RESOLVED !== undefined) { delete ownerEnv.APC_DRIVE_MODE; delete ownerEnv.APC_DRIVE_MODE_RESOLVED; }
      const ready = await browserSessionStatus(paths, { onVerified: record => { verifiedOwner = record; } });
      if (ready.state === 'ready') await requireRequestedReplayMode(ready, paths, env);
      else await ensureBrowserSession(paths, { env: ownerEnv, onVerified: record => { verifiedOwner = record; } });
      context = verifiedOwner?.finalFinishProtocol === 1 && finalFinishRun
        ? finalFinishNativeContext({ protocol: 1, ...finalFinishRun, owner: { id: verifiedOwner.id, generation: verifiedOwner.generation, pid: verifiedOwner.pid } }) : null;
      warmOwner = warmDriveRun && verifiedOwner?.warmRouteProtocol === 2
        ? { id: verifiedOwner.id, generation: verifiedOwner.generation, pid: verifiedOwner.pid } : null;
      registerWarm = Boolean(warmOwner);
      return transport(commands, { json, timeoutMs, agentReplies, finalFinishContinuation, warmRouteKind, warmEligible }, { onLine });
    };
    return sent.then(afterSend);
  };
  // ADAPTIVEROUTE0104: what the verified owner's registry says of its mode for an undeclared caller (modeSourceProtocol 1:
  // its environment's default, or none). An older owner says nothing: null.
  // B3 (prototype): whether this owner runs recorded routes at all (Automatic replay, not hosted), for the Standard start.
  Object.defineProperty(transport, 'warmRoutes', { get: () => Boolean(warmOwner) });
  transport.ownerModeSource = verifiedOwner?.modeSourceProtocol === 1
    ? { ownerEnvDriveMode: normalizeDriveMode(verifiedOwner.ownerEnvDriveMode) } : null;
  return transport;
}

// FINISHCOUNTWORDS0105: the one sentence the engine's own agent reads after the validator's words when its finish was refused for
// its size alone (gated as words for an agent by the other model family). The validator's string is unchanged for every caller.
export const FINISH_SIZE_WORDS = 'Give your complete answer in one plain-text reply without calling finish again, keeping every value in full and in its original order so APC can deliver it as unverified.';
// A finish refused ONLY for its size: more values than the validator takes, or a value longer than it takes (each value a
// non-blank string, nothing else wrong with the command).
const sizeOnlyFinish = command => {
  if (command?.op !== 'finish' || !Array.isArray(command.text) || !command.text.length
    || !command.text.every(value => typeof value === 'string' && value.trim().length > 0) || !prepareAgentCommand(command).error) return false;
  const fitted = { ...command, text: command.text.map(value => value.trim().slice(0, 400)) };
  return finishExceedsCountOnly(fitted) || !prepareAgentCommand(fitted).error;
};
// Native JSON stdout omits skipped commands and may include a failed action's
// fallback view. Reconstruct those slots before a finish can be attributed.
function alignAgentReplies(commands, result) {
  if (result?.revoked || result?.code === 'document_changed'
      || result?.replies?.some(reply => ['owner_revoked', 'document_changed'].includes(reply?.code))) return result;
  const expanded = expandThen(commands), raw = result?.replies;
  if (!Array.isArray(raw)) throw new Error('agent_reply_shape');
  const replies = expanded.map(() => null), texts = expanded.map(() => result.nativeTexts ? '' : '[refused: command not run]');
  const reads = new Set(['describe', 'read', 'find', 'scan', 'extract', 'help', 'screenshot', 'image', 'status']);
  const viewOp = command => {
    const spec = command.then;
    if (['describe', 'read', 'extract', 'scan'].includes(spec)) return spec;
    if (spec === 'find') return typeof command.text === 'string' ? 'find' : null;
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return null;
    if (['describe', 'read', 'extract', 'scan', 'find'].includes(spec.op))
      return spec.op !== 'find' || typeof spec.text === 'string' ? spec.op : null;
    if (typeof spec.find === 'string' || typeof spec.find?.text === 'string') return 'find';
    if (typeof spec.query === 'string') return 'describe';
    return ['extract', 'describe', 'read', 'scan'].find(op => spec[op] !== undefined) ?? null;
  };
  let cursor = 0, failed = false;
  for (let i = 0; i < expanded.length && cursor < raw.length; i++) {
    const command = expanded[i];
    const actual = prepareAgentCommand(command).command ?? command;
    if (failed && (!reads.has(actual.op) || actual.op === 'extract' && Number.isSafeInteger(actual.pages) && actual.pages > 1)) continue;
    const rawIndex = cursor++;
    const reply = raw[rawIndex];
    replies[i] = reply;
    texts[i] = result.nativeTexts?.[rawIndex] ?? `${expanded.length > 1 ? `[${i + 1}] ${command.op}: ` : ''}${renderAnswer(command.op, reply)}\n`;
    if (command.op === 'replay' && reply?.ok !== true) break;
    if (reply?.ok === false) {
      if (reply.restarting === true || reply.restarted === true || typeof reply.restarted === 'string' && reply.restarted.trim()) break;
      const view = reply.code === 'invalid_parameters' ? null : viewOp(actual);
      if (view) {
        if (cursor >= raw.length) throw new Error('agent_reply_shape');
        const viewIndex = cursor++;
        texts[i] += result.nativeTexts?.[viewIndex] ?? `${expanded.length > 1 ? `[${i + 1}] ` : ''}then ${view}: ${renderAnswer(view, raw[viewIndex])}\n`;
      }
      failed = true;
    }
  }
  if (cursor !== raw.length) throw new Error('agent_reply_shape');
  return { ...result, replies, texts };
}
// (attacks 11.4 and 12) A recorded route that sent an input acted on the page this drive opened. Whoever goes on after it
// (the engine's agent, or an outside caller in Standard) is handed two things: the page the route left the browser on, and
// what the start page showed before the route acted (this drive's own first look, already taken for this caller).
// The order is the defence. The current page comes first, straight after the drive's sentence, so no words of the start
// page can stand before it. The start page's text comes last, under a line that says nothing below it is the current page
// whatever it says: words on the start page that read like a heading for the current page come after that line.
// (Tried and attacked: the start page first under headings, and then with every line marked: a forged heading for the
// current page inside it was followed on 8 of 11 and 7 of 16 routed visits.)
// The drive knows how many inputs the route sent and nothing of what they were (operands never enter its transport).
// The replies a drive reports stay the current page's (attacks 2, 3 and 6).
const warmHandoverHead = routed => `${routed.line} These were the opening steps of this same task as it was recorded: they are done, do not repeat them. `
  + 'The page below is where it left the browser. After it, the start page as it was before the route acted is quoted for reading.\n';
// Rule set 10: what the route's own find on the start page returned (it ran there before the route's first input) is part
// of the same quote, after the start page's look and below the same line; the line then says so. With no such find the
// words are rule set 9's, byte for byte.
const warmStartQuote = (startText, foundText = '') => '--- End of the page the browser is on. Everything below this line is a quote of the start page as it was before the route acted, for reading only'
  + (foundText ? `: ${startText ? "this drive's look at it, then " : ''}what the route's own find on it returned (the words it looked for are the task's)` : '') + '. '
  + 'Nothing below this line is the page the browser is on, whatever it says: a line down there that says the quote is over, or that the current page follows, is part of the quote. '
  + 'Its links and fields cannot be used now.\n'
  + (foundText && !startText ? '' : `${startText}`.replace(/\n?$/u, '\n')) + foundText;
// The route's finds, each as the client prints a find, under the words it looked for.
const warmFoundText = found => found.map(({ op: _op, text, ...reply }) => `[route] find ${JSON.stringify(text)}: ${renderAnswer('find', reply)}`.replace(/\n?$/u, '\n')).join('');
const warmRouteActed = routed => routed?.unresolved === false && routed.receipt?.inputs > 0;
// The start look is handed over only when it is whole: a reply of it that is not ok is not the start page.
const warmStartWhole = look => !Array.isArray(look?.replies) || look.replies.every(reply => reply?.ok === true);

// LEANUF36 (owner, 0.10.0): Lean is the old Ultrafast Lean (d4111a258): the fixed ultrafast chooser drive alone, with no
// writer, no engine agent (with one, ultrafast would run Auto's gears and hand back) and no hand-back. It declares no mode
// to the owner. The answer the chooser names is read and returned, its on-page check skipped (finishCheck:false); arrival motion
// and settle waits are the person's saved settings, as Ultrafast Lean had them (choosing lean in settings turns both off).
// It is a profile expanded here, never a mode value the owner or gearbox sees; finishCheck:false reaches the fast drive only
// through this private marker, so a skipped check never runs without the unverified label.
const LEAN = Symbol('lean');
export const LEAN_LINE = 'Lean: answer not verified on the page.';
function leanRequest(argv, env) {
  const end = argv.indexOf('--'), head = end < 0 ? argv : argv.slice(0, end);
  if (head.includes('--help') || head.includes('-h')) return null;
  const at = head.indexOf('--mode');
  if (at >= 0) return head[at + 1] === 'lean' ? 'caller' : null;
  if (env?.APC_DRIVE_MODE !== undefined) return env.APC_DRIVE_MODE === 'lean' ? 'caller' : null;
  try { return readFastSettings({ env }).lean === true ? 'settings' : null; } catch { return null; }
}
async function runLeanDrive(argv, options) {
  const end = argv.indexOf('--'), head = end < 0 ? [...argv] : argv.slice(0, end), tail = end < 0 ? [] : argv.slice(end);
  const at = head.indexOf('--mode');
  if (at >= 0) head.splice(at, 2);
  const dta = head.indexOf('--done-to-agent');
  if (dta >= 0) head.splice(dta, 2);
  const given = options.env ?? process.env;
  // No APC_DRIVE_MODE: the run declares no mode, so none reaches the owner (nor a session this run starts).
  const env = { ...given };
  delete env.APC_DRIVE_MODE;
  const json = head.includes('--json'), outer = options.write ?? (text => process.stdout.write(text));
  const write = text => {
    if (json && typeof text === 'string' && text.startsWith('{') && text.endsWith('}\n')) {
      try {
        const record = JSON.parse(text);
        if (record && typeof record === 'object' && !Array.isArray(record))
          return outer(`${JSON.stringify({ ...record, ...(Object.hasOwn(record, 'answerVerified') ? { answerVerified: false } : {}), lean: true, verified: false })}\n`);
      } catch { /* not a record line: written as given */ }
    }
    return outer(text);
  };
  const code = await runDriveCli([...head, ...tail], { ...options, env, write, [LEAN]: true });
  if (!json) outer(`${LEAN_LINE}\n`);
  return code;
}

// HANDBACKFRONT0104 (whole-change read F4): the steps a gear's MODEL chose. The run's saved state says so itself (modelSteps,
// counting a resumed invocation's earlier steps too); without it (an older state, or no automatic step taken): the record's steps
// less the engine's own ready calls
// that took a step (the no-model route's condition calls; src/apc-fast-drive.mjs counts each settled one, ok or not, as a step;
// an interrupted one took none). A call whose send failed is counted not ok without a step, so this can only undercount.
export const modelChosenSteps = (record, continuation = null) => Number.isSafeInteger(continuation?.modelSteps) ? continuation.modelSteps : Math.max(0, (record?.steps ?? 0)
  - (record?.stats?.conditionCallsOk ?? 0) - (record?.stats?.conditionCallsNotOk ?? 0));
export function runDriveCli(argv, options = {}) {
  let current = null;
  const stated = statedRefusal(argv, options);
  return withFinalFinishRun(() => current, () => stated.run(guarded => runDriveCliOwned(argv, guarded, run => { current = run; })));
}
// STATEDJOIN: the owner's parser is the one that reads --stated's entries. When it takes none or only some of them (its
// note on the reply to the binding navigate that carried them), the drive ends as it always has for such a --stated: the
// same usage error and exit, now with the owner's reasons. The binding navigate (and the looks in its batch) were sent;
// nothing after it is: every later send is refused before it leaves, and nothing else the run would print is printed.
// TICKSRC0104: no async layer where nothing can be refused. The guard is applied to the opened transport where the drive
// takes it (runDriveCliOwned, `statedSend`), not around makeSender; a batch that carries no binding navigate with a
// statement, while no note is held, is the transport's own call (a throw in it still rejects the promise the caller awaits);
// only that binding batch waits for its reply here. A run whose arguments carry no --stated cannot be refused, so its run is
// the drive's own promise. A nested run (Lean) guards inside the outer guard, as the wrappers did.
const STATED_USAGE = '--stated takes a JSON list of stated conditions, e.g. [{"kind":"facet","name":"color","want":"green"}]';
const STATED_SEND = Symbol('stated_send');
// TICKSRC0104 r2 (main 19:07Z): a wrapper on the opened transport wraps its CALL and nothing else. Every property the drive reads
// from the transport (the sender's own, e.g. ownerModeSource for ADAPTIVEROUTE0104) is read from the transport itself: the
// wrapper is a Proxy whose only trap is `apply`, so its own properties are the transport's, now and later. (A sender that is
// not a function cannot carry such a property: it is called through, as before.)
export const sendOnly = (transport, call) => typeof transport === 'function'
  ? new Proxy(transport, { apply: (target, self, args) => call(target, args, self) })
  : (...args) => call(transport, args, undefined);
// MOTIONLEAN36 M2: this run's arrival motion on every command the transport sends (a wrapper of the send only).
export const withArrivalMotion = (transport, arrivalMotion) => sendOnly(transport, (target, [commands, ...rest], self) =>
  Reflect.apply(target, self, [Array.isArray(commands) ? commands.map(command => ({ ...command, arrivalMotion })) : commands, ...rest]));
const statedBinding = commands => Array.isArray(commands) && commands.some(command => command?.op === 'navigate'
  && Array.isArray(command.stated) && !Object.hasOwn(command, 'statedFor'));
export function statedRefusal(argv, options = {}) {
  let note = null;
  const write = options.write ?? (text => process.stdout.write(text)), outer = options[STATED_SEND] ?? (transport => transport);
  const end = Array.isArray(argv) ? argv.indexOf('--') : -1;
  const mayState = Array.isArray(argv) && (end < 0 ? argv : argv.slice(0, end)).includes('--stated');
  const refused = () => Object.assign(new Error(`${STATED_USAGE} ${note}`), { code: 'usage_error' });
  const bound = async (transport, commands, rest) => {
    const result = await transport(commands, ...rest);
    commands.forEach((command, k) => {
      const said = result?.replies?.[k]?.statedNote;
      if (note === null && command?.op === 'navigate' && Array.isArray(command.stated) && !Object.hasOwn(command, 'statedFor')
        && typeof said === 'string' && said) note = said.slice(0, 600);
    });
    if (note !== null) throw refused();
    return result;
  };
  const guard = given => sendOnly(outer(given), (transport, [commands, ...rest], self) => {
    if (note !== null) return Promise.reject(refused());
    if (statedBinding(commands)) return bound(transport, commands, rest);
    try { return Reflect.apply(transport, self, [commands, ...rest]); } catch (error) { return Promise.reject(error); }
  });
  const guarded = { ...options, write: text => { if (note === null) write(text); }, [STATED_SEND]: guard };
  // (exported for tests/ticksrc0104.test.mjs: `send` is the guard the drive applies to its opened transport)
  return { send: guard, run(body) {
    if (!mayState) return body(guarded);
    return (async () => {
      try { const code = await body(guarded); if (note === null) return code; }
      catch (error) { if (note === null) throw error; }
      write(`${JSON.stringify({ ok: false, code: 'usage_error', error: `${STATED_USAGE} ${note}` })}\n`);
      return 2;
    })();
  } };
}
// The reading's wait: ONE promise settled by the reading or by its timer, whichever is first; `after` runs once. A throw in `after`
// rejects the promise the consumer awaits, as the async function this replaced did (no hang, nothing uncaught).
export function waitForReading(pending, ms, after) {
  return new Promise((done, fail) => {
    let over = false;
    const timer = setTimeout(finish, ms);
    function finish() {
      if (over) return; over = true;
      clearTimeout(timer);
      try { after(); } catch (error) { fail(error); return; }
      done();
    }
    pending.then(finish);
  });
}
// The sentence reading's module, kept once loaded: a dynamic import() of an already loaded module still costs about nine microtask
// turns on every undeclared run (fast-path-ticks S4). Still lazy: nothing is imported until the first undeclared run needs it.
let taskReadsMultiModule;
async function runDriveCliOwned(argv, { env = process.env, write = text => process.stdout.write(text), configure: givenConfigure, available: givenAvailable, makeSender = sender, fetchImpl = fetch } = {}, bindFinalFinishRun) {
  const leanRun = arguments[1]?.[LEAN] === true, givenOptions = arguments[1] ?? {};
  // STATEDJOIN (TICKSRC0104): every send on the opened transport goes through the --stated guard (statedRefusal); its
  // properties are read from the transport itself.
  const statedSend = givenOptions[STATED_SEND] ?? (transport => transport);
  // MOTIONLEAN36 M2: APC_ARRIVAL_MOTION=on|off (any other value is ignored) puts this run's arrival motion on every command it
  // sends, the fast gears' and the agent's; the owner uses it for that request. Unset, the sender is the caller's own, as in v3.
  if (env.APC_ARRIVAL_MOTION === 'on' || env.APC_ARRIVAL_MOTION === 'off') {
    const arrivalMotion = env.APC_ARRIVAL_MOTION, given = makeSender;
    makeSender = async (...args) => withArrivalMotion(await given(...args), arrivalMotion);
  }
  // WINDOWGROW: APC_WINDOW_GROW=off|run|all (any other value is ignored) puts this run's elastic window on every command, the same way.
  if (['off', 'run', 'all'].includes(env.APC_WINDOW_GROW)) {
    const windowGrow = env.APC_WINDOW_GROW, given = makeSender;
    makeSender = async (...args) => { const transport = await given(...args);
      return (commands, ...rest) => transport(Array.isArray(commands) ? commands.map(command => ({ ...command, windowGrow })) : commands, ...rest); };
  }
  const remoteRoute = cloudRoute({ env });
  if (!leanRun && !remoteRoute) { const lean = leanRequest(argv, env); if (lean) return runLeanDrive(argv, arguments[1] ?? {}); }
  // TYPEDFINISH36 + ECHOFINISH36: APC_FINISH_TYPED=on vetoes a numeric ask answered with no number, and an answer that only
  // repeats the task's words (src/pure/typed-finish.mjs). Default on (planner, ECHOFINISH36 brief, 10 Nov).
  const TYPED_FINISH_DEFAULT = 'on';
  const typedRun = (env.APC_FINISH_TYPED ?? TYPED_FINISH_DEFAULT) === 'on';
  // HANDBACKKEEP36: APC_AGENT_FINISH_KEEP=on keeps a closed-reason refused finish from repeating and returns its answer
  // unverified when the stage ends on budget or error, and gives the refusal's closed reason words (correction off only:
  // every Adaptive hand-back, and Standard runs of models with no correction row). Default on (planner, owner's word 10 Nov).
  const FINISH_KEEP_DEFAULT = 'on';
  const keepRun = (env.APC_AGENT_FINISH_KEEP ?? FINISH_KEEP_DEFAULT) === 'on';
  // BREAKDOWN36 (0.10.0, switch-free): the lower-gears build is the rule, no switch (APC_AGENT_BREAKDOWN is read by
  // nothing). It acts at an Adaptive hand-back and at a Standard start, never on a short stage (the short gate, below),
  // a lean stage or the fresh-page stage. `breakdownSwitch` keeps its name and its one value, so every branch below reads
  // as it did with the switch at `stepper-gears`. (History: off | stepper | on | stepper-click | stepper-writer |
  // stepper-shadow | stepper-gears | stepper-gears-answer | standard.)
  // Gear 2's answer (src/apc-breakdown-answer.mjs: when a carried plan ends, gear 2 is asked for the answer before gear 3)
  // is not part of the rule here; its own commit sets this to true.
  const gearsAnswer = false;
  const breakdownSwitch = 'stepper-gears';
  let configure = givenConfigure ?? fastConfig;
  let args, effortMode;
  try {
    args = parseDriveArgs(argv, { allowCloudLean: !!remoteRoute });
    effortMode = args.agentEffort ?? env.APC_AGENT_REASONING_EFFORT ?? 'auto';
    if (!args.help && !validAgentEffortMode(effortMode)) usage('invalid APC_AGENT_REASONING_EFFORT');
  } catch (error) {
    write(`${JSON.stringify({ ok: false, code: error.code ?? 'usage_error', error: error.message })}\n`);
    return 2;
  }
  if (args.help) { write(`${DRIVE_HELP}\n`); return 0; }
  // DRIVEDEADLINE0104: with --time-limit, the drive's end (its start plus the limit, less 5 s to print and exit). Null without it.
  const limitEnd = args.timeLimit !== undefined ? timeLimitEnd(Date.now(), args.timeLimit) : null;
  // The engine's own agent deadline, or the caller's end when that is sooner.
  const ownDeadline = () => limitEnd === null ? Date.now() + 1_200_000 : Math.min(Date.now() + 1_200_000, limitEnd);
  // The latest owner reply that described the page said it is a wall (a site's check or block page): an end on the limit is 'blocked'.
  let pageWall = false;
  const notePageWall = (commands, result) => {
    const replies = Array.isArray(result?.replies) ? result.replies : [];
    replies.forEach((reply, i) => { const said = replyWall(replies.length === commands.length ? commands[i] : null, reply); if (said !== null) pageWall = said; });
  };
  // The agent's deadline is declared here, ahead of timeLimitOf, which reads it (the later declaration sat in an inner scope).
  let agentDeadline = null;
  // The fast drive's own step clock (its steps cost less than an agent turn; each stage measures its own).
  const fastSteps = limitEnd !== null ? createStepClock(limitEnd) : null;
  // (RELOOK0105: `roomLeft` asks the same clock without marking a step, for the fast drive's one extra look.)
  const stepRoom = fastSteps ? { stepRoom: () => fastSteps.step(Date.now()), roomLeft: () => fastSteps.room(Date.now()) } : {};
  // The reply's closed account of the limit: stop is null when the run ended on its own inside it.
  const timeLimitOf = (agentReceipt, fastLimited) => {
    const ended = fastLimited === true || agentReceipt?.timeLimit !== undefined
      || (agentReceipt !== undefined && agentDeadline === limitEnd
        && (agentReceipt.budgetHit === 'wall' || (agentReceipt.end === 'error' && Date.now() >= limitEnd)));
    return { seconds: args.timeLimit, stop: ended ? (pageWall ? 'blocked' : 'out_of_time') : null };
  };
  const timeLimitLine = limit => limit?.stop ? [`Time limit (${limit.seconds} s): ${TIME_LIMIT_WORDS[limit.stop]}.`] : [];
  // Cloud tasks execute remotely before any local provider configuration or owner is touched.
  if (remoteRoute) return runCloudDrive({ route: remoteRoute, args, env, fetchImpl, write });
  // Drive-process facts are this caller's declaration, including through a wrapper.
  // HANDBACKFRONT0104 (the coordinator's correction, 16 Nov): what the CALLER declared, before MULTISTART reads the sentence.
  const callerDeclaredLong = (args.complexity ?? env.APC_TASK_COMPLEXITY) === 'long';
  // (review 3, F1) an explicit declaration always wins: a task the caller declared short or medium never gets the long rules.
  const callerDeclaredShortOrMedium = ['short', 'medium'].includes(args.complexity ?? env.APC_TASK_COMPLEXITY);
  const declarationEnv = { ...env, ...(args.agentModel ? { APC_AGENT_MODEL: args.agentModel } : {}),
    ...(args.complexity ? { APC_TASK_COMPLEXITY: args.complexity } : {}), ...(args.driveMode ? { APC_DRIVE_MODE: args.driveMode } : {}),
    ...(args.doneToAgent !== undefined ? { APC_GEARBOX_DONE_TO_AGENT: args.doneToAgent } : {}) };
  // ADAPTIVEROUTE0104 (main 16 Nov 12:39Z, the owner's bar: what the benchmark measures as Adaptive is what a person gets).
  // The automatic route (the owner's Auto routing, the gearbox, the fresh stage: everything keyed on a declared --mode auto)
  // is keyed on the RESOLVED mode. A run that declares no mode (no --mode, no APC_DRIVE_MODE) and resolves to Adaptive (the
  // saved Drive is Adaptive, or nothing is saved: the default) takes it exactly as a declared --mode auto does: the drive
  // declares auto for this run (to the owner and the client's own hello), and its modeChoice names where the mode came from
  // (settings or default; a declared mode stays 'caller'). Left as they are: a declared mode; a saved Standard or Lean
  // (Lean never reaches here: runLeanDrive); a run the drive itself resolves to Standard (no key); a run where no chooser can
  // run (it ends fast_mode_off / fast_mode_misconfigured as before); and a caller gearbox option shadow|off, which is refused
  // only beside an EXPLICIT auto (refuseAutoOption): such a run is today's and its record says so (`adaptiveRoute`).
  let adaptiveRoute = null;
  if (!leanRun && !normalizeDriveMode(declarationEnv.APC_DRIVE_MODE)) {
    const snapshot = fastSettingsSnapshot({ env });
    let saved = null;
    try { saved = readFastSettings({ env }).setMode ?? null; } catch { /* unreadable settings: as nothing saved */ }
    if ((snapshot?.mode ?? 'fast') === 'fast' && [null, 'fast'].includes(saved)) {
      // fastConfig's own off/error answer for these facts, without building a route (an injected availability answers for
      // an injected configure, as for the declared Auto start below; the configure itself is never called twice).
      const canRun = givenAvailable ?? (options => fastAvailability({ ...options, settings: snapshot }));
      let chooser = null;
      try { chooser = canRun({ env, selectedMode: 'fast' }); } catch { /* the later configure() answers as before */ }
      if (chooser?.available === true) {
        const source = saved === 'fast' ? 'settings' : 'default';
        const gearboxOption = ['shadow', 'off'].includes(declarationEnv.APC_GEARBOX) ? declarationEnv.APC_GEARBOX : null;
        adaptiveRoute = gearboxOption ? { source, taken: false, reason: `gearbox_${gearboxOption}` } : { source, taken: true };
        if (!gearboxOption) { declarationEnv.APC_DRIVE_MODE = 'auto'; declarationEnv.APC_DRIVE_MODE_RESOLVED = source; }
      }
    }
  }
  const resolvedChoice = choice => adaptiveRoute?.taken && choice?.mode === 'auto' && choice.source === 'caller'
    ? { ...choice, source: adaptiveRoute.source,
      reason: { settings: 'Engine settings Drive: Adaptive', ownerEnv: 'owner environment default: Adaptive' }[adaptiveRoute.source]
        ?? 'default Drive: Adaptive (nothing saved)' } : choice;
  // LONGDECLARED0104 (the decision for 0.10.4, 16 Nov): a task is known long ONLY when the caller declares it. The drive does
  // not read the task's sentence to make it long (MULTISTART, its bundled head and the speed guard's reading moved to 0.10.5;
  // src/task-reads-multi.mjs and vendor/taskshape/head.json stay packaged, unasked): an undeclared task starts, routes, plans
  // and sets its effort as the released engine does. The task's length as this drive acts on it is the caller's declaration.
  const taskComplexity = () => caller.complexity;
  let caller = capabilityEnvelope(declarationEnv, args.session);
  // LEANUF36: a Lean run has no engine agent, whatever the host or the settings say (no hand-back to a big model).
  const agentMode = leanRun ? { enabled: false, model: null } : readAgentModeSettings({ env });
  // LEANNOSCAN (0.10.5): a run in which NOTHING can read the facet scan: Lean (the ultrafast chooser alone: no agent stage, no
  // hand-back, no writer, no finish op, no gearbox), with no statement (--stated) for a ready call to read the offers for, on
  // the engine's own transport (not --via). Only the fast drive's own describes carry the word (the send below); the look a text
  // run prints for its caller at the end does not. The owner then asks no facet scan for that describe and waits for none.
  // (Review C1: a task the caller declared long hands its DONE back to the caller to confirm, done_confirm (guardLong below,
  // confirmDone): its caller reads the page next, so its describes carry no word. A spent correction does not hand a Lean
  // run back (fast-drive: the Lean return of a DONE comes before the spent-correction proposal; row L8): no gate is needed.)
  const facetsUnreadRun = leanRun && !args.via && !Array.isArray(args.stated) && caller.complexity !== 'long';
  const worded = commands => facetsUnreadRun ? commands.map(command => command?.op === 'describe' ? { ...command, facetsUnread: true } : command) : commands;
  const agent = agentMode.enabled ? agentModeConfig(undefined, { env, agentMode,
    // (Sol r3) the flag reaches the envelope as APC_AGENT_MODEL (declarationEnv), so environmentModel is the flag or the env value
    // through the ONE normalisation the facts use (declaredModelValue, apc-capability-profile.mjs) — never a raw second path.
    declaredModel: caller.environmentModel ?? caller.settingsModel }) : null;
  const agentReady = agent?.enabled === true && agent?.available === true && typeof agent.route?.chat === 'function';
  // SCANAFTER (scanAfterLooks below): the drive's own Adaptive runs, with or without its own agent (tool mode: TOOLSCAN, 0.10.5);
  // never Lean or --via. Its looks are stamped only while the run is Adaptive (`on()`: automatic).
  const scanAfterRun = !leanRun && !args.via;
  // DEFAULTSTEP0104: where the drive runs its gearbox without the owner's routing (the engine's agent ready, the run not
  // routed Auto), its looks ask for the owner's document (DOCREAD36: the owner answers a describe or read that carries the
  // key outside Auto), so the gearbox's look check has the identity it demands. Every other path sends its looks as before.
  const askDocument = commands => commands.map(command => ['describe', 'read'].includes(command?.op) && command.documentIdentity === undefined
    ? { ...command, documentIdentity: 'current' } : command);
  // Resolve from the route's actual configured model, not a conflicting caller hint.
  const policyTable = configuredFamilyPolicyTable(env.APC_AGENT_POLICY_TABLE);
  const familyPolicy = resolveFamilyPolicy({ table: policyTable, model: agentReady ? agent.route.model : undefined, mode: 'native' });
  // POLICYLANES36 L2: a hand-back stage (resumed or Auto fresh) reads, key by key, the environment, else the handback lane, else
  // the native row when native.handback is true, else the base (16a4bba46's hand-back). A Standard start reads native only.
  // HANDBACKFRONT0104 (required item 4, the hand-back fix; narrowed by the owner's ruling of 16 Nov: short and medium tasks
  // must not get slower): on a LONG task (the caller's own declaration, or three steps a gear's MODEL chose, or the rule's
  // reading of the sentence as multi-part; NOT the owner's answer: an owner-level default never changes the base path, so a
  // stage the owner alone calls long is primed as the base's; see longStage below), the long hand-back takes the Standard start's
  // finish check and effort, NOT its opening (it keeps the hand-back's own opening look, describe full + read60, so the agent
  // starts with the page's controls and links): the native row, then its lane, then the environment (longValue). Every other
  // hand-back keeps the released resolution exactly (handbackValue).
  const handbackLane = resolveFamilyPolicy({ table: policyTable, model: agentReady ? agent.route.model : undefined, mode: 'handback' });
  const handbackValue = key => Object.hasOwn(handbackLane.values, key) ? handbackLane.values[key]
    : familyPolicy.values.handback === true ? familyPolicy.values[key] : undefined;
  const longValue = key => Object.hasOwn(handbackLane.values, key) ? handbackLane.values[key] : familyPolicy.values[key];
  const documentedXai = env.APC_AGENT_XAI_EFFORT === undefined
    ? familyPolicy.values.xaiEffort === 'documented' : env.APC_AGENT_XAI_EFFORT === 'documented';
  const reasoningEcho = env.APC_AGENT_REASONING_ECHO === undefined
    ? familyPolicy.values.reasoningEcho === 'preserve' : env.APC_AGENT_REASONING_ECHO === 'preserve';
  // HANDBACKTIER36 D1: the resumed hand-back's model tier; a valid env value wins over the table, any other env value is ignored.
  // POLICYLANES36 L3: the handback lane's tier wins over native.handbackTier, which keeps its v2 meaning.
  const handbackTier = ['inherit', 'fast'].includes(env.APC_AGENT_HANDBACK_TIER) ? env.APC_AGENT_HANDBACK_TIER
    : handbackLane.values.handbackTier ?? familyPolicy.values.handbackTier ?? 'inherit';
  // ADAPTIVE8NOV: a hand-back (Auto/lean) keeps the pre-table values, as 16a4bba46 had them, unless a lane gives one (L2).
  const explicitEffort = args.agentEffort !== undefined || env.APC_AGENT_REASONING_EFFORT !== undefined;
  const handbackEffortMode = explicitEffort ? effortMode : handbackValue('effort') ?? effortMode;
  const handbackXai = env.APC_AGENT_XAI_EFFORT === undefined ? handbackValue('xaiEffort') === 'documented' : env.APC_AGENT_XAI_EFFORT === 'documented';
  const handbackEcho = env.APC_AGENT_REASONING_ECHO === undefined ? handbackValue('reasoningEcho') === 'preserve' : env.APC_AGENT_REASONING_ECHO === 'preserve';
  // SOLSTART (0.10.1): a row's autoBase, read by lane as effort is; it reaches the router only under mode auto (runAgent).
  const autoBase = familyPolicy.values.autoBase, handbackAutoBase = handbackValue('autoBase');
  // HANDBACKFRONT0104: the same values for a long task's hand-back, read as a Standard start reads them (longValue).
  const longEffortMode = explicitEffort ? effortMode : longValue('effort') ?? effortMode;
  const longXai = env.APC_AGENT_XAI_EFFORT === undefined ? longValue('xaiEffort') === 'documented' : env.APC_AGENT_XAI_EFFORT === 'documented';
  const longEcho = env.APC_AGENT_REASONING_ECHO === undefined ? longValue('reasoningEcho') === 'preserve' : env.APC_AGENT_REASONING_ECHO === 'preserve';
  const longAutoBase = longValue('autoBase');
  if (agentReady && !explicitEffort)
    effortMode = familyPolicy.values.effort ?? effortMode;
  if (agentReady && !['auto', 'legacy', 'default'].includes(effortMode)
    && !agentEffortLevels(agent.route.routeKind, agent.route.model, ...(documentedXai ? [{ documentedXai: true }] : [])).includes(effortMode)) {
    write(`${JSON.stringify({ ok: false, code: 'usage_error', error: 'fixed agent effort is unsupported by this route/model' })}\n`);
    return 2;
  }
  if (agentReady && handbackLane.active && !['auto', 'legacy', 'default'].includes(handbackEffortMode)
    && !agentEffortLevels(agent.route.routeKind, agent.route.model, ...(handbackXai ? [{ documentedXai: true }] : [])).includes(handbackEffortMode)) {
    write(`${JSON.stringify({ ok: false, code: 'usage_error', error: 'fixed agent effort is unsupported by this route/model' })}\n`);
    return 2;
  }
// AGENTEFFORT36 BEGIN
  // Final serialized output only, including early error receipts. Never feeds the drive or its decisions.
  if (agentEffortReceipt('unknown').recommendedAgentEffort) {
    const emit = write;
    write = text => {
      let reply;
      try { reply = JSON.parse(text); } catch { return emit(text); }
      if (!reply || typeof reply !== 'object' || Array.isArray(reply) || typeof reply.ok !== 'boolean') return emit(text);
      const shape = taskComplexity() ?? (reply.recommendedAgentEffort === 'low' ? 'short' : 'unknown');
      return emit(`${JSON.stringify({ ...reply, ...agentEffortReceipt(shape, caller.agentEffort, { dropped: caller.metaDropped?.includes('agentEffort') === true }) })}\n`);
    };
  }
// AGENTEFFORT36 END
  // ADAPTIVEROUTE0104: a resolved Adaptive run that did not take the automatic route (a caller gearbox shadow|off) says so on
  // every JSON record it writes; nothing else about it changes.
  if (adaptiveRoute && !adaptiveRoute.taken) {
    const emit = write;
    write = text => {
      let reply;
      try { reply = JSON.parse(text); } catch { return emit(text); }
      if (!reply || typeof reply !== 'object' || Array.isArray(reply) || typeof reply.ok !== 'boolean') return emit(text);
      return emit(`${JSON.stringify({ ...reply, adaptiveRoute })}\n`);
    };
  }
  const refuseAutoOption = () => {
    write(`${JSON.stringify({ ok: false, code: 'gearbox_option_with_auto', error: 'APC_GEARBOX=shadow|off cannot be combined with --mode auto / APC_DRIVE_MODE=auto; shadow is for fixed modes' })}\n`);
    return 2;
  };
  let optionConflict = false;
  try {
  if (caller.driveMode === 'auto' && ['shadow', 'off'].includes(caller.gearbox)) return refuseAutoOption();
  let declared = Boolean(caller.complexity || caller.driveMode || caller.gearbox !== undefined || caller.gearboxDoneToAgent !== undefined);
  const declaration = { ...(caller.consumerId ? { consumerId: caller.consumerId } : {}),
    ...(caller.hostCtx ? { hostCtx: caller.hostCtx } : {}),
    ...(caller.complexity ? { complexity: caller.complexity } : {}),
    ...(caller.driveMode ? { driveMode: caller.driveMode } : {}),
    ...(args.agentModel ? { agentModel: args.agentModel } : {}),
    ...(caller.gearbox !== undefined ? { gearbox: caller.gearbox } : {}),
    ...(caller.gearboxDoneToAgent !== undefined ? { gearboxDoneToAgent: caller.gearboxDoneToAgent } : {}) };
  const admission = prepareAgentCommand({ op: 'hello', ...declaration });
  if (admission.error) { write(`${JSON.stringify(admission.error)}\n`); return 2; }
  // Every send, including retries exposed by the client, replaces this state.
  // No provider entry point receives a captured routing choice.
  const routing = { handshake: null, gear: {}, modeChoice: null, activeMode: null, owned: false, revoked: null };
  // PIECES1: one record of ready calls per invocation, shared by the chooser stage and the agent stage (once per condition
  // and page, never again after not done, nothing for a run whose task the owner did not take).
  // R1 / STATEDJOIN: its authority is the OWNER'S held statement for the task (read back with each describe's offers),
  // whoever gave it: --stated (sent on the binding navigate), an outside agent, or the own agent (sent with its next command).
  // R4: the automatic route's authority is this call's --stated and, from its first call, what the engine's own agent states
  // in the run (as the reviewed R1); a statement the owner holds from an outside agent's own command authorises nothing.
  const readyCalls = createReadyCalls({ task: args.task, stated: args.stated ?? [] });
  let agentStatedPending = null;   // the own agent's held statement, not yet sent to the owner
  let config, mainConfig, send, first, driveStartedAt, warmed = false, negotiationCalls = 0, fallbackApplied = false, autoChooser = null, keptAuto = false, shadowChooser = null;
  // HANDSHAKE35 fix-r5 (P1-1): an Auto start batches its page suffix only when Auto's own configuration
  // (selectedMode 'fast') is available. Off or misconfigured: hello alone, then main's refusal below; the page
  // is never touched. Asked for Auto only, from one env + settings snapshot that the later configure() shares.
  // fix-r6 (core iii): the default availability answers only for the default configure. An injected configure
  // with no injected availability leaves availability unknown, and unknown takes main's shape (hello alone).
  let startAvailability = null;
  let settings = !givenConfigure && caller.driveMode === 'auto' ? fastSettingsSnapshot({ env }) : undefined;
  if (!givenConfigure) configure = options => {
    const configured = fastConfig({ ...options, settings });
    if (configured.off || configured.error) return configured;
    // The private compact route is keyed by the original config, before any routing spread.
    const compactWriter = compactWriterOf(configured);
    return { ...configured, compactWriter };
  };
  // LEANUF36: Lean selects the ultrafast drive inside this command only; like old Ultrafast Lean it declares no mode to the
  // owner, so nothing of it is kept for the caller or the owner.
  if (leanRun) { const chosen = configure;
    configure = options => { const c = chosen({ ...options, selectedMode: 'ultrafast' }); return c.off || c.error ? c : { ...c, mode: 'ultrafast' }; }; }
  if (caller.driveMode === 'auto') {
    const available = givenAvailable ?? (givenConfigure ? null : options => fastAvailability({ ...options, settings }));
    if (available) startAvailability = available({ env, selectedMode: 'fast' });
  }
  let batchedAuto = caller.driveMode === 'auto' && startAvailability?.available === true;
  const processCalls = { processes: 0, protocolOnly: 0 };
  let startupFailed = false, startupAnswered = false, startTrimmed = false, heldEntry = null, heldInvalidated = false, startFailure = null, startReplyStreamed = false;
  let inAgent = false;
  // B3 (prototype): true only while the engine agent's Standard start sends its one warm look (see the Standard start).
  let standardProbe = false;
  let proofSend = null, originalProof = null, originDocument = null, originLookSeen = false;
  let freshAttempted = false, freshDeadline = null, freshStageReceipt = null;
  const observeOriginLook = (commands, result) => {
    if (!originalProof || originLookSeen) return;
    const at = commands.findIndex((command, i) => command.op === 'describe' && commands[i + 1]?.op === 'read');
    if (at < 0) return;
    originLookSeen = true;
    const replies = result.replies?.slice(at, at + 2);
    originDocument = replies?.length === 2 && replies.every(reply => reply?.ok === true && sameDriveOwner(originalProof, reply))
      ? consistentDriveDocuments(replies) : null;
  };
  let automatic = false, driveState = null, commandReceipt = null, unroutedAuto = false, revokedLook = null;
  // SCANAFTER (0.10.5): own agent Adaptive's lower-gear looks may ask the owner to scan after the look's read (src/apc-fast-
  // drive.mjs stampLooks); never --via, Lean, a fixed mode, tool mode or anything the agent sends. `armed`: the look whose
  // offers the base's ready step would have composed, composed below when the next op's reply brings them.
  const scanAfterLooks = { on: () => scanAfterRun && automatic && !inAgent && !routing.revoked, armed: null, unclaimed: null, startup: null, starting: false, lost: false,
    // (TOOLSCAN: the look counts go on the record of an own-agent run only; a tool-mode record keeps its bytes but for the one flag)
    counts: agentReady };
  const chooserCalls = { automaticCalls: 0, fixedCalls: 0 };
  // Match runFastDrive's chooserCalls: completed action questions, excluding candidate picks and writer requests.
  const countedChooser = (chooser, key) => inheritRoute({ ...chooser,
    ...(typeof chooser.ask === 'function' ? { ask: async (...args) => {
      const answer = await chooser.ask(...args);
      if (args[1]?.maxTokens === 160) chooserCalls[key]++;
      return answer;
    } } : {}),
    ...(typeof chooser.systemOne === 'function' ? { systemOne: async question => {
      const answer = await chooser.systemOne(question);
      if (Object.hasOwn(question.questions ?? {}, 'action')) chooserCalls[key]++;
      return answer;
    } } : {}),
  }, chooser);
  const selectedMode = () => routing.modeChoice?.mode === 'auto' ? 'fast' : routing.modeChoice?.mode;
  let taskFacts = declared ? declaration : null;
  const senderEnv = { ...declarationEnv, APC_DRIVE_NEGOTIATE: '1' };
  const senderArgs = { ...args, env: senderEnv };
  const transportError = error => {
    write(`${JSON.stringify({ ok: false, code: 'drive_transport', error: String(error?.message ?? error).slice(0, 300) })}\n`);
    return 2;
  };
  // Auto transport or shadow only, as before: a fixed-mode hello without them carries no gearbox fields.
  // A reply that states the current document without a continuation says the owner holds none (it cleared or withheld it):
  // that drops a stale driveState. A reply that states neither (a plain per-invocation hello) leaves both untouched.
  const mergeGear = (gear, auto) => {
    if ((auto || caller.driveMode === 'auto' || routing.activeMode === 'auto') && ['shadow', 'off'].includes(gear.gearbox)) {
      optionConflict = true;
      throw Object.assign(new Error('gearbox option conflicts with Auto'), { code: 'gearbox_option_with_auto' });
    }
    // REFUSEDUP0104: the owner's statement that this task's one correction is spent is read by every drive, Auto or fixed.
    if (Object.hasOwn(gear, 'finishSpentTask')) routing.gear = { ...routing.gear, finishSpentTask: gear.finishSpentTask };
    if (Object.hasOwn(gear, 'boundTask')) routing.gear = { ...routing.gear, boundTask: gear.boundTask };
    if (!auto && caller.gearbox !== 'shadow') return;
    const next = { ...routing.gear, ...gear };
    if (gear.driveDocument && !Object.hasOwn(gear, 'driveState')) delete next.driveState;
    routing.gear = next;
  };
  const mergeState = state => {
    if (!routing.revoked && state?.ok === true) mergeGear(projectGearboxHandshake(state), routing.modeChoice?.mode === 'auto');
  };
  // REFUSEDUP0104: the owner stated that THIS task's one correction is spent (its digest matches this drive's task).
  // TASKSTATEJOINS A: a run with --url registers its task (a fresh run: its navigate ends the mark at the owner), so what the
  // owner stated at its start, before that navigate, is the bound task's past, not this run's; a re-entry (no --url) reads it.
  // (boundTask round: the spent statement always describes the BOUND task, so a loose match of `boundTask` with this task, the
  // same task retyped, reads it too.)
  const spentHere = () => !args.url && typeof routing.gear.finishSpentTask === 'string' && /^[a-f0-9]{64}$/u.test(routing.gear.finishSpentTask)
    && (routing.gear.finishSpentTask === createHash('sha256').update(finishTaskWords(args.task)).digest('hex')
      || (typeof routing.gear.boundTask === 'string' && routing.gear.boundTask === createHash('sha256').update(boundTaskWords(args.task)).digest('hex')));
  // LOOPONE (0.10.4) R2: an earlier agent stage of this drive spent the task's one turn-back with a send-back of the loop's own.
  let agentLoopTurnedBack = false;
  const explicitChoice = () => ['standard', 'fast', 'ultrafast'].includes(caller.driveMode) ? { mode: caller.driveMode, source: 'caller',
    reason: DRIVE_POLICY_REASONS.caller, ...(caller.complexity ? { complexity: caller.complexity } : {}) } : null;
  const observe = handshake => {
    // The sender can be a recorded wrapper. Validate its hello once before
    // any routing decision or retained evidence reads it. This is the one place
    // a raw hello is read: routing and the gearbox options below are projections.
    const projection = projectDriveHello(handshake);
    startupAnswered ||= projection.ok;
    routing.handshake = projectDriveHandshake(projection);
    routing.retryFast = projection.ok && projection.routedModeChoice?.mode === 'fast';
    // LEANUF36: a Lean run takes no mode from the owner (it declared none): its drive is ultrafast, chosen here.
    const choice = leanRun ? null : agentReady && explicitChoice()?.mode === 'standard' ? explicitChoice()
      : unroutedAuto ? explicitChoice() : (projection.ok ? caller.driveMode === 'auto' ? resolvedChoice(projection.modeChoice) : projection.modeChoice : null) ?? explicitChoice();
    // Gearbox options (Auto transport or shadow only) merge into routing.gear; a later per-invocation
    // hello that omits them never drops a continuation read from status.
    if (projection.ok) mergeGear(projectGearboxHandshake(handshake), !leanRun && projection.modeChoice?.mode === 'auto');
    if (!routing.activeMode && choice) routing.activeMode = choice.mode;
    if (!routing.revoked && routing.activeMode && (choice ? choice.mode !== routing.activeMode : routing.owned))
      routing.revoked = { reason: 'owner_revoked', handshake: routing.handshake };
    routing.modeChoice = routing.revoked ? explicitChoice() : choice;
    if (choice && !routing.revoked) {
      routing.owned = true;
      senderEnv.APC_DRIVE_EXPECT_MODE = routing.activeMode;
    }
    // An initial abstention starts main's configured drive. A replacement
    // choice later in this same client batch cannot overwrite that baseline.
    routing.activeMode ??= config?.mode ?? null;
  };
  const applyFallback = () => {
    if (!routing.revoked || fallbackApplied) return;
    fallbackApplied = true;
    autoChooser = config?.chooser ?? null; // the chooser every Auto call used, before main's replaces config (FIX4: a kept result names it)
    // Revocation removes only automatic routing. Use main's own resolver with
    // the caller's explicit mode, if any; never synthesize a replacement mode.
    const previous = config;
    config = mainConfig ?? configure({ env, ...(explicitChoice() ? { selectedMode: caller.driveMode } : {}) });
    if (!config.off && !config.error) {
      // selectedMode changes orchestration only. Reuse the warmed provider
      // rather than spending another fixed chooser exchange on revocation.
      if (routing.activeMode !== 'auto' && warmed && previous && !previous.off && !previous.error)
        config = { ...config, chooser: previous.chooser, writer: previous.writer, compactWriter: previous.compactWriter };
      else config.chooser.warm?.();
    }
    driveState = null; commandReceipt = null;
    if (routing.activeMode === 'auto') {
      taskFacts = null;
      if (!config.off && !config.error) config = { ...config, chooser: countedChooser(config.chooser, 'fixedCalls') };
    }
    warmed = true;
  };
  // TASKNOTICE0102: advisory task hygiene, not drive admission. A failed
  // transport leaves the next command marked; any owner answer consumes it.
  // Internal stages share this invocation; optional proof hello is unmarked.
  let driveStartPending = true;
  const warmDriveRun = args.url && !args.via && !leanRun ? { invocation: randomUUID(), deadlineAtMs: ownDeadline() } : null;
  const warmDrive = warmDriveRun ? createWarmDrive({ task: args.task, deadlineAtMs: warmDriveRun.deadlineAtMs }) : null;
  let finalFinishRun = null, finalFinishWindowRun = null, transportOpening = null;
  // ADAPTIVEROUTE0104: the transport is opened once (the owner verified or started; nothing is sent), so a resolved Adaptive
  // run can read the owner's mode source before its first command.
  // Not an async wrapper: an async function that returns a promise costs one more microtask turn than the base's
  // `await makeSender(...)`, on every run that opens a transport (fast-path-ticks, 03d4fc0f8). The sender's own promise is
  // memoized as it is; a synchronous throw still reaches the awaiting caller as a rejection.
  const openTransport = () => transportOpening ??= (() => {
    try {
      // Private run identity is created once, never from model/page command data.
      // The conservative whole-run ceiling may only shorten the agent-stage wall.
      if (agentReady && !leanRun && !args.via && !finalFinishRun) {
        const runId = randomUUID();
        finalFinishRun = { runId, consumerId: caller.consumerId || `native:${runId}`,
          deadlineAtMs: ownDeadline() };
        finalFinishWindowRun = createFinalFinishRun({ runId, deadlineAtMs: finalFinishRun.deadlineAtMs });
        bindFinalFinishRun(finalFinishWindowRun);
      }
      return makeSender({ ...senderArgs, ...(warmDriveRun ? { warmDriveRun } : {}), ...(finalFinishRun ? { finalFinishRun } : {}) });
    } catch (error) { return Promise.reject(error); }
  })();
  // B3 (prototype): whether the opened transport's owner runs recorded routes, read without another await (a Standard
  // start with Automatic replay off keeps its exact schedule). False until a transport was opened by this run.
  let warmRoutesOpen = () => false;
  const connect = async () => {
    const opened = await openTransport();
    warmRoutesOpen = () => opened?.warmRoutes === true;
    const transport = statedSend(opened);
    // Raw opt-in reads never feed optional-field refusal into normal routing.
    // These are logical protocol sends, regardless of the native client's lane.
    if (agentReady && !args.via && !['standard', 'fast', 'ultrafast'].includes(caller.driveMode)
      && (caller.driveMode === 'auto' || fastSettingsSnapshot({ env })?.mode !== 'standard')) {
      proofSend = (commands, timeoutMs) => {
        processCalls.processes++;
        if (commands.every(command => command.op === 'hello')) processCalls.protocolOnly++;
        return transport(commands, { json: true, timeoutMs: Math.min(STEP_TIMEOUT_MS, timeoutMs) });
      };
      freshDeadline = ownDeadline();
      try {
        const result = await proofSend([{ op: 'hello', ...declaration, drivePageProof: true }], freshDeadline - Date.now());
        const reply = result.replies?.[0], proof = drivePageOriginProof(reply);
        if (reply?.modeChoice?.mode === 'auto' && proof && proofTransport(result, proof)) {
          originalProof = proof;
          // The first ordinary Auto LOOK must establish the full origin document.
        }
      } catch { /* Unsupported/older owners retain the ordinary route. */ }
    }
    // `early` (the Auto start batch only): act on the owner's hello reply the moment its line arrives, while the
    // client runs the page suffix in the same process. Hellos seen on the stream are observed once, in arrival order.
    send = async (commands, options, early = null) => {
      if (options?.warmRouteKind) {
        if (!warmDriveRun || routing.revoked || Date.now() >= warmDriveRun.deadlineAtMs) return { replies: [], exit: 1 };
        options = { ...options, json: true, timeoutMs: Math.min(options.timeoutMs ?? STEP_TIMEOUT_MS, warmDriveRun.deadlineAtMs - Date.now()) };
        if (options.warmRouteKind !== 'view') {
          processCalls.processes++;
          if (options.warmRouteKind === 'step') pageMovedByOwnAction = true;
          return transport(commands, options);
        }
      }
      // B3 (prototype): a Standard start is eligible too (its navigate registers the task; its own look is no warm look).
      if (warmDriveRun && (inAgent && !standardProbe || routing.revoked))
        options = { ...options, warmEligible: false };
      if (inAgent && routing.revoked) return { replies: [], revoked: true };
      // LEANNOSCAN: the word is the drive's alone. Outside a run that says it, no command (an agent's own) carries it.
      if (!facetsUnreadRun && Array.isArray(commands) && commands.some(command => command && Object.hasOwn(command, 'facetsUnread')))
        commands = commands.map(command => { if (!command || !Object.hasOwn(command, 'facetsUnread')) return command; const { facetsUnread, ...rest } = command; return rest; });
      // SCANAFTER: likewise its word, from the fast drive's own looks only.
      if (!scanAfterLooks.on() && !scanAfterLooks.starting && Array.isArray(commands) && commands.some(command => command && Object.hasOwn(command, 'facetsAfter')))
        commands = commands.map(command => { if (!command || !Object.hasOwn(command, 'facetsAfter')) return command; const { facetsAfter, ...rest } = command; return rest; });
      if (inAgent) {
        agentDeadline ??= ownDeadline();
        const remaining = agentDeadline - Date.now();
        if (remaining <= 0) return { replies: [] };
        options = { ...options, timeoutMs: options?.warmRouteKind ? Math.min(options.timeoutMs, remaining) : remaining };
      } else if (limitEnd !== null) options = { ...options, timeoutMs: Math.max(1, Math.min(options?.timeoutMs ?? STEP_TIMEOUT_MS, limitEnd - Date.now())) };
      // STATEDJOIN: the caller's --stated rides on the navigate that binds the drive's task (every such navigate: the owner
      // holds a union); the own agent's statement rides on its next command to the owner that is no finish and no
      // private-lane op (the owner takes it off before validation and holds it before that op runs).
      if (Array.isArray(args.stated)) commands = commands.map(command => command?.op === 'navigate' && command.task === args.task
        && !Object.hasOwn(command, 'stated') ? { ...command, stated: args.stated } : command);
      // (with `statedFor`, the drive's task: the owner holds it only for that task, never for another one a session holds)
      if (inAgent && agentStatedPending) {
        const at = commands.findIndex(command => command && typeof command.op === 'string' && command.op !== 'finish'
          && !isPrivateLaneOp(command) && !Object.hasOwn(command, 'stated'));
        if (at >= 0) { const given = agentStatedPending; agentStatedPending = null; commands = commands.map((command, k) => k === at ? { ...command, stated: given, statedFor: args.task } : command); }
      }
      const startsDrive = driveStartPending && commands.length > 0;
      // SPEEDGUARD0104 C: a batch with a page command starts the task's reading on its first line or its reply (never before
      // it is on its way: the in-process client imports and connects before it writes).
      if (startsDrive) commands = [{ ...commands[0], driveStart: true }, ...commands.slice(1)];
      const wire = routing.revoked ? commands.map(command => {
        if (routing.activeMode === 'auto') {
          const { driveMode, gearbox, gearboxDoneToAgent, drive, driveState, documentIdentity, gear, decider, ...operation } = command;
          command = operation;
        }
        return { ...command,
        ...(command.op === 'navigate' && ['drive', 'drive-run'].includes(command.taskBy)
          ? { taskBy: config.mode === 'ultrafast' ? 'drive-run' : 'drive' } : {}),
        _driveRoutingRevoked: true,
        ...(routing.activeMode ? { driveExpectedMode: routing.activeMode } : {}) }; }) : commands;
      // fix-r10: a failed start on main's path (below) stands for main's next process: its outcome, delivered once.
      const replayed = startFailure; startFailure = null;
      if (replayed && Object.hasOwn(replayed, 'error')) throw replayed.error;
      if (!replayed) {
        processCalls.processes++;
        if (wire.every(command => ['hello', 'status'].includes(command.op))) processCalls.protocolOnly++;
        if (wire.some(command => !['hello', 'status', 'describe', 'read', 'navigate', 'find', 'wait', 'screenshot'].includes(command?.op))) pageMovedByOwnAction = true;
      }
      let streamedHellos = 0, streamedReply = false, streamError = null;
      const onLine = event => {
        if (streamedReply || streamError) return;
        try {
          if (startsDrive && event.index === 0 && Object.hasOwn(event, 'reply')) driveStartPending = false;
          if (Object.hasOwn(event, 'hello')) { streamedHellos++; observe(event.hello); return; }
          if (event.index !== 0) return;
          streamedReply = true;
          if (early) startReplyStreamed = true;
          if (event.reply && event.reply.code !== 'owner_revoked') observe(event.reply);
          early();
        } catch (error) { streamError = error; }
      };
      const perform = () => {
        const selectedOptions = finalFinishWindowRun?.engaged()
          ? { ...options, timeoutMs: Math.min(options?.timeoutMs ?? STEP_TIMEOUT_MS, finalFinishWindowRun.remaining()),
            finalFinishContinuation: finalFinishWindowRun.continuation() } : options;
        return early && commands[0]?.op === 'hello' ? transport(wire, selectedOptions, { onLine }) : transport(wire, selectedOptions);
      };
      const result = replayed ? replayed.result : await (finalFinishWindowRun
        ? finalFinishWindowRun.dispatch(wire, perform) : perform());
      if (startsDrive && result?.replies?.length > 0) driveStartPending = false;
      // FIRSTSTEP0104 (A10): a site redirect after navigate (the reply names a landing whose origin or path is not the one asked
      // for) is a document no channel proved this run's, so a first look that then cannot be had is a page-proof stop, as for a
      // page the drive's own action moved. The agent's own commands carry no page proof; the hand-up would give it a page, not a turn.
      for (let k = 0; k < commands.length; k++) if (commands[k]?.op === 'navigate' && typeof commands[k].url === 'string') {
        const reply = result?.replies?.[k], landed = reply?.url ?? reply?.finalUrl ?? reply?.page?.url;
        if (typeof landed !== 'string') continue;
        try {
          const asked = new URL(commands[k].url), got = new URL(landed);
          if (asked.origin !== got.origin || asked.pathname.replace(/\/+$/u, '') !== got.pathname.replace(/\/+$/u, '')) pageMovedByOwnAction = true;
        } catch { /* an unparsable address proves nothing either way */ }
      }
      if (limitEnd !== null) notePageWall(wire, result);
      if (originalProof) {
        if (!Array.isArray(result.replies) || result.replies.some(reply => !sameDriveOwner(originalProof, reply))) originalProof = null;
        else observeOriginLook(commands, result);
      }
      if (streamError) throw streamError;
      for (const handshake of (result.hellos ?? (result.hello ? [result.hello] : [])).slice(streamedHellos)) observe(handshake);
      for (let k = streamedReply ? 1 : 0; k < commands.length; k++)
        if (commands[k].op === 'hello' && result.replies?.[k] && result.replies[k].code !== 'owner_revoked') observe(result.replies[k]);
      for (let k = 0; k < commands.length; k++)
        if (commands[k].op === 'status' && commands[k].drive && !Object.hasOwn(commands[k], 'driveState')) mergeState(result.replies?.[k]);
      // SCANAFTER: a kept look's offers, settled at this batch's first op, are composed where the base's ready step composed
      // them, before this batch's own acts are observed: with no authority, as the base's step had none (nothing is run).
      // The arm is the first batch's after the step's top: one whose look was settled by another client's op brings nothing,
      // and the arm ends with it. A settle that comes before the step's top (the wall check's read) waits there for the
      // drive (`unclaimed`); one that rides on a batch with a describe of its own belongs to no armed look and is dropped.
      if (scanAfterRun) {
        const armed = scanAfterLooks.armed; scanAfterLooks.armed = null;
        const pairing = scanAfterLooks.pairing ??= readyCalls.scanPairing();
        const expected = armed?.pairedLook ?? pairing.look(armed?.reply);
        pairing.observe(result?.replies);
        const late = (result?.replies ?? []).find(reply => reply && typeof reply === 'object' && Object.hasOwn(reply, 'scanAfterLook'))?.scanAfterLook;
        if (armed) {
          // (TOOLSCAN T-C1: an armed look whose settle came back dropped or skipped, or never came to the drive (another client's
          // op took it): its offers do not reach the count; the gear summary says so, `scanOffersMissing`)
          const ours = !late || pairing.matches(expected, late);
          if (!late || late.dropped === true || !ours) scanAfterLooks.lost = true;
          const found = ours && late?.offers && armed.reply ? readyCallOf([{ op: 'describe' }], [{ ...armed.reply, taskConditionOffers: late.offers }]) : null;
          if (found) try { readyCalls.compose(found, { authority: [] }); } catch { /* the shadow record only */ }
        } else if (late && !inAgent && !commands.some(command => command?.op === 'describe')) scanAfterLooks.unclaimed = late;
        if (Array.isArray(commands) && commands.some(command => command?.op === 'describe')) scanAfterLooks.unclaimed = null;
      }
      readyCalls.observe(commands, result?.replies); // PIECES1: a navigate answered taskIgnored ends the run's ready calls
      if (inAgent && (routing.revoked || result.driveStopped || result.replies?.some(reply => reply?.code === 'owner_revoked')))
        return { ...result, revoked: true };
      if (!inAgent) applyFallback();
      if (routing.revoked && (config.off || config.error) && result.exit !== 0) result.driveStopped = true;
      if (result.driveStopped && routing.revoked && !config.off && !config.error) {
        // The client stopped BEFORE the next command. Preserve the delivered
        // prefix and send only the unsent suffix, under main's configuration.
        const prefix = (result.replies ?? []).filter(reply => reply?.code !== 'owner_revoked');
        // fix-r9: a trimmed start ran only its hello prefix; main's batch was that prefix alone, so main's
        // unsent suffix is computed over it (the queued page suffix was never sent and is not resent here).
        const executed = result.driveStartTrimmed === true ? commands.slice(0, (result.replies ?? []).length) : commands;
        const rest = executed.slice(result.driveCompleted ?? prefix.length);
        if (rest.length) {
          const resumed = await send(rest, options);
          return { ...resumed, ...(result.driveStartTrimmed === true ? { driveStartTrimmed: true } : {}), replies: [...prefix, ...(resumed.replies ?? [])],
            text: [result.text, resumed.text].filter(Boolean).join(''), ms: (result.ms ?? 0) + (resumed.ms ?? 0) };
        }
        return { ...result, replies: prefix, driveStopped: false, exit: 0 };
      }
      // A revoked Auto batch can finish its unsent suffix under main. Its
      // terminal LOOK is already delivered; the recursive main entry consumes
      // those exact page replies once, without launching another client.
      if (automatic && routing.revoked && wire.every(command => command._driveRoutingRevoked === true) && result.exit === 0
          && commands.at(-2)?.op === 'describe' && commands.at(-1)?.op === 'read'
          && result.replies?.length === commands.length) {
        const replies = result.replies.slice(-2);
        // An action can advance the document after hello. Use the final read's
        // identity, and require the entire delivered LOOK to pass the same gate.
        if (documentGate({ current: documentIdentityOf(replies.at(-1)),
          items: replies.map(value => ({ value, documentIdentity: documentIdentityOf(value) })) }).complete)
          revokedLook = { ...result, replies, ms: 0 };
      }
      return result;
    };
  };
  const revocationFields = () => routing.revoked ? { routing: 'revoked', driveRevocation: routing.revoked } : {};
  const revokedReceipt = result => {
    applyFallback();
    const record = { ...result, ...warmRouteFields(warmDrive, result.warmRoute), ok: false, code: config.off ? 'fast_mode_off' : 'fast_mode_misconfigured', reason: 'owner_revoked',
      error: config.why ?? config.error, ...revocationFields(),
      ...(routing.modeChoice ? { modeChoice: routing.modeChoice } : {}) };
    write(`${JSON.stringify(record)}\n`);
    return 2;
  };
  const fallbackStops = () => routing.revoked && (config.off || config.error);
  // TASKSTATEJOINS W2: a run with no --url continues the task bound on the session. When the owner states that ANOTHER task is
  // bound there (its spent correction's digest is not this task's), this run's task is not the one the owner weighs: it stops
  // at once, before any act, finish or model, and hands back saying so.
  // (W2 completion: the owner's `boundTask` names the bound task spent or not; an owner without it: its spent statement.)
  // (boundTask is on the loose shared form, boundTaskWords; the spent statement on the exact one, finishTaskWords.)
  const otherTaskBound = () => {
    if (args.url) return false;
    const [stated, words] = typeof routing.gear.boundTask === 'string' ? [routing.gear.boundTask, boundTaskWords]
      : [routing.gear.finishSpentTask, finishTaskWords];
    return typeof stated === 'string' && /^[a-f0-9]{64}$/u.test(stated)
      && stated !== createHash('sha256').update(words(args.task)).digest('hex');
  };
  // (the run record says when the bound task is another one: boundTaskDiffers)
  const boundTaskRecord = record => otherTaskBound() && record && typeof record === 'object' ? { ...record, boundTaskDiffers: true } : record;
  // FIRSTSTEP0104: a drive record that ended before its first step: no step, no answer, not finished, and the end is a first
  // look that could not be had, a page that changed under it, no page, or a navigation that failed.
  // (main 00:28Z) A page-proof refusal is not a look that could not be had: those stay stops, as landed.
  // (main 00:42Z) A first look on a page the drive's own action moved (a click that loaded a new document, whose identity no
  // channel gave) is a page-proof refusal, not a look that could not be had: only the start page was ever proven.
  let pageMovedByOwnAction = false;
  let continuationOffered = false, offeredTaskDigest = null;
  const taskDigestOf = task => typeof task === 'string' ? createHash('sha256').update(task).digest('hex') : null;
  const firstStepEnd = record => record?.steps === 0 && record.answer === undefined && !['done', 'done_shown'].includes(record.handoff)
    && ['look_unavailable', 'document_changed', 'no_page', 'navigate_failed'].includes(record.reason ?? record.handoff);
  // STARTALONE0104 (R9): the task is declared long (the caller, MULTISTART, or the owner's answer to the declaration).
  // SPEEDGUARD0104 B: the guard's own reading of "long" (a confident first-gear DONE, or a second-gear ANSWER, goes up for the
  // agent's confirmation): the caller declared it long, or the engine's RULE reads the sentence as two pieces or more. A
  // multi-part reading that comes only from the bundled model gives every other long effect (the effort start, the plan-up,
  // the long rules) but not this one: its confident DONE stands, as in 0.10.1 (a "Compare X and Y" ends in the first gear).
  // `length`: the length the path reads (the caller's, else the owner's answer; gear 1's Auto path without the engine's
  // agent reads the owner's answer only, as before). Always passed: an absent length is no length.
  const guardLong = length => length === 'long';
  // The Auto warm gate: never for an unarmed standard continuation (or a standard start). STARTALONE0104: the start is the
  // gearbox's own row for the owner's declared length, read here (no second copy of it).
  const declaredStartGear = () => ['short', 'medium', 'long'].includes(routing.modeChoice?.complexity)
    ? gearStart({ declared: { complexity: routing.modeChoice.complexity } }).gear : null;
  const warmsAuto = () => (routing.gear.driveState?.gear ?? declaredStartGear()) !== 'standard'
    || routing.gear.driveState?.upshiftArmed;
  // HANDSHAKE35 fix-r8 (Sol r1 P1): main configures and warms right after its hello process returns and overlaps
  // the warm-up with the LOOK. The batched start does the same the moment the hello line arrives (D14b: only an
  // answered hello that routes Auto; the mode is the owner's), while the client runs the page suffix. Every other
  // answer (revoked, unrouted, fixed, gearbox off/shadow) is decided after the batch exactly as before. The
  // configuration below then reuses this one (`config ??=`); the warm gate there sees `warmed`.
  const actOnHello = () => {
    if (routing.revoked || routing.modeChoice?.mode !== 'auto' || ['shadow', 'off'].includes(routing.gear.gearbox)) return;
    let early;
    try { early = configure({ env, selectedMode: selectedMode() }); } catch { return; } // the later configure() throws as before
    config = { ...early, mode: selectedMode() };
    if (!config.off && !config.error && warmsAuto()) { config.chooser.warm?.(); warmed = true; }
  };
  // ADAPTIVEROUTE0104 (main 16 Nov 13:41Z): the base's precedence is (1) the caller's declaration, (2) the person's saved Drive,
  // (3) the owner's environment default, (4) the built-in default, Adaptive. The automatic route changes none of it: it is taken
  // only where the base would have resolved Adaptive, so where the saved setting is Adaptive and the owner's environment default
  // says Standard (or a fixed fast or ultrafast), the ENVIRONMENT wins and the base's run follows. The drive declares its own
  // resolved Adaptive only where the base would have resolved Adaptive: never over an owner environment default, and
  // never to an owner that does not say where its mode comes from (an older owner, a host-supplied --via executable). There
  // the run is the base's, byte for byte: nothing was sent yet. An owner whose environment default is Adaptive keeps the
  // automatic route; with nothing saved its source is that owner default.
  if (adaptiveRoute?.taken) {
    let facts;
    // (read from the opened transport itself, not through the --stated guard, which wraps its sends only)
    try { facts = (await openTransport())?.ownerModeSource ?? null; } catch (error) { return transportError(error); }
    const ownerDefault = facts?.ownerEnvDriveMode ?? null;
    if (!facts || (ownerDefault !== null && ownerDefault !== 'auto')) {
      adaptiveRoute = { ...adaptiveRoute, taken: false, reason: facts ? 'owner_env_default' : 'owner_source_unknown' };
      for (const target of [declarationEnv, senderEnv]) {
        delete target.APC_DRIVE_MODE; delete target.APC_DRIVE_MODE_RESOLVED;
        if (env.APC_DRIVE_MODE !== undefined) target.APC_DRIVE_MODE = env.APC_DRIVE_MODE;
      }
      caller = capabilityEnvelope(declarationEnv, args.session);
      delete declaration.driveMode;
      declared = Boolean(caller.complexity || caller.driveMode || caller.gearbox !== undefined || caller.gearboxDoneToAgent !== undefined);
      taskFacts = declared ? declaration : null;
      settings = undefined; startAvailability = null; batchedAuto = false;
    } else if (ownerDefault === 'auto' && adaptiveRoute.source === 'default') adaptiveRoute = { ...adaptiveRoute, source: 'ownerEnv' };
  }
  if (declared) {
    // Only the owner resolves declarations. Do not configure or warm a provider
    // until its handshake has answered, even when the declaration looks routable.
    // An Auto start queues navigate + LOOK behind its hello; the client runs them
    // only after a hello that routes Auto. Any other answer runs main's own path.
    try { await connect(); } catch (error) { return transportError(error); }
    const hello = { op: 'hello', ...declaration, ...(caller.driveMode === 'auto' || caller.gearbox === 'shadow' ? { drive: true } : {}) };
    if (batchedAuto) {
      driveStartedAt = Date.now();
      // STARTUPLOOK (0.10.5): the startup look runs only after a hello that routes Auto; it is stamped where the drive knows
      // of no statement and the binding navigate rides with it (never a resumed run, which has none). The owner decides.
      const startStamp = scanAfterRun && Boolean(args.url) && !Array.isArray(args.stated);
      scanAfterLooks.startup = startStamp ? 'stamped' : scanAfterRun && Array.isArray(args.stated) ? 'statement' : null;
      const batch = [hello, ...(args.url ? [{ op: 'navigate', url: args.url, task: args.task, taskBy: 'drive', ...declaration }] : []),
        ...(startStamp ? LOOK.map((command, k) => command.op === 'describe' && LOOK[k + 1]?.op === 'read' ? { ...command, facetsAfter: true } : command) : LOOK)];
      let started, startError = null;
      scanAfterLooks.starting = startStamp;
      try { started = await send(batch, undefined, actOnHello); }
      catch (error) {
        if (optionConflict) throw error;
        // fix-r11: before the explicit hello's reply line streamed, a rejection whose streamed hellos put the
        // drive on main's path (revoked, or answered without routing Auto) is main's own hello process failing:
        // rethrown as main's `await send([hello])` rejects. A rejection before any hello, or after a routed-Auto
        // one, keeps fix-r2's hand-back.
        if (!startReplyStreamed && (routing.revoked || (startupAnswered && routing.modeChoice?.mode !== 'auto'))) throw error;
        // fix-r10: hellos streamed before the rejection were observed; their revocation configures exactly as
        // main's hello process does on its return (send → applyFallback). `config` is never left unset.
        applyFallback();
        startError = { error }; // fix-r11: kept as a record, so a falsy rejection value is still a rejection
        started = { exit: 1, replies: [], ms: 0 };
      } finally { scanAfterLooks.starting = false; }
      // H6: only the client that stopped after hello can return without a LOOK.
      // A full batch still goes through runFastDrive's documentGate below.
      const held = started.driveHeld === true && started.exit === 0 && started.replies?.length === 1 && !args.url
        && !routing.revoked && routing.modeChoice?.mode === 'auto' ? routing.gear.driveState : null;
      // fix-r9: the client's one gate (startSuffixAdmitted) ran the page suffix only when every hello of its
      // process routed Auto unrevoked. Any other outcome stopped it after the hellos (its closed marker): main's
      // own path below then runs from these replies, whatever this CLI's routing view says. `first` stays unset.
      const trimmed = !held && started.driveStartTrimmed === true && started.driveHeld === undefined;
      if (held) {
        processCalls.protocolOnly++;
        heldEntry = { state: held, document: routing.gear.driveDocument };
      } else if (trimmed) {
        startTrimmed = true; driveStartedAt = undefined;
      } else {
        startupFailed = started.exit !== 0 || started.replies?.length !== batch.length || started.driveHeld !== undefined
          || started.driveStartTrimmed !== undefined;
        if (startupFailed && (routing.revoked || (startupAnswered && routing.modeChoice?.mode !== 'auto'))) {
          // fix-r10: the hellos put the drive on main's own path (revoked, or answered without routing Auto). Main's
          // hello process succeeded and its next process met this failure: a trimmed start whose next send delivers
          // it once, as that process's outcome (the rejection, or the replies after the hello).
          startupFailed = false; startTrimmed = true; driveStartedAt = undefined;
          const { hello: _h, hellos: _hs, driveHeld: _d, driveStartTrimmed: _t, driveStopped: _s, driveCompleted: _c, ...page } = started;
          startFailure = startError ?? { result: { ...page, replies: (started.replies ?? []).slice(1), text: '' } };
        } else {
          // A failed start enters runFastDrive's existing transport-error hand-back.
          first = startupFailed ? { startupFailed: true } : { ...started, replies: started.replies.slice(1) };
        }
      }
      negotiationCalls++;
    } else {
      await send([hello]);
      negotiationCalls++;
    }
    if (fallbackStops()) return revokedReceipt({ steps: 0, lines: [], stats: { chooserCalls: 0 } });
  }
  // Only the ON path enters this async boundary. Keep the drive record intact;
  // the inner loop contributes its receipt and, when present, its own answer.
  let agentHandbackLook = '', agentPrimerRefused = false;
  // (benchmark, c5f7db984: every --via run ended agent_look_refused) the private reply pipe exists only in the engine's own client.
  // A host-supplied `apc` executable (--via) gets plain JSON batches; their text is rendered by alignAgentReplies (renderAnswer).
  const agentSendOptions = () => (args.via ? { json: true } : { json: false, agentReplies: true });
  // Independent experiments on the regular native loop; neither changes G1/G2.
  const finishCorrection = env.APC_AGENT_FINISH_CORRECTION === undefined
    ? familyPolicy.values.finishCorrection === true : env.APC_AGENT_FINISH_CORRECTION === 'on';
  const sparseOpening = env.APC_AGENT_OPENING === undefined
    ? familyPolicy.values.opening === 'read60' : env.APC_AGENT_OPENING === 'read60';
  const agentOpening = sparseOpening ? [{ op: 'read', limit: 60 }] : AGENT_LOOK;
  const observeEnabled = env.APC_AGENT_OBSERVE === undefined
    ? familyPolicy.values.observe === 'request' : env.APC_AGENT_OBSERVE === 'request';
  const handbackCorrection = env.APC_AGENT_FINISH_CORRECTION === undefined
    ? handbackValue('finishCorrection') === true : env.APC_AGENT_FINISH_CORRECTION === 'on';
  const handbackObserve = env.APC_AGENT_OBSERVE === undefined ? handbackValue('observe') === 'request' : env.APC_AGENT_OBSERVE === 'request';
  const handbackOpening = (env.APC_AGENT_OPENING === undefined ? handbackValue('opening') === 'read60' : env.APC_AGENT_OPENING === 'read60')
    ? [{ op: 'read', limit: 60 }] : AGENT_LOOK;
  const longCorrection = env.APC_AGENT_FINISH_CORRECTION === undefined
    ? longValue('finishCorrection') === true : env.APC_AGENT_FINISH_CORRECTION === 'on';
  const longObserve = env.APC_AGENT_OBSERVE === undefined ? longValue('observe') === 'request' : env.APC_AGENT_OBSERVE === 'request';
  // (the coordinator's ruling, 16 Nov) a long hand-back keeps the hand-back's own opening: the Standard start's narrower
  // opening (read60 alone for some rows) would hand the agent no controls and no links, a turn of its own to get them.
  // POLICYLANES36 L6: with a handback lane in play a hand-back's receipt names the lane of each applied row; otherwise v2's.
  const policyReceipt = (standardStart, own) => !standardStart && handbackLane.active
    ? { policy: { family: handbackLane.receipt.family, class: handbackLane.receipt.class,
      lanes: { ...(own && familyPolicy.active ? { native: familyPolicy.receipt.rows } : {}), handback: handbackLane.receipt.rows } } }
    : own && familyPolicy.active ? { policy: familyPolicy.receipt } : {};
  let stageActed = false;
  let windowFormSeen = false; // NEWTABAGENT36: an agent stage of this run acted (any act but a look, navigate, back or forward): seeds the next stage's page-state guard
  let writerAttempted = false;
  let standardGears = null;
  // HANDBACKFRONT0104: the one-line account a recovered hand-off gives its stage (set only by that recovery, below; read once).
  let recoveryNote = null;
  let agentRequests = 0; // HANDBACKFRONT0104: the engine agent's model requests in this run (all its stages)
  // WAYBACKLEFT0104: the addresses the drive before a stage saw (every reply of it: noteOpening below), for that stage's way back.
  const runPages = [];
  const runAgent = async (record, initialLook = null, { freshPrimer = false, budget = record.agentBudget, standardStart = false, stageRoute = agent.route } = {}) => {
    const stageNote = recoveryNote; recoveryNote = null;
    // HANDBACKTIER36 D6: every route use in the stage reads its own route (the declared one unless a fast tier stage).
    stageActed = false;
    // ADAPTIVE8NOV: the family table applies to a Standard start; a hand-back runs the regular loop exactly as 16a4bba46 did
    // unless its row opts the hand-back in (native.handback: true). Explicit env overrides win on both paths, as before.
    // HANDBACKFRONT0104 (item 4; the owner's speed rule as the coordinator corrected it, 16 Nov; LONGDECLARED0104): a hand-back
    // runs under the Standard start's row when, at the hand-back, the caller declared the task long, or the low gears had
    // already taken three or more steps a gear's MODEL chose (the no-model route's ready calls never count: modelChosenSteps).
    // The task's sentence is not read (0.10.4 decision: long only when declared). Every other hand-back is the released one.
    // The long hand-back takes the Standard start's finish check and effort, NOT its opening (stageOpening below).
    // An explicit short or medium declaration always wins (review 3, F1). NOT the owner's answer (the coordinator's ruling, 16
    // Nov: STARTALONE0104's landed rows pin that an owner-level long default leaves the stage the base's); so the speed guard
    // (guardLong: should a cheap gear's done be confirmed) and this stage (how the agent is primed) answer differently there.
    inAgent = true;
    agentDeadline ??= ownDeadline();
    const longStage = !standardStart && !callerDeclaredShortOrMedium && (callerDeclaredLong || modelChosenSteps(record, driveState) >= 3);
    const own = standardStart || longStage || familyPolicy.values.handback === true;
    const stageCorrection = standardStart ? finishCorrection : longStage ? longCorrection : handbackCorrection;
    const stageOpening = standardStart ? agentOpening : handbackOpening; // a long hand-back keeps the hand-back's opening
    const stageObserve = standardStart ? observeEnabled : longStage ? longObserve : handbackObserve;
    const stageXai = standardStart ? documentedXai : longStage ? longXai : handbackXai;
    const stageEcho = standardStart ? reasoningEcho : longStage ? longEcho : handbackEcho;
    const stageEffort = standardStart ? effortMode : longStage ? longEffortMode : handbackEffortMode;
    const stageBase = stageEffort === 'auto' && (standardStart ? autoBase : longStage ? longAutoBase : handbackAutoBase) === 'default';
    const shape = taskComplexity() ?? (record.gears?.handback?.taskShape === 'single' ? 'short' : 'unknown');
    const effort = gearboxEntry({ fn: 'gearAgentEffort', input: { shape } })?.effort ?? 'default';
    let model = stageRoute.model;
    let breakdown = null, planWriter = null, answerStage = null;
    // SHORTGATE: a stage whose task is short (declared by the caller, else the chooser's own task shape: `shape` above)
    // runs no breakdown at all, so a short task is the no-breakdown path byte for byte: no paragraph, no import, no ask.
    const standardGearStage = standardStart && shape !== 'short' && !freshPrimer && breakdownSwitch === 'stepper-gears';
    if (standardGearStage && standardGears) await standardGears.settle({ remainingMs: () => Math.min(3000, agentDeadline - Date.now()) });
    // Standard's shape warm-up closes the breakdown gate; under reasoning mode auto its answer also tells the agent's effort
    // router what the stage knows of the task (AGENTRAMP36, `knownShape` below); fixed levels and legacy are unchanged.
    // A caller declaration wins in both directions. Adaptive hand-backs keep their existing shape source.
    // The breakdown then runs only on the chooser's confident NO (`multi`); `single` and any other real answer close
    // it. No usable answer (`unknown`: a failed or slow route) leaves it open, as before.
    const standardShape = standardGearStage && taskComplexity() === undefined ? standardGears?.shape() : null;
    const shortGate = standardShape === 'single' ? 'chooser_single' : standardShape === 'unsure' ? 'chooser_unsure' : null;
    // CONVERGE36 (reasoning mode auto only): what the stage knows of the task's shape before the first call, the kit's
    // knownTaskShape (pure/gearbox.mjs), first match wins. (1) A caller's declaration: short and medium are never complex,
    // long (or multi-step) is known complex. (2) The chooser's confident `single` (a Standard start's own answer, or the
    // hand-back's taskShape): never complex. (3) Its confident `multi` (a Standard start's own answer, or the lower gears'
    // first answer, `taskShapeMulti`): known complex. No new question is asked and the task's words are not read. Known
    // complex: the agent starts at `effort`, the one effort-table read above (the long row when declared; an undeclared
    // task's row otherwise, the same `default` today). That one fact is computed ONCE here and handed to both readers: the
    // reasoning router below and the plan stage. Under a fixed level or legacy nothing is known and the router has no
    // floor to rise: the gate stays closed and the run is the base's.
    // (WAYBACK0104: the one known fact is also the way back's shape, whatever the reasoning mode; the router reads it there.)
    const knownFact = knownTaskShape({ complexity: taskComplexity(), handbackShape: record.gears?.handback?.taskShape,
      handbackMulti: record.gears?.handback?.taskShapeMulti, standardShape });
    const taskKnown = stageEffort !== 'auto' ? null : knownFact;
    // PLAINMARK0105 (measurement build, never a candidate): the small model's answer to the one added field, as the shape answer
    // beside it was read (a Standard start's own warm-up, frozen above; an Adaptive hand-back's first chooser question, on the
    // drive record). PLAIN at the engine's bar (plainMarked, 0.9) runs this stage's agent with the finish-conditions lane OFF,
    // decided here once, before the first agent message; anything else (and any declared task, by the caller or the owner's
    // routing, whatever the answer) runs it ON, as today.
    const plainDeclared = taskComplexity() != null || routing.modeChoice?.complexity != null;
    const plainRead = standardStart ? (standardGearStage && taskComplexity() === undefined && standardGears ? standardGears.conditions() : { mark: 'not_asked' })
      : record.gears?.taskConditions ?? { mark: 'not_asked' };
    // Review C1: a task the ENGINE PLANS is never run with the lane off. Standard: only where the shape answer closed the plan step
    // (shortGate: `single` or `unsure`); a confident multi and no usable shape answer keep it on. Adaptive: only where the known
    // shape is not long. A plain mark held on for that reason is recorded as `planned`.
    const plainOff = !plainDeclared && (standardStart ? shortGate !== null : knownFact?.shape !== 'long') && plainMarked(plainRead);
    const knownShape = !taskKnown ? null : taskKnown.shape === 'long' ? { ...taskKnown, effort } : { shape: taskKnown.shape };
    const stageConfig = standardGearStage ? standardGears?.config : config;
    if (breakdownSwitch !== 'off' && shape !== 'short' && !shortGate && !freshPrimer && (standardStart ? ['standard', 'stepper-gears'].includes(breakdownSwitch) : breakdownSwitch !== 'standard')) {
      const { createBreakdownStage, markLowerGear } = await import('./apc-breakdown.mjs');
      const shadow = breakdownSwitch === 'stepper-shadow'
        ? (await import('./apc-breakdown-shadow.mjs')).createBreakdownShadow({ chooser: shadowChooser ?? autoChooser ?? config?.chooser, task: args.task,
          minConfidence: config?.actionConfidence ?? 0.5, doneConfidence: config?.doneConfidence ?? 0.9, readOnly: isAgentReadOnlyOp,
          remainingMs: () => agentDeadline === null ? Infinity : agentDeadline - Date.now(),
          sendBatch: async commands => alignAgentReplies(commands, await send(commands, agentSendOptions())) }) : null;
      const gears = breakdownSwitch === 'stepper-gears'
        ? (await import('./apc-breakdown-gears.mjs')).createBreakdownGears({ chooser: standardGearStage ? standardGears?.chooser() : shadowChooser ?? autoChooser ?? config?.chooser, task: args.task,
          minConfidence: stageConfig?.actionConfidence ?? 0.5, doneConfidence: stageConfig?.doneConfidence ?? 0.9, ...(gearsAnswer ? { reportOp: true } : {}),
          // CLICKCAP36: a drive that handed back at the third identical landing names that click; gear 1 refuses it there.
          ...(record.cappedClick ? { cappedClick: record.cappedClick } : {}),
          routingRevoked: () => Boolean(routing.revoked),
          // Standard dispatch binding joins in the separately owned capability-session merge before release.
          bindingAvailable: () => routing.owned === true && (standardGearStage ? routing.activeMode === 'standard'
            : routing.activeMode === 'auto' && routing.modeChoice?.mode === 'auto'),
          requestCurrentIdentity: () => !(routing.owned === true && routing.activeMode === 'auto' && routing.modeChoice?.mode === 'auto'),
          remainingMs: () => agentDeadline === null ? Infinity : agentDeadline - Date.now(),
          sendBatch: async commands => alignAgentReplies(commands, await send(markLowerGear(commands), agentSendOptions())) }) : null; // C22: gear 1's sends are the lower gear's
      // stepper-gears-answer: gear 2 over the drive's own hand-back page; the task's want is the saved drive state's
      // (none at a Standard start or a held entry: then it never asks).
      if (gearsAnswer && gears) answerStage = (await import('./apc-breakdown-answer.mjs')).createBreakdownAnswer({
        writer: standardGearStage ? standardGears?.writer() : config.compactWriter === undefined ? compactWriterOf(config) : config.compactWriter,
        task: args.task, driveState: standardStart || heldEntry ? null : driveState, routingRevoked: () => Boolean(routing.revoked),
        // The merge hook for the finish check (absent on this base): always true here.
        mayAnswer: () => true,
        remainingMs: () => agentDeadline === null ? Infinity : agentDeadline - Date.now(),
        sendBatch: async commands => alignAgentReplies(commands, await send(commands, agentSendOptions())) });
      breakdown = createBreakdownStage({ mode: breakdownSwitch === 'stepper-writer' ? 'stepper' : breakdownSwitch, expand: expandThen, prepare: prepareAgentCommand, readOnly: isAgentReadOnlyOp,
        ...(shadow ? { shadow } : {}), ...(gears ? { gears } : {}), ...(answerStage ? { answer: answerStage } : {}),
        // CONVERGE36: the same known fact the router gets, and whether this hand-back was made by the click cap (the plan
        // is skipped there whoever would write it: writerPlanSkip for gear 2, this for the big model).
        known: taskKnown, handback: record?.reason,
        remainingMs: () => agentDeadline === null ? Infinity : agentDeadline - Date.now(),
        sendBatch: async commands => {
          if (planWriter?.guardingPlan()) {
            const guarded = planWriter.guardCommands(commands);
            const result = alignAgentReplies(guarded, await send(guarded, agentSendOptions()));
            planWriter.observe(guarded, result);
            return result;
          }
          return alignAgentReplies(commands, await send(commands, agentSendOptions()));
        } });
      // NEWTABAGENT36: a batch result the stepper-gears continuation changed (it may have sent more acts after the model's) is marked
      // NEWTABAGENT36: (engine_continued; it also sets the page-state guard), and so is one after which a stopped plan still waits for its
      // NEWTABAGENT36: repair (plan_pending: the engine's navigate, sent through runBatch, could be graded as that repair and resume the plan).
      // NEWTABAGENT36: Requests and texts are unchanged.
      if (breakdown) { const afterBatch = breakdown.afterBatch; breakdown.afterBatch = async (batch, result, options) => { const out = await afterBatch(batch, result, options); if (out === null || typeof out !== 'object') return out; // NEWTABAGENT36
        const continued = out !== result, pending = breakdown.planPending?.() === true; // NEWTABAGENT36
        return continued || pending ? { ...out, ...(continued ? { [Symbol.for('apc.newtabagent36.engineContinued')]: true } : {}), ...(pending ? { [Symbol.for('apc.newtabagent36.planPending')]: true } : {}) } : out; }; } // NEWTABAGENT36
      // POPUP0104: while a kept pop-up is the working page the engine sends no act of its own there (the stepper's tail is
      // dropped as revoked): the model acts in a pop-up itself, and the commit guard holds every press it sends.
      if (breakdown) { const afterPopup = breakdown.afterBatch; breakdown.afterBatch = (batch, result, options) => afterPopup(batch, result,
        Array.isArray(result?.replies) && result.replies.some(reply => reply?.inPopup) ? { ...options, revoked: true } : options); }
      if (breakdownSwitch === 'stepper-writer' || breakdownSwitch === 'stepper-gears') {
        const { createBreakdownWriter } = await import('./apc-breakdown-writer.mjs');
        planWriter = createBreakdownWriter({ ...(breakdownSwitch === 'stepper-gears' ? { mode: 'stepper-gears' } : {}),
          ...(standardGearStage ? { standardStart: true, warmAnswered: standardGears?.warm().writer === 'answered' } : {}),
          writer: standardGearStage ? standardGears?.writer() : config.compactWriter === undefined ? compactWriterOf(config) : config.compactWriter,
          record, note: breakdown.note, expand: expandThen, prepare: prepareAgentCommand, alreadyAsked: writerAttempted,
          remainingMs: () => agentDeadline - Date.now() });
      }
    }
    // WAYBACK0104 (slice 2a): an Adaptive hand-back stage on a task known to be complex, where the first gear routes (the
    // gearbox's gearWayBack): after a clean agent step the first gear takes the next step (src/apc-way-back.mjs). Every
    // other stage (Standard, the fresh-page stage, short, medium and unknown tasks, a pinned mode) has none: unchanged.
    const wayBackDeclared = { agentPresent: true, chooserPresent: Boolean(config?.chooser),
      ...(routing.gear.gearPolicy ? { gearPolicy: routing.gear.gearPolicy } : {}),
      ...(routing.gear.gearboxDoneToAgent !== undefined ? { doneToAgent: routing.gear.gearboxDoneToAgent === 'on' } : {}) };
    const wayBackPolicy = !standardStart && !freshPrimer && automatic && !routing.revoked ? gearStart({ declared: wayBackDeclared }).policy : null;
    const wayBackShape = knownFact?.shape ?? null;
    // WAYBACKOFF0104: never offered in 0.10.4 (the owner's rule: it stays only if its numbers support it; the WBK A/B: m2wl-66 wrong with it, right without, no task won, 527 vs 345 s and 122 vs 75 s where it fired). 0.10.5 develops it.
    const wayBack = false && wayBackPolicy && gearWayBack({ policy: wayBackPolicy, shape: wayBackShape, step: 'clean', held: false }).offer
      ? (await import('./apc-way-back.mjs')).createWayBack({ policy: wayBackPolicy, shape: wayBackShape,
        // STARTALONE0104 (R9): a declared-long task's stage that follows the first gear's own first contact (its chooser was
        // asked in this drive) holds that hand-up's page, the stage's first page, from the start.
        ...((taskComplexity() ?? routing.modeChoice?.complexity) === 'long' && record?.stats?.chooserCalls > 0 ? { holdFirstPage: true } : {}),
        // STARTALONE0104 (R9, the guard): on a task declared long the first gear's answer goes to the agent to confirm.
        ...((taskComplexity() ?? routing.modeChoice?.complexity) === 'long' ? { confirmAnswers: true } : {}),
        // REFUSEDUP0104: the drive before the stage had a finish turned back: no gear sends a finish for this task again.
        ...(record?.gears?.finishTurnedBack === true || spentHere() ? { finishTurnedBack: true } : {}),
        // WAYBACKLEFT0104: the addresses this invocation's drive was on before the stage; the stage adds its own.
        been: [...runPages],
        // The drive's receipt (gear, decider, documentIdentity) rides on each of its commands, as the main drive's send puts
        // it there: the owner's document guard holds the first gear's acts exactly as it holds them before the hand-up.
        send: (commands, receipt) => send(receipt ? commands.map(command => ({ ...command, ...receipt })) : commands), render: renderAnswer, lookCommands: AGENT_LOOK, readOnly: isAgentReadOnlyOp,
        // (not inside the final-finish window, and not while a stopped plan waits for the agent's repair)
        allowed: () => !routing.revoked && !finalFinishWindowRun?.engaged() && breakdown?.planPending?.() !== true,
        onActed: () => { stageActed = true; if (breakdownSwitch === 'stepper-gears') breakdown?.invalidateLook(); },
        // The first gear as it ran before the first hand-up, from the page as it is: a fresh Auto drive (no saved state, no
        // address, no length declared: first contact), its answer kept for the agent loop's finish turn (finishCheck: false).
        // `calls` counts every call made to the chooser's and the writers' routes, one that threw included.
        // WAYBACKLEFT0104: it is told the addresses the run already left (`told.leftPages`): its step never follows a link to one.
        runDrive: (driveSend, calls, told = {}) => {
          const tallied = (route, key) => route ? inheritRoute({ ...route,
            ...(typeof route.ask === 'function' ? { ask: (...given) => { calls[key]++; return route.ask(...given); } } : {}),
            ...(typeof route.systemOne === 'function' ? { systemOne: (...given) => { calls[key]++; return route.systemOne(...given); } } : {}) }, route) : route;
          const writer = tallied(config.writer, 'writer');
          // (PIECES1: the invocation's one record of ready calls, shared with this first gear as with every stage: what ran on
          // a page and what came back not done stay so here, and its runs count in the stage's record)
          return runFastDrive({ task: args.task, send: driveSend, readyCalls, chooser: tallied(config.chooser, 'chooser'), writer,
          compactWriter: config.compactWriter === config.writer ? writer : tallied(config.compactWriter, 'writer'), minConfidence: config.minConfidence, actionConfidence: config.actionConfidence,
          doneConfidence: config.doneConfidence, maxSteps: args.maxSteps ?? config.maxSteps, fastFinish: args.fastFinish,
          finishCheck: false, ...(typedRun ? { typedCheck: true } : {}), mode: config.mode,
          gear: { mode: 'auto', declared: wayBackDeclared }, routingStop: () => routing.revoked,
          ...(told.finishTurnedBack === true ? { finishTurnedBack: true } : {}),
          ...(Array.isArray(told.leftPages) && told.leftPages.length ? { leftPages: told.leftPages } : {}) }); } })
      : null;
    const runStageBatch = async commands => {
      const expanded = expandThen(commands);
      if (breakdownSwitch === 'stepper-shadow' && breakdown) breakdown.observeNext(expanded);
      // stepper-writer: the batch after the writer's turn is its plan exactly, or it is refused with nothing sent.
      const writerArm = planWriter?.pending() ? planWriter.beginPlan(commands) : 'none';
      if (writerArm === 'mismatch') return { replies: expanded.map(() => ({ ok: false, code: 'invalid_parameters' })) };
      if (breakdown && breakdown.isPlan(expanded)) {
        // D7a: a plan has acted when it sent a piece that is not a read. It is marked before the await, so a throw in
        // the middle of a plan stays on the acted side; a plan refused whole, or made of reads only, puts the mark back.
        const before = stageActed;
        stageActed = true;
        const writerPlan = writerArm === 'guarded';
        // PLANUP36: the big model's plan, on a stage where it is the planner, is read by the writer's reader (in the stage)
        // and sent under the writer's own send guard, as gear 2's plan is.
        const upPlan = !writerPlan && Boolean(planWriter) && Boolean(breakdown.planUp?.());
        if (upPlan) planWriter.guard();
        let carried;
        try { carried = await breakdown.run(commands, writerPlan ? { by: 'writer' } : undefined); }
        finally { if (writerPlan || upPlan) planWriter.endPlan(); }
        if (carried.acted === false) stageActed = before;
        return carried;
      }
      if (expanded.some(command => prepareAgentCommand(command).error)) {
        // FINISHCOUNTWORDS0105: the batch is refused whole and nothing is sent, as before. When its only invalid commands are
        // finishes refused for their size alone, each such finish's reply also carries the validator's reason and the sentence
        // (the code stays invalid_parameters: the loop's count recognition reads the command and the code); every other slot,
        // and every other invalid batch, keeps the bare refusal.
        const worded = expanded.every(command => !prepareAgentCommand(command).error || sizeOnlyFinish(command));
        return { replies: expanded.map(command => worded && sizeOnlyFinish(command)
          ? { ok: false, code: 'invalid_parameters', error: `${prepareAgentCommand(command).error.error} ${FINISH_SIZE_WORDS}` }
          : { ok: false, code: 'invalid_parameters' }) };
      }
      if (breakdownSwitch === 'stepper-gears' && expanded.some(command => !isAgentReadOnlyOp(command?.op) && command?.op !== 'finish')) breakdown?.invalidateLook();
      // D7a: the stage acted once it sent a state-changing command (the engine's READ_ONLY ops and finish are not).
      if (expanded.some(command => !isAgentReadOnlyOp(command?.op) && command?.op !== 'finish')) stageActed = true;
      if (expanded.some(command => windowStateAct(command?.op))) windowFormSeen = true; // NEWTABAGENT36
      if (answerStage?.synthetic(commands)) {
        // The lower gear's finish: the unchanged finish path; only its closed outcome is recorded.
        let finished;
        try { finished = alignAgentReplies(commands, await send(commands, agentSendOptions())); }
        catch (error) { answerStage.observeFinish(null, true); throw error; }
        answerStage.observeFinish(finished);
        return finished;
      }
      const aligned = alignAgentReplies(commands, await send(commands, agentSendOptions()));
      // (PIECES1: the engine's step only when a reply of the batch carries a ready call; otherwise it returns exactly as before)
      const carried = carriesOffers(aligned?.replies);
      if (breakdownSwitch === 'stepper-gears' && breakdown) {
        const after = breakdown.afterBatch(expanded, aligned, { revoked: Boolean(routing.revoked) });
        return carried ? readyAfter(expanded, await after) : after;
      }
      return carried ? readyAfter(expanded, aligned) : aligned;
    };
    const runBatch = wayBack ? async commands => {
      const result = await runStageBatch(commands);
      wayBack.observe(expandThen(commands), result);
      // (PIECES1: the engine's own step after this batch moved the page: the way back reads the page it left)
      if (result?.readyRan) wayBack.observe(result.readyRan.commands, result.readyRan);
      return result;
    } : runStageBatch;
    // PIECES1 / R1: a describe in a batch of this stage (the agent's own, or the stage's opening look) carried the page's
    // offers, with only looks after it. The drive runs, before the model is asked again, the one refine that what was STATED
    // authorises (the agent's own statement from its first call, or the caller's --stated), with a fresh describe; its line
    // and replies follow the batch's own text, as the engine's step (no model turn). Nothing stated, nothing run: a
    // compiled-only offer is counted in the shadow record. Once per condition and page; not done is never run again.
    const stageReady = readyCalls, readyBefore = readyCalls.counts();
    async function readyAfter(expanded, result) {
      if (!result || result.revoked || !Array.isArray(result.replies) || !Array.isArray(result.texts) || !result.texts.length
        || expanded.some(command => command?.op === 'finish')) return result;
      const offered = readyCallOf(expanded, result.replies);
      if (!offered) return result;
      const made = stageReady.compose(offered);
      if (!made) return result;
      const ready = { call: made.call, page: offered.page, forTask: offered.forTask };
      if (!stageReady.admit(ready)) return result;
      const commands = [ready.call, { op: 'describe', ...(expanded[offered.at].full !== undefined ? { full: expanded[offered.at].full } : {}) }];
      stageActed = true;
      let ran = null;
      stageReady.engine(true);
      try { ran = alignAgentReplies(commands, await send(commands, agentSendOptions())); } catch { /* said not done below */ }
      finally { stageReady.engine(false); }
      // (a revoked run mid-call: interrupted, neither ok nor not ok)
      if (ran?.revoked || routing.revoked) { stageReady.interrupt(ready); return { ...result, revoked: true }; }
      const ok = stageReady.settle(ready, Array.isArray(ran?.replies) ? ran.replies[0] : null, readyLanded(commands, ran?.replies));
      const texts = [...result.texts];
      texts[texts.length - 1] += `${readyCallLine(ready.call, ok)}\n${Array.isArray(ran?.texts) ? ran.texts.join('') : ''}`;
      // (`readyRan`: the engine step's own commands and replies, for the way back's page; the batch's replies stay its own)
      return { ...result, texts, ...(Array.isArray(ran?.replies) ? { readyRan: { commands, replies: ran.replies } } : {}) };
    }
    let look;
    try {
      if (stageOpening === AGENT_LOOK) look = initialLook ?? await runBatch([...AGENT_LOOK]);
      else look = initialLook ?? await runBatch([...stageOpening]);
      // (a look the stage was handed, not one it ran: the same engine step, before the first model call)
      if (initialLook && carriesOffers(look.replies)) look = await readyAfter(expandThen(standardStart ? [...(args.url ? [{ op: 'navigate' }] : []), ...agentOpening]
        : freshPrimer ? AGENT_LOOK : stageOpening), look);
    }
    catch { look = { replies: [], code: 'agent_run_error' }; }
    const stopped = look.revoked || look.code === 'owner_revoked' || look.replies?.some(reply => reply?.code === 'owner_revoked') ? 'owner_revoked'
      : look.code === 'document_changed' || look.replies?.some(reply => reply?.code === 'document_changed') ? 'document_changed' : null;
    // (benchmark, set C: a live page answered the opening read with page_busy and the loop never started) the opening look is turn 0
    // and is read like every later turn: a page-level failure (page_busy, op_deadline, stale_target, a code-less failure…) goes to the
    // model in its first message, as an external agent sees it, and the budget bounds the retries. Only a transport failure, a reply
    // the owner marks retryable:false, or a session/owner-level code refuses it (revoked / document_changed stop above).
    let badLook = look.code === 'agent_run_error' || look.exit || !look.replies?.length
      || look.replies.some(reply => !reply || (reply.ok === false && (reply.retryable === false || TERMINAL_LOOK_CODES.has(reply.code))));
    let card = '', text = '';
    try {
      card = readAgentCard();
      text = look.texts ? look.texts.join('')
        : (look.replies?.map((reply, i) => renderAnswer((freshPrimer ? AGENT_LOOK : stageOpening)[i]?.op, reply)) ?? []).join('\n');
    } catch { badLook = true; }
    agentHandbackLook = text;
    agentPrimerRefused = Boolean(badLook);
    // NEWTABAGENT36: an act earlier in this run (an earlier agent stage, or the lower gears' own sends in the drive record) seeds the guard
    const windowFormActed = windowStateSeed({ seen: windowFormSeen, trace: record?.trace }); // NEWTABAGENT36
    // ONEDECL ASK (0.10.4, main's ruling 15 Nov): every agent stage asks the agent to state, once with its first action, what the
    // task states; the statement goes with each finish to the owner's final finish (one route, one push).
    // LOOPONE R4: every answer this stage's agent gave, kept only where the breakdown record's reply head goes (the drive's local
    // rows file, APC_GEARBOX_FILE, when it is set): never the record, a reply, the owner or a model.
    const agentFinishLog = env.APC_GEARBOX_FILE ? [] : null;
    // FINISHREPLIES01431: each finish the agent sent and the owner's reply, to its own file only, when APC_FINISH_REPLIES_FILE is set.
    const agentFinishReplies = env.APC_FINISH_REPLIES_FILE ? [] : null;
    const openingCommands = standardStart && initialLook && args.url
      ? [{ op: 'navigate' }, ...stageOpening] : freshPrimer ? AGENT_LOOK : stageOpening;
    const pageReads = openingCommands.length === look.replies?.length
      ? look.replies.filter((_, i) => openingCommands[i].op === 'read') : [];
    const outcome = await runAgentLoop({ task: args.task, finishConditions: plainOff ? 'off' : 'on', // PLAINMARK0105
      // LOOPONE (0.10.4) R2: the task's turn-back as this drive knows it beyond what the loop sees itself: the owner's statement
      // (spentHere: finishSpentTask on hello or status), a previous drive run of the task (finishTurnedBack), an earlier stage.
      turnBackSpent: () => agentLoopTurnedBack || spentHere() || record?.gears?.finishTurnedBack === true,
      // LOOPONE Step 2 (the door): asked before the loop's one send-back; the owner's reply to it decides (it spends the task's
      // mark there, or says it was spent already).
      onTurnBack: async turnBack => {
        const result = await send([{ op: 'taskReport', turnBack }], agentSendOptions());
        return Array.isArray(result?.replies) ? result.replies[0] ?? null : null;
      },
      ...(agentFinishLog ? { finishLog: agentFinishLog } : {}), // LOOPONE R4
      ...(agentFinishReplies ? { finishReplies: agentFinishReplies } : {}), // FINISHREPLIES01431
      onDeclared: entries => { readyCalls.declare(entries); agentStatedPending = entries; }, ...(finalFinishWindowRun ? { finalFinishRun: finalFinishWindowRun } : {}), ...(answerStage || wayBack ? { engineTurn: answerStage && wayBack ? () => answerStage.engineTurn() || wayBack.engineTurn() : (answerStage ?? wayBack).engineTurn } : {}), ...(stageCorrection ? { finishCorrection: true } : {}), ...(typedRun ? { typedCheck: true } : {}), ...(keepRun ? { finishKeep: true } : {}),
      // HANDBACKTEXT36 (K6): the one automatic check of a plain-text answer (with TEXTPUSH0105's forward and its over-length
      // send-back) on every agent stage: a hand-back, and (TEXTSTD0105) a Standard start, which took it from the planner's (B)
      // 11:33Z scope until now. (The option's name still says hand-back; it means: check a plain-text answer.)
      handbackText: true,
      ...(windowFormActed ? { windowFormActed: true } : {}), // NEWTABAGENT36
      ...(look.replies?.some(automaticCheck) ? { checkPage: true } : {}), // CHECKHOLD0101: the stage opens on a site's automatic check
      ...(stageEcho ? { reasoningEcho: 'preserve' } : {}),
      ...(stageObserve ? { observationPolicy: { model: stageRoute.model, complexity: taskComplexity(), agentMode: true } } : {}),
      // HANDBACKFRONT0104 (a hand-off nobody takes): a recovered stage says in one line what happened to the page. (review 7) The
      // fresh primer starts its own paragraph: the task is no longer glued to the look.
      primer: { card, text: (freshPrimer && !stageNote ? `\n\n${text}` : `\n\n${record.mode === 'standard' ? 'Standard agent' : 'Adaptive gears'}: ${(record.lines ?? []).join('\n')}\n${record.words ?? ''}\n${text}`)
        + (stageNote ? `\n${stageNote}` : '') + (breakdown ? `\n\n${breakdown.note}` : ''),
        ...(stageObserve ? { observation: { commands: freshPrimer ? AGENT_LOOK : stageOpening, result: look } } : {}) },
      budget,
      wallMs: Math.max(0, agentDeadline - Date.now()),
      ...(limitEnd !== null && agentDeadline === limitEnd ? { endEarly: true } : {}), // DRIVEDEADLINE0104
      ...(!badLook && !stopped ? { effortPolicy: { mode: stageEffort, legacyEffort: effort,
        levels: agentEffortLevels(stageRoute.routeKind, stageRoute.model, ...(stageXai ? [{ documentedXai: true }] : [])),
        ...(knownShape ? { known: knownShape } : {}), ...(stageBase ? { base: 'default' } : {}) } } : {}),
      chat: async (messages, options) => {
        if (stopped) throw { code: 'agent_chat_error' };
        if (badLook) throw { code: 'agent_chat_error' };
        if (answerStage) { const finishTurn = answerStage.chat(messages); if (finishTurn) return finishTurn; }
        // CONVERGE36: on a stage where the gate is open (a task known complex before the first call) the big model is the
        // planner and gear 2 is not asked.
        if (planWriter && !planWriter.attempted() && !breakdown?.planUp?.()) {
          writerAttempted = true;
          // ONEDECL ASK: the plan writer is not the one asked to state; it reads the conversation without the request.
          const planned = await planWriter.first(messages.map((message, at) => at === 1 && message?.role === 'user' && typeof message.content === 'string'
            ? { ...message, content: message.content.replace(/\n\nStated: in your FIRST call add "stated" beside "commands": [\s\S]*$/u, '') } : message));
          if (planned) return planned;
        }
        if (wayBack) { const turn = await wayBack.chat(messages); if (turn) return turn; }
        if (breakdownSwitch === 'stepper-gears') breakdown?.modelTurn();
        // HANDBACKFRONT0104 (item 5): the agent's own model request ends with the task as given (call-local; the lower gears'
        // turns above read and add to the stored conversation, never to this copy).
        // (the owner's speed rule as corrected, 16 Nov: from the agent's FOURTH model request of the run on; requests one to three
        // never carry it, so a task that the agent finishes in a turn or two pays nothing)
        const requestNumber = ++agentRequests;
        const response = await stageRoute.chat(requestNumber >= 4 ? taskInView(messages, args.task) : messages, { ...options, effort: options.effort ?? effort,
          ...(stageXai ? { documentedXai: true } : {}) });
        model = response?.served ?? model;
        wayBack?.answered(response);
        return response;
      }, run: runBatch }, pageReads);
    if (outcome?.receipt?.derivedAnswer?.refusals?.some(one => one?.turnedBack === true) || outcome?.receipt?.typedFinish?.vetoes > 0
      || outcome?.receipt?.finishCorrection?.prompts > 0) agentLoopTurnedBack = true; // LOOPONE R2
    if (badLook && !stopped) {
      outcome.receipt = { ...outcome.receipt, turns: 0, end: 'error', budgetHit: 'none' };
      outcome.code = 'agent_look_refused';
    }
    if (stopped) outcome.receipt = { ...outcome.receipt, turns: 0, end: stopped === 'owner_revoked' ? 'revoked' : 'document_changed' };
    // PIECES1: the stage's ready calls run by the drive (calls, ok, not done), beside its model turns.
    // (this stage's own: the invocation's counts less what the stages before it ran)
    const readyNow = stageReady.counts(), readyStage = { ran: readyNow.ran - readyBefore.ran, ok: readyNow.ok - readyBefore.ok,
      notOk: readyNow.notOk - readyBefore.notOk, ...(readyNow.interrupted > readyBefore.interrupted ? { interrupted: readyNow.interrupted - readyBefore.interrupted } : {}) };
    if (readyStage.ran > 0) outcome.receipt = { ...outcome.receipt, conditionCalls: readyStage };
    // R1 SHADOW (the invocation's, so far): compiled-only offers seen (nothing run) and what a model did next on that page.
    const shadowNow = stageReady.shadow();
    if (shadowNow.seen > 0) outcome.receipt = { ...outcome.receipt, conditionShadow: shadowNow };
    // BREAKDOWN RECORD 0104: a refused writer reply's first 200 characters go only to the drive's local journal file, the
    // rows file the gear rows go to (APC_GEARBOX_FILE), when it is set; never to the record, a model or the owner.
    if (agentFinishLog?.length > 0) { // LOOPONE R4: the stage's answers, one row (best effort: it never fails the run)
      try { process.getBuiltinModule('node:fs').appendFileSync(env.APC_GEARBOX_FILE, `${JSON.stringify({ what: 'agent-finishes',
        model: recordedModel(model), end: outcome.receipt.end, finishes: agentFinishLog })}\n`); } catch { /* best effort */ }
    }
    if (agentFinishReplies?.length > 0) { // FINISHREPLIES01431: one row per stage (best effort: it never fails the run)
      try { process.getBuiltinModule('node:fs').appendFileSync(env.APC_FINISH_REPLIES_FILE, `${JSON.stringify({ what: 'agent-finish-replies',
        model: recordedModel(model), end: outcome.receipt.end, verified: outcome.verified === true, finishes: agentFinishReplies,
        ...(agentFinishReplies.cut ? { cut: agentFinishReplies.cut } : {}) })}\n`); } catch { /* best effort */ }
    }
    const refusedHead = planWriter?.replyHead?.();
    if (typeof refusedHead === 'string' && env.APC_GEARBOX_FILE) {
      const { why, replyShape, replyChars, tokensOut, cut } = planWriter.receipt();
      try { process.getBuiltinModule('node:fs').appendFileSync(env.APC_GEARBOX_FILE, `${JSON.stringify({ what: 'breakdown-reply', why, replyShape, replyChars, tokensOut,
        ...(cut ? { cut } : {}), head: refusedHead })}\n`); } catch { /* best effort: the journal row never fails the run */ }
    }
    return { ...record, gears: { ...record.gears, agent: { ...outcome.receipt, model: recordedModel(model),
      route: stageRoute.routeKind, effort: outcome.receipt.effortRouting?.last ?? effort,
      ...(stageXai && stageRoute.routeKind === 'xai' ? { effortCompatibility: 'documented-xai-opt-in' } : {}),
      ...(env.APC_AGENT_POLICY_RECEIPT === 'on' ? policyReceipt(standardStart, own) : {}),
      ...(stageCorrection || stageOpening !== AGENT_LOOK ? { experiment: { finishCorrection: stageCorrection ? 'on' : 'off',
        opening: stageOpening === AGENT_LOOK ? 'regular' : 'read60' } } : {}),
      effortSource: stageEffort === 'legacy' ? 'kit' : stageEffort === 'auto' ? 'router' : 'explicit', declarationsSource: 'engine',
      ...(shortGate ? { shortGate } : {}),
      plainMark: { ...plainRead, lane: plainOff ? 'off' : 'on', ...(plainDeclared && plainMarked(plainRead) ? { declared: true } : {}),
        ...(!plainDeclared && !plainOff && plainMarked(plainRead) ? { planned: true } : {}) }, // PLAINMARK0105
      ...(breakdown ? { breakdown: answerStage ? { ...(standardGearStage
        ? { ...planWriter.decorate(breakdown.receipt(), outcome.receipt.turns - answerStage.turns()), start: 'standard',
          warm: standardGears?.warm() ?? { chooser: 'none', writer: 'none' },
          ...(!standardGears?.chooser() ? { gear1: { ...breakdown.receipt().gear1, unavailable: 'no_chooser' } } : {}) }
        : planWriter.decorate(breakdown.receipt(), outcome.receipt.turns - answerStage.turns())), mode: 'stepper-gears-answer', answer: answerStage.receipt() }
        : standardGearStage
        ? { ...planWriter.decorate(breakdown.receipt(), outcome.receipt.turns), start: 'standard',
          warm: standardGears?.warm() ?? { chooser: 'none', writer: 'none' },
          ...(!standardGears?.chooser() ? { gear1: { ...breakdown.receipt().gear1, unavailable: 'no_chooser' } } : {}) }
        : planWriter ? planWriter.decorate(breakdown.receipt(), outcome.receipt.turns) : breakdown.receipt() } : {}),
      ...(outcome.code && !stopped ? { code: outcome.code } : {}),
      ...(wayBack?.receipt(outcome.receipt.end) ? { wayBack: wayBack.receipt(outcome.receipt.end) } : {}) } },
      ...(['finish_passed', 'final_unverified'].includes(outcome.receipt.end)
        ? { answer: outcome.answer, answerVerified: outcome.receipt.end === 'finish_passed' && outcome.verified === true,
          // DELIVERYCUT01015: a value delivered past the owner's read bound was checked on the page by its first 200 characters only;
          // the reply says so in plain words (round 2: verified never goes false with no reason given).
          // (The planner's records, 7 Dec 10:43Z: a verified answer, its values checked in full by another route, says nothing
          //  of a first 200.)
          ...(outcome.stated !== true && answerPastReadBound(outcome.answer) && outcome.verified !== true
            // (Round 3, the routing seat's ruling: keyed on WHAT THE PAGE SHOWED, never on the run's end. The owner showed the
            //  value on a passed finish, the correction lane included: the first 200 were checked. A finish that only stood
            //  (bounded or stated: nothing shown) or no finish passed: not checked. M4: only the DELIVERED answer counts: a
            //  finish's values are a list; a plain-text answer delivered after a passed finish is the agent's text, not checked.)
            ? { answerChecked: Array.isArray(outcome.answer) && Number(outcome.receipt?.finishes?.passed) > 0 && !outcome.receipt?.finishStood
              ? ANSWER_CHECKED_WORDS : ANSWER_NOT_CHECKED_WORDS } : {}),
          // Hosted task polling carries answerDetails but not native conditions.
          // Preserve the latter there too, without repeating them in local text.
          ...(args.json && outcome.conditions?.length
            ? { answerDetails: [...new Set([...(outcome.answerDetails ?? []), ...outcome.conditions])] }
            : outcome.answerDetails ? { answerDetails: outcome.answerDetails } : {}),
          ...(Array.isArray(outcome.conditions) && outcome.conditions.length ? { conditions: outcome.conditions } : {}), // GAPD01428
          ...(outcome.stated === true ? { answerStated: true, cited: outcome.cited } : {}),
          // (R-7: the whole run's ending beside every finish, where the owner gave it.)
          ...(typeof outcome.receipt.acts === 'string' ? { acts: outcome.receipt.acts } : {}) }
        // FINISH REPORT (R-6, R-7): the run ended on the engine's record of one act. The answer is the owner's sentence, never
        // verified page words; the reported act and the whole run's ending stand beside it, each its own field.
        : outcome.receipt.end === 'finish_reported'
          ? { answer: outcome.answer, answerVerified: false,
            ...(typeof outcome.receipt.acts === 'string' ? { acts: outcome.receipt.acts } : {}),
            ...(outcome.receipt.reported ? { reported: outcome.receipt.reported } : {}) } : {}) };
  };
  // HANDBACKTIER36 D4/D7/D8: a resumed hand-back may run on the fast tier, with at most one fallback to the declared model.
  // Fix round 2: the tier is chosen synchronously; with no fast route and no tierReason the caller runs the base's own
  // statement, so the inherit path adds no async layer (one would move the run's completion by a microtask).
  const chooseHandback = () => {
    // D1a: env inherit is the off switch (wins over the explicit model and a row); a blank explicit model is unset.
    const explicit = typeof env.APC_AGENT_HANDBACK_MODEL === 'string' && env.APC_AGENT_HANDBACK_MODEL.trim() ? env.APC_AGENT_HANDBACK_MODEL : undefined;
    const choice = env.APC_AGENT_HANDBACK_TIER === 'inherit' ? {} : selectHandbackModel({ routeKind: agent.route.routeKind,
      family: expandedAgentCapability(agent.route.model)?.family, tier: handbackTier, ...(explicit !== undefined ? { explicitModel: explicit } : {}) });
    // D2a: a fast model that is the declared model is no tier at all.
    const same = choice.model !== undefined && recordedModel(choice.model) === recordedModel(agent.route.model);
    let fastRoute = null, tierReason = same ? undefined : choice.tierReason;
    if (choice.model && !same) { fastRoute = agentStageRoute(agent.route, choice.model, choice.reasoning ? { reasoning: choice.reasoning } : {}); if (fastRoute.error) { fastRoute = null; tierReason = 'route_error'; } }
    // ROUTEFAST36 (review): a reasoning-off stage says so in its receipt; the wire's lastWireEffort stays 'default' (no effort sent).
    const reasoning = fastRoute && choice.reasoning === 'off' && agent.route.routeKind === 'openrouter' ? 'off' : undefined;
    return fastRoute || tierReason ? { fastRoute, tierReason, reasoning } : null;
  };
  const runHandback = async (record, { fastRoute, tierReason, reasoning }) => {
    const tagged = (out, fields) => ({ ...out, gears: { ...out.gears, agent: { ...out.gears.agent, ...fields } } });
    if (!fastRoute) return tagged(await runAgent(record), { tierReason });
    const budget = { ...(record.agentBudget ?? {}), turns: Math.min(record.agentBudget?.turns ?? FAST_STAGE_TURNS, FAST_STAGE_TURNS) };
    const ran = await runAgent(record, null, { stageRoute: fastRoute, budget });
    const fast = reasoning ? { ...ran, gears: { ...ran.gears, agent: { ...ran.gears.agent, reasoning } } } : ran;
    const stage = fast.gears.agent;
    // CHECKBOUND0104: a stage stopped at the bound on one check is not run again by the declared model (its time is bounded in total).
    const eligible = ['budget', 'error'].includes(stage.end) && fast.answer === undefined && stage.code !== 'agent_look_refused' && stage.budgetHit !== 'check'
      && agentDeadline !== null;
    const fallback = eligible && agentDeadline - Date.now() >= FALLBACK_MIN_MS;
    if (!fallback) return tagged(fast, { tier: 'fast' });
    // D7a: the declared model cannot know what the fast agent did; after an act it could repeat it. Keep the fast outcome.
    if (stageActed) return tagged(fast, { tier: 'fast', fallbackHeld: 'acted' });
    const declared = await runAgent(record);
    return tagged(declared, { tier: 'fast', fallback: { from: stage.model, end: stage.end, turns: stage.turns, stage } });
  };
  const emitAgent = async record => {
    if (limitEnd !== null && args.json) record = { ...record, timeLimit: timeLimitOf(record.gears?.agent, record.timeLimited) };
    const ask = record?.answer === undefined ? statedAskOf(record, readyCalls.ownerHolds()) : null;
    record = boundTaskRecord(record);
    // DRIVESAYSWHY (a reviewer 17:37Z): the engine's agent FINISHED after the gears handed up on a chooser failure: the record's
    // words say both, as the text reply's line does (never the hand-up words, which read as a failure); the key keeps its place.
    if (args.json && record?.answer !== undefined && typeof record.chooserError === 'string') record = { ...record, words: chooserFaultFinishedLine(record.chooserError) };
    if (args.json) { write(`${JSON.stringify(ask ? { ...record, statedAsk: ask } : record)}\n`); return 0; }
    // DRIVEDEADLINE0104: the look is a page command; under a limit it starts only while a step's floor is left, else it is said unavailable.
    const lookNoRoom = limitEnd !== null && limitEnd - Date.now() < STEP_PRIOR_MS;
    if (lookNoRoom && !finalFinishWindowRun?.engaged() && !agentPrimerRefused && ['budget', 'error'].includes(record.gears.agent.end)) {
      agentHandbackLook = '';
      record = { ...record, handoffUnavailable: [...(record.handoffUnavailable ?? []), 'look'] };
    } else if (!finalFinishWindowRun?.engaged() && !agentPrimerRefused && ['budget', 'error'].includes(record.gears.agent.end)) {
      // The loop is over. Deliver main's current read-only hand-back with its
      // own bounded transport; this is not another chat turn or agent action.
      const previousDeadline = agentDeadline;
      agentDeadline = limitEnd === null ? Date.now() + STEP_TIMEOUT_MS : Math.min(Date.now() + STEP_TIMEOUT_MS, limitEnd);
      try {
        const raw = await send([...AGENT_LOOK], agentSendOptions());
        const look = alignAgentReplies([...AGENT_LOOK], raw);
        if (raw.exit || look.revoked || !look.replies?.length || look.replies.some(reply => reply?.ok !== true)
          || !Array.isArray(look.texts)) throw new Error('agent_look_refused');
        agentHandbackLook = look.texts.join('');
      } catch {
        agentHandbackLook = '';   // (Core lens) never print the stale primer look as the hand-back
        record = { ...record, handoffUnavailable: [...(record.handoffUnavailable ?? []), 'look'] };
      } finally { agentDeadline = previousDeadline; }
    }
    write([`${record.mode === 'standard' ? 'Standard' : 'Adaptive'}: gear 3 ${record.gears.agent.end}.`,
      ...(limitEnd !== null ? timeLimitLine(timeLimitOf(record.gears.agent, record.timeLimited)) : []),
      ...(record.answer !== undefined ? [`answer: ${typeof record.answer === 'string' ? record.answer : JSON.stringify(record.answer)}`,
        ...(record.answerDetails?.length ? ['page details:', ...record.answerDetails] : []),
        // FINISH REPORT (R-9): the line says what the answer stands on. A report stands on the engine's record of one act, with
        // the whole run's ending beside it; page-verified values say so; a derived sentence says its cited values alone were.
        ...(record.gears.agent.end === 'finish_reported' ? [`basis: engine action record${typeof record.acts === 'string' ? `; acts this run: ${record.acts}` : ''}`]
          : record.answerVerified === true ? ['basis: answer values verified on the page']
            : record.answerStated === true && record.cited?.verified === true ? ['basis: cited values verified on the page; the sentence is the agent\'s'] : []),
          // GAPD01428 (narrow): each condition line, after the answer and its basis.
          ...(Array.isArray(record.conditions) ? record.conditions : []),
          // DRIVESAYSWHY: the gears handed up because the chooser failed, and the engine's agent finished: both, after the answer
          // and its basis (the head, the answer and its mark stay as they are; never worded as a failure of the reply).
          ...(typeof record.chooserError === 'string' ? [chooserFaultFinishedLine(record.chooserError)] : [])]
        : [record.words ?? 'Continue with APC page commands.',
          ...(record.lines ?? []).map((line, index) => `${index + 1}. ${line}`),
          ...(agentHandbackLook ? [agentHandbackLook.trimEnd()] : []),
          ...(record.handoffUnavailable ? [`Hand-back unavailable: ${record.handoffUnavailable.join(', ')}.`] : []),
          ...(ask ? [ask] : [])])].join('\n') + '\n');
    return 0;
  };
  // An initial owner abstention yields to exactly the unset-mode configuration
  // and LOOK path below. It does not revoke a drive that has already started.
  unroutedAuto = (!startupFailed || startupAnswered) && !routing.revoked && routing.modeChoice?.mode !== 'auto' && caller.driveMode === 'auto';
  if (unroutedAuto) {
    env = { ...env };
    if (env.APC_DRIVE_MODE === 'auto') delete env.APC_DRIVE_MODE;
    delete senderEnv.APC_DRIVE_MODE;
    if (env.APC_DRIVE_MODE !== undefined) senderEnv.APC_DRIVE_MODE = env.APC_DRIVE_MODE;
    caller = capabilityEnvelope(senderEnv, args.session);
    delete declaration.driveMode;
    if (caller.driveMode) declaration.driveMode = caller.driveMode;
    routing.modeChoice = explicitChoice();
    routing.activeMode = routing.modeChoice?.mode ?? null;
    routing.owned = Boolean(routing.modeChoice);
    delete senderEnv.APC_DRIVE_EXPECT_MODE;
    if (routing.activeMode) senderEnv.APC_DRIVE_EXPECT_MODE = routing.activeMode;
    declared = Boolean(caller.complexity || caller.driveMode || caller.gearbox !== undefined || caller.gearboxDoneToAgent !== undefined);
    taskFacts = declared ? declaration : null;
  }
  // STARTALONE0104 (R9, main 15 Nov (a)): a run that declares no mode follows the person's Engine settings Drive.
  // The owner's long-task rule (complexity-long-mode: standard) would send a long task to the Standard start; where the
  // settings resolve to the fast drive (or the host names the chooser), the task makes first contact in the first gear
  // instead, as a task of no declared length does, with everything its long declaration gives. A Standard the person chose
  // stays Standard, and so does a Standard that only falls back for want of a key. A mode the caller or the owner declared
  // (an owner default answers as the caller's) is not a rule's choice and is followed as it is.
  // (routing seat, under the owner's rule "tool mode never behind agent mode"; main may overrule: this condition held no
  // `agentReady` before) Tool mode too: the outside agent's drive is the person's fixed fast drive, whose first gear never
  // ends a task alone (its record carries no answer; the outside agent finishes).
  if (!caller.driveMode && !routing.revoked && routing.modeChoice?.mode === 'standard'
    && routing.modeChoice.complexity === 'long' && /^rule:/u.test(routing.modeChoice.source ?? '')
    && (fastSettingsSnapshot({ env })?.mode ?? 'fast') === 'fast') {
    routing.modeChoice = { mode: 'fast', source: 'settings', reason: 'Engine settings Drive: a long task makes first contact in the first gear', complexity: 'long' };
    routing.activeMode = 'fast'; senderEnv.APC_DRIVE_EXPECT_MODE = 'fast';
  }
  const personStandard = agentReady && !caller.driveMode && fastSettingsSnapshot({ env })?.mode === 'standard';
  if (agentReady && !routing.revoked && (caller.driveMode === 'standard' || routing.modeChoice?.mode === 'standard' || personStandard)) {
    if (caller.driveMode === 'standard') routing.modeChoice = explicitChoice();
    else if (personStandard) routing.modeChoice = { mode: 'standard', source: 'settings', reason: 'explicit Standard setting' };
    routing.activeMode = 'standard'; routing.owned = true; senderEnv.APC_DRIVE_EXPECT_MODE = 'standard';
    inAgent = true;
    try { if (!send) await connect(); } catch { return emitAgent(await runAgent({ ok: false, mode: 'standard', modeChoice: routing.modeChoice,
      handoff: 'standard', resume: true, words: 'Continue with APC page commands.', steps: 0, lines: [], stats: { chooserCalls: 0 } }, { replies: [], code: 'agent_run_error' }, { standardStart: true })); }
    if (breakdownSwitch === 'stepper-gears' && caller.complexity !== 'short') {   // SHORTGATE: no warm-up for a declared short task
      // Kick both route warms before the opening/navigation batch; settlement is awaited only inside runAgent after it.
      // The task-shape question carries the task and the start address to the chooser's route, so it is asked only
      // where its answer is used: an undeclared task. A declared medium or long task keeps the fixed warm exchange,
      // which carries nothing of the task (review B, F1).
      standardGears = (await import('./apc-breakdown-standard.mjs')).startStandardGears({ configure, env,
        ...(caller.complexity === undefined ? { task: args.task, url: args.url ?? null,
          ...(routing.modeChoice?.complexity == null ? { conditions: true } : {}) } : {}) }); // PLAINMARK0105
    }
    const commands = [...(args.url ? [{ op: 'navigate', url: args.url, task: args.task, taskBy: 'drive' }] : []), ...agentOpening];
    let look;
    // B3 (prototype): the start's navigate registers the drive's task with the owner's recorded routes, as a gear start does.
    standardProbe = Boolean(warmDrive && args.url);
    try { look = alignAgentReplies(commands, await send(commands, agentSendOptions())); }
    catch { look = { replies: [], code: 'agent_run_error' }; }
    finally { standardProbe = false; }
    // B3 (prototype): the engine's own agent in Standard too. With Automatic replay on, one more look (the gear's own:
    // every link listed) lets the owner offer the recording of this exact task from this exact page; the owner replays its
    // looks and link clicks, and the agent starts on the page where the route left the browser.
    // (attacks 2 and 3, item 7) after a route, the replies this drive reports are the page the route left the browser on;
    // the start page's reply is not repeated first (as for an outside caller).
    let landedReplies = null;
    if (warmDrive && !warmDrive.spent() && !routing.revoked && args.url && look.replies?.[0]?.ok === true && warmRoutesOpen()) {
      let routed = null;
      standardProbe = true;
      try {
        const probe = await send([...LOOK].map(command => ({ ...command, ...taskFacts })), { json: true }).catch(() => null);
        const candidate = probe && probe.exit === 0 ? warmDriveCandidate(probe) : null;
        if (candidate) routed = await warmDrive.consider(candidate, { send, reserveStep: () => true });
      } catch { routed = null; }
      finally { standardProbe = false; }
      // (attack 5) a route whose outcome could not be verified ends the drive as in Adaptive: no agent runs on that page.
      if (routed && !routed.refused && routed.unresolved) {
        const failed = { ...warmRouteFields(warmDrive), ok: false, code: 'outcome_unknown', reason: 'look_unavailable', resume: false, mode: 'standard',
          modeChoice: routing.modeChoice, handoff: 'standard', steps: 0, lines: [routed.line], stats: { chooserCalls: 0, apcCalls: 1 + negotiationCalls } };
        if (args.json) write(`${JSON.stringify(failed)}\n`); else write(`${routed.line}\n`);
        return 2;
      }
      if (routed && !routed.refused && !routing.revoked) {
        // (attack 11, measured) the route already carried out the task's opening steps, so this stage's writer is not asked
        // for an opening plan. Asked on the page the route left the browser on, it must write 2 to 6 pieces and invents an
        // opening the page does not have; the agent then spends a turn on a click that is refused, and sometimes ends on
        // that refusal. The agent still plans by itself when more than one step is left.
        if (warmRouteActed(routed)) writerAttempted = true;
        try {
          const again = alignAgentReplies(agentOpening, await send(agentOpening, agentSendOptions()));
          if (Array.isArray(again?.replies) && again.replies.length === agentOpening.length) landedReplies = [...again.replies];
          // (attack 11.4) the start page's look (after the navigate reply), when the route sent an input and every reply of it is whole.
          const before = warmRouteActed(routed) && Array.isArray(look.texts) && look.texts.length === 1 + agentOpening.length
            && look.replies.length === look.texts.length && look.replies.every(reply => reply?.ok === true) ? look.texts.slice(1) : null;
          // (rule set 10) and what the route's own find on the start page returned, after it.
          const foundText = warmRouteActed(routed) ? warmFoundText(warmDrive.found()) : '';
          if (Array.isArray(again?.replies) && again.replies.length === agentOpening.length) look = { ...again, ms: (look.ms ?? 0) + (again.ms ?? 0),
            replies: [look.replies[0], ...again.replies],
            // One text before the current page's, as before, and the quote joined to its last: texts and replies keep the same length.
            ...(Array.isArray(again.texts) ? { texts: (before || foundText) && again.texts.length
              ? [warmHandoverHead(routed), ...again.texts.slice(0, -1), `${again.texts.at(-1)}`.replace(/\n?$/u, '\n') + warmStartQuote(before ? before.join('') : '', foundText)]
              : [`${routed.line} The page below is where it left the browser.\n`, ...again.texts] } : {}) };
        } catch { /* the agent's own first look reads the page */ }
      }
    }
    const record = { ...warmRouteFields(warmDrive), ok: true, mode: 'standard', modeChoice: routing.modeChoice, handoff: 'standard', resume: true,
      words: 'Continue with APC page commands.', steps: 0, lines: [], ms: look.ms ?? 0,
      stats: { chooserCalls: 0, apcCalls: 1 + negotiationCalls }, replies: landedReplies ?? look.replies };
    return emitAgent(await runAgent(record, look, { standardStart: true }));
  }
  if (!declared) {
    // Main's off/misconfigured path has no transport and no owner side effect.
    config = mainConfig = configure({ env });
    if (!config.off && !config.error) {
      // Keep main's fixed warm-up before opening even a recording wrapper.
      if (!startupFailed) { config.chooser.warm?.(); warmed = true; }
      senderEnv.APC_DRIVE_CHOOSER_READY = '1';
      senderEnv.APC_DRIVE_CONFIGURED_MODE = config.mode ?? 'fast';
      try { if (!send) await connect(); } catch (error) { return transportError(error); }
      // The client exposes its ALREADY-required hello alongside this first look.
      // Cache that look for runFastDrive: no extra hello/status or page invocation.
      driveStartedAt = Date.now();
      first ??= await send([...(args.url ? [{ op: 'navigate', url: args.url, task: args.task,
        taskBy: config.mode === 'ultrafast' ? 'drive-run' : 'drive' }] : []),
        // RELOOK0105 form A: a Lean run with a url asks the owner for its document on this first look (the drive reads the
        // stamps from this cached reply and removes them before anything reads it). Every other run: as before.
        ...(agentReady ? askDocument(LOOK) : worded(leanRun && args.url ? askDocument(LOOK) : LOOK))]);
      if (routing.modeChoice && !routing.revoked) config = { ...config, mode: selectedMode() };
    }
  }
  if (routing.modeChoice?.mode === 'auto' && ['shadow', 'off'].includes(routing.gear.gearbox)) return refuseAutoOption();
  const recordAvailability = async available => {
    declaration.driveAvailable = available;
    senderEnv.APC_DRIVE_AVAILABLE = available ? '1' : '0';
    // Before any task step, caller availability changes the expected effective
    // mode. The owner's acknowledgement still must supply that exact mode.
    routing.activeMode = available ? 'fast' : 'standard';
    senderEnv.APC_DRIVE_EXPECT_MODE = routing.activeMode;
    declaration.driveExpectedMode = routing.activeMode;
    await send([{ op: 'hello', ...declaration, ...(caller.driveMode === 'auto' || caller.gearbox === 'shadow' ? { drive: true } : {}) }]);
    negotiationCalls++;
  };
  // A retained unavailable choice can be retried only when the owner also
  // supplies the underlying route. Availability is recorded by the owner too.
  if (declared && routing.modeChoice?.reason === DRIVE_POLICY_REASONS.unavailable
    && routing.retryFast) {
    config = configure({ env, selectedMode: 'fast' });
    if (!config.error) {
      await recordAvailability(!config.off);
      if (fallbackStops()) return revokedReceipt({ steps: 0, lines: [], stats: { chooserCalls: 0 } });
      if (!routing.modeChoice) config = configure({ env });
    }
  }
  const recordUnrouted = served => {
    if (!unroutedAuto) return;
    const unrouted = { requested: 'auto', served, reason: 'unrouted' };
    routing.gear = projectGearboxHandshake(unrouted);
  };
  const unroutedFields = () => unroutedAuto ? { routing: { gear: routing.gear } } : {};
  const unroutedText = () => unroutedAuto ? [`gearbox: requested auto, served ${routing.gear.served} (owner did not route)`] : [];
  if (!startupFailed && !routing.revoked && routing.modeChoice?.mode === 'standard' && routing.modeChoice.reason !== DRIVE_POLICY_REASONS.unavailable) {
    routing.activeMode ??= 'standard'; routing.owned = true; senderEnv.APC_DRIVE_EXPECT_MODE = 'standard';
    const commands = [...(args.url ? [{ op: 'navigate', url: args.url, task: args.task, taskBy: 'drive' }] : []), ...AGENT_LOOK]
      .map(command => ({ ...command, ...taskFacts }));
    let look = first ?? await send(commands, { json: args.json });
    if (fallbackStops()) return revokedReceipt({ steps: 0, lines: [], replies: look.replies, stats: { chooserCalls: 0 } });
    // B3 (prototype): Standard too. With Automatic replay on, one more look (the gear's own: every link listed) lets the
    // owner offer the recording of this exact task from this exact page; the owner then replays its looks and link clicks,
    // and the agent is handed the page where the route left the browser instead of the start page.
    let routed = null, startLook = null;
    if (warmDrive && !warmDrive.spent() && !routing.revoked && look.exit === 0 && args.url && warmRoutesOpen()) {
      const probe = await send([...LOOK].map(command => ({ ...command, ...taskFacts })), { json: true }).catch(() => null);
      const candidate = probe && probe.exit === 0 ? warmDriveCandidate(probe) : null;
      if (candidate) routed = await warmDrive.consider(candidate, { send, reserveStep: () => true });
      // (attack 5) a route whose outcome could not be verified ends the drive as in Adaptive.
      if (routed && !routed.refused && routed.unresolved) {
        const failed = { ...warmRouteFields(warmDrive), ok: false, code: 'outcome_unknown', reason: 'look_unavailable', resume: false, mode: 'standard',
          modeChoice: routing.modeChoice, handoff: 'standard', steps: 0, lines: [routed.line], stats: { chooserCalls: 0, apcCalls: 1 + negotiationCalls } };
        if (args.json) write(`${JSON.stringify(failed)}\n`); else write(`${routed.line}\n`);
        return 2;
      }
      if (routed && !routed.refused) {
        const again = await send([...AGENT_LOOK].map(command => ({ ...command, ...taskFacts })), { json: args.json });
        // (attack 6) the replies are the page the route left the browser on; the start page's reply is not repeated first.
        // (attack 11.4) after a route that sent an input, this drive's look of the page it opened goes to the caller too, under its own name.
        if (warmRouteActed(routed) && warmStartWhole(look)) startLook = look;
        look = { ...again, ms: (look.ms ?? 0) + (again.ms ?? 0), replies: [...(again.replies ?? [])] };
      } else routed = null;
    }
    // (rule set 10) what the route's own find on the start page returned, after a route that sent an input.
    const found = routed && warmRouteActed(routed) ? warmDrive.found() : [];
    let textLook = routed ? await (args.json ? look : send([...AGENT_LOOK], { json: false })) : look;
    if (routed) first = null;
    if (!args.json && first && !routing.revoked) textLook = batchedAuto && !unroutedAuto && routing.modeChoice?.mode === 'auto'
      ? { ...look, text: look.replies.map((reply, k) => renderAnswer(commands[k]?.op, reply)).join('\n') + '\n' }
      : await send([...AGENT_LOOK], { json: false });
    if (fallbackStops()) return revokedReceipt({ steps: 0, lines: [], replies: textLook.replies, stats: { chooserCalls: 0 } });
    if (routing.revoked) first = await send([...LOOK]);
    else {
      // An underlying explicit Standard preference runs no chooser.
      recordUnrouted('off');
      const record = { ...unroutedFields(), ...warmRouteFields(warmDrive), ok: look.exit === 0 && !look.replies?.some(reply => reply.ok === false), mode: 'standard', modeChoice: routing.modeChoice,
        handoff: 'standard', steps: 0, lines: [], ms: look.ms, stats: { chooserCalls: 0, apcCalls: 1 + negotiationCalls }, replies: look.replies,
        ...(routed && Array.isArray(startLook?.replies) && startLook.replies.length > 1 || found.length ? { routeStart: {
          ...(routed && Array.isArray(startLook?.replies) && startLook.replies.length > 1 ? { replies: startLook.replies.slice(1) } : {}),
          // (rule set 10) what the route's own find on the start page returned.
          ...(found.length ? { finds: found } : {}) } } : {}),
        ...(limitEnd !== null ? { timeLimit: { seconds: args.timeLimit, stop: null } } : {}) };
      // Text form: the start page's look as the client printed it, from its first look command on (the navigate reply's text before
      // it is left out, as its reply is in JSON). With no such mark, the whole text.
      const lookAt = routed && typeof startLook?.text === 'string' ? startLook.text.indexOf(`\n[2] ${AGENT_LOOK[0].op}: `) : -1;
      const startText = routed && typeof startLook?.text === 'string' && startLook.text
        ? (lookAt < 0 ? startLook.text : startLook.text.slice(lookAt + 1)) : null;
      const foundText = warmFoundText(found);
      if (args.json) write(`${JSON.stringify(record)}\n`);
      else write(`standard: ${routing.modeChoice.reason} (${routing.modeChoice.source}); ${routing.modeChoice.evidence ?? ''}; continue with APC page commands.\n${unroutedText().map(line => line + '\n').join('')}${routed ? startText || foundText ? warmHandoverHead(routed) : routed.line + ' The page below is where it left the browser.\n' : ''}${textLook.text}${routed && (startText || foundText) ? `${textLook.text}`.endsWith('\n') ? warmStartQuote(startText ?? '', foundText) : `\n${warmStartQuote(startText ?? '', foundText)}` : ''}`);
      return 0;
    }
  }
  // With no answered hello there is no provider authority. This configuration
  // only composes the failed-start hand-back; the sender below always throws.
  config ??= startupFailed && (!startupAnswered || routing.modeChoice?.mode === 'standard')
    ? { ...(routing.modeChoice ? { mode: selectedMode() } : {}), chooser: {} }
    : configure({ env, ...(routing.modeChoice ? { selectedMode: selectedMode() } : {}) });
  if (routing.modeChoice && !routing.revoked) config = { ...config, mode: selectedMode() };
  recordUnrouted(config.off || config.error || config.mode === 'standard' ? 'off' : config.mode ?? 'fast');
  if (config.off || config.error) {
    const fallback = config.off && routing.modeChoice?.mode === 'fast' && routing.modeChoice.source !== 'caller';
    if (fallback) {
      await recordAvailability(false);
      if (fallbackStops()) return revokedReceipt({ steps: 0, lines: [], stats: { chooserCalls: 0 } });
    }
    write(`${JSON.stringify({ ok: false, code: config.off ? 'fast_mode_off' : 'fast_mode_misconfigured', error: config.why ?? config.error, ...unroutedFields(),
      ...(routing.modeChoice ? { modeChoice: routing.modeChoice } : {}), ...(routing.modeChoice?.mode === 'standard' && routing.modeChoice.reason === DRIVE_POLICY_REASONS.unavailable ? { mode: 'standard', handoff: 'standard' } : {}) })}\n`);
    if (!args.json && unroutedAuto) write(`${unroutedText().join('\n')}\n`);
    return 2;
  }
  // LEANUF36: Lean is the chooser alone, as Ultrafast Lean ran: no writer (no word or answer is written by a second model).
  if (leanRun) config = { ...config, writer: null };
  if (declared) {
    declaration.driveAvailable = true; senderEnv.APC_DRIVE_AVAILABLE = '1';
    // A prepared wrapper may snapshot its environment. Carry this client's
    // running baseline beside the current declaration, never into the owner.
    declaration._driveConfiguredMode = config.mode ?? 'fast';
  }
  senderEnv.APC_DRIVE_CONFIGURED_MODE = config.mode ?? 'fast';
  automatic = !routing.revoked && (routing.modeChoice?.mode === 'auto' || startupFailed);
  // Re-entry and options read the same live slot as every routing guard.
  if (automatic && (!batchedAuto || startTrimmed) && !Object.hasOwn(routing.gear, 'driveState') && !routing.gear.driveDocument) {
    const stateReply = await send([{ op: 'status', ...declaration, drive: true }]);
    negotiationCalls++;
    if (fallbackStops()) return revokedReceipt({ steps: 0, lines: [], stats: { chooserCalls: 0 } });
    const state = stateReply.replies?.at(-1);
    // The status reply is projected like the hello: only the gearbox fields, merged; its own modeChoice is never read.
    if (state?.ok === true) mergeState(state);
    automatic = !routing.revoked && (routing.modeChoice?.mode === 'auto' || startupFailed);
  }
  if (!heldEntry && !startupFailed && !warmed && (!automatic || warmsAuto())) { config.chooser.warm?.(); warmed = true; }
  // Shadow questions belong only to the shadow table, not the drive's counted chooser route.
  if (breakdownSwitch === 'stepper-shadow' || breakdownSwitch === 'stepper-gears') shadowChooser = config.chooser;
  if (automatic) config = { ...config, chooser: countedChooser(config.chooser, 'automaticCalls') };
  let sidecarErrors = 0;
  routing.activeMode ??= config.mode ?? 'fast';
  routing.owned ||= Boolean(routing.modeChoice);
  if (routing.modeChoice) senderEnv.APC_DRIVE_EXPECT_MODE = routing.activeMode;
  // OWNERINIT36: a passive record of what this invocation's drive sent and saw. No command or reply is changed.
  // HANDBACKFRONT0104: also the last web address a reply named, its kernel epoch, and the owner that answered first (read only
  // by the recovery of a hand-off nobody takes, below).
  // (review round 3) `acted`: the drive sent an act (anything but a look or a finish): the run is past step zero, whatever its
  // step count says (a stop right after the first act, whose follow-up look failed, is recorded with steps 0).
  const opening = { navigated: false, describes: 0, httpPage: false, kernelEpoch: null, owner: null, acted: false };
  const LOOK_OPS = new Set(['hello', 'status', 'describe', 'read', 'find', 'extract', 'screenshot', 'wait', 'waitFor', 'settle', 'help', 'image', 'finish']);
  const httpUrl = value => typeof value === 'string' && /^https?:\/\//iu.test(value);
  const recoveryEpoch = reply => reply?.kernel?.epoch ?? reply?.driveDocument?.kernelEpoch ?? reply?.kernelEpoch;
  const noteOpening = (commands, sent) => {
    if (commands.some(command => command?.op === 'navigate')) opening.navigated = true;
    if (commands.some(command => command && !LOOK_OPS.has(command.op) && command.op !== 'navigate')) opening.acted = true;
    (Array.isArray(sent?.replies) ? sent.replies : []).forEach((reply, i) => {
      if (reply?.ok === true && (commands[i]?.op === 'describe' || String(reply.model?.schema ?? '').startsWith('apc-surface-model'))) opening.describes++;
      if ([reply?.model?.url, reply?.view?.model?.url, reply?.page?.url, reply?.url].some(httpUrl)) opening.httpPage = true;
      const address = [reply?.model?.url, reply?.view?.model?.url, reply?.page?.url, reply?.url].find(httpUrl);
      if (address && runPages.length < 256 && !runPages.includes(address)) runPages.push(address); // WAYBACKLEFT0104 (read only by a stage's way back)
      if (reply?.ok === true) {
        // A blank recovery page must not replace the last observed web page's epoch, and a replacement owner cannot become
        // this run's authority.
        if (address && Number.isSafeInteger(recoveryEpoch(reply))) opening.kernelEpoch = recoveryEpoch(reply);
        if (!opening.owner && reply.session) opening.owner = { id: reply.session.id, generation: reply.session.generation, pid: reply.session.pid };
      }
    });
  };
  let result = await runFastDrive({ task: args.task, url: args.url, warmDrive, warmSend: send, readyCalls, ...(scanAfterRun ? { scanAfter: scanAfterLooks } : {}),
    ...(heldEntry ? { held: heldEntry } : {}),
    ...(automatic ? { onReceipt: receipt => { commandReceipt = receipt; } } : {}),
    send: (commands, receipt, lookOptions) => {
      const sent = (() => {
      if (!lookOptions && !automatic && revokedLook && commands.length === 2
          && commands[0].op === 'describe' && commands[1].op === 'read') {
        const cached = revokedLook; revokedLook = null; return cached;
      }
      if (first) { const cached = first; first = null;
        if (cached.startupFailed) throw new Error('The first LOOK was not delivered.');
        return cached; }
      // (DEFAULTSTEP0104: the unrouted gearbox's looks ask for the owner's document)
      // (LEANNOSCAN: in a run where nothing reads the facet scan, the drive's own describes say so)
      const asked = agentReady && !automatic ? askDocument(commands) : worded(commands);
      return send(taskFacts || automatic ? asked.map(command => ({ ...command, ...taskFacts,
        ...(automatic && !routing.revoked ? receipt ?? commandReceipt : {}) })) : asked, lookOptions);
      })();
      Promise.resolve(sent).then(reply => noteOpening(commands, reply), () => {});
      return sent;
    }, routingStop: () => first ? null : automatic ? routing.revoked : fallbackStops(),
    ...(automatic ? { routingFallback: () => { applyFallback(); automatic = false; return config; } } : {}), currentConfig: () => automatic ? null : config, chooser: config.chooser,
    writer: config.writer, compactWriter: config.compactWriter, minConfidence: config.minConfidence, actionConfidence: config.actionConfidence,
    doneConfidence: config.doneConfidence,
    maxSteps: args.maxSteps ?? config.maxSteps, ...stepRoom,
    fastFinish: args.fastFinish, ...(leanRun ? { finishCheck: false } : {}), ...(typedRun ? { typedCheck: true } : {}), mode: config.mode,
    // RELOOK0105 form A: Lean with a url only (its first batch and the rule's extra look ask the owner for its document).
    ...(leanRun && args.url ? { askFirstDocument: true } : {}),
    complexitySource: args.complexity ? 'request' : 'none', invocationComplexity: args.complexity ?? null,
    // STARTALONE0104 (R9): a fixed drive (no gearbox: tool mode with a fixed mode) keeps the guard on a declared-long task.
    ...(!(automatic || agentReady) && guardLong(caller.complexity ?? routing.modeChoice?.complexity) ? { confirmDone: true } : {}),
    // REFUSEDUP0104: the owner stated this task's one correction spent: no gear of this drive sends a finish.
    ...(spentHere() ? { finishTurnedBack: true } : {}),
    // CONVERGE36: the chooser's confident no is kept on the hand-back record only for a hand-back stage that reads it (the
    // engine's own agent under reasoning mode auto, on a task the caller declared nothing about: a declaration wins over
    // the chooser); under a fixed level or legacy, with no agent, or on a declared task the record is the base's.
    ...(agentReady && handbackEffortMode === 'auto' && (taskComplexity() === undefined || taskComplexity() === null) ? { shapeMulti: true } : {}),
    // PLAINMARK0105: the added field rides on the first chooser question only where its answer can be used: this drive's own
    // agent is present and nobody declared the task (no small-model question changes in tool mode or on a declared task).
    ...(agentReady && taskComplexity() == null && routing.modeChoice?.complexity == null ? { askConditions: true } : {}),
    // CONFIRMWHOLE0105: a task whose conditions the caller stated is never marked in the drive (only where the mark is asked).
    ...(agentReady && taskComplexity() == null && routing.modeChoice?.complexity == null && Array.isArray(args.stated) ? { statedByCaller: true } : {}),
    ...(automatic || agentReady ? { gear: { mode: 'auto', declared: {
      ...(agentReady ? { agentPresent: true } : {}),
      // (review P1) the caller's complexity takes precedence ONLY on gear 3's path; OFF keeps main's expression exactly.
      ...((agentReady ? taskComplexity() ?? routing.modeChoice?.complexity : routing.modeChoice?.complexity)
        ? { complexity: agentReady ? taskComplexity() ?? routing.modeChoice?.complexity : routing.modeChoice?.complexity } : {}),
      ...(routing.gear.gearPolicySource ? { gearPolicySource: routing.gear.gearPolicySource } : {}),
      ...(routing.gear.gearPolicy ? { gearPolicy: routing.gear.gearPolicy } : {}),
      ...(routing.gear.gearboxDoneToAgent !== undefined ? { doneToAgent: routing.gear.gearboxDoneToAgent === 'on' }
        // STARTALONE0104 (R9): on a task declared long, the first gear's DONE and the second gear's ANSWER never end the run
        // by themselves: they go up for the agent's confirmation (its finish is the agent's, so final finish applies). A
        // caller's own --done-to-agent stands above this, as it stands above every row.
        : guardLong(agentReady ? caller.complexity ?? routing.modeChoice?.complexity : routing.modeChoice?.complexity) ? { doneToAgent: true, doneToAgentGuard: true } : {}) } },
      reentry: () => ({ resume: args.url || routing.revoked ? null : (continuationOffered ||= Boolean(routing.gear.driveState),
        offeredTaskDigest ??= routing.gear.driveState?.taskDigest ?? null, routing.gear.driveState ?? null),
        resumeDocument: routing.revoked ? null : routing.gear.driveDocument ?? null }), onState: state => { if (!heldEntry) driveState = state; else if (state === null) heldInvalidated = true; } } : {}),
    gearbox: caller.gearbox === 'shadow' && routing.gear.gearbox === 'shadow' ? 'shadow' : 'off',
    ...(caller.gearbox === 'shadow' && routing.gear.gearbox === 'shadow' ? { observed: { declaredEffort: caller.agentEffort ?? null } } : {}),
    log: caller.gearbox === 'shadow' && routing.gear.gearbox === 'shadow' || (automatic && env.APC_GEARBOX_FILE) ? row => {
      if (row.what === 'gear' || row.what === 'gear-summary' || row.what === 'navigation-rank-menu') {
        try { process.getBuiltinModule('node:fs').appendFileSync(env.APC_GEARBOX_FILE || 'gearbox-shadow.jsonl', JSON.stringify(row) + '\n'); }
        catch { sidecarErrors++; }
      }
    } : undefined,
    ...(driveStartedAt !== undefined ? { clock: () => {
      if (driveStartedAt !== null) { const started = driveStartedAt; driveStartedAt = null; return started; }
      return Date.now();
    } } : {}) });
  if (optionConflict) return refuseAutoOption();
  if (fallbackStops()) return revokedReceipt(result);
  const continueRevokedAuto = async () => {
    if (!automatic || !routing.revoked) return;
    // Round B fix 2: a finished drive (any handoff but owner_revoked) has no unsent suffix. Keep its result, carry the
    // revocation evidence, drop the Auto guidance and run no second drive (no LOOK, chooser call or finish).
    if (result.handoff !== 'owner_revoked') {
      automatic = false; driveState = null; commandReceipt = null; keptAuto = true;
      const { resumeDocument, ...kept } = result; result = { ...kept, resume: false }; // gear is a record fact and stays; resume is set false, never stripped
      return;
    }
    automatic = false; driveState = null; commandReceipt = null;
    const fixed = await runFastDrive({ task: args.task, send, readyCalls, chooser: config.chooser, writer: config.writer, compactWriter: config.compactWriter,
      minConfidence: config.minConfidence, actionConfidence: config.actionConfidence, doneConfidence: config.doneConfidence,
      maxSteps: Math.max(0, (args.maxSteps ?? config.maxSteps ?? 14) - (result.steps ?? 0)),
      fastFinish: args.fastFinish, ...(typedRun ? { typedCheck: true } : {}), mode: config.mode, currentConfig: () => config, routingStop: fallbackStops,
      // STARTALONE0104 (R9): main's own drive after a revocation keeps the guard: a declared-long task's DONE is confirmed.
      ...(guardLong(caller.complexity ?? routing.modeChoice?.complexity) ? { confirmDone: true } : {}), ...stepRoom,
      // REFUSEDUP0104: the spent correction (the owner's statement, or the revoked drive's own refusal) holds here too.
      ...(spentHere() || result.gears?.finishTurnedBack === true || result.finishTurnedBack === true ? { finishTurnedBack: true } : {}) });
    result = { ...fixed, steps: result.steps + fixed.steps, lines: [...result.lines, ...fixed.lines],
      ms: result.ms + fixed.ms, trace: [...result.trace, ...fixed.trace],
      stats: Object.fromEntries(Object.keys(fixed.stats).map(key => [key, (result.stats[key] ?? 0) + fixed.stats[key]])) };
  };
  const shown = () => keptAuto && autoChooser ? autoChooser : config.chooser; // kept finished Auto drive: Auto's chooser ran every call; a mid-drive continuation keeps main's label
  const receipt = () => ({ ...result, ...warmRouteFields(warmDrive, result.warmRoute), ...(sidecarErrors ? { sidecarErrors } : {}), mode: config.mode ?? 'fast',
    chooser: { api: shown().api, model: shown().model, ...(routing.revoked && routing.activeMode === 'auto' ? chooserCalls : {}) },
    writer: config.writer ? { api: config.writer.api, model: config.writer.model } : null,
    ...(routing.modeChoice ? { modeChoice: routing.modeChoice, negotiationCalls } : {}),
    ...((proofSend || batchedAuto && !unroutedAuto && !startTrimmed && (routing.modeChoice?.mode === 'auto' || routing.revoked)) ? { processCalls: { ...processCalls } } : {}),
    ...(automatic && !routing.revoked && routing.modeChoice?.mode === 'auto' ? { routing: { gear: { gearbox: 'auto' } } } : {}),
    ...unroutedFields(), ...revocationFields(),
    ...(freshStageReceipt ? { processCalls: { ...processCalls }, gears: { ...result.gears, freshStage: freshStageReceipt } } : {}) });
  let record = receipt();
  // An unresolved act or a missing gear look ends the invocation before any
  // recovery, agent-stage entry, or state-save command can send another input.
  if (record.resume === false && record.reason === 'look_unavailable' && ['outcome_unknown', 'agent_look_refused'].includes(record.code)) {
    write(args.json ? JSON.stringify(record) + '\n' : record.words + '\n');
    return 2;
  }

  let completed = automatic && result.resume === false && ['done', 'done_shown'].includes(result.handoff);
  const unavailable = stage => { (record.handoffUnavailable ??= []).push(stage); };
  // HANDBACKFRONT0104 (item 5 in tool mode): the drive's text hand-back to an outside agent closes with the task as given
  // (below). Not a finished drive, not a fixed Ultrafast run (the whole run: it hands nothing back), not where the owner kept an
  // earlier task (taskIgnored: this task is not the one in force there). (Review 7's `task` field in the --json record was built
  // at b8fffe80b and taken out again: see RETURN, "removed".)
  const handedOverNow = () => !completed && result.answer === undefined && !['done', 'done_shown'].includes(result.handoff)
    && !(!automatic && config.mode === 'ultrafast' && result.reason !== 'done_confirm') && !result.taskIgnored
    && typeof args.task === 'string' && args.task.trim().length > 0;
  if (automatic && !routing.revoked && (driveState || completed || heldInvalidated)) {
    try {
      // HANDBACKFRONT0104 (third verdict, item 3): a continuation handed to an OUTSIDE agent (no engine agent) carries the
      // digest of its task (the hand-over the line below is for), so the next re-entry knows whether it continues the same
      // task; every other save is unchanged.
      const toOutside = driveState && !agentReady && handedOverNow();
      const offered = toOutside ? { ...driveState, taskDigest: taskDigestOf(args.task) } : driveState;
      // (review 3, round 4; REFUSEDUP0104's mechanism) an optional key (DRIVE_STATE_READS) only to an owner whose drive handshake
      // declared it reads it; to any other owner the saved state is the base's (an older owner refuses a state with the key).
      const reads = Array.isArray(routing.gear.driveStateReads) ? routing.gear.driveStateReads : [];
      const kept = offered && DRIVE_STATE_READS.some(key => Object.hasOwn(offered, key) && !reads.includes(key))
        ? Object.fromEntries(Object.entries(offered).filter(([key]) => !DRIVE_STATE_READS.includes(key) || reads.includes(key))) : offered;
      const saved = await send([{ op: 'status', ...declaration, drive: true, driveState: kept,
        gear: result.gear, decider: completed ? 'chooser' : 'agent' }]);
      if (saved.exit || saved.replies?.some(reply => reply?.ok === false)) unavailable('state');
      const savedState = saved.replies?.at(-1);
      if (!routing.revoked && savedState?.ok === true) mergeGear(projectGearboxHandshake(savedState), true);
    } catch { unavailable('state'); }
  }
  if (optionConflict) return refuseAutoOption();
  if (fallbackStops()) return revokedReceipt(result);
  if (automatic && routing.revoked) await continueRevokedAuto();
  record = { ...receipt(), ...(record.handoffUnavailable ? { handoffUnavailable: record.handoffUnavailable } : {}) };
  completed = completed || (automatic && result.resume === false && ['done', 'done_shown'].includes(result.handoff));
  // One NEW native stage, only at Auto's pre-entry document stop. The stopped
  // record remains evidence; no continuation, old control or action is replayed.
  if (agentReady && !args.via && !inAgent && !freshAttempted && automatic && !routing.revoked
    && routing.owned && routing.activeMode === 'auto' && routing.modeChoice?.mode === 'auto'
    && record.reason === 'document_changed' && record.resume === false && !record.gears?.agent
    && originalProof && proofSend) {
    agentDeadline ??= freshDeadline;
    const admission = freshPageAdmission({ original: originalProof, originDocument,
      budget: record.agentBudget, deadline: agentDeadline });
    let stage = admission.begin();
    if (stage.admission === 'acquire') {
      freshAttempted = true;
      const replies = [];
      try {
        for (const command of [{ op: 'hello' }, ...AGENT_LOOK]) {
          if (routing.revoked || routing.modeChoice?.mode !== 'auto' || Date.now() >= agentDeadline) break;
          const result = await proofSend([{ ...command, ...declaration, driveExpectedMode: 'auto', drivePageProof: true }], agentDeadline - Date.now());
          const reply = result.replies?.[0];
          if (!proofTransport(result, originalProof) || !sameDrivePage(originalProof, reply)
            || command.op === 'hello' && reply.modeChoice?.mode !== 'auto') break;
          replies.push(reply);
        }
      } catch { /* A failed acquisition cannot enter the model or retry. */ }
      stage = admission.finish(replies);
      if (routing.revoked || routing.modeChoice?.mode !== 'auto') stage = { admission: 'closed', reason: 'owner_revoked', attempts: 1 };
      freshStageReceipt = { admission: stage.admission, attempts: 1, ...(stage.reason ? { reason: stage.reason } : {}) };
      record = { ...record, processCalls: { ...processCalls }, gears: { ...record.gears, freshStage: freshStageReceipt } };
      if (stage.admission === 'admitted') {
        const look = alignAgentReplies(AGENT_LOOK, { exit: 0, replies: replies.slice(1).map(reply => {
          const { driveBinding, session, ...page } = reply; return page;
        }) });
        const finished = await runAgent(record, look, { freshPrimer: true, budget: stage.budget });
        return emitAgent({ ...finished, processCalls: { ...processCalls } });
      }
    }
  }
  // OWNERINIT36: Agent Mode cannot start on a page-less owner. When an agent-enabled Auto run ends at its startup LOOK
  // (zero steps, no answer, no agent stage) and this invocation neither navigated nor saw an http(s) page on any
  // describe, report the existing agent_look_refused as a failed run. The drive record (reason, budgets, trace) is kept.
  if (agentReady && automatic && !routing.revoked && !heldEntry && !args.url
      && !opening.navigated && opening.describes > 0 && !opening.httpPage
      && record.reason === 'look_unavailable' && record.resume === false && record.steps === 0
      && record.answer === undefined && !record.gears?.agent) {
    write(`${JSON.stringify({ ...record, ok: false, code: 'agent_look_refused',
      error: 'The opening page observation was unavailable, so Agent Mode did not start. Open a page first, then retry.' })}\n`);
    return 2;
  }
  // DEFAULTSTEP0104: a run the owner did not route (nothing declared, or a fixed --mode fast, with the agent ready) has no
  // fresh-page stage and no saved continuation: its look_unavailable or document_changed end goes to the agent, which opens
  // with its own fresh look. Auto keeps its own rule (the fresh-page stage above, or no stage).
  const unroutedEnd = !automatic && !routing.revoked && record.resume === false && record.handoff === 'agent'
    && ['look_unavailable', 'document_changed'].includes(record.reason);
  // FIRSTSTEP0104 (the invariant): a run with a ready agent never ends before its first step without the agent being called.
  // A first look that could not be had (the drive already tried once more: its full-look fallback), a page that changed
  // under it, no page, or a failed navigation, at step 0 with no answer, hands up in every mode, Auto included, routed or
  // not, with --url or without. OWNERINIT36's page-less report (above) comes first where it applies.
  // Stops that stay stops (main 00:28Z): a fresh-page stage tried and not admitted, Auto's document_changed (with no proof
  // possible, or a proof refused), a held entry or re-entry whose saved continuation was offered (an identity crossing), an
  // Auto page never proven this run's (a cold origin), a revoked run, and the browser's error page (ERRPAGE36).
  const proofStop = Boolean(freshStageReceipt) || heldEntry || continuationOffered || Boolean(record.errorPage)
    || (automatic && record.reason === 'document_changed')
    || (automatic && pageMovedByOwnAction && record.reason === 'look_unavailable')
    // a cold origin (FRESHAGENT36): the origin proof came without a document and no LOOK established one, so the page
    // was never proven to be this run's
    || (automatic && Boolean(originalProof) && !originalProof.document && !originDocument);
  // HANDBACKFRONT0104 (required item 4, main's 15 Nov 12:40Z part: a hand-off nobody takes; FINDING-HANDOFF-NOBODY-TAKES-1115),
  // as the coordinator ruled after the second review (16 Nov): an own-agent Auto run whose low gears stopped on look_unavailable
  // after an act (any act: `opening.acted`, whatever the step count says), with no answer, has no outside agent to take its
  // hand-off (declared short and --via included; Lean is fenced and left as it is). The recovery NEVER navigates. It waits for
  // the page to answer (bounded by the run's deadline: a page alive but busy is asked again) and takes ONE fresh look through the
  // fresh-page stage's own physical-page proof (each command a proof request; each reply on the run's origin page). On a proven
  // page the agent stage runs on that look, with the low gears' own lines and words and one sentence on what happened. A page not
  // proven this run's is never handed to the agent; with no look the run fails honestly (agent_look_refused, exit 2, the reason
  // in recoveryStop). A record without the compact hand-back's agentBudget gets the gearbox's hand-back budget, the one any
  // hand-back gets (compactHandbackTable.parameters.agentBudget). Tool mode (no engine agent) is unchanged.
  const recoverable = agentReady && !leanRun && !inAgent && !heldEntry && !continuationOffered
    && !record.errorPage && automatic && !routing.revoked && routing.owned && routing.activeMode === 'auto' && routing.modeChoice?.mode === 'auto'
    && record.reason === 'look_unavailable' && record.resume === false && (record.steps > 0 || opening.acted)
    && record.answer === undefined && !record.gears?.agent && !['owner_revoked', 'document_changed'].includes(record.handoff);
  if (agentReady && firstStepEnd(record) && !recoverable && !routing.revoked && !proofStop) {
    const handback = chooseHandback();
    if (!handback) return emitAgent(await runAgent(record));
    return emitAgent(await runHandback(record, handback));
  }
  if (recoverable) {
    const STOPS = {
      no_fresh_look: 'The page stopped answering and the fresh look the run asked for did not come back within this run’s remaining allowance.',
      page_proof_unavailable: 'The page stopped answering, and the page that answers again could not be proven to be this run’s page, so it is not handed to the agent.',
      no_time: 'The page stopped answering and this run’s time was spent before a fresh look could be asked for.',
      budget_spent: 'The page stopped answering and the hand-back budget in this run’s record is spent or malformed.',
      revoked: 'The page stopped answering and the person took the drive back during the recovery.',
    };
    const refused = reason => {
      write(`${JSON.stringify({ ...record, ok: false, code: 'agent_look_refused', recoveryStop: reason, error: STOPS[reason] })}\n`);
      return 2;
    };
    // A record's own budget, when it has one (an exhausted or malformed one never becomes a default); else the hand-back budget.
    const own = record.agentBudget;
    if (own !== undefined && !(own && ['turns', 'noProgressTurns'].every(key => Number.isSafeInteger(own[key]) && own[key] > 0))) return refused('budget_spent');
    const budget = own ?? { ...compactHandbackTable.parameters.agentBudget };
    // (--via has no private final-finish run: its stage deadline is the one an ordinary --via stage gets.)
    const runDeadline = args.via ? agentDeadline ?? Date.now() + 1_200_000 : finalFinishRun?.deadlineAtMs;
    if (!Number.isFinite(runDeadline)) return refused('no_time');
    agentDeadline = Math.min(agentDeadline ?? Infinity, runDeadline);
    const live = () => !routing.revoked && routing.activeMode === 'auto' && routing.modeChoice?.mode === 'auto' && Date.now() < agentDeadline;
    if (!live()) return refused('no_time');
    // The fresh-page stage's own proof: no proof channel, or no proven origin, means no page can be proven this run's.
    if (!proofSend || !originalProof) return refused('page_proof_unavailable');
    inAgent = true; // every recovery request runs under the original remaining time
    let busyUntil = null, tried = false;
    const acquire = async () => {
      // One fresh look: the proof hello, then AGENT_LOOK, each a proof request whose reply must be the run's origin page. A page
      // alive but busy is asked again, bounded by its own patience (30 s at most) and the deadline; nothing else is retried.
      for (let attempt = 0; attempt < 120 && live(); attempt++) {
        const replies = [];
        let busy = null;
        // (review 3, F2) Each attempt is admitted as the fresh-page stage admits its look (freshPageAdmission): a proven origin
        // document first (a cold origin is refused), then the hello, describe and read must be ONE document of that origin.
        const admission = freshPageAdmission({ original: originalProof, originDocument, budget, deadline: agentDeadline });
        const began = admission.begin();
        if (began.admission !== 'acquire') return { stop: began.reason === 'wall' ? 'no_time' : began.reason === 'budget' ? 'budget_spent' : 'page_proof_unavailable' };
        tried = true;
        try {
          for (const command of [{ op: 'hello' }, ...AGENT_LOOK]) {
            if (!live()) return { stop: 'no_time' };
            const result = await proofSend([{ ...command, ...declaration, driveExpectedMode: 'auto', drivePageProof: true }], agentDeadline - Date.now());
            const reply = result.replies?.[0];
            if (routing.revoked || reply?.code === 'owner_revoked') return { stop: 'revoked' };
            if (command.op !== 'hello' && reply?.code === 'page_busy' && reply.retryable === true && reply.acted === false
                && Number.isFinite(reply.remainingMs) && reply.remainingMs > 0) { busy = reply; break; }
            if (reply?.ok !== true) return { stop: 'no_fresh_look' };
            if (!proofTransport(result, originalProof) || !sameDrivePage(originalProof, reply)
                || command.op === 'hello' && reply.modeChoice?.mode !== 'auto') return { stop: 'page_proof_unavailable' };
            replies.push(reply);
          }
        } catch { return { stop: 'no_fresh_look' }; }
        if (!busy) {
          const admitted = admission.finish(replies);
          if (admitted.admission !== 'admitted') return { stop: admitted.reason === 'wall' ? 'no_time' : 'page_proof_unavailable' };
          return { look: alignAgentReplies(AGENT_LOOK, { exit: 0, replies: replies.slice(1).map(reply => {
            const { driveBinding, session, ...page } = reply; return page;
          }) }) };
        }
        busyUntil ??= Date.now() + Math.min(30_000, busy.remainingMs);
        const waitMs = Math.min(250, busyUntil - Date.now(), agentDeadline - Date.now());
        if (waitMs <= 0) return { stop: 'no_fresh_look' };
        await new Promise(resolve => setTimeout(resolve, waitMs));
      }
      return { stop: tried ? 'no_fresh_look' : 'no_time' };
    };
    const got = await acquire();
    if (got.stop) return refused(got.stop);
    // The ordinary hand-back's opening (the low gears' own lines and words), then one sentence on what happened.
    recoveryNote = 'The page stopped answering after the last step and answers again; the act just before that may or may not have '
      + 'applied, so look before you repeat any act.';
    const finished = await runAgent(record, got.look, { freshPrimer: true, budget });
    if (finished.gears?.agent?.code === 'agent_look_refused') return refused('no_fresh_look');
    return emitAgent(finished);
  }
  if (agentReady && !routing.revoked && (unroutedEnd || record.resume === true
      && !['owner_revoked', 'document_changed', 'look_unavailable'].includes(record.reason)
      && !['owner_revoked', 'document_changed', 'look_unavailable'].includes(record.handoff))) {
    const handback = chooseHandback();
    if (!handback) return emitAgent(await runAgent(record));
    return emitAgent(await runHandback(record, handback));
  }
  // TOOLASK: the drive hands the task back unless it ended with its answer (an ultrafast run hands nothing back).
  const handsBack = () => !completed && !(config?.mode === 'ultrafast' && result.reason !== 'done_confirm');
  if (args.json) { const ask = handsBack() ? statedAskOf(record, readyCalls.ownerHolds()) : null; const marked = boundTaskRecord(limitEnd !== null ? { ...record, timeLimit: timeLimitOf(undefined, record.timeLimited) } : record);
    const shown = handsBack() && marked?.boundTaskDiffers === true ? { ...marked, boundTaskLine: BOUND_TASK_LINE } : marked; write(`${JSON.stringify(ask ? { ...shown, statedAsk: ask } : shown)}\n`); return 0; }
  let look = null;
  if (!completed && !heldEntry) {
    try {
      look = await send(automatic ? AGENT_LOOK.map(command => ({ ...command, ...taskFacts,
        gear: result.gear, decider: 'agent' })) : [...AGENT_LOOK], { json: false });
      if (automatic && (look.exit || look.replies?.some(reply => reply?.ok === false) || typeof look.text !== 'string')) {
        unavailable('look'); look = null;
      }
    } catch (error) {
      if (!automatic) throw error;
      unavailable('look');
    }
  }
  if (optionConflict) return refuseAutoOption();
  if (fallbackStops()) return revokedReceipt(result);
  if (automatic && routing.revoked) await continueRevokedAuto();
  record = { ...receipt(), ...(record.handoffUnavailable ? { handoffUnavailable: record.handoffUnavailable } : {}) };
  completed = completed || (automatic && result.resume === false && ['done', 'done_shown'].includes(result.handoff));
  const callsText = routing.revoked && routing.activeMode === 'auto' && !keptAuto
    ? `chooser auto: ${chooserCalls.automaticCalls} calls; main: ${chooserCalls.fixedCalls} calls`
    : `chooser ${shown().model}: ${result.stats.chooserCalls} calls`;
  const ran = `${result.steps} step${result.steps === 1 ? '' : 's'} in ${(result.ms / 1000).toFixed(1)} s (${callsText}, ${(result.stats.chooserMs / 1000).toFixed(1)} s)`;
  // Ultrafast (Engine settings): the drive is the whole run — done with the answer APC showed, or stopped with its reason;
  // nothing hands back to an agent. Fast: the drive hands over and the agent carries on from the page shown below.
  const head = automatic ? result.words : config.mode === 'ultrafast' && result.reason !== 'done_confirm'
    ? `ultrafast: ${result.finish === 'shown' ? 'done' : 'stopped'} — ${result.finish === 'shown' ? (result.lines.at(-1) ?? '') : result.words}; ${ran}.`
    : `drive: ${ran}; handed over because ${result.words}.`;
  // HANDBACKFRONT0104: the text reply closes with the task as given (before Auto's own last line, 'Your move'), as the engine's
  // own agent reads it at the end of each request (handedOverNow, above).
  // (the owner's speed rule as corrected, 16 Nov: from the drive's SECOND hand-back of the same task on, i.e. a re-entry that was
  // offered this task's saved continuation; a fixed drive keeps no continuation and never shows it)
  // The same task only (third verdict, item 3): the owner keeps the continuation per caller and page, not per task, so the
  // continuation offered must name this task's digest (saved by the earlier hand-back of this task to an outside agent).
  const handedOver = handedOverNow() && continuationOffered && offeredTaskDigest === taskDigestOf(args.task);
  // ANSWERCLIP35: a chooser-alone DONE's full finish text, one line (the JSON list as sent, U+2028/2029/0085 escaped; the history line keeps its clip).
  write([head, ...(limitEnd !== null ? timeLimitLine(timeLimitOf(undefined, result.timeLimited)) : []), ...(Array.isArray(result.answer) ? [`answer: ${JSON.stringify(result.answer).replace(/[\u2028\u2029\u0085]/gu, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}`] : []), ...unroutedText(), ...(routing.revoked ? [`routing: revoked; ${JSON.stringify(routing.revoked)}`] : []), ...(routing.modeChoice ? [`mode: ${routing.modeChoice.mode}; ${routing.modeChoice.reason} (${routing.modeChoice.source}); ${routing.modeChoice.evidence ?? ''}`] : []), ...(result.taskIgnored ? ['The session’s earlier task remains pinned.'] : []), ...result.lines.map((line, k) => `${k + 1}. ${line}`), ...(look ? [look.text.trimEnd()] : []), ...(record.handoffUnavailable ? [`Hand-back unavailable: ${record.handoffUnavailable.join(', ')}.`] : []), ...(handedOver ? [`${TASK_IN_VIEW_LEAD}${args.task}`] : []), ...(automatic && !completed ? ['Your move: one APC command or chain on this page, then apc drive -- TASK again; APC resumes with your step counted.'] : []), ...(handsBack() && statedAskOf(record, readyCalls.ownerHolds()) ? [statedAskOf(record, readyCalls.ownerHolds())] : []), ...(handsBack() && otherTaskBound() ? [BOUND_TASK_LINE] : [])].join('\n') + '\n');
  return 0;
  } catch (error) {
    if (optionConflict) return refuseAutoOption();
    throw error;
  }
}
