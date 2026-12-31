import { attachWarmDriveCandidate } from './apc-warm-drive-transport.mjs';
import { finalFinishCollectedReply, finalFinishNativeContext, finalFinishRetirementRecord } from './final-finish-transport.mjs';
// In-memory adapter for the engine's own socket client. Private reply metadata
// projection is shared with the spawn adapter; scheduling remains separate.
import { clientEnvironment } from './apc-browser-session-status.mjs';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { originalDriveEnvironment } from './apc-drive-process.mjs';
const STEP_TIMEOUT_MS = 150_000;
export const inProcessClient = env => env?.APC_DRIVE_CLIENT === undefined || env.APC_DRIVE_CLIENT === 'inprocess';

// Same newline splitter and result projection as run(). A final partial line is
// parsed only in finish(), never reported early through onLine.
export function collectClientOutput({ json, env, onLine = null, agentReplies = false, onFinalFinishRetired = null, startedAt = Date.now() }) {
  const stdoutDecoder = new StringDecoder('utf8'), stderrDecoder = new StringDecoder('utf8'), answersDecoder = new StringDecoder('utf8');
  const bytes = chunk => typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
  let out = '', diagnostics = '', pending = '', answered = 0, agentWire = '';
  const stream = line => {
    let record;
    try { record = JSON.parse(line); } catch { return; }
    if (env.APC_DRIVE_NEGOTIATE === '1' && Object.hasOwn(record, '_driveHello')) { onLine({ hello: record._driveHello }); return; }
    if (env.APC_DRIVE_NEGOTIATE === '1' && (record._driveHeld === true || record._driveStartTrimmed === true || record._driveStopped === true)) return;
    if (line.trim().startsWith('{')) onLine({ index: answered++, reply: record });
  };
  return {
    stdout(chunk) {
      chunk = stdoutDecoder.write(bytes(chunk));
      out += chunk;
      if (!onLine || !json) return;
      pending += chunk;
      const lines = pending.split('\n');
      pending = lines.pop();
      for (const line of lines) { try { stream(line); } catch { /* listener owns failure */ } }
    },
    stderr(chunk) { diagnostics += stderrDecoder.write(bytes(chunk)); },
    answers(chunk) { agentWire += answersDecoder.write(bytes(chunk)); },
    finish(exit) {
      out += stdoutDecoder.end(); diagnostics += stderrDecoder.end(); agentWire += answersDecoder.end();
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
      return { replies, text, ...(nativeTexts ? { nativeTexts } : {}), ...(driveHeld ? { driveHeld: true } : {}), ...(driveStartTrimmed ? { driveStartTrimmed: true } : {}),...(hellos.length ? { hello, hellos } : {}), ...(driveStopped ? { driveStopped, driveCompleted } : {}),
        ...(diagnostics.includes('APC_REUSE_CALLER_COMMAND_SENT') ? { reuseCallerCommandSent: true } : {}),
        ...(diagnostics.includes('APC_REUSE_PRE_ADMISSION_REFUSED') ? { preAdmissionRefused: true } : {}), ms: Date.now() - startedAt, exit };
    },
  };
}

// args is browserClientArgv's result: [client script, target, flags, ...texts].
// The drive awaits each send before its next send, including resumed suffixes;
// no process-wide env/cwd/argv or streams are changed here.
export async function runInProcess(args, { json, env: given = process.env, socketOnly = false,
  onLine = null, timeoutMs = STEP_TIMEOUT_MS, agentReplies = false, finalFinishContext = null, onFinalFinishRetired = null, warmDriveContext = null }) {
  const startedAt = Date.now();
  const env = !agentReplies && Object.hasOwn(given ?? {}, 'APC_AGENT_REPLY_FD')
    ? Object.fromEntries(Object.entries(given).filter(([name]) => name !== 'APC_AGENT_REPLY_FD')) : given;
  const childEnv = socketOnly ? clientEnvironment(originalDriveEnvironment(agentReplies ? { ...env, APC_AGENT_REPLY_FD: '3' } : env))
    : originalDriveEnvironment(agentReplies ? { ...env, APC_AGENT_REPLY_FD: '3' } : env);
  const output = collectClientOutput({ json, env, onLine, agentReplies, onFinalFinishRetired, startedAt });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.min(STEP_TIMEOUT_MS, timeoutMs));
  let exit = null, warmCandidate = null;
  try {
    // Imported only for ON; Node pays this closure once per drive.
    let runClientBatch;
    try { ({ runClientBatch } = await import('../research/experiments/exp239-warm-session-owner/client-core.mjs')); }
    catch { return output.finish(null); } // spawn startup error shape
    if (controller.signal.aborted) return output.finish(null);
    const argv = args.slice(1);
    const flag = name => { const at = argv.indexOf(name); if (at < 0) return false; argv.splice(at, 1); return true; };
    const bound = argv.indexOf('--timeout-ms');
    const perCommand = bound >= 0 ? Number(argv.splice(bound, 2)[1]) : null;
    const flags = { timeoutMs: perCommand, asJson: flag('--json'), verbose: flag('--verbose'), keepGoing: flag('--keep-going') };
    const [target, ...texts] = argv;
    exit = await runClientBatch({ target, flags, texts, env: childEnv,
      io: { warmDriveContext, onWarmCandidate: candidate => { warmCandidate = candidate; }, finalFinishContext: agentReplies ? finalFinishNativeContext(finalFinishContext) : null, cwd: path.resolve(import.meta.dirname, '..'), argv: [process.execPath, ...args], execArgv: [], stdout: output.stdout, stderr: output.stderr, answers: output.answers, signal: controller.signal,
        stdin: () => '' } }); // run() supplies an ignored stdin
  } catch (error) {
    if (!controller.signal.aborted) { output.stderr(`${error?.stack ?? error}\n`); exit = 1; }
  } finally { clearTimeout(timer); }
  const result = output.finish(controller.signal.aborted ? null : exit);
  return !controller.signal.aborted && exit === 0 ? attachWarmDriveCandidate(result, warmCandidate) : result;
}
