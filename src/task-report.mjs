import { deepFreeze } from './task-binding.mjs';
import { TASK_DONE_TIERS } from './task-reply-codec.mjs';
import { taskDoneRecord } from './task-done-records.mjs';

// Session-local receipts only. This module never changes an operation's reply,
// ledger or page. Text is used privately to join finish to verify; report values
// carry indices, not answer strings. The host supplies answered/endReason later.
const unwrap = value => value?.result ?? value ?? {};
const sameRevision = (a, b) => a != null && a === b;
const acting = new Set(['navigate', 'back', 'forward', 'clickPhrase', 'press', 'fill', 'check', 'refine', 'submit', 'upload', 'drag', 'search', 'finish', 'scroll', 'hover', 'dismiss', 'dismissConsent', 'advance', 'eval']);
const sending = new Set(['submit', 'upload', 'brokerFill', 'signIn', 'brokerPersonalFill', 'brokerPrivateFill',
  'brokerPrivatePaste', 'brokerTransferComplete', 'dispatch', 'runFlow', 'identityLogin', 'identityConnect',
  'identityRespondChallenge', 'brokerHeadlessLogin']);

export function createTaskAttemptRecorder() {
  let sent = false, blocked = false, streak = null;
  const finishes = new Map(), hotspots = new Map();
  return {
    record(command, payload, { revision } = {}) {
      if (!command || ['hello', 'taskReport'].includes(command.op)) return;
      const result = unwrap(payload);
      const op = command.op === 'identityPage' ? command.action : command.op;
      if (typeof op !== 'string') return;
      blocked ||= result.blocked === true || result.walled === true || /^blocked$/iu.test(result.status ?? '')
        || result.view?.blocked === true || result.view?.walled === true;
      // A failed readback or timeout after a sending operation is not proof
      // that it sent nothing. Refusals proven before input may be excluded.
      const beforeInput = result.acted === false
        || ['invalid_parameters', 'invalid_command', 'session_leased', 'broker_approval_required',
          'broker_approval_pending', 'broker_relay_required'].includes(result.code);
      sent ||= result.sent === true || result.attached === true || result.uploaded === true
        || result.effectDispatched === true || (op.startsWith('broker') && result.writtenFieldCount > 0)
        || (!beforeInput && sending.has(op))
        || (!beforeInput && ['clickPhrase', 'press'].includes(op)
          && /\b(?:submit|send|upload|cart|basket|checkout|book|booking|reserve|purchase|buy|pay|place order)\b/iu.test(`${command.phrase ?? ''} ${command.label ?? ''}`))
        // Enter can submit a form even when its result does not say sent.
        || (!beforeInput && op === 'press' && /^(?:enter|return)$/iu.test(command.key ?? ''));
      if (op === 'finish') {
        const text = typeof command.text === 'string' ? command.text.trim().slice(0, 200) : result.words;
        if (typeof text === 'string') finishes.set(text, { revision,
          found: result.found === true && result.changed !== true,
          shown: result.ok === true && result.shown === true && result.changed !== true });
      }
      if (!acting.has(op)) return;
      const target = String(command.phrase ?? command.label ?? command.key ?? op);
      const key = JSON.stringify([op, target]);
      const ineffective = result.unconfirmed === true || result.acted === 'unconfirmed' || result.reason === 'activation_unconfirmed'
        || ['nothing', 'unreadable', 'none', 'unchanged', 'no_effect'].includes(result.effect?.reading)
        || result.effect?.changed === false;
      if (!ineffective) { streak = null; return; }
      streak = streak?.key === key ? { ...streak, count: streak.count + 1 } : { key, op, target, count: 1 };
      if (streak.count >= 3) hotspots.set(key, { op, target, count: Math.max(streak.count, hotspots.get(key)?.count ?? 0) });
    },
    snapshot(values = []) {
      return { sent, blocked, noEffectHotspots: [...hotspots.values()].map(row => ({ ...row })),
        finishOutcomes: values.map((text, index) => ({ index, ...(finishes.get(text.trim()) ?? { revision: null, found: false, shown: false }) })) };
    },
  };
}

/** A single bounded final read. No recovery, settling, challenge handling,
 * scrolling, finish, or input. Unsupported V1-3 proof is explicitly incomplete.
 * Dependencies are injected so the entire contract can be tested offline. */
export async function collectTaskReport({ ledger, lastVerify, recorder, runtime, revision, stamp,
  deadlineAtMs = Date.now() + 1_500, signal } = {}) {
  const until = Math.min(deadlineAtMs, Date.now() + 1_500);
  const before = revision();
  const answers = Array.isArray(lastVerify?.answer) ? lastVerify.answer : [];
  const receipts = recorder.snapshot(answers);
  const controller = new AbortController();
  const cancel = () => controller.abort();
  signal?.addEventListener('abort', cancel, { once: true });
  if (signal?.aborted) cancel();
  let timer;
  const reads = async () => {
    const options = { deadlineAtMs: until, signal: controller.signal };
    const active = () => !controller.signal.aborted && Date.now() < until;
    const wall = active() && typeof runtime?.probeWall === 'function'
      ? await runtime.probeWall(options).catch(() => null) : null;
    const searches = [];
    for (const text of answers) {
      if (!active()) break;
      searches.push(typeof runtime?.findTaskText === 'function'
        ? await runtime.findTaskText({ text, ...options }).catch(() => null) : null);
    }
    return { wall, searches };
  };
  let read;
  try {
    read = await Promise.race([reads(), new Promise(resolve => {
      timer = setTimeout(() => { cancel(); resolve(null); }, Math.max(0, until - Date.now()));
    })]);
    if (signal?.aborted || Date.now() >= until) read = null;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
    cancel();
  }
  const after = revision();
  const finalStamp = stamp();
  const stable = sameRevision(before, after);
  const values = answers.map((_, index) => {
    const search = unwrap(read?.searches?.[index]);
    const finish = receipts.finishOutcomes[index];
    const found = stable && search.found === true && search.ok !== false && !search.error;
    return { index, found, shown: found && sameRevision(finish.revision, after) && finish.shown,
      inProvenList: false, wordsGrounded: false };
  });
  // Project old holds to this document, without changing the live ledger.
  // These are receipts, not the V2 page verdict, and cannot earn selector credit.
  const conditions = (stable ? ledger?.conditions ?? [] : []).map(condition => ({ ...condition,
    status: condition.status === 'held' && (!finalStamp || condition.holdStamp?.url !== finalStamp.url
      || condition.holdStamp?.documentGeneration !== finalStamp.documentGeneration) ? 'set' : condition.status }));
  const complete = stable && !!read?.wall && read.searches.length === answers.length
    && read.searches.every(item => item?.complete === true && item.ok !== false && !item.error);
  return { ok: true, version: 1, ledger: ledger == null ? null : structuredClone(ledger),
    callsUsed: ledger?.count ?? 0, revision: after, stamp: finalStamp,
    lastVerify: lastVerify ? { revision: lastVerify.revision, verdict: structuredClone(lastVerify.verdict ?? null) } : null,
    verifiedOnFinalRevision: sameRevision(lastVerify?.revision, after),
    ...receipts, blocked: receipts.blocked || read?.wall?.walled === true || read?.wall?.hardBlock === true,
    finalLook: { revision: after, complete, evidenceComplete: false, reason: 'task_look_unavailable',
      wall: read?.wall ? { walled: read.wall.walled === true, kind: read.wall.kind ?? null } : null,
      conditions, values }, values };
}

// Project the generation-scoped protocol report without confusing admission
// with a completed proof. Called at the owner's taskDoneReport delivery seam.
export function projectTaskDoneReport(report) {
  if(!report || !Number.isSafeInteger(report.attempts) || report.attempts<0)throw new TypeError('task_done_report');
  const admission=report.admission;
  if(admission && (!TASK_DONE_TIERS.includes(admission.tier)
    || typeof admission.contractSha256!=='string' || !/^[0-9a-f]{64}$/u.test(admission.contractSha256)))throw new TypeError('task_done_report');
  const lastDone=report.lastDone==null?null:taskDoneRecord(report.lastDone);
  // lastDone is the last delivered receipt, retained across later host rebinds.
  // Its own status/tier/digest is validated above; current admission is separate.
  return deepFreeze({attempts:report.attempts,
    ...(admission?{admission:{route:admission.route,tier:admission.tier,contractSha256:admission.contractSha256}}:{}),lastDone});
}
