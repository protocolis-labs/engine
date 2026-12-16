// BREAKDOWN36 stepper-gears-answer: when a carried plan ends (every piece done, or gear 1 declined the plan's last
// piece and that piece reads or answers), ask GEAR 2 for the answer before gear 3 is called. Imported only under
// APC_AGENT_BREAKDOWN=stepper-gears-answer; under every other value nothing here is loaded.
//
// Gear 2 only reads and proposes. Its verbatim line becomes ONE synthetic `finish` turn the agent loop runs through
// its unchanged finish path (as the writer's plan is injected, src/apc-breakdown-writer.mjs). A finish that does not
// end the run hands the ledger to gear 3 with a closed note. The record holds closed tokens and numbers only.
import { writerQuestion, readWriter, compactHandbackPage, writerNotEnded } from './pure/fast-choice.mjs';
import { stateOf } from './pure/fast-surface.mjs';
import { documentIdentityOf, sameDocumentIdentity } from './pure/look-skip.mjs';
import { ANSWER_LOOK, ANSWER_READ, ANSWER_CAP, ANSWER_MAX_TOKENS, ANSWER_BOUND_MS, ANSWER_NOTE,
  answerWhen, answerGuard, writerOutcome, answerVeto, finishOutcome } from './pure/breakdown-answer.mjs';

const complete = identity => Boolean(identity && Number.isSafeInteger(identity.kernelEpoch) && Number.isSafeInteger(identity.documentGeneration));

// pageOf([describeReply, readReply]) -> {state, text, identity} | null: the describe's facts with the read's full text,
// as the drive builds compactState (src/apc-fast-drive.mjs:878), both on one complete document identity.
function pageOf(describe, read, held = null) {
  if (read?.ok !== true || typeof read.text !== 'string' || typeof read.scope !== 'string') return null;
  const identity = held ? held.identity : documentIdentityOf(describe);
  if (!complete(identity) || !sameDocumentIdentity(identity, documentIdentityOf(read))) return 'unbound';
  const state = held ? held.state : describe?.ok === true ? stateOf({ replies: [describe] }) : null;
  if (!state?.model) return null;
  return { state: { ...state, text: read.text }, identity };
}

// mayAnswer(): the caller's hook, consulted once per plan after the closed guards and before any page is taken or the
// writer asked; false asks nothing and records `not_allowed`. The CLI passes one (always true on this base); the merge
// on the candidate passes the finish check's rule (check on, no plan conditions held, condition words in the task).
export function createBreakdownAnswer({ writer, task, driveState = null, sendBatch, remainingMs = () => Infinity,
  routingRevoked = () => false, mayAnswer = () => true, readChars = 200, clock = Date.now, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const rows = [], byPlan = new Map();
  let page = null, pending = null, issued = null, row = null, turns = 0, engine = false;
  const finishRow = () => { row = null; };

  // The stage hands over the batch's own trailing look when it ended in ANSWER_LOOK (in place of its describe).
  const hold = replies => {
    page = Array.isArray(replies) && replies.length === 2 ? pageOf(replies[0], replies[1]) : null;
  };

  // consider({pieces, results, stopWhy, planActed, lastActEffect, held, plan, resumed}) -> {sends, pageNow?}
  //   held: the gears' current full LOOK ({state, identity}) when nothing acted since; else null.
  //   plan: the stage's plan number. One row per plan: a plan the stage resumes after gear 3's one repair (round 1c)
  //   is considered again only at the end of its resumed tail, and its row is replaced; a plan already asked is never
  //   asked again. A stop that keeps a tail for resuming is a stop: `answerWhen` skips it (`not_all_run`).
  async function consider({ pieces, results, stopWhy, planActed, lastActEffect, held = null, plan, resumed = false }) {
    const prior = plan === undefined ? undefined : byPlan.get(plan);
    if (prior?.asked) { page = null; return { sends: 0 }; }
    const current = { asked: false, why: null, when: null, writer: null, finish: null, bigModelAfter: false, ms: 0, ...(resumed ? { resumed: true } : {}) };
    if (prior) rows[rows.indexOf(prior)] = current; else rows.push(current);
    if (plan !== undefined) byPlan.set(plan, current);
    row = current;
    let sends = 0, pageNow;
    const skip = why => { current.why = why; page = null; finishRow(); return { sends, ...(pageNow ? { pageNow } : {}) }; };
    const when = answerWhen({ pieces, results, stopWhy });
    if (when.skip) return skip(when.skip);
    current.when = when.when;
    if (typeof writer?.ask !== 'function') return skip('no_writer');
    const early = answerGuard({ driveState, planActed, lastActEffect, remaining: remainingMs(), routingRevoked: routingRevoked() });
    if (early) return skip(early);
    let allowed = false;
    try { allowed = mayAnswer() === true; } catch { allowed = false; }
    if (!allowed) return skip('not_allowed');
    // The page: the plan's own trailing ANSWER_LOOK; else the gears' full LOOK plus one bound same-page read, as the
    // drive's compact stage reads; else one ANSWER_LOOK.
    if (!page) {
      try {
        if (held && complete(held.identity)) {
          sends++;
          const result = await sendBatch([{ ...ANSWER_READ, documentIdentity: { ...held.identity } }]);
          page = pageOf(null, result?.replies?.[0], held);
        } else {
          sends++;
          const result = await sendBatch(ANSWER_LOOK.map(command => ({ ...command })));
          page = Array.isArray(result?.replies) && result.replies.length === 2 ? pageOf(result.replies[0], result.replies[1]) : null;
          if (page && page !== 'unbound' && typeof result?.texts?.[0] === 'string') pageNow = result.texts[0];
        }
      } catch { page = null; }
    }
    if (page === 'unbound') return skip('page_unbound');
    if (!page) return skip('page_unavailable');
    const late = answerGuard({ driveState, planActed, lastActEffect, state: page.state, remaining: remainingMs(), routingRevoked: routingRevoked() });
    if (late) return skip(late);
    const shown = compactHandbackPage({ state: page.state, cap: ANSWER_CAP });
    const left = remainingMs(), bound = Math.min(ANSWER_BOUND_MS, left);
    const started = clock();
    let timer;
    current.asked = true;
    try {
      const timeout = new Promise(resolve => { timer = setTimer(() => resolve({ kind: 'late' }), bound); });
      // No candidate line and no menu: the writer may answer a line or decline; a step is never enacted here.
      const ask = Promise.resolve().then(() => writer.ask(writerQuestion({ purpose: 'compact_handback', task, state: page.state,
        candidate: null, elements: [], actions: [], cap: ANSWER_CAP }), { maxTokens: ANSWER_MAX_TOKENS, purpose: 'compact_handback' }))
        .then(answer => ({ kind: 'answer', answer }), () => ({ kind: 'error' }));
      const result = await Promise.race([ask, timeout]);
      current.ms = Math.max(0, Math.round(clock() - started));
      if (result.kind === 'late' || current.ms >= bound || !(remainingMs() > 0)) { current.writer = 'late'; return skip(null); }
      if (result.kind === 'error' || result.answer?.error || typeof result.answer?.text !== 'string') { current.writer = 'error'; return skip(null); }
      // GEARVERDICT0105 G2 (second review): a reply its provider did not end normally takes the writer-error path (no finish; the
      // agent goes on), with its closed word on the row (writerNotEnded: length | refusal | other; present only then).
      const notEnded = writerNotEnded(result.answer);
      if (notEnded !== null) { current.writer = 'error'; current.writerStop = notEnded; return skip(null); }
      const read = readWriter({ purpose: 'compact_handback', text: result.answer.text, lines: shown.lines, actions: [], elements: [] });
      current.writer = writerOutcome(read);
      // WRITERLINE0105: the plan route keeps the reading before the rule: a bare handed line is not verbatim here.
      if (read.bare === true) { current.writer = 'not_verbatim'; return skip(null); }
      if (current.writer !== 'answered') return skip(null);
      const veto = answerVeto({ line: read.line, phrases: driveState.phrases, readChars });
      if (veto) { current.why = veto; return skip(veto); }
      // The drive's compact finish sends the handed line as a one-value list (src/apc-fast-drive.mjs:932).
      pending = JSON.stringify([{ op: 'finish', text: [read.line] }]);
      page = null;
      return { sends, ...(pageNow ? { pageNow } : {}) };
    } catch { current.writer = 'error'; return skip(null); }
    finally { clearTimer(timer); }
  }

  return {
    look: () => ANSWER_LOOK.map(command => ({ ...command })),
    hold,
    consider,
    // chat(messages): the synthetic finish turn once; after it, the closed note before gear 3 is called.
    chat: messages => {
      engine = false;
      if (pending !== null) {
        issued = pending; pending = null; turns++; engine = true;
        return { message: { tool_calls: [{ id: `breakdown_answer_${turns}`, type: 'function', function: {
          name: 'apc', arguments: JSON.stringify({ commands: JSON.parse(issued) }) } }] },
          usage: { promptTokens: 0, completionTokens: 0, reasoningTokens: 0, cachedTokens: 0 } };
      }
      if (issued !== null) {
        issued = null;
        if (row) { row.bigModelAfter = true; row.finish ??= 'error'; finishRow(); }
        messages.push({ role: 'user', content: ANSWER_NOTE });
      }
      return null;
    },
    synthetic: commands => issued !== null && JSON.stringify(commands) === issued,
    observeFinish: (result, error = false) => { if (row) row.finish = error ? 'error' : finishOutcome(result?.replies?.[0]); },
    turns: () => turns,
    // True only while the loop handles the turn this stage returned (the agent loop's engineTurn).
    engineTurn: () => engine,
    receipt: () => JSON.parse(JSON.stringify({ asks: rows.filter(each => each.asked).length, plans: rows })),
  };
}
