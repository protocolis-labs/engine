// One bounded, observation-to-plan writer call. Imported only for stepper-writer.
import { writerPlanRequest, writerPlanSkip, readWriterPlan, writerPlanFields, writerReplyShape, WRITER_REPLY_HEAD } from './pure/breakdown.mjs';

// The writer's token allowance for one plan (BREAKDOWN RECORD 0104: a refused reply that used all of it is recorded `cut: "tokens"`).
export const WRITER_MAX_TOKENS = 500;

export function createBreakdownWriter({ writer, record, note, expand, prepare, remainingMs, alreadyAsked = false, mode, standardStart = false, warmAnswered = false,
  clock = Date.now, setTimer = setTimeout, clearTimer = clearTimeout, read = readWriterPlan } = {}) {
  let attempted = false;
  let fields = writerPlanFields({});
  let pendingPlan = null, guardingPlan = false, replyHead = null;
  const refusedRoles = [], pressedRoles = [];
  const closedRole = value => ['link', 'tab', 'menuitem', 'button', 'checkbox', 'radio', 'switch', 'option', 'textbox', 'generic', 'other', 'unknown'].includes(value) ? value : 'unknown';
  async function first(messages) {
    if (attempted) return null;
    attempted = true;
    const left = remainingMs();
    const why = writerPlanSkip({ record, hasWriter: typeof writer?.ask === 'function', remainingMs: left, alreadyAsked, mode, standardStart, warmAnswered });
    if (why) { fields = writerPlanFields({ why }); return null; }
    const start = clock(), bound = Math.min(3000, left);
    let timer;
    fields = writerPlanFields({ asked: true });
    try {
      const timeout = new Promise(resolve => { timer = setTimer(() => resolve({ kind: 'timeout' }), bound); });
      // Attach rejection handling before the race; a late answer is never inspected or enacted.
      const ask = Promise.resolve().then(() => writer.ask(writerPlanRequest(messages, note, { mode }),
        { maxTokens: WRITER_MAX_TOKENS, purpose: 'compact_handback' })).then(answer => ({ kind: 'answer', answer }), () => ({ kind: 'error' }));
      const result = await Promise.race([ask, timeout]);
      const ms = Math.max(0, Math.round(clock() - start));
      if (result.kind === 'timeout' || ms >= bound || !(remainingMs() > 0)) {
        fields = writerPlanFields({ asked: true, ms, why: 'timeout' }); return null;
      }
      if (result.kind === 'error' || result.answer?.error) {
        fields = writerPlanFields({ asked: true, ms, why: 'error' }); return null;
      }
      const answer = result.answer;
      const parsed = read(answer?.text, { expand, prepare, mode });
      // BREAKDOWN RECORD 0104: a refused reply is recorded by its kind and length (fixed tokens); its first characters are
      // kept here for the drive's local journal row only, never in the receipt.
      const chars = Array.from(typeof answer?.text === 'string' ? answer.text : '');
      if (!parsed.ok) replyHead = chars.slice(0, WRITER_REPLY_HEAD).join('');
      fields = writerPlanFields({ asked: true, ms, valid: parsed.ok, why: parsed.why,
        tokensIn: answer?.promptTokens, tokensOut: answer?.completionTokens,
        pieces: parsed.ok ? parsed.pieces : 0, ...(parsed.ok ? { turn: 1, clickGoals: parsed.clickGoals, recovered: parsed.recovered }
          : { replyShape: writerReplyShape(answer?.text), replyChars: chars.length,
            ...(answer?.completionTokens >= WRITER_MAX_TOKENS ? { cut: 'tokens' } : {}) }) });
      if (!parsed.ok) return null;
      // Keep the private send constraint out of the assistant tool call and the plan's ledger text.
      pendingPlan = JSON.stringify([parsed.command]);
      return { message: { tool_calls: [{ id: 'breakdown_writer_1', type: 'function', function: {
        name: 'apc', arguments: JSON.stringify({ commands: [parsed.command] }),
      } }] }, usage: { promptTokens: 0, completionTokens: 0, reasoningTokens: 0, cachedTokens: 0 } };
    } catch {
      fields = writerPlanFields({ asked: true, ms: Math.max(0, Math.round(clock() - start)), why: 'error' });
      return null;
    } finally { clearTimer(timer); }
  }
  return { attempted: () => attempted, first, receipt: () => ({ ...fields }),
    // The refused reply's first characters (null: none refused), for the drive's local journal row only.
    replyHead: () => replyHead,
    // Fail closed (planner, after the guard review): the first batch after the writer's turn must be exactly the
    // writer's plan, or nothing of it is sent. A batch that differs (a future loop that rewrote the commands, or the
    // turn run as anything else) is refused by the caller and recorded `plan_unguarded`: never sent without the key.
    pending: () => pendingPlan !== null,
    beginPlan: commands => {
      if (pendingPlan === null) { guardingPlan = false; return 'none'; }
      // Review A (ENGAGE): under stepper-gears the reader turns a writer's worded click into a goal alone, so the
      // writer's plan that reaches this point never holds a clickPhrase. If one does (the raw text sent in place
      // of the reader's copy), nothing of the plan is sent: the stage would press the writer's own phrase.
      const writerClick = mode === 'stepper-gears' && Array.isArray(commands) && commands.some(command =>
        Array.isArray(command?.pieces) && command.pieces.some(piece => piece?.do?.op === 'clickPhrase'));
      const same = !writerClick && JSON.stringify(commands) === pendingPlan;
      pendingPlan = null;
      guardingPlan = same;
      if (!same) fields = mode === 'stepper-gears'
        ? { ...writerPlanFields({ ...fields, valid: false, pieces: 0, why: 'plan_unguarded' }), turn: 1 }
        : writerPlanFields({ ...fields, why: 'plan_unguarded' });
      return same ? 'guarded' : 'mismatch';
    },
    endPlan: () => { guardingPlan = false; },
    // PLANUP36: a plan the big model wrote as the stage's planner, already read by this same reader, runs under the same
    // send guard as the writer's own (guardCommands, observe), until endPlan.
    guard: () => { guardingPlan = true; },
    guardingPlan: () => guardingPlan,
    guardCommands: commands => commands.map(command => command.op === 'clickPhrase' ? { ...command, pressRoles: 'navigation' } : command),
    observe: (commands, result) => {
      commands.forEach((command, index) => {
        if (command.op !== 'clickPhrase' || command.pressRoles !== 'navigation') return;
        const reply = result?.replies?.[index];
        if (reply?.code === 'commit_guard_refused' && reply.refused === 'role_not_navigation') refusedRoles.push(closedRole(reply.role));
        // Surface replies already expose their selected control's type; never infer an absent role from the phrase.
        else if (reply?.ok === true && reply.activated === true && typeof (reply.role ?? reply.type) === 'string') pressedRoles.push(closedRole(reply.role ?? reply.type));
      });
    },
    decorate: (receipt, turns = 0) => ({ ...receipt, mode: mode === 'stepper-gears' ? 'stepper-gears' : 'stepper-writer',
      writer: { ...writerPlanFields({ ...fields, bigModelCalls: Math.max(0, turns - (fields.turn ?? 0)) }),
        ...(mode === 'stepper-gears' && fields.why === 'plan_unguarded' ? { turn: 1 } : {}),
        ...(refusedRoles.length || pressedRoles.length ? { roleRefusals: refusedRoles.length, refusedRoles: [...refusedRoles] } : {}),
        ...(pressedRoles.length ? { pressedRoles: [...pressedRoles] } : {}) },
      ...(fields.turn === 1 ? { detail: receipt.detail.map((row, i) => i === 0 ? { ...row, by: 'writer' } : row) } : {}) }) };
}
