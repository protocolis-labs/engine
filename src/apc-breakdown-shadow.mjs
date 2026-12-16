// BREAKDOWN36 stopped-plan observation. No action is ever derived or sent from the answer.
import { LOOK } from './apc-fast-drive.mjs';
import { stateOf, elementsOf, rankElements, operationsOf } from './pure/fast-surface.mjs';
import { typeSafeActionQuestions, readTypeSafeAction, stepClassOf, routeWords } from './pure/fast-choice.mjs';
import { shadowDecision, shadowAgentNext, shadowChoiceFields, shadowTaskWords } from './pure/breakdown.mjs';

export function createBreakdownShadow({ chooser, task, minConfidence = 0.5, doneConfidence = 0.9, sendBatch, remainingMs, readOnly, clock = Date.now } = {}) {
  const rows = []; let pending = null;
  const next = commands => {
    if (pending) { pending.row.agentNext = shadowAgentNext(commands, pending.label, readOnly, routeWords,
      { notFound: pending.row.why === 'not_found', duplicate: pending.duplicate }); pending = null; }
  };
  async function observe({ plan, piece, command, goal, why, commands = [], replies = [] }) {
    if (rows.length >= 2 || command?.op !== 'clickPhrase' || !['not_found', 'several_match'].includes(why)) return;
    const started = clock(), row = { plan, piece, why, asked: false,
      ...shadowChoiceFields({}), ms: 0, lookReused: false };
    rows.push(row);
    const eligible = shadowDecision({ mode: 'stepper-shadow', op: command.op, why, goal,
      remainingMs: remainingMs(), hasChooser: chooser?.kind === 'typesafe' && typeof chooser.systemOne === 'function', stageRows: rows.length - 1, planAsked: false });
    if (!eligible.eligible) { row.skipped = eligible.skipped; return; }
    let phase = 'look';
    try {
      // Only a successful full drive LOOK after the stopped piece is equivalent. A compact describe is not.
      let look = null;
      for (let i = piece; i + 1 < commands.length; i++) {
        const d = commands[i], r = commands[i + 1];
        if (d?.op === 'describe' && d.full === true && d.links >= 300 && r?.op === 'read' && r.limit >= 60
          && replies[i]?.ok === true && replies[i + 1]?.ok === true && i + 2 === commands.length) {
          look = { replies: replies.slice(i, i + 2) }; row.lookReused = true;
        }
      }
      if (!look) { if (!(remainingMs() > 0)) { row.skipped = 'no_time'; return; } look = await sendBatch(LOOK.map(c => ({ ...c }))); }
      if (!Array.isArray(look?.replies) || look.replies.length !== 2 || look.replies.some(r => r?.ok !== true)
        || look.revoked || look.code) { row.skipped = 'look_unavailable'; return; }
      if (!(remainingMs() > 0)) { row.skipped = 'no_time'; return; }
      phase = 'question';
      const state = stateOf({ replies: look.replies });
      if (!state.model) { row.skipped = 'look_unavailable'; return; }
      const taskWords = shadowTaskWords(task, goal);
      const elements = rankElements({ elements: elementsOf({ model: state.model, startUrl: state.url, task: taskWords }), task: taskWords });
      const ops = operationsOf({ elements, dialogs: state.dialogs });
      const question = typeSafeActionQuestions({ task: taskWords, state, elements, ops });
      row.asked = true; row.form = 'task_step';
      const answer = await chooser.systemOne({ state: question.state, questions: question.questions });
      if (answer?.error) { row.skipped = 'chooser_error'; return; }
      const chosen = readTypeSafeAction({ answers: answer?.answers, questions: question.questions, actions: question.actions, elements, ops });
      Object.assign(row, shadowChoiceFields({ op: chosen.op, stepClass: stepClassOf(chosen, elements), confidence: chosen.confidence, minConfidence: ['DONE', 'BLOCKED'].includes(chosen.op) ? doneConfidence : minConfidence }));
      const element = chosen.op === 'CLICK' && Number.isSafeInteger(chosen.target)
        ? elements.find(e => e.i === chosen.target) : null;
      pending = { row, label: typeof element?.label === 'string' ? element.label : '', duplicate: element?.duplicate === true };
    } catch { row.skipped = row.asked ? 'chooser_error' : phase === 'question' ? 'question_unavailable' : 'look_unavailable'; }
    finally { row.ms = Math.max(0, Math.round(clock() - started)); }
  }
  return { observe, next, receipt: () => { next([]); return structuredClone(rows); } };
}
