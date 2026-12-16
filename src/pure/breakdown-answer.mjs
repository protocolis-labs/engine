// BREAKDOWN36 stepper-gears-answer: the pure decisions for asking gear 2 (the small writer) for the answer when a
// carried plan ends, before gear 3 is called. Imported only under APC_AGENT_BREAKDOWN=stepper-gears-answer.
// Every reason is a closed token; no page, model or goal words are kept. The question is the drive's own compact
// hand-back question (writerQuestion purpose compact_handback) and the verbatim test is its own reader (readWriter).
import { compactHandbackTable } from './gearbox.mjs';

const freeze = value => { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); } return value; };

// The fast gears' LOOK describe (src/apc-fast-drive.mjs:51) and the compact stage's same-page read
// (src/apc-fast-drive.mjs:873): the page the drive's own hand-back question shows.
export const ANSWER_LOOK = freeze([{ op: 'describe', full: true, links: 300 }, { op: 'read', limit: 16000 }]);
export const ANSWER_READ = freeze({ op: 'read', limit: 16000 });
export const ANSWER_CAP = compactHandbackTable.parameters.compactChars;
// The writer call's size is the drive's compact one (maxTokens 64). The wait is this lane's existing writer bound
// (src/apc-breakdown-writer.mjs:17, at most 3 s and never past the stage wall); the drive's compact call has no
// bound of its own beyond its route's timeout.
export const ANSWER_MAX_TOKENS = 64;
export const ANSWER_BOUND_MS = 3000;
// A goal piece gear 1 declined may still be answered when the chooser's own typed choices (round 1c asks twice: the goal
// in the task words, and the goal alone) both said the goal is a read (FIND) or that the answer is on the page (DONE),
// and it declined for one of these reasons only (chooser_disagree: the coordinator's 1c ruling).
export const DECLINED_GOAL_OPS = freeze(['DONE', 'FIND']);
export const DECLINED_BACKS = freeze(['chooser_below_bar', 'step_class', 'chooser_disagree']);
export const LANDED_EFFECTS = freeze(['new_document', 'region_state']);
export const ANSWER_SKIPS = freeze(['piece_failed', 'not_all_run', 'not_allowed', 'goal_not_reached', 'wall', 'dialog', 'sign_in', 'want_unknown', 'want_many',
  'not_landed', 'no_writer', 'page_unavailable', 'page_unbound', 'routing_revoked']);
export const WRITER_OUTCOMES = freeze(['answered', 'declined', 'not_verbatim', 'late', 'error']);
export const ANSWER_VETOES = freeze(['task_words', 'too_long']);
// What the big model is told when a lower gear's finish did not pass. Closed words; no page or model text.
export const ANSWER_NOTE = 'APC note: after the plan, a lower gear (APC\'s small writer) proposed a finish copied from the page, '
  + 'and APC did not verify it, so it is not the answer. Its result is above. Continue the task from the page as it is now.';

// answerWhen({pieces, results, stopWhy}) -> {when: 'all_done' | 'declined_last'} | {skip: token}
//   (a) every piece done, none late or not run; (b) only the LAST piece did not hold, it is a goal piece gear 1
//   declined (DECLINED_BACKS) and both its chosen ops say read or answer (DECLINED_GOAL_OPS).
export function answerWhen({ pieces = [], results = [], stopWhy = null } = {}) {
  if (stopWhy === 'goal_not_reached') return { skip: 'goal_not_reached' };
  if (!pieces.length || results.length !== pieces.length) return { skip: 'not_all_run' };
  if (results.some(result => result?.status === 'late' || result?.status === 'not_run')) return { skip: 'not_all_run' };
  if (stopWhy === 'wall') return { skip: 'wall' };
  if (stopWhy === 'dialog') return { skip: 'dialog' };
  if (stopWhy === null && results.every(result => result?.status === 'done')) return { when: 'all_done' };
  const last = pieces.length - 1, result = results[last];
  if (results.slice(0, last).every(each => each?.status === 'done') && !Object.hasOwn(pieces[last] ?? {}, 'do')
    && result?.carriedBy === 'gear1' && result.status === 'failed' && result.acted !== true
    && DECLINED_BACKS.includes(result.back) && DECLINED_GOAL_OPS.includes(result.chosenOp)
    && DECLINED_GOAL_OPS.includes(result.chosenOpAlone)) return { when: 'declined_last' };
  return { skip: 'piece_failed' };
}

// answerGuard({driveState, planActed, lastActEffect, state, remaining, routingRevoked}) -> null | skip token
//   (ii) one value wanted, by the drive's own test (want null or 1, src/apc-fast-drive.mjs:905), read from the saved
//   drive state; absent state is "do not ask". (iii) a plan that acted must have landed (new_document, region_state).
//   No wall, dialog or sign-in (a password field) on the page shown.
export const isSignInPage = state => (Array.isArray(state?.model?.fields) ? state.model.fields : [])
  .some(field => typeof field?.type === 'string' && field.type.toLowerCase() === 'password');
export function answerGuard({ driveState = null, planActed = false, lastActEffect = null, state = null, remaining = 0, routingRevoked = false } = {}) {
  if (routingRevoked === true) return 'routing_revoked';
  if (!(remaining > 0)) return 'wall';
  if (!driveState || typeof driveState !== 'object' || !Object.hasOwn(driveState, 'want') || !Array.isArray(driveState.phrases)) return 'want_unknown';
  if (!(driveState.want === null || driveState.want === 1)) return 'want_many';
  if (planActed === true && !LANDED_EFFECTS.includes(lastActEffect)) return 'not_landed';
  if (state) {
    if (Array.isArray(state.dialogs) && state.dialogs.length) return 'dialog';
    if (isSignInPage(state)) return 'sign_in';
  }
  return null;
}

// The writer's reply as one closed outcome, from the drive's own reader's kind.
export function writerOutcome(read) {
  if (read?.kind === 'answer' && read.verbatim === true && typeof read.line === 'string') return 'answered';
  if (['not_here', 'empty', 'step'].includes(read?.kind)) return 'declined';
  return 'not_verbatim';
}

// The drive's existing vetoes on a verbatim line: not the task's own words, and not past
// what the owner's finish reads (OWNER_TEXT_READ_CHARS: such a finish can never be verified).
// The task-words test is a COPY of the drive's closure-local `isTaskWords` (src/apc-fast-drive.mjs:358, not exported):
// `phrases.some(p => p.toLowerCase() === String(text).toLowerCase().trim())`. tests/breakdown36-gears-answer-kit.test.mjs
// compares the two on a table of inputs, so a change to either fails there.
export function answerVeto({ line, phrases = [], readChars = 200 } = {}) {
  const text = String(line ?? '');
  if (phrases.some(phrase => typeof phrase === 'string' && phrase.toLowerCase() === text.toLowerCase().trim())) return 'task_words';
  if (text.normalize('NFKC').replace(/\s+/gu, ' ').trim().length > readChars) return 'too_long';
  return null;
}

// The owner's finish reply as one closed token (closed fields only).
export function finishOutcome(reply) {
  if (!reply || typeof reply !== 'object') return 'error';
  if (reply.code === 'document_changed' || reply.status === 'changed' || reply.status === 'ref_lost') return 'changed';
  if (reply.ok !== true) return 'refused';
  if (reply.found !== true) return 'not_found';
  const shown = Array.isArray(reply.shown) ? reply.shown.length > 0 : reply.shown === true;
  if (!shown) return 'not_shown';
  return reply.next === 'answer now with the words shown' ? 'shown_verified' : 'shown';
}
