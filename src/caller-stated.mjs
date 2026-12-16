// TOOLASK (0.10.4): an outside agent states the task's conditions, as the engine's own agent does. The owner asks it once
// per task (its first page reply after the task is bound carries one line, src/pure/stated-ask.mjs toolAsk, said through
// the once-per-reader helper as kind `stated`, which is the caller's only), and takes `stated` off any of its commands. The
// statement is read by the SAME function as the own agent's (src/task-finish-declared.mjs mergeDeclared: the same entry
// shapes, the same reasons for an entry left out, the same union), and the held list feeds the consumers the own agent's
// statement feeds: final finish at the finish (src/final-finish-observer.mjs `stated`) and the task's pieces on describe,
// with its one conditions line. A `stated` on a finish is weighed with that finish, exactly as before.
// Everything recorded is a fixed token or a number (statedJournalState): never the caller's words.
import { mergeDeclared } from './task-finish-declared.mjs';
import { STATED_KEY, statementCommand, toolAsk, toolAnswersAsk } from './pure/stated-ask.mjs';
import { isPrivateLaneOp } from './pure/once-per-reader.mjs';
import { ASKS_KEY, takeAsks } from './pure/finish-answers.mjs';

export { STATED_KEY, statementCommand, toolAsk, toolAnswersAsk };
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);

/** Intake: the statement off a caller's command, before any validation, so no op's input rule sees it. Only off a command
 * that is not a finish (a finish keeps its own `stated` argument), of the page lane, while a task is bound. Answers
 * `{ given }` when it took one, else null (the command left as it was: the validator says the parameter is ignored).
 * A navigate with a task: its statement belongs to the task bound AFTER the op, which only the op shows (a pinned task
 * keeps its own; a refused navigate binds nothing). So the key is LEFT on the command for the validator (its warning, as
 * on the base) and `{ given, keep: true }` is answered: the owner takes it after the op only when the navigate's task is
 * the bound task, and then takes the validator's warning for it off the reply. */
// STATEDJOIN (0.10.4): the drive sends its own agent's statement with `statedFor`, the drive's task: the owner holds it only
// for that task (a session that holds another task holds none of it), and both keys come off the command whatever happens
// (with no task bound they are dropped silently: nothing reaches the validator or the agent's reply).
export const STATED_FOR_KEY = 'statedFor';
// STATEDOP (0.10.4): a command whose op is `stated` carries no statement: it IS one (statementCommand), heard whole at the
// owner's ingress. Nothing is taken off it here (checked only on a command that holds one of the two keys).
export function takeCallerStated(command, { bound = false, drive = false } = {}) {
  if (plain(command) && Object.hasOwn(command, STATED_FOR_KEY) && typeof command.op === 'string' && command.op !== STATED_KEY && !isPrivateLaneOp(command)) {
    const task = command[STATED_FOR_KEY], given = command[STATED_KEY];
    delete command[STATED_FOR_KEY]; delete command[STATED_KEY];
    return bound && typeof task === 'string' && given !== undefined ? { given, task } : null;
  }
  if (!plain(command) || !Object.hasOwn(command, STATED_KEY) || typeof command.op !== 'string' || command.op === STATED_KEY || isPrivateLaneOp(command)) return null;
  // ONE DOOR (0.10.4): a finish's statement comes off here too, task bound or not; the owner's finish door reads it with the
  // same merge (statedMerge) and puts the entries it took back on the finish for its checks (`{ given, finish: true }`).
  if (command.op === 'finish') { const given = command[STATED_KEY]; delete command[STATED_KEY]; return { given, finish: true }; }
  // (the drive's own binding navigate carries its caller's --stated: held whole or not at all, as the drive refuses it whole)
  if (command.op === 'navigate' && command.task !== undefined) return { given: command[STATED_KEY], keep: true, ...(drive === true ? { whole: true } : {}) };
  if (!bound) return null;
  const given = command[STATED_KEY];
  delete command[STATED_KEY];
  return { given };
}
// COVERAGE01427 (step C): an outside agent's report asks, given beside its statement (toolAsk's same line). Off any command of
// the page lane but a finish (a finish keeps its own `asks` for its coverage), before any validator, while a task is bound:
// answers the held words (src/pure/finish-answers.mjs takeAsks), else null. With no task bound the key is left for the
// validator's warning, as a statement's is.
export function takeCallerAsks(command, { bound = false } = {}) {
  if (!plain(command) || !Object.hasOwn(command, ASKS_KEY) || typeof command.op !== 'string' || command.op === 'finish' || isPrivateLaneOp(command)) return null;
  if (!bound) return null;
  const given = command[ASKS_KEY];
  delete command[ASKS_KEY];
  return takeAsks(given);
}
/** The validator's warning for the key a navigate kept, taken off the reply's warnings once its statement is taken. */
export const STATED_IGNORED_WARNING = `ignored parameter ${STATED_KEY}`;

/** A statement joined to what this task holds (a union: nothing held is ever removed). `none`: an empty list, the caller's
 * word that the task states nothing. `rejected`: each entry left out, by place (1-based) and the own agent's reason
 * (malformed, unsupported_kind, unsupported_want, dropped); a statement that is no list is one `notList`. */
export function statedMerge(held, given) {
  const merged = mergeDeclared(Array.isArray(held) ? held : [], given);
  if (!merged.stated) return { held: merged.held, stated: false, none: false, accepted: 0, rejected: [{ at: 0, why: 'notList' }], rejectedShapes: merged.rejectedShapes };
  return { held: merged.held, stated: true, none: merged.size === 0, accepted: merged.added, rejected: merged.rejected.slice(0, 12), rejectedShapes: merged.rejectedShapes };
}

/** The one line that names what was left out of a statement, said in the reply of the command that carried it. */
export function statedNoteLine(merge) {
  if (!merge?.rejected?.length) return null;
  const named = merge.rejected.map(({ at, why }) => at > 0 ? `entry ${at} (${why})` : `the statement (${why}: a list, [] if none)`);
  return `Stated: not taken: ${named.join(', ')}.`;
}

/** STATEDOP (0.10.4): the reply to a command that is nothing but a statement, from the same merge the field's take makes.
 * Recorded: ok, and ONE line (`statedNote`, the field's own key) that says so, how many conditions the task now holds, and
 * that no page op ran; what was left out follows on that line in the field's words. Nothing taken of a statement that gave
 * something (no list, or every entry left out): refused, the error the field's own line. No task bound: not recorded, said
 * so (the field is said ignored there), still ok: the commands after it are not held up. */
export function statementReply(merge, { bound = true } = {}) {
  if (!bound) return { ok: true, statedNote: 'Stated: not recorded, no task is bound; no page op ran.' };
  const note = statedNoteLine(merge);
  if (!merge.stated || (merge.accepted === 0 && merge.rejected.length > 0)) return { ok: false, code: 'invalid_parameters', error: note };
  const line = `Stated: recorded, ${merge.held.length === 0 ? 'none stated' : `${merge.held.length} held`} for this task; no page op ran.`;
  return { ok: true, statedNote: note ? `${line} ${note}` : line };
}

const said = value => { try { return JSON.stringify(value).slice(0, 80); } catch { return '?'; } };
const norm = value => typeof value === 'string' ? value.normalize('NFKC').trim().toLowerCase().replace(/\s+/gu, ' ') : '';
/** The held conditions as a describe's conditions line: each held entry with what this page shows of it (the task's pieces
 * list the describe read, src/pure/task-pieces.mjs): applied; not applied with the call that applies it; not offered here;
 * not read here. Null when nothing is held. */
export function statedHeldLine(held, pieces) {
  if (!Array.isArray(held) || !held.length) return null;
  const rows = Array.isArray(pieces?.pieces) ? pieces.pieces : [];
  const parts = held.slice(0, 12).map(entry => {
    const field = entry.kind === 'sort' ? 'sort' : norm(entry.name ?? entry.kind);
    const row = rows.find(one => one?.piece?.kind === entry.kind && (entry.kind === 'sort' || norm(one.piece.name) === field) && one.piece.source === 'caller')
      ?? rows.find(one => one?.piece?.kind === entry.kind && (entry.kind === 'sort' || norm(one.piece.name) === field));
    const state = row?.backed === 'applied' ? 'applied'
      : row?.backed === 'not' && row.outcome === 'way' && plain(row.call) ? `not applied, call ${JSON.stringify(row.call)}`
      : row?.backed === 'not' ? 'not offered on this page' : 'not read here';
    const name = entry.kind === 'sort' || entry.name === undefined || entry.name === entry.kind ? '' : ` ${said(entry.name)}`;
    return `${entry.kind}${name} ${said(entry.want)}: ${state}`;
  });
  return `Stated for this task: ${parts.join('; ')}.`;
}

/** The record, in fixed tokens: `asked:<op>:<n>`; `stated:<op>:<n>:<accepted>:<rejected>`; `none:<op>:<n>`; a statement
 * given only on a finish `finish:<n>:<accepted>:<rejected>`. `op` is the command's op from the closed list the caller
 * passes (else `other`); `n` the command's place in the task (the binding command is 1). */
export function statedJournalState(event, { op, ops = [], n = 0, accepted = 0, rejected = 0 } = {}) {
  const at = ops.includes(op) ? op : 'other', count = value => Number.isSafeInteger(value) && value >= 0 ? Math.min(value, 1_000_000) : 0;
  if (event === 'asked') return `asked:${at}:${count(n)}`;
  if (event === 'none') return `none:${at}:${count(n)}`;
  if (event === 'stated') return `stated:${at}:${count(n)}:${count(accepted)}:${count(rejected)}`;
  if (event === 'finish') return `finish:${count(n)}:${count(accepted)}:${count(rejected)}`;
  return 'unknown';
}

/** The once-per-reader key of a task's ask: its words, hashed (FNV-1a), so a new task is asked again. */
export function statedAskKey(text) {
  let hash = 0x811c9dc5;
  for (const char of `${text ?? ''}`.slice(0, 16_384)) { hash ^= char.codePointAt(0); hash = Math.imul(hash, 0x01000193) >>> 0; }
  return `ask|${hash.toString(16)}`;
}
