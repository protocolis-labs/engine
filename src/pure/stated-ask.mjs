// TOOLASK (0.10.4): the ONE text of the ask for a task's conditions. The engine's own agent's request (its opening message,
// src/task-finish-declared.mjs declaredAsk) and an outside agent's line (the owner's first page reply of a task, the drive's
// hand-back) are this text behind their own few words of where to put the statement, so the two cannot drift. Pure: no
// import, no clock (the caller passes today's date), no state.

// The key of a statement: beside `commands` on the own agent's tool call; on a command of an outside agent.
export const STATED_KEY = 'stated';

/** What is asked: what a condition is, its kinds, the entry shape, the want forms, and [] when the task states none. */
export const statedAskBody = today => 'what the task STATES as a filter, an order, a date, a place, a range or a count, '
  + 'e.g. [{"kind":"sort","want":"price"},{"kind":"facet","name":"brand","want":"Acme"},{"kind":"range","name":"price","want":{"max":50},"unit":"$"},'
  + '{"kind":"date","want":"2030-01-31"}]. Also location, count (want a number), toggle (want true or false). '
  + 'Not the subject of the task, not the answer, not a pick (first, latest, top). A qualifier of the answer itself is {"kind":"words","want":"..."}. '
  + `Dates as YYYY-MM-DD${typeof today === 'string' && today ? `; today is ${today}` : ''}. [] if the task states none.`;

/** The own agent's request, appended to its opening message (byte for byte what it was before this module). */
// COVERAGE01427 (step C): the ONE text of the ask for the task's report asks, held before there is an answer and compared
// with the finish's own account (src/pure/finish-answers.mjs answersCoverage). Said by both modes, behind each one's few words
// of where to put it, right after the statement's ask.
export const ASKS_ASK_KEY = 'asks';
export const asksAskBody = () => 'each separate thing the task asks you to REPORT, in the task\'s own words and without values, '
  + 'e.g. ["the price","the rating"]. Not its conditions or filters (those go in stated). '
  + 'At your finish, give each of these in "answers", under the same words (a short form made only of the task\'s words is fine): '
  + 'its value, or that the site does not show it.';
export const ownAgentAsk = today => `\n\nStated: in your FIRST call add "${STATED_KEY}" beside "commands": ${statedAskBody(today)}`
  + ` In the same call add "${ASKS_ASK_KEY}": ${asksAskBody()}`;

// ANSWERPARTS (0.10.4): the ONE text of the ask for the finish's own account of what the task asks for (`answers`:
// src/pure/finish-answers.mjs). The engine's own agent reads it as the description of the `answers` argument of its tool
// (src/apc-agent-loop.mjs); an outside agent reads it as one line of its own, once per task, on its first page reply of a
// bound task, whether or not it has stated (review AP4; the owner says it, callerStatedReply). The same words behind each
// one's few words of where to put it, so the two cannot drift.
export const ANSWERS_ASK_KEY = 'answers';
// KCFIX01428 R1: the one instruction of how an entry is keyed, said by both modes' `answers` texts (and the asks text's own).
const answersKeyWords = 'Name each entry by the thing asked, in the task\'s own words (a short form made only of the task\'s words is fine).';
export const answersAskBody = () => 'one entry for each separate thing the task asks you to REPORT, with the value you found, '
  + 'or null when you did not find it, e.g. [{"ask":"the price","value":"$12.99"},{"ask":"the rating","value":null}]. '
  + 'Things the task asks you to do, not report, are not entries.';
/** The own agent's: the description of the argument beside `commands`. */
export const ownAgentAnswersAsk = () => `Only in the call that holds your finish command: ${answersAskBody()}`
  + ` ${answersKeyWords} Give exact page lines, or records with the page’s column names and cells from the same row.`
  + ' In finish.text cite the subject and every requested page value with its units. Use the page’s own labels. If you found words but cannot connect them to the requested item, say so. Use null for a missing field.'
  + ' Include the evidence that each item meets the constraints, even when only names were requested. Check the field belongs to that item: captions, navigation and search terms are not proof. For lists, check every match and the requested count; explain conflicting records without counting them twice. Say what remains unconfirmed.'
  + ' For a comparison or a count, state the conclusion in the finish command’s "answer", cite the exact page values in "text", and put the records you counted under "counted".';
/** An outside agent's: on its finish command. */
export const toolAnswersAsk = () => `Answers: add "${ANSWERS_ASK_KEY}" to your finish command: ${answersAskBody()} ${answersKeyWords}`;

/** An outside agent's ask: ONE line, the same text, asking for `stated` on its NEXT command (so no call is spent on it). */
export const toolAsk = today => `Stated: add "${STATED_KEY}" to your NEXT command: ${statedAskBody(today)}`
  + ` Add "${ASKS_ASK_KEY}" to the same command: ${asksAskBody()}`;

// STATEDOP (0.10.4): a command that is NOTHING BUT a statement. An outside agent asked for `stated` on its next command
// sometimes sends the statement as a command of its own. Three shapes, read off the command's own keys (the transport's own
// aside): {"op":"stated","stated":X}; {"op":"stated",<one key>:[...]}, the list as the op's one value under whatever name;
// {"stated":[...]} with no op at all. Answers { given } (what the one parser is to read), else null: anything else is no
// statement, and is left to be refused exactly as it was. The command is read, never changed.
const STATEMENT_ASIDE = new Set(['op', 'id', 'lease', 'metaDropped', 'metadataReasons', 'arrivalMotion', 'windowGrow']);
export function statementCommand(command) {
  if (command === null || typeof command !== 'object' || Array.isArray(command)) return null;
  const named = Object.hasOwn(command, 'op');
  if (named ? command.op !== STATED_KEY : !Array.isArray(command[STATED_KEY])) return null;
  const keys = Object.keys(command).filter(key => !STATEMENT_ASIDE.has(key));
  if (keys.length !== 1 || (keys[0] !== STATED_KEY && (!named || !Array.isArray(command[keys[0]])))) return null;
  return { given: command[keys[0]] };
}

/** Today as the asks write it (YYYY-MM-DD, local), or '' for a clock that gives no date. */
export const askDay = now => {
  const date = new Date(now);
  return Number.isFinite(+date) ? `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}` : '';
};
