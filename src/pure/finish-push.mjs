// Pure rules of the ONE push a task's finish gets (ONEPUSH, 0.10.4). No I/O, no clock, no globals: plain JSON in,
// plain JSON out.
//
// A finish passes four checks, each written at a different time and each with a memory of its own: the answer's words
// against the page (refused, steered, accepted as bounded), a cell out of view across a wide table (refused once per
// row, column and page state), a counted list or a list's end (refused once per gap and page state), and the task's
// conditions against the page's controls (final finish: once per task). None knew the others, so they stacked. On the
// long tasks (14 and 15 Nov 2026) single runs were turned back up to seven times, each refusal naming one problem,
// and the agent that mended one met the next.
//
// With a task bound the four share one push: the first finish on which any of them finds something is turned back
// once, with every finding in the one reply, and every later finish of that task stands (what is still not backed is
// stated on the accepted reply, in the forms each check already had). With no task bound nothing here is used.
//
// The one reply keeps the refusing check's own fields and error as they are. What the other checks found goes beside
// it as one plain line (the reply's finalFinishObservation, which every reader prints as text, outside the JSON): an
// agent reads a refused finish as JSON, and a ready call inside a JSON string arrives escaped.

// SITEPRESET (C14): 'preset' is an option the SITE set in a group where the task names another (src/pure/site-preset.mjs).
// It is no check of its own: final finish reads it off its one read, and it is one more finding of the same push.
// `query` (C4, A1 a): the page offered a search the run never tried while a condition of the task is not backed
// (src/pure/finish-query.mjs). A name in this closed list, never a check with a memory of its own.
// ONE explicit order (c4): every name that has landed; FINISH_PUSH_MAX is the list's length ('window' joins with main's window branch).
// REFUSEDUP0104: the words of a task as both sides compare them (the owner's bound task, a drive's own task): NFKC, runs of
// white space as one space, trimmed. The owner states a spent correction as the SHA-256 of these words (finishSpentTask).
export const finishTaskWords = text => typeof text === 'string' ? text.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '';
// The owner reads a text answer up to 200 normalized characters (owner.mjs:260 normalWords): an answer from the command text
// past that bound is never verified. ONE copy (CONFIRMWHOLE0105, moved here from src/apc-agent-loop.mjs, which re-exports the
// constant): gear 3's verified check (finishVerified) and the drive's confirm-whole rule read the same predicate.
export const OWNER_TEXT_READ_CHARS = 200;
export const ownerTextNormal = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
export const ownerTextRead = value => ownerTextNormal(value).length <= OWNER_TEXT_READ_CHARS;
// The list form accepted by the owner's finish operation. The scalar fallback keeps its original words.
export function finishTextValues(text) {
  if (Array.isArray(text)) return text.every(value => typeof value === 'string') ? [...text] : [];
  if (typeof text !== 'string') return [];
  if (text.includes('\n')) {
    const lines = [...new Set(text.split('\n').map(line => line.trim()).filter(Boolean))];
    if (lines.length >= 2 && lines.length <= 10 && lines.every(line => line.length <= 200)) return lines;
  }
  return [text];
}

// GEARVERDICT0105 G1 (second review): whether the values SENT repeat in the form the owner's list finish coalesces them in
// before it looks (owner.mjs:14376-14386, `[...new Set(command.text.map(normal))]`: NFKC, every run of white space as one
// space, trimmed, which is ownerTextNormal; case is kept). Past 200 characters the owner also cuts a value at a word; such a
// line already fails ownerTextRead. The owner's verdict on a list attests each distinct value once, never how many times.
export const sentRepeated = text => Array.isArray(text) && new Set(text.map(ownerTextNormal)).size < text.length;
// GEARVERDICT0105 (moved here unchanged from src/apc-agent-loop.mjs, whose names they keep there: gear 3's own reading of an
// accepted finish, now also read by the drive's record of a finish the gears end the run with). The owner's complete-and-
// verified verdict, the finish's accepted values, a finish that stands, and the verified test on them.
export const OWNER_COMPLETE_HINT = 'answer now with the words shown';
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// Finish's closed fields decide completion. Empty rest/missing lists occur on
// successful owner replies; a nonempty remainder must go back to the model.
export function ownerFinishValues(command, reply) {
  const carries = value => Array.isArray(value) ? value.length > 0
    : object(value) ? Object.keys(value).length > 0 : Boolean(value);
  // (Core lens, 8ab0dd775) the owner adds the STRING hint `next: 'answer now with the words shown'` to EVERY complete verified
  // finish (owner.mjs FINISHNEXT31): only a `next` COMMAND (an object, op finish with text) is a remainder.
  if (command?.op !== 'finish' || reply?.ok !== true || reply?.found !== true
    || ['rest', 'partial', 'missing', 'error'].some(key => carries(reply[key])) || object(reply.next)
    // (Sol P1) a checked condition the page contradicts or does not meet is a remainder the agent can act on.
    || object(reply.checked) && Number(reply.checked.shown) < Number(reply.checked.total)) return null;
  const values = value => {
    const list = Array.isArray(value) ? value : [value];
    if (!list.length || !list.every(each => typeof each === 'string' && each.length)) return null;
    if (list.length === 1) return list;
    const proposed = finishTextValues(command.text);
    if (proposed.length !== list.length) return list;
    // Keep the owner's spelling. Use proposal order only when each occurrence has a distinct match.
    const remaining = [...list], ordered = [];
    for (const item of proposed) {
      const name = ownerTextNormal(item);
      const at = remaining.findIndex(word => ownerTextNormal(word) === name);
      if (at < 0) return list;
      ordered.push(remaining.splice(at, 1)[0]);
    }
    return ordered;
  };
  const mapped = value => object(reply.parts) && Object.hasOwn(reply.parts, value) ? reply.parts[value] : value;
  // refs' shown entries are identities, not answer words. The owner gives the
  // accepted words or explicit parts mapping; text is the final fallback.
  // `line`/`screen` are contextual, sometimes clipped prose, never value fields.
  // (Core lens) the owner's refs finish reply carries ref ids, no words or parts: it never passes here (the safe direction);
  // the loop continues and the model finishes with the values' text.
  if (command.refs !== undefined || command.ref !== undefined || reply.refAttempted === true) return null;
  const shown = Array.isArray(reply.shown) ? reply.shown.map(mapped) : [];
  // DELIVERYCUT01015 r2 (the routing seat's ruling (a), 7 Dec 2026): a value the page showed by a PART of it (`parts` maps
  // the shown part to the value) keeps the part it showed: below, it is put back whole only where that part stands inside
  // the sent value.
  const byPart = new Map();
  for (const value of Array.isArray(reply.shown) ? reply.shown : []) {
    if (typeof value !== 'string' || !object(reply.parts) || !Object.hasOwn(reply.parts, value) || reply.parts[value] === value) continue;
    const name = ownerTextNormal(reply.parts[value]);
    byPart.set(name, [...(byPart.get(name) ?? []), value]);
  }
  const sentInPlace = (command, list) => sentWhole(command, list, byPart);
  // List extract receipts key `extracted` by the accepted whole values; scalar
  // extract receipts carry `words`. `accepted` and `as` describe provenance only.
  if (reply.from === 'extract') {
    const extracted = object(reply.extracted) ? Object.keys(reply.extracted) : [];
    return sentInPlace(command, values([...shown, ...extracted]) ?? values(reply.words));
  }
  if (shown.length) return sentInPlace(command, values(shown));
  // Keep the owner's accepted phrase, even when it differs from command.text.
  if (reply.shown === true) return sentInPlace(command, values(reply.words) ?? values(command.text));
  return null;
}
// DELIVERYCUT01015 (routing seat's ruling, 7 Dec 2026: "the delivered answer is never shorter than what the agent sent"). The
// owner matches a sent value past OWNER_TEXT_READ_CHARS by its first 200 characters (owner.mjs, the finish case's `normal`: cut
// at a word; the one-text finish: the first 200 as sent), and its reply holds that cut form. Read as the answer, the agent's
// own tail was lost: real runs delivered "...; Maatrubhumi:" and "...Orlando 118," (L8, L11, head and PC alike). An accepted
// value that is exactly the owner's matched prefix of a longer sent value is that SENT value, as the agent wrote it. Nothing
// is refused or accepted differently. The verified test (ownerFinishVerified) reads these values: one over the read bound fails
// ownerTextRead, so the answer is not verified: its tail is the agent's unchecked text, as a stated answer is. A value the
// page showed by a part of it (the reply's `parts`) is put back whole only where that part stands inside the sent value
// (round 2, ruling (a)): the page confirmed a piece of what is delivered.
const ownerMatchForms = sent => {
  const whole = ownerTextNormal(sent);
  const cut = whole.slice(0, OWNER_TEXT_READ_CHARS);
  return new Set([(cut.lastIndexOf(' ') > 120 ? cut.slice(0, cut.lastIndexOf(' ')) : cut).trim(), cut.trim(),
    ownerTextNormal(`${sent}`.trim().slice(0, OWNER_TEXT_READ_CHARS))]);
};
const comparedForm = value => ownerTextNormal(`${value ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, ''));
function sentWhole(command, list, byPart) {
  if (!Array.isArray(list)) return list;
  const long = finishTextValues(command?.text).filter(sent => typeof sent === 'string' && ownerTextNormal(sent).length > OWNER_TEXT_READ_CHARS);
  if (long.length === 0) return list;
  const remaining = [...long];
  return list.map(value => {
    const name = ownerTextNormal(value);
    // (A part-matched value: the sent value whose cut it is, only where the part the page showed stands inside it,
    //  contiguous, in the compared-text form. A shown text that is not inside the sent value is never swapped.)
    const shownParts = byPart.get(name) ?? null;
    const at = remaining.findIndex(sent => ownerMatchForms(sent).has(name)
      && (shownParts === null || shownParts.some(part => comparedForm(sent).includes(comparedForm(part)))));
    return at < 0 ? value : remaining.splice(at, 1)[0].trim();
  });
}
/** Whether a delivered answer holds a value past the owner's read bound: only its first 200 characters were checked. */
export const ANSWER_CHECKED_WORDS = `only the first ${OWNER_TEXT_READ_CHARS} characters of this value were checked on the page`;
export const ANSWER_NOT_CHECKED_WORDS = 'this answer was not checked on the page';
export const answerPastReadBound = answer => [answer].flat().some(value => typeof value === 'string' && !ownerTextRead(value));
// The owner accepted this finish in bounded or stated form.
const FINISH_STANDS = 'This finish stands.';
export function ownerFinishStands(command, reply) {
  if (command?.op !== 'finish' || reply?.ok !== true || command.refs !== undefined || command.ref !== undefined) return null;
  const said = [reply.finalFinishObservation, reply.note].some(line => typeof line === 'string' && line.includes(FINISH_STANDS));
  if (reply.bounded !== true && !said) return null;
  const carries = value => Array.isArray(value) ? value.length > 0 : object(value) ? Object.keys(value).length > 0 : Boolean(value);
  if (['rest', 'partial', 'error'].some(key => carries(reply[key])) || object(reply.next)
    || object(reply.checked) && Number(reply.checked.shown) < Number(reply.checked.total)) return null;
  const words = [command.text].flat().filter(value => typeof value === 'string' && value.length);
  return words.length ? { words, form: reply.bounded === true ? 'bounded' : 'stated' } : null;
}
// The accepted values of a finish with no derived claim (the loop's finishAnswer before AGENTANSWER0104's claim is weighed).
export const ownerFinishAnswer = (command, reply) => ownerFinishValues(command, reply) ?? ownerFinishStands(command, reply)?.words ?? null;
// Gear 3's verified test (finishVerified): the owner's verdict on the reply, and every accepted value within its read bound.
export function ownerFinishVerified(reply, answer) {
  if (reply?.next !== OWNER_COMPLETE_HINT || !Array.isArray(answer)) return false;
  return answer.every(value => ownerTextRead(value));
}
// GEARVERDICT0105 / CONFIRMWHOLE0105: the facts of one finish reply and the text sent with it, booleans and a count only:
// `shown` as the drive reads it (finishShown, given), the owner's verdict string, a remainder (rest, partial, error, missing,
// or an object next), the lines sent, and every sent line within the owner's read bound.
export function finishReplyFacts({ reply, text, shown }) {
  const remainder = ['rest', 'partial', 'error', 'missing'].some(k => Array.isArray(reply?.[k]) ? reply[k].length > 0 : Boolean(reply?.[k]))
    || Boolean(reply?.next && typeof reply.next === 'object');
  return { shown: shown === true, wholeHint: reply?.next === OWNER_COMPLETE_HINT, remainder,
    sentLines: Array.isArray(text) ? text.length : 0, withinVerifiedLength: Array.isArray(text) && text.every(ownerTextRead) };
}
// TASKSTATEJOINS boundTask: the LOOSE form owner and drive both hash for the bound task's statement (`boundTask`), so the same
// task retyped by an outside agent (`apc drive -- TASK`) is the same task: finishTaskWords, lower-cased, every quote mark
// removed (straight, curly, single, double, backtick, guillemets), a trailing . ! ? removed. It can only merge two spellings of
// one task. finishSpentTask keeps the exact form.
export const boundTaskWords = text => finishTaskWords(text).toLowerCase()
  .replace(/["'`\u2018\u2019\u201A\u201B\u201C\u201D\u201E\u201F\u2032\u2033\u00AB\u00BB\u2039\u203A]/gu, '')
  .replace(/\s+/gu, ' ').trim().replace(/[.!?]+$/u, '').trim();
// ANSWERPARTS (0.10.4): 'answers' is the finish's own account of what the task asks for, with a part given no value
// (src/pure/finish-answers.mjs). Read off the finish command alone: no page read, no memory of its own. Appended.
export const FINISH_PUSH_CHECKS = Object.freeze(['words', 'cells', 'count', 'list_end', 'conditions', 'reads', 'preset', 'qualifier', 'query', 'answers']);
export const FINISH_PUSH_MAX = FINISH_PUSH_CHECKS.length;
// The order is this array's order and is stable; new names are appended (A1: 'window', main's relative-date window, is appended when that item lands).
// The findings a check holds for the op's tail while another check is turning the finish back (A1 b): a short list, in
// the closed list's own order, so two findings arriving cannot overwrite each other.
export const FINISH_PUSH_HELD_MAX = 4;
// A finding's line is given whole or not at all: a ready call cut short is a wrong call.
export const FINISH_PUSH_LINE = 1600;
export const FINISH_PUSH_TEXT = 3600;
export const FINISH_PUSH_ALSO = 'Also not backed on this finish:';
export const FINISH_PUSH_STANDS = 'Do what the page allows of these, then finish again: that finish stands.';

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);

/** Which check turned this finish back, read off the reply alone: 'conditions', 'preset', 'reads', 'count', 'list_end', 'cells',
 * 'words', or null (accepted, bounded, a look that could not be made, a lost reference, any other refusal). `cells` is
 * the owner's own private mark of the wide-table refusal (a symbol on the reply, never on the wire); a final-finish
 * correction that holds the site's pre-set alone carries the observer's private mark (Symbol apc.finishPresetFound). */
export function finishRefusalCheck(reply, { cells = false } = {}) {
  if (!plain(reply) || reply.ok !== false) return null;
  // (ONETURNBACK: a look that refused with no line of its own, a layer over the words or the page changed under the look,
  // is a refusal of the answer too; every other refusal says its reason.)
  if ((typeof reply.error !== 'string' || !reply.error.trim()) && answerRefusal(reply) === null) return null;
  // (WITNESSJOINS F11: the read tally's own turn-back, READSCOPE, names itself: `finishPush.of` begins with 'reads'.)
  // (ANSWERPARTS: the account's own turn-back names itself the same way: `finishPush.of` begins with 'answers'.)
  if (reply.code === 'final_finish_correction') return Array.isArray(reply.finishPush?.of) && reply.finishPush.of[0] === 'reads' ? 'reads'
    : Array.isArray(reply.finishPush?.of) && reply.finishPush.of[0] === 'answers' ? 'answers'
    : reply[Symbol.for('apc.finishPresetFound')] === 'alone' ? 'preset' : 'conditions';
  if (reply.code === 'finish_offered_query') return 'query';
  if (cells === true) return 'cells';
  if (plain(reply.gap) && reply.unconfirmed === true) {
    return reply.gap.kind === 'count' ? 'count' : reply.gap.kind === 'exhaustion' ? 'list_end' : null;
  }
  // (C4.3: the task's qualifier, one more finding of the one push: turned back by it alone, it is the push's own.)
  if (plain(reply.qualifier) && reply.unconfirmed === true && typeof reply.qualifier.word === 'string') return 'qualifier';
  if (reply.unknown === true || reply.refLost === true || reply.status === 'ref_lost') return null;
  if (reply.code !== undefined) return null;
  // ONETURNBACK (0.10.4): every other refusal by the finish's own look (it read the page: `found` says what it found) is a
  // refusal of the answer's words against the page, in any of its forms: not said, not in view, under a layer, cut
  // short, not every reference shown, no item for `what`, a wall's own words, the page changed under the look. One name
  // of the closed list: `words`. (A look that could not be made, a lost reference and a refusal with a code are not.)
  if (typeof reply.found === 'boolean') return 'words';
  if (reply.unconfirmed === true) return null;
  if (Array.isArray(reply.missing)) return reply.missing.some(value => typeof value === 'string' && value.trim()) ? 'words' : null;
  return reply.found === false && reply.shown === false ? 'words' : null;
}

/** Holds one finding for the op's tail. `held`: `{ lifetime, findings: [{ check, line }] }` or null (also the earlier one-slot
 * form `{ lifetime, check, line }`, read as a list of one). A finding of another lifetime starts a new list; one per
 * check (a later one of the same check replaces it); kept in the closed list's order; at most FINISH_PUSH_HELD_MAX. */
export function pushHeldAdd(held, lifetime, finding) {
  if (typeof lifetime !== 'string' || lifetime === '' || !plain(finding) || !FINISH_PUSH_CHECKS.includes(finding.check)
    || typeof finding.line !== 'string' || !finding.line.trim()) return held ?? null;
  const prior = pushHeldList(held, lifetime).filter(one => one.check !== finding.check);
  const findings = [...prior, { check: finding.check, line: finding.line }]
    .sort((a, b) => FINISH_PUSH_CHECKS.indexOf(a.check) - FINISH_PUSH_CHECKS.indexOf(b.check)).slice(0, FINISH_PUSH_HELD_MAX);
  return { lifetime, findings };
}

/** The findings held for this lifetime, in order; none for another lifetime or nothing held. */
export function pushHeldList(held, lifetime) {
  if (!plain(held) || typeof lifetime !== 'string' || lifetime === '' || held.lifetime !== lifetime) return [];
  const list = Array.isArray(held.findings) ? held.findings : typeof held.check === 'string' ? [held] : [];
  return list.filter(one => plain(one) && FINISH_PUSH_CHECKS.includes(one.check) && typeof one.line === 'string' && one.line.trim())
    .map(one => ({ check: one.check, line: one.line }));
}

/** The one push. `findings`: `[{ check, line }]`, the refusing check's own first. One finding per check; a line over
 * the bound is left out whole and counted. Answers `{ of, note, left }`: `of` the checks in the push, the refusing
 * check's first and the others in the closed list's order (FINISH_PUSH_CHECKS); `note`
 * the one plain line of what the OTHER checks found (numbered from 2: the refusing check's own reply is the first),
 * ending with the sentence that the next finish stands; null when one check found something, or none. */
export function composeFinishPush(findings) {
  const seen = new Set(), list = [];
  let left = 0;
  for (const one of Array.isArray(findings) ? findings : []) {
    if (!plain(one) || !FINISH_PUSH_CHECKS.includes(one.check) || typeof one.line !== 'string') continue;
    const line = one.line.replace(/\s*\n\s*/gu, ' ').trim();
    if (!line || seen.has(one.check)) continue;
    // The first finding is the refusing check's own and always stays: its line is said in its own reply, not in the
    // note, so its length is no reason to drop it. Dropped, the next finding would take its place and go unsaid
    // (the review of b23fdf084, 15 Nov 2026).
    if (list.length > 0 && (line.length > FINISH_PUSH_LINE || list.length >= FINISH_PUSH_MAX)) { left++; continue; }
    seen.add(one.check); list.push({ check: one.check, line });
  }
  // ONEMEMORY (0.10.4): after the refusing check's own, the findings follow the closed list's order, whatever order they
  // were gathered in (the owner gathers the held list, then the qualifier, the conditions, the pre-set and the reads); so
  // at the bound below the last of THAT order go first. (One per check: the first given of a check is the one kept.)
  const at = check => FINISH_PUSH_CHECKS.indexOf(check);
  let kept = list.length > 2 ? [list[0], ...list.slice(1).sort((a, b) => at(a.check) - at(b.check))] : list;
  const text = rows => [FINISH_PUSH_ALSO, ...rows.slice(1).map((one, index) => `(${index + 2}) ${one.line}`), FINISH_PUSH_STANDS].join(' ');
  // Over the whole bound the last findings go, whole, until it fits; the refusing check's own always stays.
  while (kept.length > 1 && text(kept).length > FINISH_PUSH_TEXT) { kept = kept.slice(0, -1); left++; }
  return { of: kept.map(one => one.check), note: kept.length < 2 ? null : text(kept), left };
}

// ONETURNBACK (0.10.4): the forms a finish's own look refuses the answer in, besides words the page does not say (the words
// ladder's own: `missing`, or one text not found). Each form's `line` names the reason and what to do (the task's one push:
// the agent's only chance); its `note` is what the accepted finish states once the push is spent (the engine's bounded
// form: never claimed shown). null: not one of these forms (words not said, any other reply).
// BLOCKHONEST36's line for a block or challenge page (the agent loop says it at a finish refused on a wall), kept here so the
// fast drive's WALLSTOP0104 hand-up says the same words (one text, two readers).
export const WALL_CORRECTION = 'The current page is a block or challenge page: its text is not an answer. If the site keeps refusing, the honest end is to report that it blocked you.';
// CHECKHOLD0101's words for a site's AUTOMATIC check (the agent loop says them when it holds an end on one), kept here so the
// fast drive's WALLSTOP0104 hand-up on a standing automatic check says the same (one text, two readers).
export const CHECK_HOLD_WORDS = 'APC: the page is a site\'s automatic check. It may clear by itself; no answer can be verified on it. '
  + 'Do not click or type on it. Load the task\'s address again with navigate, or wait for the page to change with '
  + '{"op":"waitFor","change":true,"timeoutMs":30000}; then read the page and answer from it.';
export const FINISH_COVERED_LINE = 'something on the page covers the answer\'s words: dismiss it or scroll to them, then finish again';
export const FINISH_CHANGED_LINE = 'the page changed under the look, also when it was looked at again: verify the answer on the page as it is now, then finish';
export const FINISH_SHAPE_LINE = 'the answer had formatting or extra words: finish with only the value exactly as the page shows it, without ** marks or a sentence';
// REFINISH01427 K2 (CAUSE-REFINISH-THINNER-01425.md): the task's one turn-back is the last check; the next finish stands
// whatever it holds. Said once a run, by the agent loop, beside the turn-back of a finish the agent sent: what it keeps and
// in which form. Measured (m2wl-76, m2wl-97): told only "give them as the page says them", the agent re-finished with one
// heading or one row and that stood. Beside it, the shape line points at "answer" instead of forbidding a sentence.
export const FINISH_KEEP_LINE = 'APC: this was the one check of your finish: your next finish stands as your whole answer. '
  + 'Keep every value that answers the task: page values in "text", each as the page says it (find it first), and anything you '
  + 'combined or worked out in your own sentence in "answer": {"op":"finish","text":["each value, as the page says it"],"answer":"your sentence"}.';
export const FINISH_KEEP_SHAPE_LINE = 'the answer had formatting or extra words: put page values in "text" exactly as the page shows them, without ** marks, and your own sentence in "answer"';
const wordsOf = (reply, command) => {
  const words = typeof reply?.words === 'string' && reply.words.trim() ? reply.words
    : typeof command?.text === 'string' ? command.text : Array.isArray(command?.text) ? command.text.join('; ') : '';
  const said = words.replace(/\s+/gu, ' ').trim().slice(0, 200);
  return said ? `: "${said}"` : '';
};
const lineOf = reply => (typeof reply?.error === 'string' && reply.error.trim() ? reply.error.trim() : '');
export function answerRefusal(reply, command = null) {
  if (!plain(reply) || reply.ok !== false || typeof reply.found !== 'boolean') return null;
  if (reply.unknown === true || reply.refLost === true || reply.status === 'ref_lost' || reply.code !== undefined) return null;
  const words = wordsOf(reply, command);
  if (reply.refused === 'answer_from_wall_page') {
    return { form: 'wall', line: lineOf(reply), note: 'the page is a block or challenge page: its text is not an answer' };
  }
  if (reply.changed === true || reply.status === 'changed') {
    return { form: 'changed', line: FINISH_CHANGED_LINE, note: 'the page changed under the look' };
  }
  if (plain(reply.covered) && reply.found === true && reply.shown !== true) {
    return { form: 'covered', line: lineOf(reply) || FINISH_COVERED_LINE, note: `something on the page covers the words${words}` };
  }
  if (reply.truncated !== undefined && reply.truncated !== false && reply.found === true) {
    return { form: 'cut', line: lineOf(reply), note: `the page shows the words only cut short ("…")${words}` };
  }
  if (reply.refAttempted === true && reply.found === true) {
    const line = lineOf(reply);
    return { form: 'refs', line: line && !/:\s/u.test(line) ? `${line}: finish what is shown, then the rest with its next, or give the words as the page says them` : line,
      note: 'not every selected value is shown in this frame' };
  }
  if (reply.found === true && reply.shown !== true && (!Array.isArray(reply.missing) || reply.missing.length === 0)) {
    const line = lineOf(reply);
    return { form: 'view', line: line && !/[:;]\s/u.test(line) ? `${line}: scroll to them or open the part of the page that holds them, then finish again` : line,
      note: `the words did not come into view${words}` };
  }
  if (reply.found === false && reply.shown === undefined && !Array.isArray(reply.missing) && lineOf(reply)) {
    return { form: 'what', line: lineOf(reply), note: 'no list those words name shows an item here' };
  }
  return null;
}
// FINISHPROSE36 (moved here from the agent loop, ONETURNBACK rule 4: what the own agent is told, every caller is told): an
// answer with markdown marks, or a sentence (more than six words ending in '.'), against a page that does not say it.
const SENTENCE_WORDS = 6;
const shapedValue = value => {
  const text = `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  return /\*\*|__|`/u.test(text)
    || /(?<![\p{L}\p{N}*])\*[^\s*](?:[^*]*[^\s*])?\*(?![\p{L}\p{N}*])/u.test(text)
    || /(?<![\p{L}\p{N}_])_[^\s_](?:[^_]*[^\s_])?_(?![\p{L}\p{N}_])/u.test(text)
    || (text.endsWith('.') && text.split(' ').length > SENTENCE_WORDS);
};
export const shapedAnswer = answer => (Array.isArray(answer) ? answer : [answer]).some(value => typeof value === 'string' && shapedValue(value));
