// AGENTANSWER0104 (0.10.4, 15 Nov 2026): the own agent's worked-out answer. Pure: no I/O, no clock, no page.
//
// An answer worked out from what was read (a count, a comparison, the best of several) is not a value the page shows, so a
// finish of page values cannot say it. The own agent may finish with its own sentence beside the values it rests on:
//   {"op":"finish","text":["each value, as the page says it"],"answer":"its sentence","counted":{"what":["each record"]}}
// The loop (src/apc-agent-loop.mjs) takes `answer` and `counted` off before the owner sees the finish; the owner checks and shows
// `text` exactly as for any finish. Once the owner accepts those values, the sentence is weighed here against what the run read:
// - numbers are whole, with their sign and decimal point (+4 is 4, -4 is not; 4.95 is one number; 3,601 is 3601). Each is a
//   cited value (`text`), a number of the task, or the count under a label. A counted record's own digits never cover a number,
//   and the run's reads alone never do (small numbers occur in any read by chance);
// - each name (a run of capitalised words) was read in the run (its replies, the cited values, the counted records) or is the
//   task's word: each word as read, or a word read plus one fixed ending (s, 's, n, ns, an, ans, ese, ian, ians, ish). LIMIT:
//   a word built from a read word plus a listed ending passes, and it can be a different word (Jordanian from Jordan, Danish
//   from Dan, Georgian from Georgia). A multi-word name that opens a sentence (also after a quote or a question mark)
//   is checked whole, less one opening common word ("The", "Both" …); a one-word opener is not checked;
// - each counted record was read in the run.
// What this cannot check: that a counted record belongs under its label (a country shown only as a flag), that the comparison
// drawn is right, which count a number is said of (a count, a cited value or a task number used for another thing), a value said
// in lowercase words ("four", "red"), or a one-word opener. The sentence is the agent's own statement: the loop never reports it
// as verified (the owner's verdict stays with the cited values).

export const DERIVED_KEYS = Object.freeze(['answer', 'counted']);

const FORM = '{"op":"finish","text":["each value, as the page says it"],"answer":"your sentence"}';
const COUNTED_FORM = '"counted":{"what you counted":["each record you counted"]}';
// Said once a run, beside a finish the owner refused, when the task asks a question about records (asksAboutRecords).
export const DERIVED_OFFER = `If your answer is worked out from what you read (a count, a comparison, the best of several), finish with the page values it rests on and your own sentence: ${FORM}; for a number you counted, add ${COUNTED_FORM}.`;
// Said beside the owner's count-gap refusal ("N of M listed — list all M"), when the task asks a question about records.
export const GAP_ABOUT = `If the task asks for the records themselves, list them all. If it asks a question about them (a count, a comparison, the best of them), finish with the page values your answer rests on and your own sentence: ${FORM}; for a number you counted, add ${COUNTED_FORM}.`;
export const GAP_KEEP = 'Your answer is worked out from these records. If the task asks for the records themselves, list them all; if it asks a question about them, send the same finish again: on this page it is kept with the gap stated.';
const SHAPE_WORDS = `APC did not keep your answer: answer takes your sentence as words, text the page values it rests on (as the page says them), and counted ${COUNTED_FORM.slice('"counted":'.length)}; then finish again.`;

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const words = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 400;
const validCounted = value => plain(value) && Object.keys(value).length >= 1 && Object.keys(value).length <= 10
  && Object.entries(value).every(([label, records]) => label.trim().length > 0 && label.length <= 200
    && Array.isArray(records) && records.length >= 1 && records.length <= 60 && records.every(words));

// A finish carrying a sentence (`answer`): the command the owner is sent (without answer and counted) and the claim the loop
// keeps. null for every other command, a finish with `counted` and no `answer` included: it is sent exactly as written.
export function takeDerived(command) {
  if (!plain(command) || command.op !== 'finish' || !Object.hasOwn(command, 'answer')) return null;
  const { answer, counted, ...sent } = command;
  const said = typeof answer === 'string' ? answer.replace(/\s+/gu, ' ').trim() : '';
  const cited = (Array.isArray(sent.text) ? sent.text : [sent.text]).filter(words);
  const problem = !said || said.length > 2_000 ? 'answer'
    : counted !== undefined && !validCounted(counted) ? 'counted'
    : !cited.length || sent.ref !== undefined || sent.refs !== undefined ? 'text' : null;
  return { command: sent, claim: { said, cited, counted: problem === null && counted !== undefined ? counted : {}, problem } };
}

// A command whose `then` chain (at most four deep) holds a finish carrying a sentence: the same command with answer and counted
// taken off that finish (the chained finish is then a values finish, as the owner always took it); else the command as given.
export function stripChained(command, depth = 0) {
  if (!plain(command) || depth > 4 || !plain(command.then)) return command;
  const inner = stripChained(command.then, depth + 1), taken = takeDerived(inner);
  const then = taken ? taken.command : inner;
  return then === command.then ? command : { ...command, then };
}

// The finish the owner's `next` asks for (the values one screen did not hold) carries on the claim it came from: a finish with
// no sentence of its own whose values are all among the claim's cited values.
export function continuesDerived(claim, command) {
  if (!plain(claim) || !plain(command) || command.op !== 'finish' || DERIVED_KEYS.some(key => Object.hasOwn(command, key))) return false;
  const values = (Array.isArray(command.text) ? command.text : [command.text]).filter(words).map(normal);
  const cited = new Set(claim.cited.map(normal));
  return values.length > 0 && values.every(value => cited.has(value));
}

// ---- the task asks a question ABOUT records (not for them): the gate of the two offers above. Unknown is silent: a task
// that matches none of these stays as it was. Arithmetic (average, total, sum, percent, difference …) is not here: the form
// cannot carry a computed number, so it is never offered for one.
const ABOUT = [
  /\bhow\s+(?:many|much)\b/iu,
  /\b(?:count|counts|counting|tally)\b/iu,
  /\bthe\s+number\s+of\b/iu,
  /\b(?:compare|comparing|comparison)\b/iu,
  /\b(?:which|who)\b[^.?!;]*\b(?:most|least|fewest|highest|lowest|best|worst|largest|smallest|biggest|greatest|longest|shortest|cheapest|newest|oldest)\b/iu,
];
export const asksAboutRecords = task => typeof task === 'string' && ABOUT.some(pattern => pattern.test(task));

// ---- weighing a sentence
export const normal = value => `${value ?? ''}`.normalize('NFKC').replace(/[‘’ʼ]/gu, '\'').replace(/\s+/gu, ' ').trim().toLowerCase();
const escape = text => text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const bounded = body => new RegExp(`(?<![\\p{L}\\p{M}\\p{N}])${body}(?![\\p{L}\\p{M}\\p{N}])`, 'u');
// Whole numbers: sign (only where it opens a word: a hyphen between words or digits is no sign), digits, thousands commas
// dropped, one decimal part. A plus sign is no difference (+4 is 4); a minus is (-4 is not 4).
const numbersOf = text => [...`${text ?? ''}`.normalize('NFKC').replace(/[−–]/gu, '-').matchAll(/([+-]?)(\d+(?:,\d{3})*(?:\.\d+)?)/gu)]
  .map(match => {
    const before = match.index > 0 ? match.input[match.index - 1] : '';
    const minus = match[1] === '-' && !/[\p{L}\p{N}]/u.test(before);
    return `${minus ? '-' : ''}${match[2].replace(/,/gu, '').replace(/^0+(?=\d)/u, '')}`;
  });
// A sentence's word is a word read, or a word read plus one of these endings (Japan/Japanese, Korea/Korean, Australian/Australians).
// LIMIT: the ending can make a different word (Jordan/Jordanian, Dan/Danish), and that passes.
const ENDINGS = ['s', '\'s', 'n', 'ns', 'an', 'ans', 'ese', 'ian', 'ians', 'ish'];
const wordForms = token => {
  const forms = new Set([token]);
  for (const ending of ENDINGS) if (token.endsWith(ending) && token.length - ending.length >= 3) forms.add(token.slice(0, -ending.length));
  return `(?:${[...forms].sort((a, b) => b.length - a.length).map(escape).join('|')})`;
};
// Words that open a sentence without being a name ("The United States …", "Both Japan …").
const OPENERS = new Set(['the', 'a', 'an', 'and', 'but', 'or', 'so', 'both', 'all', 'each', 'every', 'some', 'most', 'many', 'no',
  'only', 'also', 'then', 'in', 'on', 'at', 'of', 'for', 'from', 'with', 'by', 'to', 'as', 'after', 'before', 'among', 'this',
  'that', 'these', 'those', 'there', 'here', 'its', 'their', 'his', 'her', 'it', 'he', 'she', 'they', 'we', 'best', 'top', 'first',
  'last', 'next', 'while', 'when', 'where', 'which', 'who', 'what', 'if', 'since', 'overall', 'today', 'yes']);
// The names a sentence says: runs of capitalised words (no digit, two letters or more), each with whether it opens a sentence.
function namesOf(said) {
  const runs = [];
  let run = null;
  for (const match of said.matchAll(/[\p{L}\p{N}][\p{L}\p{M}\p{N}'’-]*/gu)) {
    const token = match[0].replace(/['’]s?$/u, '');
    const name = /^\p{Lu}/u.test(token) && !/\p{N}/u.test(token) && token.length >= 2;
    const gap = run ? said.slice(run.end, match.index) : null;
    if (name && run && /^[ \t]+$/u.test(gap)) { run.tokens.push(token); run.end = match.index + match[0].length; continue; }
    if (run) runs.push(run);
    run = null;
    if (!name) continue;
    const before = said.slice(0, match.index).replace(/["'“‘(\[\s]+$/u, '');
    run = { tokens: [token], end: match.index + match[0].length, opens: before.length === 0 || /[.!?…]$/u.test(before) };
  }
  if (run) runs.push(run);
  return runs;
}

// { ok: true } when the sentence rests on what was read; else what it does not rest on, each list as the agent wrote it.
export function derivedRestsOn(claim, { task = '', reads = [] } = {}) {
  if (!plain(claim)) return { ok: false, problem: 'answer' };
  if (claim.problem) return { ok: false, problem: claim.problem };
  const groups = Object.entries(claim.counted ?? {}).map(([label, records]) => ({ label, records: [...new Set(records.map(normal))] }));
  const records = groups.flatMap(group => group.records);
  // (a record counts as read only on the run's reads and the cited values the owner checked; a name may also be the task's word)
  const read = [...reads, ...claim.cited].map(normal).join('\n'), corpus = [read, ...records, normal(task)].join('\n');
  const unread = [...new Set(Object.values(claim.counted ?? {}).flat())].filter(record => !bounded(escape(normal(record))).test(read));
  // Numbers: each is a cited value, a number of the task, or the count under a label (never a record's own digits).
  const anywhere = new Set([...claim.cited.flatMap(numbersOf), ...numbersOf(task), ...groups.map(group => String(group.records.length))]);
  const uncounted = [...new Set(numbersOf(claim.said))].filter(number => !anywhere.has(number));
  const holds = tokens => tokens.length > 0 && bounded(tokens.map(token => wordForms(normal(token))).join('[\\s-]+')).test(corpus);
  const unnamed = [...new Set(namesOf(claim.said)
    .filter(run => !(run.opens && run.tokens.length === 1)
      && !holds(run.opens && OPENERS.has(normal(run.tokens[0])) ? run.tokens.slice(1) : run.tokens))
    .map(run => (run.opens && OPENERS.has(normal(run.tokens[0])) ? run.tokens.slice(1) : run.tokens).join(' ')))];
  return unread.length || uncounted.length || unnamed.length ? { ok: false, unread, uncounted, unnamed } : { ok: true };
}

// The closed line a refused worked-out answer gets: the reason, naming the agent's own values (at most five of each).
export function derivedReason(result) {
  if (!plain(result) || result.ok === true) return null;
  if (result.problem) return SHAPE_WORDS;
  const said = list => list.slice(0, 5).map(value => JSON.stringify(String(value).slice(0, 80))).join(', ');
  const parts = [
    result.unnamed?.length ? `names ${said(result.unnamed)}, which this run never read` : null,
    result.uncounted?.length ? `says the number${result.uncounted.length > 1 ? 's' : ''} ${said(result.uncounted)}, which no value in text holds and no count in counted makes` : null,
    result.unread?.length ? `counts ${said(result.unread)}, which this run never read` : null,
  ].filter(Boolean);
  return `APC did not keep your answer: it ${parts.join('; it ')}. Put each value in text as the page says it, count only records this run read, or leave it out; then finish again.`;
}
