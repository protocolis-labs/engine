// TYPEDFINISH36 (planner design, 10 Nov 2026): a finish may not answer a numeric question with words. A pure LEAF (no
// imports, no I/O, no clock, synchronous): task and answer text in, closed tokens out. Harden-only: a veto turns a finish
// into one more attempt (the fast gear hands back, the agent gets one message); a second kind-missing answer is still
// returned, never verified. The want is read NARROW (a wrongly typed task vetoes a right text answer) and the answer side
// LOOSE (anything that could be the kind passes), the opposite safety direction of ULTRAGAP36 r2d's grounder (43b9d6c17),
// whose normalisation and vocabulary this takes and whose clause reader it does not.
//
// D2 the task is typed only by its FIRST deliverable head: a question head ("how many", "what year", ...), "what is|was|
//    are|were|'s" + the|its|their|this|that, or a report verb + the|its|their; then at most three words and a kind noun
//    that heads its phrase. A head whose phrase holds no kind noun types nothing. "whether"/"if" in the head's clause, no
//    head at all, and "when" (not a head in v1) type nothing.
// D3 the answer is the kind when it holds a digit, a number word (count, money, number, duration), a kind word, or an
//    absence marker ("not listed", "n/a", "sold out"): whole tokens only, a list answer joined with spaces first.
// D4 veto = an enforced kind, a non-empty answer, nothing of the kind: code answer_kind_missing and one fixed message.

export const TYPED_KINDS = Object.freeze(['money', 'count', 'year', 'date', 'version', 'duration', 'number']);
// D9 (planner rule, fix round 1): a kind is enforced only with zero wrongful vetoes on rows that actually typed it
// (typedfinish36-2026-11-10/replay/REPLAY-TABLE.json: money 1 task, count 4, date 4; zero wrongful). year, duration and
// number typed no campaign task: measured, not enforced. version is measured only: a version can be a name ("Bookworm"),
// an unbounded class no word list closes.
export const ENFORCED_KINDS = Object.freeze(['money', 'count', 'date']);
export const CODE = 'answer_kind_missing';

const norm = value => String(value ?? '').normalize('NFKC').replace(/[‘’ʼ]/gu, "'").toLowerCase()
  .replace(/\s+/gu, ' ').trim();
// Words (an inner apostrophe stays inside: "isn't", "what's") and single punctuation marks, with their offsets.
const tokensOf = text => [...text.matchAll(/[\p{L}\p{N}]+(?:'[\p{L}\p{N}]+)*|[^\s\p{L}\p{N}]/gu)]
  .map(m => ({ word: m[0], at: m.index, mark: !/[\p{L}\p{N}]/u.test(m[0]) }));

// ---- D2: the task side ----
export const QUESTION_HEADS = Object.freeze([
  [['how', 'many'], 'count'], [['how', 'much'], 'number'], [['how', 'long'], 'duration'],
  [['in', 'what', 'year'], 'year'], [['in', 'which', 'year'], 'year'], [['what', 'year'], 'year'], [['which', 'year'], 'year'],
  [['what', 'version'], 'version'], [['which', 'version'], 'version'], [['what', 'date'], 'date'], [['which', 'date'], 'date'],
].map(([words, kind]) => Object.freeze({ words: Object.freeze(words), kind })));
export const COPULAS = Object.freeze(['is', 'was', 'are', 'were']);
export const WHAT_DETERMINERS = Object.freeze(['the', 'its', 'their', 'this', 'that']);
export const REPORT_VERBS = Object.freeze([['report'], ['tell', 'me'], ['tell', 'us'], ['give', 'me'], ['return'], ['state'],
  ['read'], ['find'], ['get'], ['look', 'up'], ['extract']].map(words => Object.freeze(words)));
export const REPORT_DETERMINERS = Object.freeze(['the', 'its', 'their']);
export const KIND_NOUNS = Object.freeze({ price: 'money', cost: 'money', fee: 'money', fare: 'money', year: 'year', date: 'date',
  version: 'version', duration: 'duration', percentage: 'number', percent: 'number', amount: 'number' });
// "number of" and "count of": the count nouns, two words.
export const COUNT_NOUNS = Object.freeze(['number', 'count']);
// The token after a kind noun that leaves it the head of its phrase (else "price range", "date picker" ...).
export const HEAD_FOLLOWERS = Object.freeze(['of', 'for', 'to', 'on', 'in', 'at', 'per', 'is', 'was', 'shown', 'listed',
  'displayed', 'today', 'now']);
export const CLAUSE_CONDITIONS = Object.freeze(['whether', 'if']);
const MAX_GAP = 3;

const wordsAt = (tokens, at, words) => words.every((word, k) => tokens[at + k] && !tokens[at + k].mark && tokens[at + k].word === word);

// The opener at token `at`: { end (first token after it), kind? (a question head is typed by itself) } or null.
function openerAt(tokens, at) {
  for (const { words, kind } of QUESTION_HEADS) if (wordsAt(tokens, at, words)) return { end: at + words.length, kind };
  const word = tokens[at]?.word;
  if (word === "what's" && WHAT_DETERMINERS.includes(tokens[at + 1]?.word)) return { end: at + 2 };
  if (word === 'what' && COPULAS.includes(tokens[at + 1]?.word) && WHAT_DETERMINERS.includes(tokens[at + 2]?.word)) return { end: at + 3 };
  for (const verb of REPORT_VERBS) if (wordsAt(tokens, at, verb) && REPORT_DETERMINERS.includes(tokens[at + verb.length]?.word))
    return { end: at + verb.length + 1 };
  return null;
}

// After a what-is or report opener: at most three words, then a kind noun that heads its phrase; else untyped.
function kindAfter(tokens, from) {
  for (let at = from; at <= from + MAX_GAP && at < tokens.length; at++) {
    const token = tokens[at];
    if (token.mark) return null;
    if (COUNT_NOUNS.includes(token.word) && tokens[at + 1]?.word === 'of') return { kind: 'count', end: at + 2 };
    if (Object.hasOwn(KIND_NOUNS, token.word)) {
      const next = tokens[at + 1];
      return !next || next.mark || HEAD_FOLLOWERS.includes(next.word) ? { kind: KIND_NOUNS[token.word], end: at + 1 } : null;
    }
  }
  return null;
}

// A clause ends at a sentence mark followed by a space or the end ("51.77" is not one).
const clauseStartBefore = (text, offset) => {
  let start = 0;
  for (const m of text.slice(0, offset).matchAll(/[.?!;:](?=\s|$)/gu)) start = m.index + 1;
  return start;
};

/** D2: the task's typed want, { kind, head } (frozen), or null. */
export function typedWant(task) {
  const text = norm(task);
  const tokens = tokensOf(text);
  for (let at = 0; at < tokens.length; at++) {
    if (tokens[at].mark) continue;
    const opener = openerAt(tokens, at);
    if (!opener) continue;
    // The first deliverable head decides, typed or not.
    const start = clauseStartBefore(text, tokens[at].at);
    if (tokens.some(token => !token.mark && token.at >= start && token.at < tokens[at].at && CLAUSE_CONDITIONS.includes(token.word))) return null;
    const found = opener.kind ? { kind: opener.kind, end: opener.end } : kindAfter(tokens, opener.end);
    if (!found) return null;
    return Object.freeze({ kind: found.kind, head: tokens.slice(at, found.end).map(token => token.word).join(' ') });
  }
  return null;
}

// ---- D3: the answer side ----
export const NUMBER_WORDS = Object.freeze(['zero', 'none', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine',
  'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen', 'nineteen', 'twenty',
  'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety', 'hundred', 'hundreds', 'thousand', 'thousands', 'million',
  'millions', 'billion', 'billions', 'dozen', 'dozens', 'couple', 'single', 'double', 'both', 'several', 'half']);
const NUMBER_WORD_KINDS = Object.freeze(['count', 'money', 'number', 'duration']);
const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november',
  'december', 'jan', 'feb', 'mar', 'apr', 'jun', 'jul', 'aug', 'sep', 'sept', 'oct', 'nov', 'dec'];
const WEEKDAYS = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday', 'mon', 'tue', 'tues', 'wed',
  'thu', 'thur', 'thurs', 'fri', 'sat', 'sun'];
const WHEN_WORDS = ['today', 'tomorrow', 'yesterday', 'tonight', 'now', 'ago', 'daily', 'weekly', 'monthly', 'annually', 'ongoing',
  'present', 'current'];
const UNITS = ['second', 'seconds', 'sec', 'secs', 'minute', 'minutes', 'min', 'mins', 'hour', 'hours', 'hr', 'hrs', 'day', 'days',
  'week', 'weeks', 'month', 'months', 'year', 'years'];
const VAGUE_QUANTITY = ['few', 'many', 'multiple', 'numerous', 'lots', 'plenty', 'countless', 'all'];
// Kind words; a phrase is its words in order, whole tokens.
export const KIND_WORDS = Object.freeze({
  // Planner amendment (fix round 1), the priced-on-request class: custom … pay what you want.
  money: Object.freeze(['free', 'complimentary', 'gratis', 'included', 'no charge', 'no cost', 'custom', 'negotiable', 'donation',
    'poa', 'enquire', 'inquire', 'market price', 'on application', 'pay what you want']),
  year: Object.freeze([...MONTHS, ...WEEKDAYS, ...WHEN_WORDS]),
  date: Object.freeze([...MONTHS, ...WEEKDAYS, ...WHEN_WORDS]),
  duration: Object.freeze([...UNITS, 'overnight', 'lifetime', 'forever', 'instant', 'immediately', 'permanent']),
  version: Object.freeze(['latest', 'stable', 'beta', 'alpha', 'lts', 'nightly']),
  // Planner amendment (fix round 1), the vague-quantity class.
  count: Object.freeze(VAGUE_QUANTITY),
  number: Object.freeze(VAGUE_QUANTITY),
});
export const ABSENCE_MARKERS = Object.freeze(['not', 'no', 'none', "n't", 'never', 'unavailable', 'unknown', 'unspecified',
  'unlisted', 'n/a', 'tbd', 'tba', 'varies', 'depends', 'sold out', 'out of stock', 'cannot', 'unable', 'missing', 'hidden',
  'on request', 'quote', 'contact', 'call', 'sign in', 'log in', 'error', 'blocked']);

const answerText = answer => norm(Array.isArray(answer) ? answer.map(each => String(each ?? '')).join(' ') : answer ?? '');
const wordsOf = text => tokensOf(text).filter(token => !token.mark).map(token => token.word);
const hasPhrase = (words, phrase) => {
  const parts = phrase.split(' ');
  return words.some((_, at) => parts.every((part, k) => words[at + k] === part));
};
// A marker as the answer may write it: "n't" ends a word ("isn't"); "n/a" is its own spelling, never inside a word.
const hasMarker = (text, words, marker) =>
  marker === "n't" ? words.some(word => word.endsWith("n't"))
    : marker === 'n/a' ? /(?<![\p{L}\p{N}])n\/a(?![\p{L}\p{N}])/u.test(text)
      : hasPhrase(words, marker);

/** D3: could any part of the answer be the kind? */
export function kindPresent(kind, answer) {
  const text = answerText(answer);
  if (/\p{Nd}/u.test(text)) return true;
  const words = wordsOf(text);
  if (NUMBER_WORD_KINDS.includes(kind) && NUMBER_WORDS.some(word => words.includes(word))) return true;
  if ((KIND_WORDS[kind] ?? []).some(word => hasPhrase(words, word))) return true;
  return ABSENCE_MARKERS.some(marker => hasMarker(text, words, marker));
}

// ---- D4: the veto ----
export const KIND_PHRASES = Object.freeze({ money: 'a price', count: 'a number', number: 'a number', year: 'a year', date: 'a date',
  version: 'a version', duration: 'a duration' });
export const messageFor = kind =>
  `The task asks for ${KIND_PHRASES[kind]} and this answer has none. Read the value on the page and finish with only that value.`;

// ---- ECHOFINISH36: an answer made only of the task's own words is not an answer ----
// E2: the closed stop list; the rest of an answer's word tokens are its content tokens.
export const ECHO_STOP = Object.freeze(['a', 'an', 'the', 'of', 'in', 'on', 'at', 'for', 'to', 'from', 'by', 'with', 'as', 'into',
  'onto', 'about', 'over', 'under', 'between', 'through', 'is', 'are', 'and', 'or', 'it', 'its', 'this', 'that']);
// E4: a task that offers its own answer: these phrases or `or` in its deliverable sentence, or a sentence that opens with an
// auxiliary; and the stop-level answers.
export const ECHO_OFFERED = Object.freeze(['whether', 'which of', 'true or false', 'yes or no', 'or']);
export const AUXILIARIES = Object.freeze(['is', 'are', 'was', 'were', 'does', 'do', 'did', 'can', 'has', 'have', 'will', 'should']);
export const YES_NO = Object.freeze(['yes', 'no', 'true', 'false']);
// The ladder (fixed before the replay): the whole task, then the deliverable phrase.
export const ECHO_SCOPES = Object.freeze(['task', 'deliverable']);
// E7: set once from the replay (echofinish36-2026-11-10/replay/ECHO-TABLE.json, 2,539 judged rows, every arm): rung 1, the
// whole task, has zero wrongful vetoes on the full set and on the odd half; it vetoes 6 judged-wrong answers, all verified.
// ECHOOFF36 (planner 10 Nov 11:20Z, ECHONARROW36's last stop rule): OFF for 0.9.0. Chat-shaped tasks often name the right
// answer inside the request ('the title of the Albert Einstein page'), on either rung, so no narrowing of the pool closes the
// wrongful veto. null = not enforced; echoOf() is unchanged and callable, but nothing records it. Typed kinds stay on.
export const ECHO_ENFORCED = null;
export const ECHO_CODE = 'answer_echoes_task';
export const ECHO_MESSAGE = 'This answer only repeats words from the task. Read the value on the page and finish with that value.';

/** E2: the answer's content tokens (a list answer is joined with spaces first). */
export function contentTokens(answer) {
  return wordsOf(answerText(answer)).filter(word => !ECHO_STOP.includes(word));
}

// The first deliverable head (any D2 opener) and where its clause (. ? ! ; :) and its sentence (. ? !) end.
function firstHead(text) {
  const tokens = tokensOf(text);
  for (let at = 0; at < tokens.length; at++) {
    if (tokens[at].mark || !openerAt(tokens, at)) continue;
    const from = tokens[at].at;
    const end = re => { const m = text.slice(from).match(re); return m ? from + m.index : text.length; };
    return { from, clauseEnd: end(/[.?!;:](?=\s|$)/u), sentenceEnd: end(/[.?!](?=\s|$)/u) };
  }
  return null;
}

/** Rung 2's phrase: the word tokens from the first head to the end of its clause, or null when the task has no head. */
export function deliverablePhrase(task) {
  const text = norm(task), head = firstHead(text);
  return head ? wordsOf(text.slice(head.from, head.clauseEnd)) : null;
}

// E4 over the deliverable sentence (from the head to the end of its sentence), or the whole task when it has no head.
function offersAnswer(text) {
  const head = firstHead(text);
  const span = head ? text.slice(head.from, head.sentenceEnd) : text;
  if (ECHO_OFFERED.some(phrase => hasPhrase(wordsOf(span), phrase))) return true;
  const sentences = head ? [span] : text.split(/[.?!](?=\s|$)/u);
  return sentences.some(sentence => AUXILIARIES.includes(wordsOf(sentence)[0]));
}

/** E3/E4 on one rung: { echo, exempt, content, scope }. */
export function echoOf({ task, answer, scope = 'task' } = {}) {
  const text = norm(task), content = contentTokens(answer);
  const result = (echo, exempt = null) => Object.freeze({ echo, exempt, content, scope });
  if (content.length === 0) return result(false);
  if (wordsOf(answerText(answer)).every(word => YES_NO.includes(word) || ECHO_STOP.includes(word))) return result(false, 'yes_no');
  if (offersAnswer(text)) return result(false, 'offered');
  const pool = scope === 'deliverable' ? deliverablePhrase(task) : wordsOf(text);
  if (!pool) return result(false);
  return result(content.every(word => pool.includes(word)));
}

/** D4 + E5: { want, present, veto, code, message }, frozen. The typed kind first; if it does not veto, the echo. */
export function typedFinish({ task, answer } = {}) {
  const want = typedWant(task);
  const typed = !want ? Object.freeze({ want: null, present: null, veto: false, code: null, message: null }) : (() => {
    const present = kindPresent(want.kind, answer);
    const veto = ENFORCED_KINDS.includes(want.kind) && answerText(answer) !== '' && !present;
    return Object.freeze({ want, present, veto, code: veto ? CODE : null, message: veto ? messageFor(want.kind) : null });
  })();
  if (typed.veto || ECHO_ENFORCED === null || !echoOf({ task, answer, scope: ECHO_ENFORCED }).echo) return typed;
  return Object.freeze({ want: Object.freeze({ kind: 'echo', head: (deliverablePhrase(task) ?? []).join(' ') }), present: false, veto: true,
    code: ECHO_CODE, message: ECHO_MESSAGE });
}
