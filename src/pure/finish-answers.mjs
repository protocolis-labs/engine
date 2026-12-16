// ANSWERPARTS (0.10.4): did the finish give every thing the task asks for? Pure: no DOM, no I/O, no globals, no clock;
// plain JSON in, plain JSON out (src/pure/finish-answers.spec.md).
//
// A study of every wrong run of two benchmark readings found answers that simply left a part of the task out: two
// slogans asked, one given; a weight asked, a sentence with no number given. No check of the finish could see it: the
// engine never knew what the parts were, and a rule that reads them off the task's sentence miscounts (the compiler
// counted three asks where two were asked, and two where both were actions). The agent's own model does know. So the
// finish may carry the agent's own account: `answers`, one entry for each separate thing the task asks it to report,
// with the value it found, or null. A null is a gap the agent itself declares; that is all this reads. It never reads
// the task, never weighs a value, and holds no word list.
//
// The same key in both modes: beside `commands` on the own agent's tool call that holds its finish (the loop puts it on
// the finish command), and on an outside agent's finish command.

export const ANSWERS_KEY = 'answers';
export const ANSWERS_MAX = 8;
export const ANSWERS_ASK_MAX = 160;
export const ANSWERS_VALUE_MAX = 300;
export const ANSWERS_LINE_MAX = 700;

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const words = value => (typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '');
// A value as given: a string, a number, true or false, or a list or an object that holds any of those at any depth (a
// list answer is given by any one of its items; a yes or no is an answer; a record written as an object is one too).
// (Review AP1: a boolean and a list of objects were read as no value, and turned a right finish back.)
const VALUE_DEPTH = 4, VALUE_LEAVES = 40;
const valueOf = given => {
  const leaves = [];
  const walk = (value, depth) => {
    if (leaves.length >= VALUE_LEAVES || depth > VALUE_DEPTH) return;
    if (typeof value === 'number' && Number.isFinite(value)) leaves.push(String(value));
    else if (typeof value === 'boolean') leaves.push(String(value));
    // (R17 round 4: a string with no letter and no digit, a copied placeholder "…" or "-", is no value)
    else if (typeof value === 'string') { const said = words(value); if (said && /[\p{L}\p{N}]/u.test(said)) leaves.push(said); }
    else if (Array.isArray(value)) for (const one of value) walk(one, depth + 1);
    else if (plain(value)) for (const one of Object.values(value)) walk(one, depth + 1);
  };
  walk(given, 0);
  return leaves.join('; ').slice(0, ANSWERS_VALUE_MAX) || null;
};

/** takeAnswers(given) -> { entries: [{ ask, value }], why: null } | { entries: [], why }. `given`: a list of
 * { ask, value } (1 to ANSWERS_MAX), or one plain object whose keys are the asks. `value`: a string, a number, a list of
 * them, or null (also absent or empty: null). `why`: 'absent' (undefined or null), 'shape' (anything else that is not
 * the list or the object, an entry that is not one, an ask that is no words or too long), 'empty', 'too_many'. A bad
 * entry voids the whole account: a part of one is not an account. */
export function takeAnswers(given) {
  if (given === undefined || given === null) return { entries: [], why: 'absent' };
  const list = Array.isArray(given) ? given
    : plain(given) && !Object.hasOwn(given, 'ask') ? Object.entries(given).map(([ask, value]) => ({ ask, value }))
      : plain(given) ? [given] : null;
  if (list === null) return { entries: [], why: 'shape' };
  if (list.length === 0) return { entries: [], why: 'empty' };
  if (list.length > ANSWERS_MAX) return { entries: [], why: 'too_many' };
  const entries = [];
  for (const one of list) {
    const ask = plain(one) ? words(one.ask) : '';
    if (!ask || ask.length > ANSWERS_ASK_MAX) return { entries: [], why: 'shape' };
    entries.push({ ask, value: valueOf(one.value) });
  }
  return { entries, why: null };
}

/** answersMissing(entries) -> the asks with no value, in the order given (one per ask as worded). An ask, by its words in
 * lower case, is missing only when NO entry with that ask has a value (review AP2: the same ask given once with a value and
 * once with null was reported missing). */
export function answersMissing(entries) {
  const list = (Array.isArray(entries) ? entries : []).filter(one => plain(one) && typeof one.ask === 'string' && one.ask);
  const given = new Set(list.filter(one => typeof one.value === 'string' && one.value).map(one => one.ask.toLowerCase()));
  const seen = new Set(), out = [];
  for (const one of list) {
    const key = one.ask.toLowerCase();
    if (given.has(key) || seen.has(key)) continue;
    seen.add(key); out.push(one.ask);
  }
  return out;
}

// COVERAGE01427 (step C, DESIGN-FINISH-COVERAGE-01427.md): the asks the agent HELD before it had an answer (its first call,
// beside `stated`: each separate thing the task asks it to report, its own plain reading of the task, no values), compared
// with the finish's account. A held ask is covered when an entry of the account that matches it gives it a value (a value
// saying the site does not show it is one). The page is never read and no value is weighed: a word that merely appears on
// the page covers nothing. Conditions are never asks (ruling 3): a held entry that is not words is no ask.
// Matching (fix round, rulings R2, R8, R9): case, punctuation, hyphens and dashes (turned into spaces, never deleted) aside;
// an apostrophe joins (a possessive is no separator); a word compares by its light stems: itself, or itself less ONE trailing
// s, es, ed, d or ing ("released" = "release", "ratings" = "rating"). A key matches an ask when the content words of one are
// a subset of the other's, or when they are the same written together ("e-mail" and "email"). Content words: the words left
// once the closed list of function words below is taken out; a key or an ask with none matches nothing (R9).
// Never a false line (R3, R4, R8, R9; the owner's rule: a reply never makes an agent or a person believe something false): a
// held ask no entry covers is a gap only when none of its content words is in the finish's own words (its text, its answer,
// any value of its account); and its "Not given" line is said only when the account covers another held ask and no key of
// the account shares a content word with it. When in doubt, no line.
export const ASKS_KEY = 'asks';
const FUNCTION_WORDS = new Set(['a', 'an', 'the', 'its', 'it', 'their', 'his', 'her', 'your', 'my', 'our', 'this', 'that', 'these',
  'those', 'of', 'for', 'in', 'on', 'at', 'to', 'by', 'with', 'from', 'about', 'and', 'or', 'as', 'each', 'every', 'any', 'all',
  'what', 'which', 'who', 'is', 'are', 'was', 'were', 'be', 's']);
const tokensOf = text => words(text).toLowerCase().replace(/['\u2019\u02bc]/gu, '').replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
  .split(' ').filter(Boolean);
const contentOf = text => tokensOf(text).filter(word => !FUNCTION_WORDS.has(word));
// (R8: a word's light stems; a stem keeps at least three letters, and "ss" is never a plural)
const STEM_ENDS = ['ing', 'es', 'ed', 's', 'd'];
const stems = word => {
  const out = [word];
  for (const end of STEM_ENDS) if (word.endsWith(end) && word.length - end.length >= 3 && !(end === 's' && word.endsWith('ss'))) out.push(word.slice(0, -end.length));
  return out;
};
const sameWord = (a, b) => a === b || stems(a).some(one => stems(b).includes(one));
const subset = (a, b) => a.every(word => b.some(other => sameWord(word, other)));
// (a word written joined in one and apart in the other: "email" against "e mail", any run of neighbouring words)
const runs = list => { const out = new Set(); for (let i = 0; i < list.length; i += 1) for (let j = i + 2; j <= Math.min(list.length, i + 4); j += 1) out.add(list.slice(i, j).join('')); return out; };
const askMatches = (a, b) => {
  const one = contentOf(a), two = contentOf(b);
  if (!one.length || !two.length) return false;
  return subset(one, two) || subset(two, one) || runs(two).has(one.join('')) || runs(one).has(two.join(''));
};
// (R12: the same content words, by stem, on both sides, or the same words joined: "e-mail" and "email")
const sameAsk = (a, b) => { const one = contentOf(a), two = contentOf(b);
  return one.length > 0 && two.length > 0 && ((one.length === two.length && subset(one, two) && subset(two, one)) || one.join('') === two.join('')); };
// The finish's own words, as tokens: any string or number in what is given, at any depth (bounded as a value is).
const saidTokens = given => {
  const out = new Set();
  let leaves = 0;
  const walk = (value, depth) => {
    if (leaves >= VALUE_LEAVES * 4 || depth > VALUE_DEPTH + 1) return;
    if (typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value))) { leaves += 1; for (const word of tokensOf(String(value))) out.add(word); }
    else if (Array.isArray(value)) for (const one of value) walk(one, depth + 1);
    else if (plain(value)) for (const one of Object.values(value)) walk(one, depth + 1);
  };
  walk(given, 0);
  return out;
};
const heldMark = Symbol('held ask');
const unstated = Symbol('held ask with no line');
// (K+C round 6: on a held gap, the valued keys of the account that could answer it but stayed unbound, each with the asks
//  it could answer: such an ask is not "no value", the key is ambiguous.)
const couldAnswer = Symbol('held ask an unbound key could answer');

/** takeAsks(given) -> the held asks (1 to ANSWERS_MAX words, each within ANSWERS_ASK_MAX, duplicates by key once) | null.
 * A list that is not all words is no list: a part of one is not a reading of the task. [] is null (nothing held). */
export function takeAsks(given) {
  if (!Array.isArray(given) || given.length === 0 || given.length > ANSWERS_MAX) return null;
  const out = [];
  for (const one of given) {
    const ask = words(one);
    if (!ask || ask.length > ANSWERS_ASK_MAX) return null;
    if (!contentOf(ask).length || out.some(other => sameAsk(other, ask))) continue;
    out.push(ask);
  }
  return out.length ? out : null;
}

/** answersCoverage(held, entries, said) -> the account's entries, then each held ask no entry covers, as a gap of its own
 * ({ ask, value: null }, marked held). `said`: the finish's own words (its text and answer, as given).
 * - Binding (R2, R9, R12): an entry whose content words EQUAL one held ask's binds to it; otherwise one that matches exactly
 *   one held ask binds to it; a key matching two or more held asks and equal to none covers none of them, unless every
 *   other ask it matches is held by a more specific key of the same account and holds the one ask left's words (by
 *   elimination, nested asks only: the one ask left is its).
 * - Evidence (R3, R4, R8, R13 c): a content word of the ask, other than the words EVERY held ask shares (the subject, with
 *   two or more asks), found in the finish's words, a value of the account, or a key of the account.
 * - With no account (R4): an ask with evidence in the finish's words is no gap; the others are gaps, said with no line.
 * - An entry whose value only repeats the held asks' words covers nothing (R16); a valued entry bound to no held ask
 *   means no "Not given" line in that finish (R15).
 * - With an account (R13 a, b): every ask its entries do not cover is a gap (the one turn-back), whatever the text says;
 *   it is said as "Not given" once the push is spent only when the account covers another held ask, there is no evidence
 *   for it, and no valued entry outside its own held ask's words shares a word with it (that entry may be it).
 * An entry under its own key bound to one held ask with no value is that ask's gap, named in the held words. With nothing
 * held: the entries exactly as given, so the finding is today's. */
export function answersCoverage(held, entries, said) {
  const list = (Array.isArray(entries) ? entries : []).filter(one => plain(one) && typeof one.ask === 'string' && one.ask);
  const asks = [];
  for (const ask of Array.isArray(held) ? held : []) if (typeof ask === 'string' && contentOf(ask).length && !asks.some(other => sameAsk(other, ask))) asks.push(words(ask));
  if (!asks.length) return Array.isArray(entries) ? entries : [];
  // (R13 c: the words every held ask shares are no evidence for any one of them)
  const shared = asks.length > 1 ? contentOf(asks[0]).filter(word => asks.every(ask => contentOf(ask).some(other => sameWord(word, other)))) : [];
  const telling = ask => contentOf(ask).filter(word => !shared.some(other => sameWord(word, other)));
  const own = saidTokens(said);
  for (const one of list) if (typeof one.value === 'string' && one.value) for (const word of tokensOf(one.value)) own.add(word);
  const ownWords = [...own];
  const inWords = (ask, pool) => telling(ask).some(word => pool.some(other => sameWord(word, other)));
  // (each entry's one held ask: R12 equal words first; then one match; a key matching several and equal to none covers nothing)
  // (R18: the equal and subset tests are first made with the words every held ask shares set aside, the subject, so that
  //  {rating} binds "the rating of the Acme kettle" beside "the number of ratings of the Acme kettle". Set aside first as the
  //  same word, then by stem; a side left with no words takes no part in that pass. Exactly one ask must answer a pass;
  //  set aside, the subset test reads only the key's words within the ask's.)
  const sharedBy = same => (asks.length > 1 ? contentOf(asks[0]).filter(word => asks.every(ask => contentOf(ask).some(other => same(word, other)))) : []);
  const passes = [(a, b) => a === b, sameWord].map(same => { const aside = sharedBy(same);
    return text => contentOf(text).filter(word => !aside.some(other => same(word, other))); });
  const alike = (one, two, test) => one.length > 0 && two.length > 0 && test(one, two);
  // (K+C round 7: the SUBJECT, read from the asks' own shape. An ask's content words fall in runs between its function
  //  words ("the sale price | of the | Lumen desk lamp"). A run holding a word that tells the asks apart is an attribute
  //  run; the subject is the words every ask shares that sit in no attribute run ("lumen desk lamp", never "price"). A key
  //  made only of subject words names the thing, not any ask: it binds no ask in any pass and answers none, so an ask it
  //  stands beside keeps its true "no value". With no subject found this way (an ask written as one run), nothing is
  //  subject-only and "more specific" is judged on the whole words alone, as in round 5.)
  const runsOf = text => { const out = [[]]; for (const word of tokensOf(text)) { if (FUNCTION_WORDS.has(word)) { if (out.at(-1).length) out.push([]); } else out.at(-1).push(word); } return out.filter(run => run.length); };
  const sharedWords = sharedBy(sameWord);
  const telling2 = word => !sharedWords.some(other => sameWord(word, other));
  // (K+C round 8, ruling 1: an ask's first run, its whole content when it is one run, is that ask's attribute, never the
  //  subject: "the rating" / "the number of ratings", "the price of the Orbit kettle" / "… of the Nimbus kettle".)
  const attributeWords = asks.length > 1 ? asks.flatMap(ask => [...(runsOf(ask)[0] ?? []), ...runsOf(ask).filter(run => run.some(telling2)).flat()]) : [];
  const subject = sharedWords.filter(word => !attributeWords.some(other => sameWord(word, other)));
  const subjectOnly = one => subject.length > 0 && contentOf(one.ask).length > 0 && contentOf(one.ask).every(word => subject.some(other => sameWord(word, other)));
  const equalWords = (one, two) => (one.length === two.length && subset(one, two) && subset(two, one)) || one.join('') === two.join('');
  const within = (key, ask) => subset(key, ask); // (set aside, a key's words within the ask's: never the other way, "ratings count" is not "rating")
  const target = new Map(list.map(one => {
    // (round 8: a key whose words equal one held ask's binds to it before any subject-only test)
    const same = asks.filter(ask => sameAsk(one.ask, ask));
    if (same.length === 1) return [one, same[0]];
    if (subjectOnly(one)) return [one, null];
    for (const test of [equalWords, within]) for (const strip of asks.length > 1 ? passes : []) {
      const hits = asks.filter(ask => alike(strip(one.ask), strip(ask), test));
      if (hits.length === 1) return [one, hits[0]];
    }
    const equal = asks.filter(ask => sameAsk(one.ask, ask));
    if (equal.length) return [one, equal.length === 1 ? equal[0] : null];
    const hits = asks.filter(ask => askMatches(one.ask, ask));
    return [one, hits.length === 1 ? hits[0] : null];
  }));
  // (Bind by elimination, K+C round 5: a key left matching two or more held asks binds the one ask left once every other
  //  ask it matches is held by a MORE SPECIFIC key of the same account, one whose words are all this key's and more.
  //  {price, sale price} beside "the price of X" and "the sale price of X": "sale price" holds the second, so "price" is
  //  the first. A key with no more specific key beside it ("price" beside two kettles' prices) still binds nothing, nor
  //  does one whose ask left is not nested in the asks set aside.
  //  Repeated while a binding moves, so a chain of keys settles; each round binds only what the last left one way.)
  //  K+C round 6: "more specific" is judged on the key words LEFT once the words every held ask shares are set aside (as
  //  R18 does), and on the whole words as before: {lamp price, sale price} beside "the price of the Lumen desk lamp" and
  //  "the sale price of the Lumen desk lamp" leave nothing and "sale", so "sale price" is the more specific.)
  const keyOf = one => contentOf(one.ask);
  const leftOf = one => passes[1](one.ask);
  const moreSpecific = (other, one) => (keyOf(other).length > keyOf(one).length && subset(keyOf(one), keyOf(other)))
    || (subject.length > 0 && !subjectOnly(one) && leftOf(other).length > leftOf(one).length && subset(leftOf(one), leftOf(other)));
  for (let moved = true, round = 0; moved && round < list.length; round += 1) {
    moved = false;
    for (const one of list) {
      if (target.get(one) !== null || !keyOf(one).length || subjectOnly(one)) continue;
      const hits = asks.filter(ask => sameAsk(one.ask, ask) || askMatches(one.ask, ask));
      if (hits.length < 2) continue;
      const left = hits.filter(ask => !list.some(other => other !== one && target.get(other) === ask && moreSpecific(other, one)));
      // (only the NESTED shape: the ask left has all its words inside each ask set aside, "the price of X" inside "the sale
      //  price of X". Siblings are not nested: {departure time, time} beside "the departure time" and "the arrival time"
      //  binds "time" to nothing, since "time" may be either; when in doubt, no cover.)
      if (left.length === 1 && hits.every(ask => ask === left[0] || subset(contentOf(left[0]), contentOf(ask)))) { target.set(one, left[0]); moved = true; }
    }
  }
  const account = list.length > 0;
  const valued = one => typeof one.value === 'string' && one.value !== '';
  // (R16: a value that only repeats the task's own words, here the held asks' words, e.g. {flight: "BA 500"} for "the
  //  arrival time of flight BA 500", covers nothing; its words are still evidence, so no "Not given" follows from it alone)
  const taskWords = asks.flatMap(ask => contentOf(ask));
  const echo = one => valued(one) && contentOf(one.value).length > 0 && contentOf(one.value).every(word => taskWords.some(other => sameWord(word, other)));
  // (R15: a valued entry bound to no held ask may be any of the gaps: no "Not given" line in this finish)
  const unbound = list.some(one => valued(one) && target.get(one) === null);
  // (K+C round 6: the held asks a valued key could answer: those it matches less the ones a more specific key of the
  //  account holds. A held gap that such a key matches is not "no value": the key may be it.)
  const couldAsks = one => asks.filter(ask => (sameAsk(one.ask, ask) || askMatches(one.ask, ask))
    && !list.some(other => other !== one && target.get(other) === ask && moreSpecific(other, one)));
  const out = [...list], gaps = [];
  let anyCovered = false;
  for (const ask of asks) {
    const mine = list.filter(one => target.get(one) === ask);
    if (mine.some(one => valued(one) && !echo(one))) { anyCovered = true; continue; }
    const gap = { ask, value: null };
    Object.defineProperty(gap, heldMark, { value: true });
    if (mine.length && !mine.some(echo)) { for (const one of mine) out.splice(out.indexOf(one), 1); gaps.push(gap); continue; }
    // (the agent named no entry for this ask: a valued key of the account that matches it may be it)
    const could = list.filter(one => valued(one) && !echo(one) && keyOf(one).length && !subjectOnly(one) && target.get(one) !== ask)
      .map(one => ({ key: one.ask, asks: couldAsks(one) })).filter(one => one.asks.includes(ask));
    if (could.length) Object.defineProperties(gap, { [couldAnswer]: { value: could }, [unstated]: { value: true } });
    const evident = inWords(ask, ownWords);
    if (!account) { if (!evident) gaps.push(gap); continue; }
    // (beyond the rulings, "when in doubt, no line": a valued entry whose words are not all its own held ask's, or that
    //  binds to none, and that shares a content word with this ask, the subject's included, may be this ask under other
    //  words ("ratings count" for "the number of ratings"), so it is no "Not given"; the turn-back still happens. A valued
    //  key with no content words at all may be any ask.)
    const loose = one => valued(one) && (target.get(one) === null || !subset(contentOf(one.ask), contentOf(target.get(one))));
    if (evident || unbound || list.some(one => inWords(ask, contentOf(one.ask))
      || (loose(one) && (!contentOf(one.ask).length || contentOf(one.ask).some(word => contentOf(ask).some(other => sameWord(word, other)))))))
      Object.defineProperty(gap, unstated, { value: true });
    gaps.push(gap);
  }
  for (const gap of gaps) { if (!anyCovered && !Object.hasOwn(gap, unstated)) Object.defineProperty(gap, unstated, { value: true }); out.push(gap); }
  return out;
}

/** answersHeldGaps(entries) -> how many held asks answersCoverage found uncovered (a count, for the receipt). */
export const answersHeldGaps = entries => (Array.isArray(entries) ? entries : []).filter(one => plain(one) && one[heldMark] === true && one.value === null).length;

const quoted = asks => asks.map(ask => `"${ask}"`).join(', ');
/** answersFinding(entries) -> { check: 'answers', line, stated, missing } | null. `line`: the one push's own words (what
 * is missing and what to do; the next finish stands). `stated`: what an accepted finish says once the push is spent.
 * Null when the account names no gap, or every entry is a gap (an account with nothing found says nothing the finish
 * does not already say: the answer's own check decides that finish). Asks past the line's bound are counted, not cut. */
export function answersFinding(entries) {
  const list = Array.isArray(entries) ? entries : [];
  // (K+C round 6: a held ask that a valued key of the account could answer, the key matching it and another, is not "no
  //  value": the line names the key and the asks it could answer, and asks for each value under its own ask. Only an ask no
  //  key matches is said to have no value. The turn-back and the receipt's gaps are as before; only the words change.)
  const unsureAsks = new Set(list.filter(one => plain(one) && one[heldMark] === true && Array.isArray(one[couldAnswer])).map(one => one.ask.toLowerCase()));
  const unsure = [];
  for (const one of list) if (plain(one) && Array.isArray(one[couldAnswer])) for (const could of one[couldAnswer])
    if (!unsure.some(other => other.key === could.key)) unsure.push({ key: could.key, asks: [...could.asks] });
  const missing = answersMissing(list).filter(ask => !unsureAsks.has(ask.toLowerCase()));
  const given = list.filter(one => plain(one) && typeof one.value === 'string' && one.value).length;
  // (C: a gap in an ask the agent held before it answered is a finding even beside an account with nothing found.)
  const heldGap = list.some(one => plain(one) && one[heldMark] === true);
  if ((missing.length === 0 && unsure.length === 0) || (given === 0 && !heldGap)) return null;
  const either = asks => (asks.length <= 2 ? quoted(asks).replace('", "', '" or "') : `${quoted(asks.slice(0, -1))} or "${asks.at(-1)}"`);
  let ambiguity = '';
  for (const { key, asks } of unsure.slice(0, 3)) {
    const sentence = `The key "${key}" could answer ${either(asks)}; name each value by the ask it answers.`;
    if (ambiguity && ambiguity.length + sentence.length > ANSWERS_LINE_MAX / 2) break;
    ambiguity += `${ambiguity ? ' ' : ''}${sentence}`;
  }
  if (missing.length === 0) {
    return { check: 'answers', missing, unsure,
      line: `${ambiguity} Then finish again with every value in "answers", each under the ask it answers.`, stated: null };
  }
  const named = [];
  let left = 0;
  for (const ask of missing) {
    if (quoted([...named, ask]).length > ANSWERS_LINE_MAX - 260 - ambiguity.length) { left += 1; continue; }
    named.push(ask);
  }
  const more = left > 0 ? ` (and ${left} more)` : '';
  const it = missing.length === 1 ? 'it' : 'them';
  // (R3: a held gap the engine cannot show, the account covering no other held ask, is no "Not given" line.)
  const silent = new Set((Array.isArray(entries) ? entries : []).filter(one => plain(one) && one[unstated] === true).map(one => one.ask.toLowerCase()));
  const told = named.filter(ask => !silent.has(ask.toLowerCase())), toldMore = left > 0 && told.length === named.length ? more : '';
  return { check: 'answers', missing, ...(unsure.length ? { unsure } : {}),
    line: `The task also asks for ${quoted(named)}${more}, and this finish gives no value for ${it}. Look for ${it} on the site, then finish again `
      + `with every value in "answers"; if the site does not give ${it}, finish again and say so.${ambiguity ? ` ${ambiguity}` : ''}`,
    stated: told.length ? `Not given by this finish, by the agent's own account: ${quoted(told)}${toldMore}. This finish stands.` : null };
}
