// DONECHECK36 (APC_AGENT_FINISH_CONDITIONS): the conditions a task states, as the agent declares them once, and what
// the loop does with them at an accepted finish (see task-finish-witness.spec.md). Pure: plain JSON in, plain JSON
// out; no I/O, no clock, no globals. The loop (src/apc-agent-loop.mjs) holds the list and calls these; nothing here
// reads a page, and nothing here is consulted while the switch is off.
import { witnessCondition, labelSays } from './task-finish-witness.mjs';
// TOOLASK (0.10.4): the ask's text has ONE source (src/pure/stated-ask.mjs), shared with the outside agent's ask.
import { ASKS_ASK_KEY, STATED_KEY, asksAskBody, ownAgentAsk } from './pure/stated-ask.mjs';

// The key of the agent's statement, beside `commands` on its tool call. Not `conditions`: that is the owner's own finish
// argument, and a list under that name on a finish command would replace or decline the owner's own check.
export const DECLARED_KEY = STATED_KEY;
export const DECLARED_KINDS = Object.freeze(['sort', 'facet', 'toggle', 'range', 'date', 'location', 'count', 'words']);
export const DECLARED_MAX = 12;
export const DECLARED_FINISHES_MAX = 8;
// After the one hand-back: this many agent turns with no finish accepted, and the run ends on the kept finish.
export const DECLARED_HANDBACK_TURNS = 6;
const NAMED = new Set(['facet', 'toggle', 'range', 'count']);
const words = value => `${value}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const text = (value, most) => (typeof value === 'string' && words(value).length >= 1 && words(value).length <= most ? words(value) : null);
const plainObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
const isoDay = value => {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(value)) return null;
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(+date) && date.toISOString().slice(0, 10) === value ? value : null;
};
const list = (value, most) => {
  const one = text(value, most);
  if (one !== null) return one;
  if (!Array.isArray(value) || value.length < 1 || value.length > 4) return null;
  const all = value.map(item => text(item, most));
  return all.every(item => item !== null) ? all : null;
};
// STATEDFORMS (0.10.4): how an entry's want was accepted, a fixed token: as its kind's own shape (`plain`), or by one of the
// coercions below, each of a form that cannot be read two ways, into the SAME closed shape. Anything else is rejected as before.
export const DECLARED_FORMS = Object.freeze(['plain', 'toggle_word', 'count_string', 'range_strings', 'range_phrase']);
const TOGGLE_WORDS = new Map([['true', true], ['yes', true], ['on', true], ['false', false], ['no', false], ['off', false]]);
const WHOLE = /^\s*(\d{1,3}(?:,\d{3})+|\d+)\s*$/u;
// One amount: an optional currency sign, digits (thousands separated by commas, groups of three), an optional decimal part,
// then an optional unit: `%`, or a word of a closed list after a space. A sign and a unit together, a negative, or any
// other trailing word is no amount.
const CURRENCY = '[$€£¥]';
const UNIT_WORDS = ['usd', 'eur', 'gbp', 'dollars', 'dollar', 'euros', 'euro', 'pounds', 'km', 'mi', 'miles', 'mile', 'm', 'ft', 'feet',
  'kg', 'lb', 'lbs', 'g', 'cm', 'mm', 'in', 'inch', 'inches', 'gb', 'tb', 'mb', 'mins', 'min', 'minutes', 'minute', 'h', 'hours', 'hour',
  'days', 'day', 'weeks', 'week', 'months', 'month', 'years', 'year', 'stars', 'star', 'reviews', 'seats', 'beds', 'mp', 'mph', 'w', 'mah'];
const AMOUNT = `(${CURRENCY})?\\s*(\\d{1,3}(?:,\\d{3})+|\\d+)(?:\\.(\\d+))?(?:\\s*(%)|\\s+([A-Za-z]{1,8}))?`;
const amountRe = new RegExp(`^\\s*${AMOUNT}\\s*$`, 'u');
function amountOf(match, at) {
  const [sign, whole, fraction, percent, word] = match.slice(at, at + 5);
  if (word !== undefined && !UNIT_WORDS.includes(word.toLowerCase())) return undefined;
  if (sign !== undefined && (percent !== undefined || word !== undefined)) return undefined;
  // (review round) exactly three digits after the dot is a thousand in much of the world ("1.000", "€1.500"): no amount.
  if (fraction !== undefined && fraction.length === 3) return undefined;
  const value = Number(`${whole.replace(/,/gu, '')}${fraction !== undefined ? `.${fraction}` : ''}`);
  // (review round) a one-letter unit word (m, g, h, w) is metres or minutes or millions: kept to compare two sides, never
  // to fill the entry's unit (`letter`).
  const letter = word !== undefined && word.length === 1;
  return Number.isFinite(value) ? { value, unit: sign ?? percent ?? word ?? null, letter } : undefined;
}
// (review round) one unit, however it is written: a currency sign and its words, a plural, mi/mile.
const UNIT_SAME = new Map([['$', 'usd'], ['usd', 'usd'], ['dollar', 'usd'], ['dollars', 'usd'], ['€', 'eur'], ['eur', 'eur'], ['euro', 'eur'],
  ['euros', 'eur'], ['£', 'gbp'], ['gbp', 'gbp'], ['pound', 'gbp'], ['pounds', 'gbp'], ['¥', 'jpy'], ['jpy', 'jpy'], ['yen', 'jpy'],
  ['mi', 'mile'], ['miles', 'mile'], ['mins', 'min'], ['minute', 'min'], ['minutes', 'min'], ['hours', 'hour'], ['lbs', 'lb'], ['inches', 'inch'], ['feet', 'ft']]);
const unitKey = unit => { const word = `${unit}`.trim().toLowerCase(); return UNIT_SAME.get(word) ?? (word.length > 3 && word.endsWith('s') ? word.slice(0, -1) : word); };
const amount = text => { const match = typeof text === 'string' ? amountRe.exec(text) : null; return match ? amountOf(match, 1) : undefined; };
// The range phrases: a string in exactly one of these forms becomes the {min,max} object.
const RANGE_PHRASES = [
  [new RegExp(`^\\s*(?:under|below|less than|at most|up to|<=?)\\s*${AMOUNT}\\s*$`, 'iu'), match => [null, amountOf(match, 1)]],
  [new RegExp(`^\\s*(?:over|above|more than|at least|>=?)\\s*${AMOUNT}\\s*$`, 'iu'), match => [amountOf(match, 1), null]],
  [new RegExp(`^\\s*${AMOUNT}\\s*\\+\\s*$`, 'u'), match => [amountOf(match, 1), null]],
  [new RegExp(`^\\s*${AMOUNT}\\s*(?:-|to)\\s*${AMOUNT}\\s*$`, 'iu'), match => [amountOf(match, 1), amountOf(match, 6)]],
  [new RegExp(`^\\s*between\\s+${AMOUNT}\\s+and\\s+${AMOUNT}\\s*$`, 'iu'), match => [amountOf(match, 1), amountOf(match, 6)]],
];
// Two sides that name a unit name the same one, or the range is not read.
// (A one-letter word takes part in the comparison and then fills nothing: the answer is null.)
const oneUnit = sides => {
  const named = sides.filter(side => side && side.unit !== null);
  if (new Set(named.map(side => unitKey(side.unit))).size > 1) return undefined;
  const filling = named.find(side => !side.letter);
  return filling ? filling.unit : null;
};
const rangeOf = (min, max) => (min !== undefined && max !== undefined && min > max) ? undefined
  : { ...(min !== undefined ? { min } : {}), ...(max !== undefined ? { max } : {}) };
// The wanted value in the shape its kind takes ({ want, form, unit? }), or undefined.
function wantOf(kind, want) {
  const plainWant = value => value === undefined ? undefined : { want: value, form: 'plain' };
  if (kind === 'sort') return plainWant(text(want, 40) ?? undefined);
  if (kind === 'location') return plainWant(text(want, 80) ?? undefined);
  if (kind === 'facet' || kind === 'words') return plainWant(list(want, 80) ?? undefined);
  if (kind === 'toggle') {
    if (typeof want === 'boolean') return { want, form: 'plain' };
    const word = typeof want === 'string' ? TOGGLE_WORDS.get(want.trim().toLowerCase()) : undefined;
    return word === undefined ? undefined : { want: word, form: 'toggle_word' };
  }
  if (kind === 'count') {
    const fits = value => Number.isSafeInteger(value) && value >= 0 && value <= 10_000;
    if (fits(want)) return { want, form: 'plain' };
    const match = typeof want === 'string' ? WHOLE.exec(want) : null;
    const value = match ? Number(match[1].replace(/,/gu, '')) : NaN;
    return fits(value) ? { want: value, form: 'count_string' } : undefined;
  }
  if (kind === 'range') {
    if (typeof want === 'string') {
      for (const [pattern, read] of RANGE_PHRASES) {
        const match = pattern.exec(want);
        if (!match) continue;
        const [min, max] = read(match);
        // (null: the side the phrase does not name; undefined: an amount that is not one, e.g. a word off the unit list)
        if ([min, max].some(side => side === undefined)) return undefined;
        const unit = oneUnit([min, max]);
        const range = unit === undefined ? undefined : rangeOf(min?.value, max?.value);
        return range === undefined ? undefined : { want: range, form: 'range_phrase', ...(unit !== null ? { unit } : {}) };
      }
      return undefined;
    }
    if (!plainObject(want) || Object.keys(want).some(side => !['min', 'max'].includes(side)) || Object.keys(want).length === 0) return undefined;
    if (Object.values(want).every(Number.isFinite)) {
      const range = rangeOf(want.min, want.max);
      return range === undefined ? undefined : { want: range, form: 'plain' };
    }
    if (!Object.values(want).every(value => Number.isFinite(value) || typeof value === 'string')) return undefined;
    const sides = Object.fromEntries(Object.entries(want).map(([side, value]) => [side, Number.isFinite(value) ? { value, unit: null } : amount(value)]));
    if (Object.values(sides).some(side => side === undefined)) return undefined;
    const unit = oneUnit(Object.values(sides));
    const range = unit === undefined ? undefined : rangeOf(sides.min?.value, sides.max?.value);
    return range === undefined ? undefined : { want: range, form: 'range_strings', ...(unit !== null ? { unit } : {}) };
  }
  if (kind === 'date') {
    if (isoDay(want)) return { want, form: 'plain' };
    if (!plainObject(want) || Object.keys(want).some(side => !['min', 'max'].includes(side)) || Object.keys(want).length === 0) return undefined;
    if (!Object.values(want).every(isoDay) || (want.min !== undefined && want.max !== undefined && want.min > want.max)) return undefined;
    return { want: { ...(want.min !== undefined ? { min: want.min } : {}), ...(want.max !== undefined ? { max: want.max } : {}) }, form: 'plain' };
  }
  return undefined;
}
/** One declared entry in its closed shape ({ kind, name?, want, unit?, said? }), or why it is not one. */
export function declaredEntry(input) {
  if (!plainObject(input) || Object.keys(input).some(key => !['kind', 'name', 'want', 'unit', 'said'].includes(key))) return { why: 'malformed' };
  if (!DECLARED_KINDS.includes(input.kind)) return { why: 'unsupported_kind' };
  const kind = input.kind, read = wantOf(kind, input.want);
  if (read === undefined) return { why: 'unsupported_want' };
  const want = read.want;
  // A name the kind does not take (an order, the answer's words) is left out, never a reason to lose the entry.
  let name = ['sort', 'words'].includes(kind) || input.name === undefined ? null : text(input.name, 40);
  if (input.name !== undefined && !['sort', 'words'].includes(kind) && name === null) return { why: 'malformed' };
  if (NAMED.has(kind) && name === null) return { why: 'malformed' };
  if (name === null && (kind === 'date' || kind === 'location')) name = kind;
  // (STATEDFORMS: a currency sign or a unit word read off the want fills an absent unit, within the same limits.)
  const unitFits = value => typeof value === 'string' && value.trim().length >= 1 && value.trim().length <= 8;
  // (review round) a given unit that contradicts the sign or unit word found in the want rejects the entry.
  if (kind === 'range' && unitFits(input.unit) && unitFits(read.unit) && unitKey(input.unit) !== unitKey(read.unit)) return { why: 'unsupported_want' };
  const unit = kind !== 'range' ? null : unitFits(input.unit) ? input.unit.trim() : unitFits(read.unit) ? read.unit.trim() : null;
  const said = text(input.said, 60);
  return { entry: { kind, ...(name !== null ? { name } : {}), want, ...(unit !== null ? { unit } : {}), ...(said !== null ? { said } : {}) }, form: read.form };
}
const keyOf = entry => JSON.stringify([entry.kind, `${entry.name ?? ''}`.toLowerCase(), typeof entry.want === 'string' ? entry.want.toLowerCase()
  : Array.isArray(entry.want) ? entry.want.map(item => item.toLowerCase()) : entry.want]);

// A statement as a list: a list; the same list written as a JSON string; one entry on its own. Anything else is none.
function listOf(given) {
  if (Array.isArray(given)) return { shape: 'list', list: given };
  if (plainObject(given)) return { shape: 'object', list: [given] };
  if (typeof given === 'string' && given.length <= 20_000 && given.trimStart().startsWith('[')) {
    try { const parsed = JSON.parse(given); if (Array.isArray(parsed)) return { shape: 'string', list: parsed }; } catch { /* not a list */ }
  }
  return { shape: 'other', list: null };
}
/** The one entry point of the held list: a union. Entries already held are kept once and nothing is removed, so a
 * later statement (the agent's own, or a plan's checks seeded by the caller) can add to the list and never replace
 * it. Ids are d1..dN by position in the held list. `stated` says whether `given` could be read as a list at all;
 * `shape` how it came ('list', 'string', 'object', 'other'); `why` counts the entries left out, by reason. */
// STATEDSHAPES (0.10.4): the SHAPE of an entry the parser left out, for the record (so a benchmark can learn which forms agents
// write): its `kind` from a CLOSED list (one of the statement's own kinds, as given; anything else, a word, a number or an
// object, the fixed word `other`; null when the entry has no kind key), the TYPE of its `want` (string, number, boolean,
// list, object, missing; null is missing), and the rejection code. Never a word of the entry: an agent that puts a value
// where the kind belongs leaves only `other`.
export const valueType = value => value === undefined || value === null ? 'missing' : Array.isArray(value) ? 'list'
  : ['string', 'number', 'boolean', 'object'].includes(typeof value) ? typeof value : 'missing';
export function rejectedShape(input, why) {
  const kind = !plainObject(input) || !Object.hasOwn(input, 'kind') ? null : DECLARED_KINDS.includes(input.kind) ? input.kind : 'other';
  return { kind, want: plainObject(input) ? valueType(input.want) : 'missing', why };
}
export function mergeDeclared(held, given) {
  const out = Array.isArray(held) ? held.map(entry => ({ ...entry })) : [];
  const { shape, list: listed } = listOf(given), why = {};
  if (!listed) return { held: out, stated: false, shape, added: 0, invalid: 0, dropped: 0, why, forms: {}, rejected: [], size: 0,
    rejectedShapes: given === undefined ? [] : [{ kind: null, want: valueType(given), why: 'notList' }] };
  given = listed;
  const have = new Set(out.map(keyOf));
  // (TOOLASK: `rejected` names each entry left out, by its place in the statement (1-based) and the same reason.)
  let added = 0, invalid = 0, dropped = 0;
  const forms = {};   // (STATEDFORMS: how each added entry was accepted, by its fixed token)
  const rejected = [], rejectedShapes = [];
  const shapeOf = (input, reason) => { if (rejectedShapes.length < DECLARED_MAX) rejectedShapes.push(rejectedShape(input, reason)); };
  for (const [at, input] of given.slice(0, 64).entries()) {
    const { entry, why: reason, form } = declaredEntry(input);
    if (!entry) { invalid++; why[reason] = (why[reason] ?? 0) + 1; rejected.push({ at: at + 1, why: reason }); shapeOf(input, reason); continue; }
    const key = keyOf(entry);
    if (have.has(key)) continue;
    if (out.length >= DECLARED_MAX) { dropped++; rejected.push({ at: at + 1, why: 'dropped' }); shapeOf(input, 'dropped'); continue; }
    have.add(key); out.push({ id: `d${out.length + 1}`, ...entry }); added++;
    forms[form] = (forms[form] ?? 0) + 1;
  }
  return { held: out, stated: true, shape, added, invalid, dropped: dropped + Math.max(0, given.length - 64), why, forms, rejected, size: given.length, rejectedShapes };
}

/** What a read of the caller's seed gives that was not offered before. `seen` is a Set the caller keeps: it holds a
 * mark of every entry already offered, so an entry is merged, or counted as left out, once however often it is read.
 * A list gives its new entries (at most 256 are looked at); anything else is offered once, as it is. */
export function seedFresh(seen, given) {
  const mark = entry => { let text; try { text = typeof entry === 'string' ? entry : JSON.stringify(entry); } catch { text = undefined; } return `${typeof entry}:${text}`.slice(0, 400); };
  const fresh = (Array.isArray(given) ? given.slice(0, 256) : [given]).filter(entry => { const key = mark(entry); if (seen.has(key) || seen.size >= 1_024) return false; seen.add(key); return true; });
  return Array.isArray(given) ? fresh : fresh[0];
}

// ---------------------------------------------------------------- the task's condition words
// Words by which a task text says it states a condition, by class. General: no site and no product is named. Recorded
// only (ONEDECL ASK, 0.10.4: the agent is asked up front on every task); they never decide that there is nothing to
// check. A name used as a filter with no such word beside it ("the Acme brand" has one; "Acme shoes" has none) is not seen.
const CONDITION_WORDS = Object.freeze({
  order: /\b(?:sort(?:ed|ing)?(?: by)?|order(?:ed)? by|rank(?:ed|ing)? by|cheapest|lowest|highest|least expensive|most expensive|newest|oldest|latest|earliest|most (?:recent|popular|played|viewed|helpful|relevant|reviewed|liked|downloaded)|popular|trending|best[- ]sell\w*|top[- ]rated|best[- ]rated|nearest|closest|ascending|descending|low(?:est)? to high|high(?:est)? to low)\b/iu,
  range: /\b(?:under|below|less than|fewer than|at most|no more than|up to|over|above|more than|at least|no less than|between|within|maximum|minimum|max|min)\b[^.;]{0,24}\d|\d[^.;]{0,16}\b(?:or (?:higher|more|above|less|lower|fewer|better)|and (?:up|above|under|below))\b|[$€£]\s?\d|\b\d+(?:\.\d+)?\s?(?:stars?|dollars?|usd|eur|miles?|km|weeks?|hours?|minutes?)\b/iu,
  date: /\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2}\b|\b\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\w*\b|\b(?:mon|tues?|wednes|thurs?|fri|satur|sun)day\b|\b(?:today|tomorrow|yesterday|tonight|this (?:week|weekend|month|year|evening)|next (?:week|weekend|month|year)|(?:past|last|next|coming) (?:\d+ |few )?(?:days?|weeks?|months?|years?)|within the (?:past|last|next))\b|\b20[2-3]\d\b|\b\d{1,2}\/\d{1,2}(?:\/\d{2,4})?\b/iu,
  filter: /\b(?:only|filter(?:ed|s)?|on sale|in stock|discount(?:ed)?|free (?:shipping|delivery|cancellation|returns?)|rated|rating|stars?|non[- ]?stop|direct flights?|one[- ]way|round[- ]trip|refurbished|open now|with (?:at least|more than|a rating|free)|excluding|except|without|brand|genre|colou?r|department|(?:economy|business|first)[- ]class)\b/iu,
  place: /\b(?:near(?:by|est)?|zip code|located in|within \d+ ?(?:miles?|km)|pickup (?:at|in)|deliver(?:y|ed) to|flights? from)\b|\bin \p{Lu}\p{Ll}+(?:,| on\b| near\b|\.|$)|\bfrom \p{Lu}\p{Ll}+ to \p{Lu}/u,
  count: /\b(?:\d+|one|two|three|four|five|six) (?:adults?|guests?|people|persons?|passengers?|nights?|rooms?|tickets?|bedrooms?|bathrooms?|travell?ers?|kids|children)\b/iu,
});
/** The classes of condition words a task text holds (closed words: order, range, date, filter, place, count), read
 * from at most its first 2,000 characters. Empty when it holds none. */
export function conditionWords(task) {
  const text = typeof task === 'string' ? task.slice(0, 2_000) : '';
  return Object.keys(CONDITION_WORDS).filter(name => CONDITION_WORDS[name].test(text));
}

// ---------------------------------------------------------------- what the agent is told
/** The list request of the up-front path: appended to the opening message under shadow and on alike, so what shadow
 * measures about the lists holds for on. It asks only for what the task STATES; the entry shape is in the tool. */
export const declaredAsk = today => ownAgentAsk(today);

/** The `stated` argument beside `commands` on the agent's tool: optional, the entry shape in its schema. One list per
 * path, each built once: on the up-front path the argument belongs to the first call; on the at-finish path it is the
 * whole request, and belongs to the call that holds the finish command. The switch-off tool list is not touched. */
export const declaringTools = (tools, route = 'up_front') => {
  const [first, ...rest] = tools;
  const description = route === 'at_finish'
    ? 'Send it in the call that holds your finish command: what the task STATES as a filter, an order, a date, a place, a range or a count (not its subject, not the answer). [] if it states none.'
    : 'First call only: what the task STATES as a filter, an order, a date, a place, a range or a count (see the task message). [] if none.';
  const made = [{ ...first, function: { ...first.function, parameters: { ...first.function.parameters,
    properties: { ...first.function.parameters.properties,
      [DECLARED_KEY]: { type: 'array', description,
        items: { type: 'object', properties: { kind: { type: 'string', enum: [...DECLARED_KINDS] }, name: { type: 'string' }, want: {} }, required: ['kind', 'want'], additionalProperties: true } },
      // COVERAGE01427 (step C): on the up-front path, the task's report asks beside the statement, in the first call.
      ...(route === 'at_finish' ? {} : { [ASKS_ASK_KEY]: { type: 'array', description: `First call only: ${asksAskBody()}`, items: { type: 'string' } } }) } } } }, ...rest];
  const freeze = value => { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); } return value; };
  return freeze(made);
};

const cut = (value, most) => { const all = `${value}`; return all.length > most ? all.slice(0, most) : all; };
const wantWords = want => cut(typeof want === 'string' ? JSON.stringify(want) : JSON.stringify(want), 80);
const named = row => `${row.id} ${row.kind}${row.name && !['date', 'location'].includes(row.name) ? ` ${JSON.stringify(row.name)}` : ''} ${wantWords(row.want)}`;

/** The one hand-back of a task: the stated entries that have no witness and what to do. It asks for nothing in the
 * finish text but the page's own words (the owner accepts no others), and it quotes no page text: the entries are the
 * agent's own words. */
export function declaredNudge(unwitnessed) {
  const lines = unwitnessed.map(row => `- ${named(row)}`);
  return `APC saw no sign that ${unwitnessed.length === 1 ? 'this, which the task states, was' : 'these, which the task states, were'} applied:\n${lines.join('\n')}\n`
    + 'If the site has its own control for it, apply it by clicking the control\'s own words: for an order, the control that shows the current order and then '
    + 'the order you want; for a filter, its name and then its option. Never redo a filter the page already shows applied. '
    + 'If the site has no such control, or it is already applied, call finish again with the SAME answer, word for word as before. '
    + 'The finish text holds only the answer as the page shows it; anything you want to say about this goes in your message, not in the finish text. '
    + 'If applying it changes what the page shows, finish with the answer as the page then shows it. This is asked once.';
}

// ---------------------------------------------------------------- the address the loop holds
const publicOf = address => { try { const url = new URL(address); return /^https?:$/u.test(url.protocol) ? `${url.origin}${url.pathname}` : null; } catch { return null; } };
const namesOf = address => { try { return [...new Set(new URL(address).searchParams.keys())].sort(); } catch { return []; } };
/** The loop's own view of the address after one command's reply. Act receipts are cut down on purpose (parameter
 * values can hold secrets): they give origin, path and the parameter NAMES. A describe of its own, a finish that
 * navigated, and the agent's own navigate when the receipt agrees with it give the address in full. The address is
 * held for the witness only: it goes into no message and no record. view: 'full' | 'path_names' | 'none'. */
export function addressViewAfter(view, command, reply) {
  const held = view && typeof view === 'object' ? view : { url: null, view: 'none' };
  if (!reply || typeof reply !== 'object') return held;
  // (A describe's own reply holds its model at the root; an act's view of the page sits under `view` and is cut down.)
  if (typeof reply.model?.url === 'string' && publicOf(reply.model.url)) return { url: reply.model.url, view: 'full' };
  const page = plainObject(reply.page) && typeof reply.page.url === 'string' && publicOf(reply.page.url) ? reply.page : null;
  if (page && command?.op === 'finish') return { url: page.url, view: 'full' };
  const names = page && Array.isArray(page.query) ? [...new Set(page.query.filter(name => typeof name === 'string'))].sort() : [];
  if (command?.op === 'navigate' && typeof command.url === 'string' && reply.ok === true && page
    && publicOf(command.url) === publicOf(page.url) && JSON.stringify(namesOf(command.url)) === JSON.stringify(names)) return { url: command.url, view: 'full' };
  if (page) return { url: `${publicOf(page.url)}${names.length ? `?${names.map(name => `${encodeURIComponent(name)}=`).join('&')}` : ''}`, view: 'path_names' };
  const shown = typeof reply.view?.model?.url === 'string' ? publicOf(reply.view.model.url) : null;
  if (shown) return held.url && publicOf(held.url) === shown ? held : { url: shown, view: 'path_names' };
  if (reply._landed === true || reply._landed === 'pending') return { url: null, view: 'none' };
  return held;
}

/** Did the page move between two views of its address? True only when both are known and their origin and path differ
 * (one trailing slash of the path is no difference). */
const pageOf = address => { const at = publicOf(address); return at !== null && at.endsWith('/') ? at.slice(0, -1) : at; };
export const pageMoved = (before, after) => { const from = pageOf(before), to = pageOf(after); return from !== null && to !== null && from !== to; };

// ---------------------------------------------------------------- an accepted finish
/** One weighed finish into the record, up to the bound; what does not fit is counted. */
export function recordFinish(state, row) {
  if (state.finishes.length < DECLARED_FINISHES_MAX) state.finishes.push(row); else state.more = (state.more ?? 0) + 1;
}
/** Labels a reply has offered the agent (an act's `available`, `options`, the words a menu `appeared` with). */
export function offeredLabels(reply) {
  if (!reply || typeof reply !== 'object') return [];
  const out = [];
  for (const key of ['available', 'options', 'candidates']) if (Array.isArray(reply[key])) for (const item of reply[key]) if (typeof item === 'string') out.push(item);
  if (typeof reply.appeared === 'string') out.push(...reply.appeared.split(' · '));
  return out.map(label => label.trim()).filter(label => label.length >= 1 && label.length <= 60).slice(0, 40);
}
/** Every held condition against what the run holds at an accepted finish: its witness, or none. Rows carry the
 * agent's own declared words, closed witness words and a count only; never the address, never page text. */
export function declaredFinish(held, { address = null, acts = [], answer = [], line = '', labels = [], ownFirst = false } = {}) {
  const rows = (Array.isArray(held) ? held : []).map(entry => {
    const { witness, how, known } = witnessCondition(entry, { address, acts, answer, line, ownFirst });
    return { id: entry.id, kind: entry.kind, ...(entry.name !== undefined ? { name: entry.name } : {}),
      want: typeof entry.want === 'string' ? cut(entry.want, 80) : entry.want, witness: witness ?? 'none', ...(how ? { how } : {}), ...(known ? { known: true } : {}) };
  });
  const unwitnessed = rows.filter(row => row.witness === 'none');
  // How many labels the replies offered that say an unwitnessed entry (a number: whether the site showed a control for it).
  for (const row of unwitnessed) {
    const entry = held.find(item => item.id === row.id);
    row.offered = new Set(labels.slice(0, 400).filter(label => labelSays(entry, label))).size;
  }
  return { rows, unwitnessed };
}
