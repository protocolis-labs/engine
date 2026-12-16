// DONECHECK36 (APC_AGENT_FINISH_CONDITIONS): the witnesses for a condition the task states (see
// task-finish-witness.spec.md beside this file). A stated condition is witnessed when the address the run is on
// carries its value, when one of the run's own acts on a control of those words took effect, or, for a `words`
// entry, when the answer's own text carries the words. Pure: plain JSON in, plain JSON out; no I/O, no clock, no
// globals, no page read. The rules are the ones replayed offline on 192 judged runs (WITNESS-REPLAY.md), ported
// rule for rule, with the additions named in RULES below. General by construction: no site is named here.

// The rules added to the replayed set (planner's rulings, 10 Nov 2026). A replay turns them off to compare.
//  extension:  a file extension at the end of a path segment is dropped before its words are read;
//  selectFill: a fill the engine confirmed on a select counts as an act for an order, a filter or a switch;
//  keys:       more free-text search parameter names and paging parameters are no filters; a sort parameter is
//              known by a whole word of its name ("border" is none);
//  whole:      a short value (one or two characters, or a bare number) needs the whole path segment or parameter
//              value; a date written as eight bare digits needs the whole of it; an extension has a letter (a
//              decimal is none), and the segment is also read with its extension kept;
//  value:      a switch's wanted value is compared with what the address or the act's receipt says;
//  effect:     a click that only opened a menu applied nothing; a select fill needs `filled=true`; the agent's own
//              navigate counts when the run then stood where it went;
//  names:      a range name of several words matches its joined parameter name.
//  latest:     for one condition the latest relevant act decides: a later act that took effect and set the entry's own
//              control the other way (a switch turned back, a value unticked, the same box or filter given another value,
//              another order chosen, the same page reached or seen without the value it carried) undoes every earlier
//              witness, the caller's known acts included; an unrelated, failed or unconfirmed act changes nothing.
export const WITNESS_RULES = Object.freeze({ extension: true, selectFill: true, keys: true, whole: true, value: true, effect: true, names: true, latest: true });

// Every text is cut to a bound before any pattern reads it: an act's arguments and replies are written by a model
// or a page, and no pattern here may run over an unbounded one.
const cut = (value, most) => { const text = `${value ?? ''}`; return text.length > most ? text.slice(0, most) : text; };
const ADDRESS_MOST = 8_192, WORDS_MOST = 400, REPLY_MOST = 8_000;

// ---------------------------------------------------------------- words
const stem = word => word.replace(/(?<=[a-z]{3})s$/u, '');
/** Lowercased words by Unicode letters and digits, accents folded, possessives and a plural s dropped, camelCase split. */
export const witnessTokens = text => cut(text, REPLY_MOST).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2').toLowerCase().replace(/['’]/gu, '')
  .split(/[^\p{L}\p{N}+.]+/u).map(token => token.replace(/^[.]+|[.]+$/gu, '')).filter(token => /[\p{L}\p{N}]/u.test(token)).map(stem);
// A script written without spaces between words: a wanted word may sit inside a longer run.
const UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}]/u;
// Every wanted word is in the unit, or the wanted words joined are inside one of its words ("most played", "mostplayed").
const holds = (unit, want) => {
  const have = witnessTokens(unit), wanted = witnessTokens(want);
  if (wanted.length === 0) return false;
  return wanted.every(token => have.includes(token) || (UNSPACED.test(token) && have.some(word => word.includes(token))))
    || (wanted.length > 1 && have.some(token => token.includes(wanted.join(''))));
};
// For the answer's own words: a dotted name (a host, a file) also says each of its parts ("report.final.pdf" says "final").
// Only a name with no digit in it is split ("v1.2", "3.5GHz", "python3.12" are left whole), and a part shorter than two
// letters says nothing ("J.R.R.", "e.g").
const holdsParts = (unit, want) => {
  if (holds(unit, want)) return true;
  const have = witnessTokens(unit), wanted = witnessTokens(want);
  const said = new Set([...have, ...have.flatMap(word => (!/\p{N}/u.test(word) && word.includes('.') ? word.split('.').filter(part => part.length >= 2) : []))]);
  return wanted.length > 0 && wanted.every(token => said.has(token));
};
const sameTokens = (left, right) => left.length === right.length && left.every((token, index) => token === right[index]);

// ---------------------------------------------------------------- an order
const SORT = [['price', /\b(?:price|cheapest|cheap|least expensive|most expensive)\b/u], ['distance', /\b(?:distance|nearest|closest|proximity)\b/u],
  ['rating', /\b(?:ratings?|rated|stars?)\b/u], ['date', /\b(?:date|newest|latest|recent|oldest)\b/u],
  ['popularity', /\b(?:popular|popularity|best ?sell\w*|trending)\b/u], ['name', /\b(?:name|alphabetical)\b/u],
  ['relevance', /\b(?:relevan\w+|best match(?:es)?|featured|default|recommended)\b/u]];
const DEFAULT_DIRECTION = { price: 'asc', distance: 'asc', rating: 'desc', date: 'desc', popularity: 'desc', name: 'asc' };
const plain = text => cut(text, REPLY_MOST).replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().replace(/[_\-,:+]+/gu, ' ');
const sortField = text => SORT.find(([, pattern]) => pattern.test(plain(text)))?.[0] ?? null;
const directionOf = text => {
  const words = plain(text);
  return /low\s*to\s*high|\basc(?:ending)?\b|\blowest\b|\bcheapest\b|\bnearest\b|\bclosest\b/u.test(words) ? 'asc'
    : /high\s*to\s*low|\bdesc(?:ending)?\b|\bhighest\b|most expensive|\bnewest\b|\blatest\b|top rated/u.test(words) ? 'desc' : null;
};
const wantedSort = want => {
  const raw = `${want}`.trim(), reversed = raw.startsWith('-'), words = reversed ? raw.slice(1) : raw;
  const field = sortField(words);
  let direction = directionOf(words) ?? DEFAULT_DIRECTION[field] ?? null;
  if (reversed && direction) direction = direction === 'asc' ? 'desc' : 'asc';
  return { field, direction, words };
};
// A text states the wanted order: the same field and no opposite direction (a direction not said agrees); a want
// with no known field goes by its words.
const sortSays = (text, want, directionText = text) => {
  const wanted = wantedSort(want);
  if (!wanted.field) return holds(text, wanted.words);
  if (sortField(text) !== wanted.field) return false;
  const direction = directionOf(directionText) ?? directionOf(text);
  return direction === null || direction === wanted.direction;
};
const onlySortWords = text => plain(text).replace(/\b(?:price|cheapest|distance|nearest|closest|ratings?|rated|user|stars?|date|newest|latest|oldest|popular|popularity|trending|name|relevan\w+|best|match(?:es)?|featured|default|recommended|low|high|to|asc|desc|ascending|descending|lowest|highest)\b/gu, '').replace(/[^a-z0-9]+/gu, '') === '';
// A parameter name (or a path segment) that is about the order. As replayed: any name holding the letters. With the
// `keys` rule: a whole word of it starts with sort or order, or ends in sort ("sortBy", "orderby", "psort"; not "border").
const sortNamed = (text, rules, direction = false) => (rules.keys
  ? witnessTokens(text).some(token => /^(?:sort|order)|sort$|^srule$/u.test(token) || (direction && /^dir/u.test(token)))
  : (direction ? /sort|order|dir|srule/iu : /sort|order|srule/iu).test(text));

// ---------------------------------------------------------------- a date
const MONTH = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
const isoDay = (year, month, day) => (year >= 2020 && year <= 2030 && month >= 1 && month <= 12 && day >= 1 && day <= 31
  ? `${year}-${`${month}`.padStart(2, '0')}-${`${day}`.padStart(2, '0')}` : null);
// `whole`: eight bare digits are a day only when they are the whole text (one day, or two with a separator between).
function daysIn(text, year, whole = false) {
  const out = [], words = cut(text, REPLY_MOST);
  if (whole) {
    for (const m of words.matchAll(/(?<!\d)(\d{4})[-/](\d{2})[-/](\d{2})(?!\d)/gu)) out.push(isoDay(+m[1], +m[2], +m[3]));
    const bare = /^\D{0,3}(\d{4})(\d{2})(\d{2})(?:\D{1,3}(\d{4})(\d{2})(\d{2}))?\D{0,3}$/u.exec(words);
    if (bare) out.push(isoDay(+bare[1], +bare[2], +bare[3]), ...(bare[4] ? [isoDay(+bare[4], +bare[5], +bare[6])] : []));
  } else for (const m of words.matchAll(/(?<!\d)(\d{4})[-/]?(\d{2})[-/]?(\d{2})(?!\d)/gu)) out.push(isoDay(+m[1], +m[2], +m[3]));
  for (const m of words.matchAll(/\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s*(\d{1,2})(?:st|nd|rd|th)?(?!\d)(?:,?\s*(\d{4}))?/giu)) out.push(isoDay(+(m[3] ?? year), MONTH[m[1].toLowerCase()], +m[2]));
  for (const m of words.matchAll(/(?<!\d)(\d{1,2})(?:st|nd|rd|th)?\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*/giu)) out.push(isoDay(year, MONTH[m[2].toLowerCase()], +m[1]));
  return out.filter(Boolean);
}
const wantedDays = want => (typeof want === 'string' ? { min: want, max: want } : { min: want?.min ?? null, max: want?.max ?? null });
// The task's own words for the date, or a day inside the wanted range. A day written without a year takes the wanted year.
const dateSays = (text, condition, whole = false) => {
  const wanted = wantedDays(condition.want), year = +`${wanted.min ?? wanted.max ?? ''}`.slice(0, 4);
  return (!!condition.said && holds(text, condition.said))
    || daysIn(text, year, whole).some(day => (wanted.min === null || day >= wanted.min) && (wanted.max === null || day <= wanted.max));
};

// ---------------------------------------------------------------- a range
const inside = (number, want) => (want.min === undefined || want.min === null || number >= want.min) && (want.max === undefined || want.max === null || number <= want.max);
const quoted = value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
// Numbers beside the condition's unit or name, all inside the bound. The numbers are read once, each with the few
// characters around it: nothing here walks a long run of digits more than once.
function rangeSays(text, condition, rules) {
  const words = cut(text, REPLY_MOST).toLowerCase(), groups = [];
  const numbers = [...words.matchAll(/\d+(?:\.\d+)?/gu)].map(m => ({ value: +m[0], at: m.index, end: m.index + m[0].length }));
  const unit = condition.unit === '$' ? null : stem(`${condition.unit ?? ''}`.toLowerCase());
  // "4 to 8", "4-8": the number and the one a range word joins to it.
  const pairAt = index => {
    const one = numbers[index], next = numbers[index + 1];
    return next && next.at - one.end <= 12 && /^\s*(?:-|–|to)\s*$/u.test(words.slice(one.end, next.at)) ? [one, next] : [one];
  };
  const before = (number, pattern) => pattern.test(words.slice(Math.max(0, number.at - 120), number.at));
  const after = (number, word) => words.slice(number.end, number.end + 40 + word.length).trimStart().startsWith(word);
  if (condition.unit === '$') for (const number of numbers) if (before(number, /\$\s*$/u)) groups.push([number.value]);
  const name = rules.names ? witnessTokens(condition.name).map(quoted).join('[\\s_\\-]*') : quoted(stem(`${condition.name}`.toLowerCase()));
  const named = name ? new RegExp(`(?:${name}\\w*|★)\\D{0,6}$`, 'u') : /★\D{0,6}$/u;
  for (let index = 0; index < numbers.length; index++) {
    const pair = pairAt(index), last = pair.at(-1);
    const byUnit = unit ? (after(last, unit) ? pair : after(pair[0], unit) ? [pair[0]] : null) : null, byName = before(pair[0], named);
    if (byUnit) groups.push(byUnit.map(number => number.value));
    if (byName) groups.push(pair.map(number => number.value));
    if (pair.length === 2 && (byUnit?.length === 2 || byName)) index++;
  }
  return groups.some(group => group.every(number => inside(number, condition.want)));
}
const says = (text, condition, rules) => (condition.kind === 'sort' ? sortSays(text, condition.want) : condition.kind === 'date' ? dateSays(text, condition)
  : condition.kind === 'range' ? rangeSays(text, condition, rules) : condition.kind === 'toggle' ? holds(text, condition.name) : holds(text, condition.want));

// A count is read as a range of that one number; a `words` entry is about the answer and has no page witness; a list
// of wanted values is witnessed when each value is. Every field is cut to a bound before it is used.
const PAGE_KINDS = new Set(['sort', 'facet', 'toggle', 'range', 'date', 'location', 'count']);
const boundedWant = want => (typeof want === 'string' ? cut(want, 160) : Array.isArray(want) ? want.slice(0, 8).map(item => (typeof item === 'string' ? cut(item, 160) : item)) : want);
const bounded = condition => ({ ...condition, want: boundedWant(condition.want), ...(condition.name !== undefined ? { name: cut(condition.name, 80) } : {}),
  ...(condition.unit !== undefined ? { unit: cut(condition.unit, 16) } : {}), ...(condition.said !== undefined ? { said: cut(condition.said, 120) } : {}) });
const asRule = condition => (condition.kind === 'count' ? { ...condition, kind: 'range', want: { min: condition.want, max: condition.want } } : condition);
const eachWant = condition => (Array.isArray(condition.want) ? condition.want.map(want => ({ ...condition, want })) : [condition]);
const rulesOf = condition => eachWant(asRule(bounded(condition)));

// ---------------------------------------------------------------- ADDRESS
// Decoded path segments and query or fragment parameters. A free-text search parameter is not a filter; with the
// `keys` rule neither are the further search names below, nor a paging parameter or the segment after a paging word.
const SEARCH_KEY = /^(?:q|query|search|search_?terms?|searchterm|keywords?|field-keywords|k|text|terms?|i|what|find_desc)$/iu;
const SEARCH_KEY_MORE = /^(?:search[_-]?(?:query|text|term|string|phrase|words?)|_nkw|s|kw|ntt|st|p|wd|find|w)$/iu;
const PAGING_KEY = /^(?:page|pg|pn|paged|page[_-]?(?:no|num|number|index|size)|per[_-]?page|offset|skip)$/iu;
function unitsOf(address, rules) {
  if (address.length > ADDRESS_MOST) return null;
  let url;
  try { url = new URL(address); } catch { return null; }
  const decoded = text => { try { return decodeURIComponent(text.replace(/\+/gu, ' ')); } catch { return text; } };
  const extension = rules.whole ? /\.(?=[a-z0-9]*[a-z])[a-z0-9]{2,5}$/iu : /\.[a-z0-9]{2,5}$/iu;
  const out = [];
  let paging = false;
  for (const raw of url.pathname.split('/').filter(Boolean)) {
    const text = decoded(raw), paged = rules.keys && paging;
    paging = PAGING_KEY.test(text);
    if (paged) continue;
    const read = rules.extension ? text.replace(extension, '') : text;
    out.push({ where: 'path', key: '', text: read, search: false });
    if (rules.whole && read !== text) out.push({ where: 'path', key: '', text, search: false });
  }
  for (const part of [url.search.slice(1), url.hash.replace(/^#[!/?]*/u, '')]) for (const pair of part.split('&').filter(Boolean)) {
    const at = pair.indexOf('=');
    const key = decoded(at < 0 ? pair : pair.slice(0, at)), text = decoded(at < 0 ? '' : pair.slice(at + 1));
    // (A one-letter name is ambiguous: some sites sort by `s`. With a value that is nothing but order words it stays a parameter.)
    const more = !!rules.keys && (SEARCH_KEY_MORE.test(key) || PAGING_KEY.test(key)) && !(key.length === 1 && text.trim() !== '' && onlySortWords(text));
    out.push({ where: 'param', key, text, search: SEARCH_KEY.test(key) || more });
  }
  return out;
}
// A value so short that any address holds it somewhere: one or two characters, or a bare number.
const shortWant = want => { const tokens = witnessTokens(want); return tokens.length > 0 && tokens.every(token => token.length <= 2 || /^\d+$/u.test(token)); };
// It needs the whole of a segment or of a parameter value (one of several listed values counts), alone or with its name.
function wholeSays(unit, rule) {
  const want = witnessTokens(rule.want), name = witnessTokens(rule.name ?? '');
  return [unit.text, ...(unit.where === 'param' ? unit.text.split(/[,|;]/u) : [])].map(witnessTokens)
    .some(have => sameTokens(have, want) || (name.length > 0 && (sameTokens(have, [...name, ...want]) || sameTokens(have, [...want, ...name]))));
}
function addressSays(rule, address, rules) {
  const units = unitsOf(address, rules);
  if (!units) return false;
  const filters = units.filter(unit => !unit.search);
  if (rule.kind === 'sort') {
    const wanted = wantedSort(rule.want);
    const directionText = units.filter(unit => unit.where === 'param' && sortNamed(unit.key, rules, true)).map(unit => unit.text).join(' ');
    return filters.some(unit => (unit.where === 'param' ? (sortNamed(unit.key, rules) || onlySortWords(unit.text)) && sortSays(unit.text, rule.want, directionText)
      : wanted.field ? sortNamed(unit.text, rules) && sortSays(unit.text, rule.want) : holds(unit.text, wanted.words)));
  }
  if (rule.kind === 'range') {
    const name = rules.names ? witnessTokens(rule.name) : [stem(`${rule.name}`.toLowerCase())];
    return filters.some(unit => {
      const have = witnessTokens(`${unit.key} ${unit.text}`);
      return (name.every(word => have.some(token => token.startsWith(word))) || (name.length > 1 && have.some(token => token.startsWith(name.join('')))))
        && /\d/u.test(unit.text) && (unit.text.match(/\d+(?:\.\d+)?/gu) ?? []).every(number => inside(+number, rule.want));
    });
  }
  // A switch: its name is there, and (the `value` rule) what the parameter says is what is wanted: on unless it says off. A
  // parameter with no value says nothing (round 3.8.1): a view of path and parameter names only holds no value, so the
  // parameter's name alone is no witness that the switch is on.
  if (rule.kind === 'toggle') return filters.some(unit => holds(`${unit.key} ${unit.text}`, rule.name)
    && (!rules.value || typeof rule.want !== 'boolean' || ((unit.where !== 'param' || unit.text.trim() !== '')
      && rule.want === !(unit.where === 'param' && /^(?:0|false|no|off|n)$/iu.test(unit.text.trim())))));
  if (rule.kind === 'date') return filters.some(unit => dateSays(unit.text, rule, !!rules.whole));
  if (rules.whole && typeof rule.want === 'string' && shortWant(rule.want)) return filters.some(unit => wholeSays(unit, rule));
  return filters.some(unit => says(unit.text, rule, rules));
}
/** Does this address carry the condition's value? `address` is whatever the caller holds: a full address, or origin,
 * path and parameter names with empty values. Anything that is not an address carries nothing. */
export function addressWitness(condition, address, rules = WITNESS_RULES) {
  if (!PAGE_KINDS.has(condition?.kind) || typeof address !== 'string' || !address) return false;
  return rulesOf(condition).every(rule => addressSays(rule, address, rules));
}

// ---------------------------------------------------------------- ACT
// What the reply of an act that took effect says, in the engine's own compact words.
const EFFECT = /page=\{|a new page loaded|the page loaded again|flipped|removed |added |region_state|target_state|toggled=true|checked=true|filled=true|chosen=|landed=|near the control: (?:shown|state|count|text)/u;
// Of those, the ones a control that only opened (it expanded; a menu or its options appeared) does not say.
const APPLIED = /page=\{|a new page loaded|the page loaded again|removed |region_state|toggled=true|checked=true|filled=true|chosen=|landed=|near the control: (?:shown|state|count|text)/u;
const OPENED_ROLE = /^(?:menu|menuitem\w*|listbox|option|list|listitem|dialog|tooltip|group|combobox)\b/u;
// (A known act has no receipt: a reply it carries is not read.)
const receiptOf = act => (act.known === true ? '' : cut(act.reply, REPLY_MOST).split('\n— ')[0]);
function onlyOpened(receipt) {
  if (APPLIED.test(receipt)) return false;
  const flipped = /flipped ([^·\n]*)/u.exec(receipt)?.[1] ?? '', added = /(?:^|· |: )added ([^·\n]*)/u.exec(receipt)?.[1] ?? '';
  if (flipped.split(', ').some(change => change.trim() && !/^expanded\b/u.test(change.trim()))) return false;
  if (added.split(', ').some(node => node.trim() && !OPENED_ROLE.test(node.trim()))) return false;
  return /flipped expanded\b/u.test(receipt) || added.trim() !== '';
}
// An act the caller marks `known` has no receipt. What it did is said by ONE closed word in its `effect` field: the
// engine's own reading of the act's effect (src/pure/failure-facts.mjs FAILURE_READING, plus two), which the task-breakdown
// lane copies from the reply. The same two rules read it that read a receipt of the run's own act:
//   the page or a region changed (an effect for any act):        new_document, region_state;
//   only the control changed, or a node appeared (an effect for a check, a fill or a refine; a click may have done no more
//   than open its control, and the word cannot tell):             target_state, new_node;
//   no change was read (no effect):                               unchanged, no_effect, nothing, unreadable, none;
//   the field holds another value than the one asked (no effect: the witness reads the value asked):  differs.
// No word: no effect, so the act is a witness only when its op needs none (a navigate). Anything else in `effect` (a word
// outside this list, several words, a value that is no string) is not the engine's reading: the act is no witness at all.
export const KNOWN_EFFECT_WORDS = Object.freeze(['new_document', 'region_state', 'target_state', 'new_node', 'differs', 'unchanged', 'no_effect', 'nothing', 'unreadable', 'none']);
const knownWordOk = act => act.effect === undefined || (typeof act.effect === 'string' && KNOWN_EFFECT_WORDS.includes(act.effect));
const knownEffect = act => typeof act.effect === 'string' && KNOWN_EFFECT_WORDS.includes(act.effect)
  && (['new_document', 'region_state'].includes(act.effect) || (act.op !== 'clickPhrase' && ['target_state', 'new_node'].includes(act.effect)));
// What the receipt (or, when it does not say, the act's own argument) says a switch of the run's own act now is: true, false, or null.
function switched(receipt, act) {
  const said = /\bchecked=(true|false)\b/u.exec(receipt) ?? /\b(?:checked|pressed|selected) (?:true|false|"[^"]{0,40}")→(true|false)\b/u.exec(receipt);
  return said ? said[1] === 'true' : act.args?.checked === false ? false : null;
}
// A known act's own `checked`: true or false as written; a `check` with none checks the box, as the engine does
// (src/browser-page-surface-actions.mjs checkByLabel: `input.checked !== false`); null when the act does not say (not a
// check); undefined for a value of any other type, which says nothing the witness can trust.
const knownSwitched = act => {
  const checked = act.args?.checked;
  return typeof checked === 'boolean' ? checked : checked === undefined ? (act.op === 'check' ? true : null) : undefined;
};
const pageOf = address => { try { const url = new URL(address); return `${url.origin}${url.pathname.replace(/\/+$/u, '')}`.toLowerCase(); } catch { return null; } };
// A box whose own name or type says free-text search: a place typed there is a witness as replayed, said as `searched`.
const searchBox = act => /\btype="search"|\brole="searchbox"/u.test(receiptOf(act)) || /\b(?:search|keywords?|query|find|looking for)\b/iu.test(cut(act.args?.label, WORDS_MOST));
// The words of an act that can apply this kind of condition. Typing into a search box applies nothing.
function actWords(act, rule, rules) {
  const args = act.args ?? {}, word = value => cut(value, WORDS_MOST);
  if (act.op === 'clickPhrase' || act.op === 'check') return [word(args.phrase)];
  if (act.op === 'fill') {
    const receipt = receiptOf(act);
    const counted = ['location', 'range', 'date'].includes(rule.kind)
      || (rules.selectFill && ['sort', 'facet', 'toggle'].includes(rule.kind) && /\btype="select"/u.test(receipt) && (!rules.effect || /\bfilled=true\b/u.test(receipt)));
    return counted ? [`${rule.kind === 'location' ? '' : word(args.label)} ${word(args.value)} ${typeof args.pick === 'string' ? word(args.pick) : ''}`] : [];
  }
  if (act.op === 'refine') return [...Object.entries(args.filters && typeof args.filters === 'object' ? args.filters : {}).slice(0, 24)
    .map(([key, value]) => `${word(key)} ${word(typeof value === 'object' ? JSON.stringify(value) : value)}`), ...(rule.kind === 'sort' && args.sort ? [word(args.sort)] : [])];
  return [];
}
// A pressed phrase must be mostly the condition's own words: a product title that happens to hold them is no filter act.
function mostly(act, rule, words) {
  if (!['clickPhrase', 'check'].includes(act.op) || !['facet', 'location', 'toggle'].includes(rule.kind)) return true;
  const own = new Set(witnessTokens(`${typeof rule.want === 'string' ? rule.want : ''} ${rule.name ?? ''} ${rule.said ?? ''}`));
  const tokens = witnessTokens(words).filter(token => !/^\d+$/u.test(token));
  return tokens.length > 0 && tokens.filter(token => own.has(token)).length * 2 >= tokens.length;
}
// One act against one wanted value: how it witnesses it, or null. A navigate is weak: a later act may say how.
function oneAct(act, rule, rules) {
  if (!act || act.verdict === 'notrun') return null;
  // An act the caller knows was done (a plan's piece marked done): it has no reply; its arguments and `effect` word answer.
  const known = act.known === true;
  if (known && !knownWordOk(act)) return null;
  if (act.op === 'navigate') {
    const to = cut(act.args?.url, ADDRESS_MOST);
    // (the `effect` rule) the run then stood where the navigate went, when the caller says where it stood.
    const landed = !rules.effect || known || typeof act.landed !== 'string' || !act.landed || pageOf(act.landed) === pageOf(to);
    return (known || act.verdict === 'ok') && landed && addressSays(rule, to, rules) ? { how: 'navigate', weak: true, known, page: pageOf(to) } : null;
  }
  const words = actWords(act, rule, rules).filter(text => text.trim() && says(text, rule, rules) && mostly(act, rule, text));
  if (words.length === 0) return null;
  const how = act.op === 'fill' && rule.kind === 'location' && searchBox(act) ? 'searched' : act.op;
  if (known) {
    // (the `value` rule) not one that left a switch the other way; (the `effect` rule) nor one whose words say no effect.
    const now = rules.value && rule.kind === 'toggle' && typeof rule.want === 'boolean' ? knownSwitched(act) : null;
    if (now === undefined || now === !rule.want || (rules.effect && !knownEffect(act))) return null;
    return { how, known: true, words };
  }
  const after = typeof act.after === 'string' && act.after ? act.after : null;
  if (act.op === 'refine') {
    const line = cut(act.reply, REPLY_MOST).split('\n').find(text => text.startsWith('- ') && (rule.kind === 'sort' ? /^- (?:sort\b|no .* sort)/u.test(text)
      : words.some(word => holds(text, word.split(' ').slice(1).join(' ') || word))));
    if (line && /: (?:applied|inside|already_applied|held)\b/u.test(line)) return { how: 'refine', words };
    if (after && addressSays(rule, after, rules)) return { how: 'refine_address', page: pageOf(after) };
    return null;
  }
  const receipt = receiptOf(act);
  // (the `effect` rule) a click that only opened a menu is no act; (the `value` rule) nor one that left a switch the other way.
  const opened = rules.effect && act.op === 'clickPhrase' && onlyOpened(receipt);
  const other = rules.value && rule.kind === 'toggle' && typeof rule.want === 'boolean' && switched(receipt, act) === !rule.want;
  if (act.verdict === 'ok' && EFFECT.test(receipt) && !opened && !other) return { how, words };
  if (act.verdict === 'fail' && after && addressSays(rule, after, rules)) return { how: `${act.op}_address`, page: pageOf(after) };
  return null;
}
// The first act that witnesses decides how, as the acts are given (a navigate only until a later act witnesses).
function firstWitness(rule, acts, rules) {
  let best = null, byKnown = false;
  for (const act of acts) {
    const one = oneAct(act, rule, rules);
    if (!one) continue;
    if (one.weak) { if (best === null) { best = one.how; byKnown = one.known; } continue; }
    byKnown = one.known ? best === null || byKnown : false; best = one.how; break;
  }
  return best === null ? null : { how: best, known: byKnown };
}
// The controls an act sets (a box by its label, a refine filter by its key, a refine's order), with the text each now holds.
function controlsOf(act, rule) {
  const args = act.args ?? {}, word = value => cut(value, WORDS_MOST), key = value => witnessTokens(word(value)).join(' ');
  if (act.op === 'fill' && key(args.label)) return [[`fill:${key(args.label)}`, `${rule.kind === 'location' ? '' : word(args.label)} ${word(args.value)} ${typeof args.pick === 'string' ? word(args.pick) : ''}`]];
  // (A refine on a facet adds its values: the engine's refine selects the asked values and deselects none,
  // src/browser-page-facets.mjs refineOnPage, its verdict read from the asked labels only. So it is no undo of another value.)
  if (act.op !== 'refine') return [];
  // (A refine sets only the filters its reply says held, each on a line of its own: a criterion the page does not offer
  // sets no control, also in an ok reply. An act the caller knows was done, or a reply with no criterion lines: its
  // filters, as asked.)
  const said = act.known === true ? [] : cut(act.reply, REPLY_MOST).split('\n').filter(text => text.startsWith('- '));
  const setBy = name => said.length === 0 || said.some(text => /: (?:applied|inside|already_applied|held)\b/u.test(text)
    && holds(text.slice(2).split(':')[0], word(name)));
  return [...(rule.kind === 'facet' ? [] : Object.entries(args.filters && typeof args.filters === 'object' ? args.filters : {}).slice(0, 24).filter(([name]) => key(name) && setBy(name))
    .map(([name, value]) => [`refine:${key(name)}`, `${word(name)} ${word(typeof value === 'object' ? JSON.stringify(value) : value)}`])),
  ...(rule.kind === 'sort' && typeof args.sort === 'string' && setBy('sort') ? [['refine:sort', word(args.sort)]] : [])];
}
// The words of an act that are nothing but an order (a sort control's own words), or null.
function orderWords(act, rules) {
  const args = act.args ?? {}, word = value => cut(value, WORDS_MOST);
  if (act.op === 'refine') return typeof args.sort === 'string' && args.sort.trim() ? word(args.sort) : null;
  if (act.op === 'clickPhrase' || act.op === 'check') return onlySortWords(word(args.phrase)) && sortField(word(args.phrase)) ? word(args.phrase) : null;
  if (act.op === 'fill' && act.known !== true && /\btype="select"/u.test(receiptOf(act)) && (sortNamed(word(args.label), rules) || onlySortWords(word(args.value))))
    return `${word(args.value)} ${typeof args.pick === 'string' ? word(args.pick) : ''}`;
  return null;
}
// A pressed phrase's own words, without the counts beside them ("Xbox One (2)" is "xbox one").
const phraseOf = text => witnessTokens(cut(text, WORDS_MOST)).filter(token => !/^\d+$/u.test(token)).join(' ');
// The entry's own words for its switch: a facet's wanted value, a switch's name.
const ownPhrase = rule => phraseOf(rule.kind === 'facet' ? (typeof rule.want === 'string' ? rule.want : '') : rule.name ?? '');
// (the `latest` rule) Does this act, which took effect, set the entry's own control the other way? `seen` holds the controls,
// the switch phrases and the pages of the witnesses so far. A failed, unconfirmed or unrelated act does not. An address view
// that is only path and names (`full: false`) says no value, so it undoes nothing.
function undoes(act, rule, rules, seen) {
  if (!rules.latest || !act || typeof act !== 'object') return false;
  if (act.op === 'address' && act.full === false) return false;
  if (act.op === 'address') { const page = pageOf(act.url); return page !== null && seen.pages.has(page) && !addressSays(rule, cut(act.url, ADDRESS_MOST), rules); }
  const known = act.known === true;
  if (known ? !knownWordOk(act) : act.verdict !== 'ok') return false;
  if (act.op === 'navigate') {
    const to = cut(act.args?.url, ADDRESS_MOST), page = pageOf(to);
    const landed = known || typeof act.landed !== 'string' || !act.landed || pageOf(act.landed) === page;
    return landed && page !== null && seen.pages.has(page) && !addressSays(rule, to, rules);
  }
  const receipt = receiptOf(act);
  // (a refine says what it applied on a line of its own: `- sort: applied`)
  const took = known ? !rules.effect || knownEffect(act) : (EFFECT.test(receipt) || (act.op === 'refine' && /^- .*: (?:applied|inside|already_applied|held)\b/mu.test(cut(act.reply, REPLY_MOST))))
    && !(act.op === 'clickPhrase' && onlyOpened(receipt));
  if (!took) return false;
  // a switch on the entry's own words left the other way: a toggle turned back, a value unticked. The phrase must be the
  // entry's own words or a witnessing act's own phrase, word for word (counts aside): unticking "Acme Pro" is no undo of "Acme".
  if ((act.op === 'check' || act.op === 'clickPhrase') && (rule.kind === 'facet' || (rule.kind === 'toggle' && typeof rule.want === 'boolean'))) {
    const phrase = phraseOf(act.args?.phrase);
    if (phrase && (phrase === ownPhrase(rule) || seen.phrases.has(phrase))) {
      const now = known ? knownSwitched(act) : switched(receipt, act);
      if (typeof now === 'boolean' && now === !(rule.kind === 'facet' ? true : rule.want)) return true;
    }
  }
  // the same box or filter that witnessed it now holds another value
  if (controlsOf(act, rule).some(([control, text]) => seen.controls.has(control) && !says(text, rule, rules))) return true;
  // another order chosen
  if (rule.kind === 'sort') { const order = orderWords(act, rules); if (order && sortField(order) && !sortSays(order, rule.want)) return true; }
  return false;
}
// In the order given (the order the acts happened): the acts after the latest undo; `ownFirst` reads the run's own acts of
// those before the caller's known ones (which says how, and whether it stands on a known act alone).
// (the `latest` rule) Where the acts after the latest undo of this wanted value begin: 0 when there is none.
function undoneUntil(rule, list, rules) {
  const seen = { controls: new Set(), pages: new Set(), phrases: new Set() };
  let from = 0;
  if (rules.latest) list.forEach((act, index) => {
    if (undoes(act, rule, rules, seen)) { from = index + 1; return; }
    if (act?.op === 'address') { if (act.full !== false && addressSays(rule, cut(act.url, ADDRESS_MOST), rules)) { const page = pageOf(act.url); if (page) seen.pages.add(page); } return; }
    const one = oneAct(act, rule, rules);
    if (!one) return;
    if (one.page) seen.pages.add(one.page);
    if (act.op === 'check' || act.op === 'clickPhrase') { const phrase = phraseOf(act.args?.phrase); if (phrase) seen.phrases.add(phrase); }
    for (const [control, text] of controlsOf(act, rule)) if (says(text, rule, rules)) seen.controls.add(control);
  });
  return from;
}
function actSays(rule, acts, rules, ownFirst = false) {
  const list = acts.slice(0, 2_000);
  const window = list.slice(undoneUntil(rule, list, rules));
  return firstWitness(rule, ownFirst ? [...window.filter(act => act?.known !== true), ...window.filter(act => act?.known === true)] : window, rules);
}
const ACT_OPS = new Set(['clickPhrase', 'check', 'fill', 'refine', 'navigate']);
// An act's arguments, each cut to a bound (they are the model's own words, of any length).
const boundedArgs = args => Object.fromEntries(Object.entries(args).slice(0, 24).map(([key, value]) => [cut(key, 80),
  typeof value === 'string' ? cut(value, key === 'url' ? ADDRESS_MOST : WORDS_MOST) : typeof value === 'number' || typeof value === 'boolean' ? value
    : value && typeof value === 'object' && !Array.isArray(value) ? Object.fromEntries(Object.entries(value).slice(0, 24).map(([name, item]) => [cut(name, 80),
      typeof item === 'string' ? cut(item, WORDS_MOST) : typeof item === 'number' || typeof item === 'boolean' ? item : cut(JSON.stringify(item) ?? '', WORDS_MOST)]))
      : cut(JSON.stringify(value) ?? '', WORDS_MOST)]));
/** One command of the run and its compact reply text as an act the witness can read, or null when its op applies
 * nothing (a look, a search, a finish). The verdict is read from the text as the client words it. `after` is the
 * address the caller held after the call; `landed`, the one it held right after this command. */
export function witnessAct(command, text, after = null, landed = null) {
  if (!command || typeof command !== 'object' || !ACT_OPS.has(command.op)) return null;
  const { op, then: _then, ...args } = command;
  const reply = `${text ?? ''}`.replace(/^\[\d+\] [\w.-]+: ?/u, '').trim().slice(0, REPLY_MOST);
  const verdict = /^\(stopped|^\[refused|^not run|^skipped/u.test(reply) ? 'notrun' : /^not ok:/u.test(reply) ? 'fail' : 'ok';
  const held = value => (typeof value === 'string' && value && value.length <= ADDRESS_MOST ? value : null);
  return { op, args: boundedArgs(args), verdict, reply, after: held(after), ...(held(landed) ? { landed } : {}) };
}
/** The run's own acts, in order: { op, args, verdict: 'ok' | 'fail' | 'notrun', reply (the act's own compact reply
 * text), after (the address after that call, as the caller holds it), landed?, known? }. Answers how the condition
 * was applied (the act's op; `searched` for a place typed into a search box; `…_address` when the act was not ok and
 * the address after it carried the value), or null. */
export function actWitness(condition, acts, rules = WITNESS_RULES) {
  return actFound(condition, acts, rules)?.how ?? null;
}
// How, and whether a wanted value's witness was an act the caller marked `known` (none of the run's own acts did it).
// With several wanted values: when at least one of them stands on a known act alone.
function actFound(condition, acts, rules, ownFirst = false) {
  if (!PAGE_KINDS.has(condition?.kind) || !Array.isArray(acts)) return null;
  let how = null, known = false;
  for (const rule of rulesOf(condition)) {
    const one = actSays(rule, acts, rules, ownFirst);
    if (one === null) return null;
    how ??= one.how; known ||= one.known;
  }
  return { how, known };
}

// ---------------------------------------------------------------- ANSWER
/** A `words` entry: the answer's own text, or the page line the finish showed it on, carries the words. */
export function answerWitness(condition, { answer = [], line = '' } = {}) {
  if (condition?.kind !== 'words') return null;
  const wants = [boundedWant(condition.want)].flat().filter(want => typeof want === 'string' && want.trim());
  if (wants.length === 0) return null;
  const text = cut((Array.isArray(answer) ? answer : [answer]).filter(value => typeof value === 'string').join('\n'), REPLY_MOST / 2);
  if (wants.every(want => holdsParts(text, want))) return 'answer';
  return typeof line === 'string' && wants.every(want => holdsParts(`${text}\n${cut(line, REPLY_MOST / 2)}`, want)) ? 'line' : null;
}

// (the `latest` rule) The address the run holds is as old as the latest address entry of the timeline (a view a reply gave
// afresh; one only kept from before is no entry). An undo of a wanted value after it leaves it no witness: the address was
// seen before the undo. A view seen after the undo, still carrying the value, witnesses again.
function addressUndone(condition, acts, rules) {
  if (!rules.latest || !Array.isArray(acts) || acts.length === 0) return false;
  const list = acts.slice(0, 2_000);
  let seenAt = -1;
  list.forEach((act, index) => { if (act?.op === 'address') seenAt = index; });
  return rulesOf(condition).some(rule => undoneUntil(rule, list, rules) - 1 > seenAt);
}
/** One condition against everything the run holds at an accepted finish. `witness` is the first that holds:
 * 'address', 'act' or 'answer'; null when none does. `how` is a closed word for an act or an answer witness;
 * `known: true` says the act was one the caller marked known, not one of the run's own (for an entry with several
 * wanted values: at least one of them stands on a known act alone). */
export function witnessCondition(condition, { address = null, acts = [], answer = [], line = '', ownFirst = false } = {}, rules = WITNESS_RULES) {
  if (condition?.kind === 'words') {
    const how = answerWitness(condition, { answer, line });
    return how ? { witness: 'answer', how } : { witness: null };
  }
  if (addressWitness(condition, address, rules) && !addressUndone(condition, acts, rules)) return { witness: 'address' };
  const found = actFound(condition, acts, rules, ownFirst === true);
  return found ? { witness: 'act', how: found.how, ...(found.known ? { known: true } : {}) } : { witness: null };
}

/** A label a reply offered that says this condition: the agent has already seen it. */
export const labelSays = (condition, label, rules = WITNESS_RULES) => PAGE_KINDS.has(condition?.kind) && typeof label === 'string' && label.trim() !== ''
  && rulesOf(condition).some(rule => says(cut(label, WORDS_MOST), rule, rules));
