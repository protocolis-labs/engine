// The address a results page keeps its filters in (2026-09-26). Most results
// pages say their filters in their address: a query word (?brand=Sony&brand=
// Samsung, ?refinementList[brand][0]=Sony, ?filter_color=blue&min_price=40),
// a path step (/c/tvs/brand-sony/price-0-500) or the fragment
// (#month=october-2026). One filter refine applied through the page, and saw
// hold, shows how the address says that facet's value; the rest can then be
// set in one navigation and verified on the page as refine verifies every
// criterion. Nothing here guesses an encoding it has not seen: a rule is what
// one change of the address showed, a pattern is what the page's own names or
// one facet's key showed, and every prediction is checked on the page and
// dropped when it fails.
//
// Pure: no page and no driver. refineOnPage (browser-page-facets) learns,
// plans and verifies with these; the owner keeps what was learned per site in
// the capability store (browser-kernel-capability-cache) — only in the form
// storedForm gives it: values by reference (the option's own value, a slug of
// its words, a yes), the facet's title and a toggle's option's words held as
// places in keys, titles and refuted rules as digests. A rule that would need
// more — a literal its options' words do not make, or a word that could be a
// person's or an account's (a mail address, a phone number, an id, a token,
// one option's whole value or label) — is kept for the session only.
import { createHash } from 'node:crypto';

const frozen = value => Object.freeze(value);
const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const lower = text => norm(text).toLowerCase();
const decodeWord = text => { try { return decodeURIComponent(`${text}`.replace(/\+/gu, ' ')); } catch { return `${text}`; } };
const decodeStep = text => { try { return decodeURIComponent(`${text}`); } catch { return `${text}`; } };
// A word written as most addresses write one: what must be escaped is, and
// brackets, commas and colons stay as people read them.
const encodeWord = text => encodeURIComponent(`${text}`).replace(/%20/gu, '+').replace(/%5B/giu, '[').replace(/%5D/giu, ']')
  .replace(/%2C/giu, ',').replace(/%3A/giu, ':');
const escapeRegExp = text => `${text}`.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');

// A key that names a session, a signature or a one-time token, and a value
// shaped like one: never learned, never kept, never sent again by refine.
const SESSION_KEY = /(?:^|[^a-z])(?:sid|sessionid|session|sess|phpsessid|jsessionid|token|csrf|xsrf|nonce|auth|signature|sig|hmac|jwt|ticket|apikey|api_key|access_token|refresh_token|otp)(?:$|[^a-z])/iu;
export const sessionKey = key => SESSION_KEY.test(`${key ?? ''}`);
export const tokenLike = value => {
  const text = `${value ?? ''}`;
  return (/^[0-9a-f]{12,}$/iu.test(text) && /\d/u.test(text) && /[a-f]/iu.test(text))
    || (text.length >= 16 && /^[A-Za-z0-9+/=_.~-]+$/u.test(text) && /\d/u.test(text) && /[A-Za-z]/u.test(text)
      && !/^[a-z]+(?:[_-][a-z0-9]+)*$/u.test(text));
};
// Whether a word refine would keep could be a person's or an account's: a mail
// address, a phone number, an id (four digits or more, a uuid's), a token, a
// session's word — or one of the page's own options (`seen`: its whole value,
// or its whole label as a key would spell it — a name may be one).
export function personalIn(text, seen = []) {
  const value = `${text ?? ''}`;
  if (!value) return false;
  if (/@|%40/iu.test(value) || /\d{4,}/u.test(value) || /\d[\s().-]+\d[\d\s().-]{4,}/u.test(value) || /[0-9a-f]{8}-[0-9a-f]{4}/iu.test(value)
    || tokenLike(value) || sessionKey(value)) return true;
  const said = lower(value);
  return seen.some(option => [typeof option?.value === 'string' ? lower(option.value) : '',
    ...['slug', 'snake', 'joined', 'lower'].map(spelling => spellOption({ label: option?.label ?? '' }, spelling) ?? '')]
    .some(one => one.length >= 3 && !/^\d+$/u.test(one) && new RegExp(`(?:^|[^\\p{L}\\p{N}])${escapeRegExp(one)}(?:$|[^\\p{L}\\p{N}])`, 'u').test(said)));
}
// A facet's options as the page shows and sends them (their labels and
// values), for the session only: what a kept rule may not hold.
export const seenOf = options => (options ?? []).slice(0, 60).map(option => ({ label: norm(option?.label).slice(0, 80),
  ...(typeof option?.value === 'string' && option.value !== '' ? { value: option.value.slice(0, 80) } : {}) }));
// A facet's title, kept as a digest (what matches it again on the page).
const digest = text => createHash('sha256').update(`${text}`).digest('hex');
export const facetId = title => (/^f:[0-9a-f]{16}$/u.test(`${title ?? ''}`) ? `${title}` : `f:${digest(`APC-FACET\u0000${lower(title)}`).slice(0, 16)}`);
const sameFacet = (a, b) => facetId(a) === facetId(b);

// ---------------------------------------------------------------------------
// Addresses: the path's steps, the query's words and the fragment (as words
// when it reads as words, as steps when it reads as a path), each kept as the
// page wrote it so what refine does not change it writes back unchanged.

function wordsOf(text) {
  const source = `${text ?? ''}`;
  if (!source) return [];
  return source.split('&').filter(Boolean).map(raw => {
    const at = raw.indexOf('=');
    return { key: decodeWord(at < 0 ? raw : raw.slice(0, at)), value: at < 0 ? '' : decodeWord(raw.slice(at + 1)), raw };
  });
}
const wordsText = words => words.map(word => word.raw ?? `${encodeWord(word.key)}=${encodeWord(word.value)}`).join('&');
const stepsOf = text => `${text}`.split('/').map(raw => ({ text: decodeStep(raw), raw }));
const stepsText = steps => steps.map(step => step.raw ?? encodeURIComponent(step.text)).join('/');

function fragmentOf(hash) {
  const raw = `${hash ?? ''}`.replace(/^#/u, '');
  if (!raw) return { kind: 'none', prefix: '', words: [], steps: [] };
  const words = /^([!/]{0,2}\??)((?:[^=&#/?]+=[^&#]*)(?:&[^=&#]*=?[^&#]*)*)$/u.exec(raw);
  if (words) return { kind: 'words', prefix: words[1], words: wordsOf(words[2]), steps: [] };
  const path = /^(!?)\/(.*)$/u.exec(raw);
  if (path) return { kind: 'steps', prefix: path[1], words: [], steps: stepsOf(path[2]) };
  return { kind: 'other', prefix: '', raw, words: [], steps: [] };
}

/** An http(s) address as refine reads it, else null. */
export function parseAddress(href) {
  let url;
  try { url = new URL(href); } catch { return null; }
  if (!/^https?:$/u.test(url.protocol) || url.username || url.password) return null;
  return {
    origin: url.origin,
    steps: stepsOf(url.pathname.slice(1)),
    words: wordsOf(url.search.replace(/^\?/u, '')),
    fragment: fragmentOf(url.hash),
  };
}

/** The address written back: what refine did not touch as the page wrote it. */
export function addressText(address) {
  const words = wordsText(address.words);
  const fragment = address.fragment;
  let hash = '';
  if (fragment.kind === 'words') {
    const text = wordsText(fragment.words);
    hash = text ? `#${fragment.prefix}${text}` : '';
  } else if (fragment.kind === 'steps') hash = `#${fragment.prefix}/${stepsText(fragment.steps)}`;
  else if (fragment.kind === 'other') hash = `#${fragment.raw}`;
  return `${address.origin}/${stepsText(address.steps)}${words ? `?${words}` : ''}${hash}`;
}

const copyAddress = address => JSON.parse(JSON.stringify(address));

// The words of a query as a multiset: what was added, what was removed.
function wordsChange(before, after) {
  const count = new Map();
  for (const word of before) count.set(`${word.key}\u0000${word.value}`, (count.get(`${word.key}\u0000${word.value}`) ?? 0) + 1);
  const added = [];
  for (const word of after) {
    const id = `${word.key}\u0000${word.value}`;
    if ((count.get(id) ?? 0) > 0) count.set(id, count.get(id) - 1);
    else added.push([word.key, word.value]);
  }
  const removed = [];
  for (const [id, times] of count) for (let n = 0; n < times; n += 1) removed.push(id.split('\u0000'));
  return { added, removed };
}
// The steps of a path: what changed between the same start and the same end.
function stepsChange(before, after) {
  const a = before.map(step => step.text);
  const b = after.map(step => step.text);
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
  let end = 0;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end += 1;
  return { at: start, removed: a.slice(start, a.length - end), added: b.slice(start, b.length - end) };
}

// What an address says, whatever order its query's words are in.
const canonical = address => {
  const words = list => list.map(word => `${word.key}=${word.value}`).sort().join('&');
  const fragment = address.fragment;
  const hash = fragment.kind === 'words' ? (fragment.words.length > 0 ? `w:${fragment.prefix}${words(fragment.words)}` : '')
    : fragment.kind === 'steps' ? `s:${fragment.prefix}${fragment.steps.map(step => step.text).join('/')}`
      : fragment.kind === 'other' ? `o:${fragment.raw}` : '';
  return `${address.origin}/${address.steps.map(step => step.text).join('/')}?${words(address.words)}#${hash}`;
};
/** What changed from one address to another: the query's words added and removed, the path's steps. */
export function changeOf(beforeHref, afterHref) {
  const a = parseAddress(beforeHref);
  const b = parseAddress(afterHref);
  if (!a || !b) return null;
  return { words: wordsChange(a.words, b.words), steps: stepsChange(a.steps, b.steps) };
}

/** Two addresses that say the same (the order of a query's words aside). */
export function sameAddress(first, second) {
  const a = typeof first === 'string' ? parseAddress(first) : first;
  const b = typeof second === 'string' ? parseAddress(second) : second;
  return Boolean(a && b) && canonical(a) === canonical(b);
}

// ---------------------------------------------------------------------------
// How a page spells a value: an option's own value attribute, its words as
// shown, lower case, or a slug of them; a number as typed or with two
// decimals; a range's two sides in one word ("10-50", ":500").

const slugOf = (text, joiner) => (lower(text).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/['’]/gu, '')
  .match(/[\p{L}\p{N}]+/gu) ?? []).join(joiner);
export const OPTION_SPELLINGS = frozen(['value', 'label', 'lower', 'slug', 'snake', 'joined']);

/** An option's value as the spelling writes it, else null. */
export function spellOption(option, spelling) {
  if (!option) return null;
  const text = spelling === 'value' ? (typeof option.value === 'string' ? option.value : '')
    : spelling === 'label' ? norm(option.label)
      : spelling === 'lower' ? lower(option.label)
        : spelling === 'slug' ? slugOf(option.label, '-')
          : spelling === 'snake' ? slugOf(option.label, '_')
            : spelling === 'joined' ? slugOf(option.label, '') : '';
  return text === '' ? null : text;
}

const plainNumber = text => (/^-?\d+(?:\.\d+)?$/u.test(`${text}`) ? Number(text) : null);
// How a word writes a number, if it writes that one.
const numberSpelling = (text, value) => {
  const number = plainNumber(text);
  if (number === null || !Number.isFinite(value) || Math.abs(number - value) > 1e-9) return null;
  return /\.\d\d$/u.test(`${text}`) && `${text}` === value.toFixed(2) && `${value}` !== `${text}` ? 'fixed2' : 'number';
};
export const spellNumber = (value, spelling) => (spelling === 'fixed2' ? value.toFixed(2) : `${value}`);

// Several values in one word, and a range's two sides in one word.
const JOINERS = [',', '|', ';', '--', '~', '+', ' ', '_', '.', ':'];
const PAIR_JOINERS = ['..', ' to ', ':', '~', '_', '|', ',', '-'];

// ---------------------------------------------------------------------------
// A facet's name in a key ("instant_search[refinementList][brand][0]" for
// "Brands", "filter_color" for "Color"): the title's words joined as keys
// join them, one by one or folded to one.

const singularWord = word => (word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y`
  : word.length > 4 && /(?:sses|shes|ches|xes)$/u.test(word) ? word.slice(0, -2)
    : word.length > 3 && word.endsWith('s') && !/(?:ss|us|is|os)$/u.test(word) ? word.slice(0, -1) : word);
const TITLE_FORMS = ['snake', 'kebab', 'joined', 'snake1', 'kebab1', 'joined1'];
/** A title as a key may say it, by form ("snake": its words joined by _, "…1": each word singular). */
export function titleForm(title, form) {
  const words = lower(title).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/['’]/gu, '').match(/[\p{L}\p{N}]+/gu) ?? [];
  if (words.length === 0 || words.length > 4) return null;
  const list = form.endsWith('1') ? words.map(singularWord) : words;
  const joiner = form.startsWith('snake') ? '_' : form.startsWith('kebab') ? '-' : '';
  return list.join(joiner) || null;
}
const KEY_EDGE = '[\\[\\]._\\-:/=]';
// Where a key says a title (or, `name` "option", a toggle's option's words):
// the key with the place held ("filter_{facet}"), and the form it took.
function titleInKey(key, title, name = 'facet') {
  const seen = new Set();
  for (const form of TITLE_FORMS) {
    const text = titleForm(title, form);
    if (!text || seen.has(text)) continue;
    seen.add(text);
    const found = new RegExp(`(^|${KEY_EDGE})(${escapeRegExp(text)})(?=$|${KEY_EDGE})`, 'u').exec(key);
    if (!found) continue;
    const at = found.index + found[1].length;
    return { form, key: `${key.slice(0, at)}{${name}}${key.slice(at + text.length)}` };
  }
  return null;
}
// A list's place in a key ("…[brand][0]"): its last bracketed number.
const PLACE = /^(.*\[)(\d+)(\][^[]*)$/u;
const placeKey = key => {
  const found = PLACE.exec(key);
  return found ? { key: `${found[1]}{n}${found[3]}`, n: Number(found[2]) } : null;
};
const placeRegExp = template => new RegExp(`^${escapeRegExp(template).replace('\\{n\\}', '(\\d+)')}$`, 'u');

// ---------------------------------------------------------------------------
// Learning: what one change of the address says about the facet that changed.

export const FAMILIES = frozen(['options', 'toggle', 'range', 'select', 'sort']);
export const familyOf = kind => (kind === 'slider' ? 'range' : kind);

function optionsInWords(change, input, before, after, place) {
  const chosen = input.chosen ?? [];
  if (chosen.length === 0) return null;
  const held = input.held?.length >= chosen.length ? input.held : chosen;
  const spellings = OPTION_SPELLINGS.filter(spelling => (spelling !== 'value' || input.distinct !== false)
    && chosen.every(option => spellOption(option, spelling) !== null));
  const { added } = change;
  // A word a value: the same key again (a list), or keys numbered in order.
  for (const spelling of spellings) {
    const used = new Set();
    const hits = chosen.map(option => {
      const text = spellOption(option, spelling);
      const at = added.findIndex(([, value], index) => !used.has(index) && value === text);
      if (at >= 0) used.add(at);
      return at;
    });
    if (hits.some(at => at < 0)) continue;
    const keys = hits.map(at => added[at][0]);
    const places = keys.map(placeKey);
    if (places.every(one => one && one.key === places[0].key)) {
      const template = places[0].key;
      const numbers = after.filter(word => placeRegExp(template).test(word.key)).map(word => placeKey(word.key).n);
      return { rule: { at: place, key: template, spelling, multi: 'index', base: Math.min(...numbers) === 1 ? 1 : 0 }, used, keys: new Set(keys) };
    }
    if (keys.every(key => key === keys[0])) {
      // Two values of one key seen (now, or one kept from before): a list of
      // them; one alone says only how one is written.
      const again = keys.length > 1 || before.some(word => word.key === keys[0] && after.some(one => one.key === word.key && one.value === word.value));
      return { rule: { at: place, key: keys[0], spelling, ...(again ? { multi: 'repeat' } : {}) }, used, keys: new Set(keys) };
    }
  }
  // Every value the facet holds now in one word, joined.
  if (held.length >= 2) {
    for (const [index, [key, value]] of added.entries()) {
      for (const joiner of JOINERS) {
        const parts = value.split(joiner);
        if (parts.length !== held.length) continue;
        const spelling = spellings.find(one => held.every(option => parts.includes(spellOption(option, one))));
        if (spelling) return { rule: { at: place, key, spelling, multi: 'join', joiner }, used: new Set([index]), keys: new Set([key]) };
      }
    }
  }
  return null;
}

// The word a toggle is said by: its box's own value, a yes ("true", "1",
// "on"), or the option's own words ("in-stock" for "In stock only") — never
// anything else a page writes beside it (a time, an id: "_=1695712345678").
const YES = /^(?:true|1|on|yes|y|checked|enabled|active)$/iu;
const OFF = /^(?:false|0|off|no|n)$/iu;
export function saysToggle(constant, option) {
  const text = `${constant ?? ''}`;
  if (!text || text.length > 40 || tokenLike(text)) return false;
  if (YES.test(text) || (typeof option?.value === 'string' && option.value !== '' && option.value !== 'on' && text === option.value)) return true;
  const words = lower(text).match(/[\p{L}\p{N}]+/gu) ?? [];
  const own = new Set(lower(option?.label).match(/[\p{L}\p{N}]+/gu) ?? []);
  return words.length > 0 && words.every(word => own.has(word) && !/^\d+$/u.test(word));
}

// How a toggle's word is spelled: a yes from a fixed few ("true", "1", "on"),
// its box's own value or its words as the option spells them (a reference,
// never the word itself), else the word itself — kept for the session only.
function toggleSpelling(value, option) {
  if (!saysToggle(value, option)) return null;
  if (YES.test(value)) return { spelling: 'yes', yes: value };
  const spelling = OPTION_SPELLINGS.find(one => spellOption(option, one) === value);
  return spelling ? { spelling } : { spelling: 'constant', constant: value };
}

function toggleInWords(change, input, place) {
  if (input.on === false || change.added.length !== 1) return null;
  const [key, value] = change.added[0];
  const spelled = sessionKey(key) ? null : toggleSpelling(value, input.chosen?.[0]);
  if (!spelled) return null;
  return { rule: { at: place, key, ...spelled }, used: new Set([0]), keys: new Set([key]) };
}

// Both sides of a range in one word ("10-50", "150-700", ":500"); a side not
// asked is empty or where the control stands.
function pairIn(text, input) {
  const used = input.used ?? {};
  for (const joiner of PAIR_JOINERS) {
    const at = joiner === '-' ? text.indexOf('-', 1) : text.indexOf(joiner);
    if (at < 0) continue;
    const parts = { min: text.slice(0, at), max: text.slice(at + joiner.length) };
    const sides = {};
    for (const side of ['min', 'max']) {
      if (Number.isFinite(used[side])) {
        const spelling = numberSpelling(parts[side], used[side]);
        sides[side] = spelling ? { spelling } : null;
      } else if (parts[side] === '') sides[side] = { empty: true };
      else sides[side] = plainNumber(parts[side]) !== null ? { stands: true } : null;
    }
    if (!sides.min || !sides.max || !(sides.min.spelling || sides.max.spelling)) continue;
    return { joiner, spelling: sides.min.spelling ?? sides.max.spelling, ...(sides.min.empty || sides.max.empty ? { empty: true } : {}) };
  }
  return null;
}

function rangeInWords(change, input, place) {
  const used = input.used ?? {};
  const sides = ['min', 'max'].filter(side => Number.isFinite(used[side]));
  if (sides.length === 0) return null;
  const { added } = change;
  // A key a side (two sides of one value say nothing of which key is which).
  const taken = new Set();
  const keys = {};
  let spelling = null;
  for (const side of sides.length === 2 && used.min === used.max ? [] : sides) {
    const at = added.findIndex(([, value], index) => !taken.has(index) && numberSpelling(value, used[side]) !== null);
    if (at < 0) break;
    taken.add(at);
    keys[side] = added[at][0];
    spelling = spelling ?? numberSpelling(added[at][1], used[side]);
  }
  if (Object.keys(keys).length === sides.length && new Set(Object.values(keys)).size === sides.length) {
    return { rule: { at: place, keys, spelling }, used: taken, keys: new Set(Object.values(keys)) };
  }
  for (const [index, [key, value]] of added.entries()) {
    const pair = pairIn(value, input);
    if (pair) {
      return { rule: { at: place, key, spelling: pair.spelling, pair: { joiner: pair.joiner, ...(pair.empty ? { empty: true } : {}) } },
        used: new Set([index]), keys: new Set([key]) };
    }
  }
  return null;
}

function choiceInWords(change, input, place) {
  const option = input.chosen?.[0];
  if (!option) return null;
  for (const spelling of OPTION_SPELLINGS) {
    const text = spellOption(option, spelling);
    if (text === null) continue;
    const at = change.added.findIndex(([, value]) => value === text);
    if (at >= 0) return { rule: { at: place, key: change.added[at][0], spelling }, used: new Set([at]), keys: new Set([change.added[at][0]]) };
  }
  return null;
}

function inWords(change, input, before, after, place) {
  if (input.family === 'options') return optionsInWords(change, input, before, after, place);
  if (input.family === 'toggle') return toggleInWords(change, input, place);
  if (input.family === 'range') return rangeInWords(change, input, place);
  return choiceInWords(change, input, place);
}

// A path step that says the facet: its prefix ("brand-", "price_") and its
// value, or several joined; a toggle's step is the step itself.
const PREFIX = /^(?:[\p{L}\p{N}_]{1,32}[-_:=~.])?$/u;
function inSteps(change, input, place) {
  if (change.added.length !== 1 || change.removed.length > 1) return null;
  const step = change.added[0];
  const previous = change.removed[0] ?? null;
  const fits = prefix => PREFIX.test(prefix) && (previous === null || (prefix !== '' && previous.startsWith(prefix)));
  if (input.family === 'toggle') {
    const spelled = input.on === false || previous !== null ? null : toggleSpelling(step, input.chosen?.[0]);
    return spelled ? { rule: { at: place, prefix: '', ...spelled } } : null;
  }
  if (input.family === 'range') {
    for (let at = 1; at < step.length; at += 1) {
      const prefix = step.slice(0, at);
      if (!/[-_:=~.]$/u.test(prefix) || !fits(prefix)) continue;
      const pair = pairIn(step.slice(at), input);
      if (pair) return { rule: { at: place, prefix, spelling: pair.spelling, pair: { joiner: pair.joiner, ...(pair.empty ? { empty: true } : {}) } } };
    }
    return null;
  }
  const chosen = input.chosen ?? [];
  const held = input.family === 'options' && input.held?.length >= chosen.length ? input.held : chosen;
  if (held.length === 0) return null;
  for (const spelling of OPTION_SPELLINGS) {
    if (spelling === 'value' && input.distinct === false) continue;
    const texts = held.map(option => spellOption(option, spelling));
    if (texts.some(text => text === null)) continue;
    for (const joiner of held.length > 1 ? JOINERS.filter(one => one !== ' ') : ['']) {
      // The values in the page's order or in the order chosen.
      for (const order of [texts, [...texts].sort()]) {
        const tail = order.join(joiner);
        if (!step.endsWith(tail)) continue;
        const prefix = step.slice(0, step.length - tail.length);
        if (!fits(prefix)) continue;
        return { rule: { at: place, prefix, spelling, ...(held.length > 1 ? { multi: 'join', joiner } : {}) } };
      }
    }
  }
  return null;
}

/**
 * What one change of the address — before and after a criterion refine applied
 * through the page and saw hold — says about how the page writes that facet.
 * `input`: { before, after, family, title, chosen: [option], held: [option],
 * distinct, on, used: {min?, max?}, names: {option?, min?, max?, select?},
 * standing: [[name, value]] (the page's named controls as they stood),
 * options: [option] (the facet's options on the page: what a kept rule may not
 * spell literally) }.
 * Answers { rule } | { volatile: key } (a session's word changed with it) | null
 * (nothing, or more than the facet changed).
 */
export function learnAddress(input = {}) {
  const before = parseAddress(input.before);
  const after = parseAddress(input.after);
  if (!before || !after || before.origin !== after.origin || !FAMILIES.includes(input.family)) return null;
  const places = [];
  const words = wordsChange(before.words, after.words);
  if (words.added.length + words.removed.length > 0) places.push(['query', words]);
  const steps = stepsChange(before.steps, after.steps);
  if (steps.added.length + steps.removed.length > 0) places.push(['path', steps]);
  const a = before.fragment;
  const b = after.fragment;
  if ((a.kind === 'words' || a.kind === 'none') && (b.kind === 'words' || b.kind === 'none')) {
    const fragment = wordsChange(a.words, b.words);
    if (fragment.added.length + fragment.removed.length > 0) places.push(['hash', { ...fragment, prefix: b.kind === 'words' ? b.prefix : a.prefix }]);
  } else if ((a.kind === 'steps' || a.kind === 'none') && b.kind === 'steps') {
    const fragment = stepsChange(a.steps, b.steps);
    if (fragment.added.length + fragment.removed.length > 0) places.push(['hashpath', { ...fragment, prefix: b.prefix }]);
  } else if (a.raw !== b.raw || a.kind !== b.kind) places.push(['other', null]);
  if (places.length === 0) return null;
  const sessionIn = pairs => (pairs ?? []).find(([key, value]) => sessionKey(key) || tokenLike(value));
  const volatileOf = () => {
    for (const [, change] of places) {
      const hit = sessionIn(change?.added) ?? (change?.added ?? []).find(value => typeof value === 'string' && tokenLike(value));
      if (hit) return { volatile: Array.isArray(hit) ? hit[0] : 'path' };
    }
    return null;
  };
  // One place carries the facet, and nothing else changed: a word the page
  // drops on a change (a list's page) is the only other change allowed.
  const carriers = places.filter(([place]) => place !== 'other');
  if (carriers.length !== 1 || places.length !== 1) return volatileOf();
  const [[place, change]] = carriers;
  const byWords = place === 'query' || place === 'hash';
  const found = byWords ? inWords(change, input, place === 'hash' ? a.words : before.words, place === 'hash' ? b.words : after.words, place)
    : inSteps(change, input, place);
  if (!found) return volatileOf();
  let drops = [];
  let keeps = [];
  const resets = [];
  if (byWords) {
    // A form writes its other controls as they stand (a sort select's
    // "manual", an empty box): those words are the page's, not the facet's.
    const standing = Array.isArray(input.standing) ? input.standing : [];
    const stands = ([key, value]) => standing.some(([name, now]) => name === key && `${now}` === value);
    const leftover = [];
    for (const [index, word] of change.added.entries()) {
      if (found.used.has(index) || stands(word)) continue;
      // A number the page set back when the facet changed (page=3 → page=1):
      // its own reset of a list's place, learned so — never a key taken for
      // a list's place by its spelling.
      const was = change.removed.find(([key]) => key === word[0]);
      if (was && /^\d+$/u.test(was[1]) && /^\d{1,3}$/u.test(word[1]) && !found.keys.has(word[0]) && !resets.some(([key]) => key === word[0])) {
        resets.push(word);
      } else leftover.push(word);
    }
    if (leftover.length > 0) return sessionIn(leftover) ? { volatile: sessionIn(leftover)[0] } : null;
    drops = [...new Set(change.removed.map(([key]) => key).filter(key => !found.keys.has(key) && !resets.some(([reset]) => reset === key)
      && !(found.rule.multi === 'index' && placeRegExp(found.rule.key).test(key))))];
    // The numbers the page kept as they were while the facet changed (a
    // category's id, a list's first page): the page's own state, which a
    // navigation may keep. A 0 or a 1 is kept as itself (a first page is no
    // later one); any other number only as "a number" — never the number.
    const was = place === 'hash' ? a.words : before.words;
    const now = place === 'hash' ? b.words : after.words;
    keeps = [...new Map(was.filter(word => /^\d+$/u.test(word.value) && !found.keys.has(word.key) && !sessionKey(word.key)
      && !(found.rule.multi === 'index' && placeRegExp(found.rule.key).test(word.key))
      && now.some(one => one.key === word.key && one.value === word.value))
      .map(word => [word.key, /^[01]$/u.test(word.value) ? word.value : '*'])).entries()].slice(0, 6);
  }
  const rule = { ...found.rule };
  const keys = rule.keys ? Object.values(rule.keys) : rule.key ? [rule.key.replace('{n}', '0')] : [];
  const others = [...drops, ...resets.map(([key]) => key)];
  if (keys.some(sessionKey) || others.some(sessionKey)) return { volatile: keys.find(sessionKey) ?? others.find(sessionKey) };
  if (drops.length > 0) rule.drops = drops.slice(0, 4);
  if (resets.length > 0) rule.resets = resets.slice(0, 2);
  if (keeps.length > 0) rule.keeps = keeps;
  if (place === 'hash') rule.prefix = change.prefix;
  if (place === 'hashpath') rule.fragmentPrefix = change.prefix;
  // The page writes its controls' own names: a pattern for every facet whose
  // controls have names.
  const names = input.names ?? {};
  if (byWords && ((rule.key && [names.option, names.select].includes(rule.key))
    || (rule.keys && Object.entries(rule.keys).every(([side, key]) => names[side] === key)))) rule.names = true;
  // A key that says the facet's title: a pattern for facets of the same kind
  // not applied yet ("filter_{facet}", "refinementList[{facet}][{n}]",
  // "{facet}_max", a path's "{facet}-").
  const template = templateOf({ ...rule, family: input.family }, input.title);
  if (template) rule.template = template;
  // (For the session only, never kept: the facet's options as the page
  // shows and sends them, and a toggle's option — what storedForm keeps out.)
  const option = input.family === 'toggle' ? input.chosen?.[0] ?? null : null;
  const seen = new Map([...(input.options ?? []), ...(input.chosen ?? []), ...(input.held ?? [])].map(one => [`${lower(one?.label)}\u0000${one?.value ?? ''}`, one]));
  return { rule: frozen({ facet: norm(input.title).slice(0, 60), family: input.family, ...rule, seen: seenOf([...seen.values()]),
    ...(option ? { option: { label: norm(option.label), ...(typeof option.value === 'string' ? { value: option.value } : {}) } } : {}) }) };
}

function templateOf(rule, title) {
  // A toggle's key names its option ("free_shipping"), not its facet.
  if (rule.family === 'toggle') return null;
  if (rule.key) {
    const said = titleInKey(rule.key, title);
    return said ? { key: said.key, form: said.form } : null;
  }
  if (rule.keys) {
    const sides = Object.entries(rule.keys).map(([side, key]) => [side, titleInKey(key, title)]);
    if (sides.length === 0 || sides.some(([, said]) => !said) || new Set(sides.map(([, said]) => said.form)).size !== 1) return null;
    return { keys: Object.fromEntries(sides.map(([side, said]) => [side, said.key])), form: sides[0][1].form };
  }
  if (rule.prefix && (rule.at === 'path' || rule.at === 'hashpath')) {
    const said = titleInKey(rule.prefix, title);
    return said ? { prefix: said.key, form: said.form } : null;
  }
  return null;
}
const templateId = template => JSON.stringify(template ?? null);

// ---------------------------------------------------------------------------
// Writing a facet into an address by a rule.

/** A rule's identity — the same facet, family and place of the address — as a digest (what the store keeps of a rule refuted). */
export function ruleSignature(rule) {
  const where = rule.key ?? (rule.keys ? `${rule.keys.min ?? ''}|${rule.keys.max ?? ''}` : rule.prefix ?? rule.constant ?? '');
  return `r:${digest(`APC-RULE\u0000${rule.family}|${facetId(rule.facet ?? '')}|${rule.at}|${where}`).slice(0, 20)}`;
}

/** Whether a rule writes a key (its own, a list's numbered one, a bound's): a word it says. */
export function ruleWrites(rule, key) {
  if (!rule || typeof key !== 'string') return false;
  if (rule.key === key || Object.values(rule.keys ?? {}).includes(key)) return true;
  return typeof rule.key === 'string' && rule.key.includes('{n}') && placeRegExp(rule.key).test(key);
}

// The word a toggle's rule writes for its option: a yes, the option's own
// value or words as the rule spells them, or (for the session only) the word
// itself.
function toggleWord(rule, option) {
  if (rule.spelling === 'yes') return typeof rule.yes === 'string' && YES.test(rule.yes) ? rule.yes : null;
  if (rule.spelling === 'constant') return typeof rule.constant === 'string' && rule.constant !== '' ? rule.constant : null;
  return spellOption(option, rule.spelling);
}

const wordsAt = (address, rule) => {
  if (rule.at === 'query') return address.words;
  if (address.fragment.kind === 'none') address.fragment = { kind: 'words', prefix: rule.prefix ?? '', words: [], steps: [] };
  return address.fragment.kind === 'words' ? address.fragment.words : null;
};
const stepsAt = (address, rule) => {
  if (rule.at === 'path') return address.steps;
  if (address.fragment.kind === 'none') address.fragment = { kind: 'steps', prefix: rule.fragmentPrefix ?? '', words: [], steps: [] };
  return address.fragment.kind === 'steps' ? address.fragment.steps : null;
};
const setWord = (words, key, value) => {
  const at = words.findIndex(word => word.key === key);
  const next = { key, value, raw: null };
  for (let index = words.length - 1; index >= 0; index -= 1) if (words[index].key === key) words.splice(index, 1);
  words.splice(at < 0 ? words.length : Math.min(at, words.length), 0, next);
};
const dropWords = (words, keys) => {
  for (let index = words.length - 1; index >= 0; index -= 1) if (keys.includes(words[index].key)) words.splice(index, 1);
};

/**
 * Write a facet's wanted state into a working address by a rule; answers the
 * keys (or steps) it wrote, or null when the rule cannot say it — a value it
 * has no spelling for, a second value where the page's way of writing two was
 * never seen, a side it cannot write. The words the page was seen dropping or
 * setting back with the facet (a list's page) are dropped or set back too;
 * they are the rule's `drops` and `resets`, not answered here. `want`: { add:
 * [option], single, distinct, on, used: {min?, max?}, stands: {min?, max?},
 * option (a select's, a toggle's) }.
 */
export function writeFacet(address, rule, want = {}) {
  const family = rule.family;
  if (rule.at === 'query' || rule.at === 'hash') {
    const words = wordsAt(address, rule);
    if (!words) return null;
    if (family === 'options') {
      if (rule.spelling === 'value' && want.distinct === false) return null;
      const texts = (want.add ?? []).map(option => spellOption(option, rule.spelling));
      if (texts.length === 0 || texts.some(text => text === null)) return null;
      if (rule.multi === 'index') {
        const pattern = placeRegExp(rule.key);
        const had = words.filter(word => pattern.test(word.key)).sort((x, y) => placeKey(x.key).n - placeKey(y.key).n).map(word => word.value);
        const all = [...had, ...texts.filter(text => !had.includes(text))];
        for (let index = words.length - 1; index >= 0; index -= 1) if (pattern.test(words[index].key)) words.splice(index, 1);
        all.forEach((value, index) => words.push({ key: rule.key.replace('{n}', `${(rule.base ?? 0) + index}`), value, raw: null }));
      } else if (rule.multi === 'join') {
        const had = (words.find(word => word.key === rule.key)?.value ?? '').split(rule.joiner).filter(Boolean);
        setWord(words, rule.key, [...had, ...texts.filter(text => !had.includes(text))].join(rule.joiner));
      } else if (rule.multi === 'repeat') {
        const had = words.filter(word => word.key === rule.key).map(word => word.value);
        for (const text of texts) if (!had.includes(text)) words.push({ key: rule.key, value: text, raw: null });
      } else {
        const had = words.filter(word => word.key === rule.key).map(word => word.value);
        if (texts.length > 1 || (had.length > 0 && !want.single && !had.includes(texts[0]))) return null;
        setWord(words, rule.key, texts[0]);
      }
    } else if (family === 'toggle') {
      // Only its own word: another value of a shared key ("f=sale" beside
      // "f=instock") is another filter's; one that says off is replaced.
      const text = toggleWord(rule, want.option ?? want.add?.[0]);
      if (text === null) return null;
      const exact = words.findIndex(word => word.key === rule.key && word.value === text);
      if (want.on === false) {
        if (exact >= 0) words.splice(exact, 1);
      } else if (exact < 0) {
        const same = words.filter(word => word.key === rule.key);
        if (same.length === 1 && OFF.test(same[0].value)) words.splice(words.indexOf(same[0]), 1, { key: rule.key, value: text, raw: null });
        else words.push({ key: rule.key, value: text, raw: null });
      }
    } else if (family === 'range') {
      const used = want.used ?? {};
      if (rule.keys) {
        const sides = Object.keys(used).filter(side => Number.isFinite(used[side]));
        if (sides.length === 0 || sides.some(side => !rule.keys[side])) return null;
        for (const side of sides) setWord(words, rule.keys[side], spellNumber(used[side], rule.spelling));
      } else {
        const text = pairText(rule, want);
        if (text === null) return null;
        setWord(words, rule.key, text);
      }
    } else {
      const text = spellOption(want.option, rule.spelling);
      if (text === null) return null;
      setWord(words, rule.key, text);
    }
    if (rule.drops) dropWords(words, rule.drops);
    for (const [key, value] of rule.resets ?? []) if (words.some(word => word.key === key)) setWord(words, key, value);
    return rule.keys ? Object.values(rule.keys) : [rule.key];
  }
  const steps = stepsAt(address, rule);
  if (!steps) return null;
  const prefix = rule.prefix ?? '';
  let text = null;
  const at = prefix ? steps.findIndex(step => step.text.startsWith(prefix) && step.text.length > prefix.length) : -1;
  if (family === 'toggle') {
    const word = toggleWord(rule, want.option ?? want.add?.[0]);
    if (word === null) return null;
    const has = steps.findIndex(step => step.text === word);
    if (want.on === false) { if (has >= 0) steps.splice(has, 1); return [word]; }
    if (has >= 0) return [word];
    text = word;
  } else if (family === 'options') {
    const texts = (want.add ?? []).map(option => spellOption(option, rule.spelling));
    if (texts.length === 0 || texts.some(one => one === null) || !prefix) return null;
    const had = at >= 0 ? steps[at].text.slice(prefix.length).split(rule.joiner ?? '\u0000').filter(Boolean) : [];
    const all = [...had, ...texts.filter(one => !had.includes(one))];
    if (all.length > 1 && !rule.joiner && !(want.single && texts.length === 1)) return null;
    text = `${prefix}${want.single && !rule.joiner ? texts[0] : all.join(rule.joiner ?? '')}`;
  } else if (family === 'range') {
    const pair = pairText(rule, want);
    if (pair === null || !prefix) return null;
    text = `${prefix}${pair}`;
  } else {
    const spelled = spellOption(want.option, rule.spelling);
    if (spelled === null || !prefix) return null;
    text = `${prefix}${spelled}`;
  }
  const step = { text, raw: null };
  if (at >= 0) steps.splice(at, 1, step);
  else if (steps.length > 0 && steps.at(-1).text === '') steps.splice(steps.length - 1, 0, step);
  else steps.push(step);
  return [prefix || text];
}

// A range's two sides as one word: an asked side as the rule spells numbers,
// a side not asked where the control stands, else empty where the page was
// seen writing it empty — else nothing.
function pairText(rule, want) {
  const used = want.used ?? {};
  const stands = want.stands ?? {};
  if (!Number.isFinite(used.min) && !Number.isFinite(used.max)) return null;
  const side = which => (Number.isFinite(used[which]) ? spellNumber(used[which], rule.spelling)
    : Number.isFinite(stands[which]) ? spellNumber(stands[which], rule.spelling) : rule.pair?.empty ? '' : null);
  const low = side('min');
  const high = side('max');
  return low === null || high === null ? null : `${low}${rule.pair?.joiner ?? '-'}${high}`;
}

/**
 * A link's own change of the address (a layered navigation's option): the
 * words it adds and removes, or its one path step; null when it changes more
 * than one place, another origin, or nothing.
 */
export function linkChange(currentHref, linkHref) {
  const a = parseAddress(currentHref);
  const b = parseAddress(linkHref);
  if (!a || !b || a.origin !== b.origin) return null;
  const words = wordsChange(a.words, b.words);
  const steps = stepsChange(a.steps, b.steps);
  const pathChanged = steps.added.length + steps.removed.length > 0;
  const wordsChanged = words.added.length + words.removed.length > 0;
  if (!pathChanged && !wordsChanged) return null;
  if (pathChanged && (wordsChanged || steps.added.length > 1 || steps.removed.length > 1)) return null;
  return pathChanged ? { path: steps } : { words };
}

/**
 * Write a link's change into a working address, beside what the navigation
 * writes already (`touched`: the keys written so far): answers the keys it
 * wrote, or null where it would write a key already written otherwise.
 */
export function writeLink(address, change, touched = new Set()) {
  if (change.path) {
    if (touched.has('path')) return null;
    const { at, removed, added } = change.path;
    const now = address.steps.map(step => step.text);
    if (removed.some((text, index) => now[at + index] !== text)) return null;
    address.steps.splice(at, removed.length, ...added.map(text => ({ text, raw: null })));
    return ['path'];
  }
  const keys = [...new Set([...change.words.added, ...change.words.removed].map(([key]) => key))];
  // A word already written the same way (two links that both carry it, or
  // both drop a list's page) is no conflict; one written otherwise is.
  const agrees = change.words.added.every(([key, value]) => !touched.has(key) || address.words.some(word => word.key === key && word.value === value))
    && change.words.removed.every(([key, value]) => !touched.has(key) || !address.words.some(word => word.key === key && word.value === value));
  if (!agrees) return null;
  for (const [key, value] of change.words.removed) {
    const at = address.words.findIndex(word => word.key === key && word.value === value);
    if (at >= 0) address.words.splice(at, 1);
  }
  for (const [key, value] of change.words.added) {
    if (!address.words.some(word => word.key === key && word.value === value)) address.words.push({ key, value, raw: null });
  }
  return keys;
}

export { copyAddress };

// ---------------------------------------------------------------------------
// Whether an address carries one criterion (2026-09-27): evidence that the
// page took a filter, not only that its address changed (a tracking word, a
// list's page or a session's token change too). A query word, a path step or
// a fragment word carries it when it holds one of the criterion's own
// spellings: an option's words (as a run of words: "in-stock", "In+stock",
// "instock"), its own value attribute, a bound's number. A short spelling (a
// size "S", a value "1", a number under 100) counts only in a word whose key
// names the facet (its title's words, the control's own name): "page=1" says
// nothing of a rating of 1, "?s=…" nothing of size S.

const spellingWords = text => lower(text).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/['’]/gu, '').match(/[\p{L}\p{N}]+/gu) ?? [];
const holdsRunOf = (have, want) => want.length > 0 && have.some((_, start) => want.every((word, index) => have[start + index] === word));
const numbersInText = text => [...`${text ?? ''}`.replace(/(\d),(?=\d{3}\b)/gu, '$1').matchAll(/\d+(?:\.\d+)?/gu)].map(match => Number(match[0]));

/**
 * Whether `afterHref` carries a criterion — with `beforeHref`, only in what
 * changed since (words added, steps added); without it, anywhere in the
 * address (what was set before refine was asked). `spec`: `words` (an
 * option's words, its value attribute: spellings), `numbers` (a bound's
 * values), `names` (the facet's title and its controls' own names: what a
 * short spelling's key must say), `keys` (a toggle: its words may be the
 * key's, "free_shipping=true"), `named` (only a key or a step that names it
 * counts). Answers true or false.
 */
export function addressCarries(beforeHref, afterHref, spec = {}) {
  const after = parseAddress(afterHref);
  if (!after) return false;
  const before = beforeHref === null || beforeHref === undefined ? null : parseAddress(beforeHref);
  if (beforeHref !== null && beforeHref !== undefined && !before) return false;
  const fragmentWords = address => (address.fragment.kind === 'words' ? address.fragment.words : []);
  const fragmentSteps = address => (address.fragment.kind === 'steps' ? address.fragment.steps
    : address.fragment.kind === 'other' ? [{ text: decodeStep(address.fragment.raw) }] : []);
  const words = before
    ? [...wordsChange(before.words, after.words).added, ...wordsChange(fragmentWords(before), fragmentWords(after)).added]
    : [...after.words, ...fragmentWords(after)].map(word => [word.key, word.value]);
  const steps = before
    ? [...stepsChange(before.steps, after.steps).added, ...stepsChange(fragmentSteps(before), fragmentSteps(after)).added]
    : [...after.steps, ...fragmentSteps(after)].map(step => step.text);
  if (words.length === 0 && steps.length === 0) return false;
  // (Words folded to one form: "Brands" names a key's "brand", "Features"
  // its "feature".)
  const fold = word => (word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y` : word.length > 3 && /[^s]s$/u.test(word) ? word.slice(0, -1) : word);
  const names = new Set((spec.names ?? []).flatMap(name => spellingWords(name)).filter(word => word.length >= 2).map(fold));
  const ownNames = new Set((spec.names ?? []).map(name => lower(name)).filter(Boolean));
  // A key (or a step's leading words) that names the facet.
  const naming = text => ownNames.has(lower(text)) || spellingWords(text).some(word => names.has(fold(word)));
  const spellings = (spec.words ?? []).map(text => spellingWords(text)).filter(list => list.length > 0);
  const short = list => list.join('').length <= 2 || /^\d{1,2}$/u.test(list.join(''));
  // Whether a text holds a spelling (a run of its words, or its words joined
  // into one) — a short one only where `named` says the facet.
  const holdsSpelling = (text, named) => {
    const have = spellingWords(text);
    return spellings.some(want => (holdsRunOf(have, want) || (want.length > 1 && have.includes(want.join(''))))
      && (!short(want) || named));
  };
  const holdsNumber = (text, named) => numbersInText(text).some(number => (spec.numbers ?? [])
    .some(value => Number.isFinite(value) && Math.abs(number - value) < 0.011 && (Math.abs(value) >= 100 || named)));
  // A word under a key that says nothing of the facet is no evidence (a
  // search's query, a campaign's tag, "utm_campaign=acme-retarget"): only a
  // key or a step that names the facet or is the control's own name, or a
  // value that is the spelling whole ("?b=acme", a step "/sony").
  const whole = text => spellings.some(want => spellingWords(text).join(' ') === want.join(' '))
    || (spec.numbers ?? []).some(value => `${text}`.trim() !== '' && Math.abs(Number(`${text}`.replace(/,/gu, '')) - value) < 0.011);
  // (`named`: only under a key or a step that names the facet: a menu
  // radio's own value, "new", says nothing under "condition=".)
  const allowed = (text, named) => named || (spec.named !== true && whole(text));
  for (const [key, value] of words) {
    const named = naming(key);
    if (allowed(value, named) && (holdsSpelling(value, named) || holdsNumber(value, named))) return true;
    if (spec.keys === true && holdsSpelling(key, true)) return true;
  }
  for (const step of steps) {
    const named = naming(step);
    if (allowed(step, named) && (holdsSpelling(step, named) || holdsNumber(step, named))) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// The protocol refine keeps for one results page: its facets' rules, the
// patterns that predict a facet not applied yet, what it has seen of the
// page reading its address, and the rules whose predictions failed.

const READS = ['confirmed', 'load', 'links', 'form'];
/** Whether what was seen says the page reads its address well enough to go by it after an act. */
export const readsStrongly = reads => ['confirmed', 'load', 'links', 'form'].includes(reads);

// A text's words as keys and slugs hold them ("In stock only": in, stock, only).
const wordsOfText = text => lower(text).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/['’]/gu, '').match(/[\p{L}\p{N}]+/gu) ?? [];
const RUN_JOINERS = ['_', '-', '', '.'];
// A key with each run of `text`'s words it holds between its edges ("stock"
// and "in_stock" of "In stock only") held as its place — "{option:2}",
// "{option:1-2:_}" — the longest runs first: what refers to the page's own
// words instead of keeping them.
function holdRuns(key, text, name) {
  const words = wordsOfText(text).slice(0, 8);
  let out = key;
  for (let size = Math.min(words.length, 6); size >= 1; size -= 1) {
    for (let start = 0; start + size <= words.length; start += 1) {
      for (const joiner of size > 1 ? RUN_JOINERS : ['']) {
        const said = words.slice(start, start + size).join(joiner);
        if (said.length < 2) continue;
        const place = `{${name}:${start + 1}${size > 1 ? `-${start + size}:${joiner}` : ''}}`;
        out = out.replace(new RegExp(`(^|${KEY_EDGE}|\\})${escapeRegExp(said)}(?=$|${KEY_EDGE}|\\{)`, 'gu'), (all, edge) => `${edge}${place}`);
      }
    }
  }
  return out;
}
const HELD = /\{(facet|option)(?::(\d+)(?:-(\d+):([^{}]*))?)?\}/gu;
const withoutPlaces = text => `${text}`.replace(HELD, ' ').replace(/\{n\}/gu, ' ');
// A kept word with its places filled from the facet on the page (`facet`:
// { title, option }), else null.
function fillPlaces(text, facet, titled) {
  if (typeof text !== 'string') return text;
  let missing = false;
  const out = text.replace(HELD, (all, name, from, to, joiner) => {
    if (from === undefined) {
      const said = name === 'facet' && titled ? titleForm(facet.title ?? '', titled) : null;
      if (said === null) missing = true;
      return said ?? '';
    }
    const words = wordsOfText(name === 'facet' ? facet.title : facet.option?.label);
    const last = to === undefined ? Number(from) : Number(to);
    const run = words.slice(Number(from) - 1, last);
    if (run.length !== last - Number(from) + 1 || run.length === 0) missing = true;
    return run.join(joiner ?? '');
  });
  return missing ? null : out;
}

const STORED_FACET = /^f:[0-9a-f]{16}$/u;
const isStored = rule => STORED_FACET.test(`${rule?.facet ?? ''}`);
const holdsPlaces = rule => [rule.key, rule.prefix, rule.constant, ...Object.values(rule.keys ?? {})]
  .some(text => typeof text === 'string' && /\{(?:facet|option)[:}]/u.test(text));

/** A working protocol from what the store kept and what this session kept apart (or nothing). */
export function addressProtocol(kept = null) {
  const valid = rule => rule && typeof rule === 'object' && FAMILIES.includes(rule.family) && typeof rule.facet === 'string';
  // A kept pattern predicts a facet not applied yet by its key, the facet's
  // place held.
  const runs = text => typeof text === 'string' && /\{(?:facet|option):/u.test(text);
  const place = text => typeof text === 'string' && text.includes('{facet}');
  const pattern = rule => (rule.pattern === true && rule.titled && ![rule.key, rule.prefix, ...Object.values(rule.keys ?? {})].some(runs)
    && (rule.keys ? Object.values(rule.keys).every(place) : place(rule.key ?? rule.prefix))
    ? { template: rule.keys ? { keys: { ...rule.keys }, form: rule.titled }
      : rule.key !== undefined ? { key: rule.key, form: rule.titled } : { prefix: rule.prefix, form: rule.titled } } : {});
  const session = (Array.isArray(kept?.session?.rules) ? kept.session.rules : []).filter(valid).map(rule => ({ ...rule }));
  const stored = (Array.isArray(kept?.rules) ? kept.rules : []).filter(valid).map(rule => ({ ...rule, ...pattern(rule) }));
  const signatures = list => (Array.isArray(list) ? list.filter(one => typeof one === 'string').slice(-24) : []);
  return {
    // (The session's first: learned since, where the store could not keep them.)
    rules: [...session, ...stored.filter(rule => !session.some(one => one.family === rule.family && sameFacet(one.facet, rule.facet)))],
    names: kept?.names && typeof kept.names === 'object' ? { ...kept.names } : null,
    refuted: new Set([...signatures(kept?.refuted), ...signatures(kept?.session?.refuted)]),
    // Refuted rules the store may not name (their own words could be a
    // person's): this session's only.
    refutedHere: new Set(signatures(kept?.session?.refuted)),
    reads: READS.includes(kept?.reads) ? kept.reads : null,
    changed: false,
    learned: 0,
    dropped: 0,
  };
}

/**
 * A rule as it writes the facet on the page now (`facet`: { title, option }):
 * a kept rule's places filled from the facet's title and its option's words;
 * null where they cannot be.
 */
export function resolveRule(rule, facet = {}) {
  if (!rule) return null;
  const out = { ...rule, facet: isStored(rule) ? norm(facet.title ?? '').slice(0, 60) : rule.facet };
  if (holdsPlaces(rule)) {
    const fill = text => fillPlaces(text, facet, rule.titled);
    if (out.key !== undefined && (out.key = fill(out.key)) === null) return null;
    if (out.prefix !== undefined && (out.prefix = fill(out.prefix)) === null) return null;
    if (out.constant !== undefined && (out.constant = fill(out.constant)) === null) return null;
    if (out.keys) {
      out.keys = Object.fromEntries(Object.entries(out.keys).map(([side, key]) => [side, fill(key)]));
      if (Object.values(out.keys).some(key => key === null)) return null;
    }
  }
  delete out.titled;
  delete out.pattern;
  return out;
}

/**
 * The form a rule is kept in: its facet's title as a digest, the title's
 * and a toggle's option's words in its keys and its word held as places, its
 * values by reference (the option's own value, its words as a slug, a yes) —
 * never a literal the page's options do not make. Null for a rule that would
 * keep what could be a person's or an account's (a mail address, a phone
 * number, an id, a token, a word of the facet's options or its title): that
 * one is kept for the session only.
 */
export function storedForm(rule) {
  if (!rule || !FAMILIES.includes(rule.family)) return null;
  const drop = ['source', 'templateId', 'link', 'template', 'seen', 'option'];
  if (isStored(rule)) return Object.fromEntries(Object.entries(rule).filter(([key, value]) => value !== undefined && !drop.includes(key)));
  // What a key may not hold but by its place: the facet's own title, and — a
  // toggle's key, which may name its option — an option's whole value or
  // label. (A list's, a select's or a sort's key is every option's: one that
  // holds an option's value holds it as the page's own word, an index's name
  // — "instant_search[sortBy]" beside the option "instant_search".)
  const toggle = rule.family === 'toggle';
  const seen = [...(toggle && Array.isArray(rule.seen) ? rule.seen : []), ...(toggle && rule.option ? [rule.option] : []), { label: rule.facet }];
  const option = toggle && rule.option?.label ? rule.option.label : null;
  let titled = null;
  let personal = false;
  const hold = (text, { title = true, only = false } = {}) => {
    if (typeof text !== 'string') return text;
    // (A toggle's option's words first: its key names its option.)
    let out = option ? holdRuns(text, option, 'option') : text;
    if (title) {
      const said = titleInKey(out, rule.facet);
      if (said) {
        if (titled !== null && titled !== said.form) personal = true;
        titled = said.form;
        out = said.key;
      }
    }
    out = holdRuns(out, rule.facet, 'facet');
    const rest = withoutPlaces(out);
    // (A toggle's word is its option's words and nothing else.)
    if (personalIn(rest, seen) || (only && /[\p{L}\p{N}]/u.test(rest))) personal = true;
    return out;
  };
  const out = { facet: facetId(rule.facet), family: rule.family, at: rule.at, spelling: rule.spelling };
  if (rule.spelling === 'yes') out.yes = rule.yes;
  if (rule.spelling === 'constant') out.constant = hold(rule.constant, { title: false, only: true });
  if (rule.key !== undefined) out.key = hold(rule.key);
  if (rule.keys) out.keys = Object.fromEntries(Object.entries(rule.keys).map(([side, key]) => [side, hold(key)]));
  if (rule.prefix !== undefined) out.prefix = hold(rule.prefix);
  // What goes with it (a fragment's lead, a list's page dropped or set back)
  // is the page's, never the facet's: kept only as it is, where it is clean.
  const clean = text => (typeof text === 'string' && !personalIn(text, seen) && !/[{}]/u.test(text) ? text : (personal = true, text));
  if (rule.fragmentPrefix !== undefined) out.fragmentPrefix = clean(rule.fragmentPrefix);
  if (rule.drops) out.drops = rule.drops.map(clean);
  if (rule.resets) out.resets = rule.resets.map(([key, value]) => [clean(key), /^\d{1,3}$/u.test(value) ? value : clean(`${value}@`)]);
  // (What the page kept is a hint, not the rule: one that could be a
  // person's is left out.)
  const keeps = (rule.keeps ?? []).filter(([key, value]) => typeof key === 'string' && !personalIn(key, seen) && !/[{}]/u.test(key)
    && ['0', '1', '*'].includes(value));
  if (keeps.length > 0) out.keeps = keeps.map(([key, value]) => [key, value]);
  // A toggle's key names its option or its facet by reference: one that
  // names neither ("assignee_jsmith" for "Mine") could name a person.
  if (toggle && out.key !== undefined && !/\{(?:facet|option)[:}]/u.test(out.key)
    && !(rule.names === true && /^[\p{L}_.[\]-]+$/u.test(out.key) && !personalIn(out.key, seen))) personal = true;
  for (const field of ['multi', 'joiner', 'base', 'pair', 'names', 'confirmed']) if (rule[field] !== undefined) out[field] = rule[field];
  if (titled !== null) out.titled = titled;
  // A pattern holds its facet's place.
  if (rule.template && titled !== null) out.pattern = true;
  return personal ? null : out;
}

// A rule as text whatever the order of its fields (a rule read from the store
// and the same rule learned again are one).
const stable = value => (Array.isArray(value) ? `[${value.map(stable).join(',')}]`
  : value && typeof value === 'object' ? `{${Object.keys(value).filter(key => value[key] !== undefined).sort()
    .map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}` : JSON.stringify(value));
// What a rule does, whatever it knows beside (the page's words, its option,
// whether it held, where it came from).
const doing = rule => stable({ ...rule, facet: facetId(rule.facet), confirmed: undefined, seen: undefined, option: undefined, source: undefined,
  templateId: undefined, link: undefined, titled: undefined, pattern: undefined, keeps: undefined });
// What the page was seen keeping, from two observations: both.
const keepsOf = (...rules) => [...new Map(rules.flatMap(rule => rule?.keeps ?? []).map(([key, value]) => [`${key}\u0000${value}`, [key, value]])).values()].slice(0, 8);
const ownOf = (protocol, rule) => protocol.rules.findIndex(one => one.family === rule.family && sameFacet(one.facet, rule.facet));
const facetOf = rule => ({ title: rule.facet, option: rule.option ?? null });

/** Keep a learned rule (a later one for the same facet replaces it); patterns follow from it. */
export function keepRule(protocol, rule) {
  const signature = ruleSignature(rule);
  if (protocol.refuted.has(signature)) return false;
  const at = ownOf(protocol, rule);
  const had = at >= 0 ? resolveRule(protocol.rules[at], facetOf(rule)) : null;
  const keeps = keepsOf(had && ruleSignature(had) === signature ? had : null, rule);
  if (had && ruleSignature(had) === signature && doing(had) === doing(rule)) {
    // The same rule seen again: what the page kept beside it, added.
    if (keeps.length > (had.keeps ?? []).length) {
      protocol.rules.splice(at, 1, { ...protocol.rules[at], keeps });
      protocol.changed = true;
    }
    return false;
  }
  const kept = { ...rule, ...(keeps.length > 0 ? { keeps } : {}), ...(had?.confirmed && ruleSignature(had) === signature ? { confirmed: true } : {}) };
  if (at >= 0) protocol.rules.splice(at, 1, kept);
  else protocol.rules.push(kept);
  if (rule.names === true && (rule.at === 'query' || rule.at === 'hash')) {
    protocol.names = { at: rule.at, ...(rule.prefix ? { prefix: rule.prefix } : {}), ...(protocol.names?.confirmed ? { confirmed: true } : {}) };
  }
  protocol.changed = true;
  protocol.learned += 1;
  return true;
}

/** A rule whose prediction the page did not show: dropped, and not learned again. */
export function refuteRule(protocol, rule) {
  const signature = ruleSignature(rule);
  protocol.refuted.add(signature);
  // (One the store may not keep is named to this session only.)
  if (storedForm({ ...rule, template: undefined }) === null) protocol.refutedHere.add(signature);
  protocol.rules = protocol.rules.filter(one => !(one.family === rule.family && sameFacet(one.facet, rule.facet)
    && ruleSignature(resolveRule(one, facetOf(rule)) ?? one) === signature));
  if (rule.source === 'names' && protocol.names && !protocol.names.confirmed) protocol.names = null;
  if (rule.source === 'template') {
    protocol.rules = protocol.rules.map(one => (templateId(one.template) === rule.templateId ? { ...one, template: undefined, pattern: undefined } : one));
  }
  protocol.changed = true;
  protocol.dropped += 1;
}

/** A rule the page showed right: kept as confirmed, and the page as one that reads its address. */
export function confirmRule(protocol, rule) {
  const kept = { ...rule };
  delete kept.source;
  delete kept.templateId;
  delete kept.link;
  kept.confirmed = true;
  const at = ownOf(protocol, rule);
  if (at >= 0) protocol.rules.splice(at, 1, kept);
  else protocol.rules.push(kept);
  if (rule.source === 'names' && protocol.names) protocol.names.confirmed = true;
  protocol.reads = 'confirmed';
  protocol.changed = true;
}

/**
 * The rule the protocol gives a facet now: its own, else the page's pattern —
 * its controls' own names, or a key that names facets by their titles.
 * `facet`: { title, family, names: {option?, value?, min?, max?, select?},
 * single, option (a toggle's) }.
 */
export function ruleFor(protocol, facet) {
  const family = facet.family;
  const live = rule => !protocol.refuted.has(ruleSignature(rule));
  for (const rule of protocol.rules) {
    if (rule.family !== family || !sameFacet(rule.facet, facet.title)) continue;
    const own = resolveRule(rule, facet);
    if (own && live(own)) return { ...own, ...(family === 'toggle' && facet.option ? { option: facet.option } : {}), source: 'rule' };
  }
  const names = facet.names ?? {};
  if (protocol.names) {
    const at = protocol.names.at;
    const base = { facet: facet.title, family, at, ...(protocol.names.prefix ? { prefix: protocol.names.prefix } : {}), source: 'names' };
    let rule = null;
    if (family === 'options' && names.option) rule = { ...base, key: names.option, spelling: 'value', ...(facet.single ? {} : { multi: 'repeat' }) };
    else if (family === 'toggle' && names.option && names.value) rule = { ...base, key: names.option, spelling: 'value' };
    else if (family === 'range' && (names.min || names.max)) rule = { ...base, keys: { ...(names.min ? { min: names.min } : {}), ...(names.max ? { max: names.max } : {}) }, spelling: 'number' };
    else if ((family === 'select' || family === 'sort') && names.select) rule = { ...base, key: names.select, spelling: 'value' };
    if (rule && live(rule)) return rule;
  }
  // A key another facet of the same family showed, with this facet's title in it.
  for (const pattern of protocol.rules.filter(rule => rule.family === family && rule.template && live(rule))) {
    const title = titleForm(facet.title, pattern.template.form);
    if (!title) continue;
    const say = text => text.replace('{facet}', title);
    const rule = { ...pattern, facet: facet.title, source: 'template', templateId: templateId(pattern.template) };
    for (const field of ['template', 'confirmed', 'names', 'titled', 'pattern', 'seen', 'option']) delete rule[field];
    if (pattern.template.key && pattern.key !== undefined) rule.key = say(pattern.template.key);
    else if (pattern.template.keys && pattern.keys) rule.keys = Object.fromEntries(Object.entries(pattern.template.keys).map(([side, key]) => [side, say(key)]));
    else if (pattern.template.prefix && pattern.prefix !== undefined) rule.prefix = say(pattern.template.prefix);
    else continue;
    if (live(rule)) return rule;
  }
  return null;
}

/**
 * What refine hands back for the store: its rules in their kept form (see
 * storedForm), bounded, no values, no address — and, apart, what only this
 * session may keep (rules whose words the store may not hold, and the
 * signatures of such rules refuted), never written.
 */
export function protocolRecord(protocol) {
  const rules = [];
  const session = [];
  for (const rule of protocol.rules.slice(-24)) {
    const form = storedForm(rule);
    if (form) rules.push(form);
    else session.push(Object.fromEntries(Object.entries(rule).filter(([key, value]) => value !== undefined
      && !['source', 'templateId', 'link'].includes(key))));
  }
  const here = protocol.refutedHere ?? new Set();
  const refuted = [...protocol.refuted].filter(signature => !here.has(signature)).slice(-24);
  return {
    rules,
    ...(protocol.names ? { names: { ...protocol.names } } : {}),
    refuted,
    ...(protocol.reads ? { reads: protocol.reads } : {}),
    ...(session.length > 0 || here.size > 0 ? { session: { rules: session, refuted: [...here].slice(-24) } } : {}),
  };
}

/**
 * The page side of one check (read in the isolated world): whether any of the
 * page's own links carries every word — or every path step — of a change
 * (a pagination link, a facet's reset, a filter link written from the page's
 * state), which says the page writes addresses it expects to be loaded. A
 * link to this very address (an anchor) is none. Answers a count, nothing else.
 */
export function linksCarryingInDocument({ words = [], steps = [] } = {}) {
  const here = new URL(location.href);
  let count = 0;
  for (const link of document.querySelectorAll('a[href]')) {
    let url = null;
    try { url = new URL(link.href); } catch { continue; }
    if (url.origin !== here.origin || (url.pathname === here.pathname && url.search === here.search)) continue;
    if (words.length > 0) {
      const params = new URLSearchParams(url.search);
      if (url.pathname !== here.pathname || !words.every(([key, value]) => params.getAll(key).includes(value))) continue;
    }
    if (steps.length > 0) {
      const parts = url.pathname.split('/').map(part => { try { return decodeURIComponent(part); } catch { return part; } });
      if (!steps.every(step => parts.includes(step))) continue;
    }
    count += 1;
    if (count >= 3) break;
  }
  return { count };
}
