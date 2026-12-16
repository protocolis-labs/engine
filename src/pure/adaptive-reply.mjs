// Pure rule for adaptive replies (ADAPTIVE30; see adaptive-reply.spec.md beside this file): under the person's setting
// engine.replies "adaptive", a HEAVY page's `read` text is cut from the top of its main content, and a long `extract`
// table to its first rows, each with one pointer whose command returns the rest; an `eval` value's long data runs
// (data: URLs, base64) are elided with one pointer saying how to read them. "Heavy" is APC's own measure of the page at
// reply time (the read's characters, the list's rows), at a bar set by the caller's effective model class. Everything
// else — the setting off, an explicit ask (limit, from, offset, pages, a .slice in the eval), a light page — answers
// null: the reply exactly as it is without this rule. No DOM, no globals, no clock: plain JSON in, plain JSON out. The
// golden vectors in tests/vectors/adaptive-reply.vectors.json are the contract (JS today; Rust → WebAssembly later).

// Per class: a read is heavy over `textHeavy` characters and is then cut to at most `readLimit` from the top; a list
// is heavy over `rowsHeavy` rows and is then cut to its first `rowsShown`. A strong model is given the compact view
// soonest (it follows a pointer); a light or undeclared one at a higher bar and with more of the page (it leans on the
// full view). The default full read is up to 16,000 characters; the strong cut starts at 4,000.
export const ADAPTIVE_THRESHOLDS = Object.freeze({
  strong: Object.freeze({ textHeavy: 6_000, readLimit: 4_000, rowsHeavy: 15, rowsShown: 10 }),
  standard: Object.freeze({ textHeavy: 9_000, readLimit: 6_000, rowsHeavy: 20, rowsShown: 15 }),
  light: Object.freeze({ textHeavy: 12_000, readLimit: 8_000, rowsHeavy: 30, rowsShown: 20 }),
  unknown: Object.freeze({ textHeavy: 12_000, readLimit: 8_000, rowsHeavy: 30, rowsShown: 20 }),
});
// Offsets address the retained selected source, not the per-response character cap.
export const READ_FROM_MAX = Number.MAX_SAFE_INTEGER;
// An eval value's run of data is elided when it is longer than this (whatever the class or the page).
export const DATA_RUN_OVER = 512;
// A cut ends at a line's end (else a word's) when one lies in the last quarter of the window.
const BOUNDARY_FLOOR = 0.75;

const whole = value => Number.isSafeInteger(value);
const given = value => value !== undefined && value !== null;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// 29980 → "29,980" (by hand: the same in every runtime).
export const grouped = count => `${count}`.replace(/\B(?=(\d{3})+(?!\d))/gu, ',');
// A command's arguments as the pointer prints them: {"from": 4000}.
const spaced = args => `{${Object.entries(args).map(([key, value]) => `${JSON.stringify(key)}: ${JSON.stringify(value)}`).join(', ')}}`;

// The decision: null (the reply as it is) or {readLimit, rowsShown}.
export function adaptiveReply(input) {
  if (!record(input) || input.setting !== 'adaptive') return null;
  const asked = record(input.asked) ? input.asked : {};
  const weight = record(input.weight) ? input.weight : {};
  const bar = ADAPTIVE_THRESHOLDS[Object.hasOwn(ADAPTIVE_THRESHOLDS, input.class) ? input.class : 'unknown'];
  if (input.op === 'read') {
    // The agent's own amount (a limit) or place (from) is its ask.
    if (given(asked.limit) || given(asked.from)) return null;
    return whole(weight.textChars) && weight.textChars > bar.textHeavy ? { readLimit: bar.readLimit, rowsShown: null } : null;
  }
  if (input.op === 'extract') {
    // Rows asked by number or place, the page's own data, several pages, positions or keys aligned to the rows.
    if (given(asked.limit) || given(asked.offset) || given(asked.from) || given(asked.rows)
      || (whole(asked.pages) && asked.pages > 1) || asked.positions === true || asked.keys === true) return null;
    return whole(weight.rows) && weight.rows > bar.rowsHeavy ? { readLimit: null, rowsShown: bar.rowsShown } : null;
  }
  return null;
}

// A read's text cut to readLimit characters from its top, at a line's end where one is near: the shape read-limit's
// cut answers ({text, unit, truncated, shown?, of?}) and `more` {characters, from, atLeast?} for the pointer. Null when
// there is nothing to cut. `sourceCut`: the reader had already cut the page's text at its own bound, so the whole is
// not known (no `of`; the characters left are at least `more.characters`).
export function readCut(input) {
  if (!record(input) || typeof input.text !== 'string' || !whole(input.readLimit) || input.readLimit < 1) return null;
  const { text, readLimit } = input;
  const sourceCut = input.sourceCut === true;
  if (text.length <= readLimit) return null;
  const window = text.slice(0, readLimit);
  const floor = Math.floor(readLimit * BOUNDARY_FLOOR);
  let end = readLimit;
  let next = readLimit;
  const line = window.lastIndexOf('\n');
  if (line >= floor) { end = line + 1; next = end; } else {
    let space = -1;
    for (let at = window.length - 1; at >= floor; at -= 1) if (/\s/u.test(window[at])) { space = at; break; }
    if (space >= floor) { end = space + 1; next = end; }
  }
  if (text.slice(next).trim() === '' && !sourceCut) return null;
  const kept = text.slice(0, end);
  const ask = record(input.ask) ? Object.fromEntries(['frame', 'frames', 'show', 'lease', 'scope', 'end']
    .filter(key => input.ask[key] !== undefined).map(key => [key, input.ask[key]])) : {};
  return { text: kept, unit: 'characters', truncated: true, ...(sourceCut ? {} : { shown: kept.length, of: text.length }),
    more: { characters: text.length - next, from: next, ...(sourceCut ? { atLeast: true } : {}),
      ...(Object.keys(ask).length ? { read: ask } : {}) } };
}

// The pointer line after a cut read: the characters left and the one call that reads them, or find for some words.
export function readPointer(more) {
  if (!record(more) || !whole(more.from) || (!whole(more.characters) && more.characters !== null)) return null;
  const left = more.characters > 0 ? `${grouped(more.characters)}${more.atLeast === true ? '+' : ''} more characters` : 'more characters';
  const ask = record(more.read) ? Object.fromEntries(['frame', 'frames', 'show', 'lease', 'scope', 'end', 'limit']
    .filter(key => more.read[key] !== undefined).map(key => [key, more.read[key]])) : {};
  return `${left}: read ${spaced({ ...ask, from: more.from })} · find ${spaced({ text: '<words>' })}`;
}

// A list's answer cut to its first rowsShown records (items or a table's rows), with `more` {rows, extract} — the
// extract the agent sent plus the offset where the rest begins. Null when nothing is cut, or when the answer's rows
// are not one complete plain run (a budget/row cut, skipped records, an offset, or several pages).
export function rowsCut(input) {
  if (!record(input) || !record(input.answer) || !whole(input.rowsShown) || input.rowsShown < 1) return null;
  const { answer, rowsShown } = input;
  const key = Array.isArray(answer.items) ? 'items' : Array.isArray(answer.rows) ? 'rows' : null;
  if (key === null || answer[key].length <= rowsShown) return null;
  // A collection count is not a promise that this answer contains all of its records. Keep the reader's own
  // incomplete answer, including its truncation evidence, rather than advertise a different extraction window.
  if (answer.truncated === true || answer.complete === false
    || (whole(answer.count) && answer.count > answer[key].length)) return null;
  if (given(answer.nextOffset) || given(answer.offset) || answer.from === 'data'
    || (Array.isArray(answer.perPage) && answer.perPage.length > 1) || given(answer.firstRow) || given(answer.recordKeys)) return null;
  const ask = record(input.ask) ? input.ask : {};
  // Bounds and sorting can make count refer to a different collection, and their continuation may re-bound it.
  const ranges = record(ask.where) && Object.values(ask.where).some(value => record(value) && ('min' in value || 'max' in value));
  const dateSort = typeof ask.sort === 'string' && /date|time|when|publish|post|updat|added|listed|recen|newest|oldest|year/iu.test(ask.sort.replace(/^-/u, ''));
  if (ranges || dateSort || given(answer.bounded) || given(answer.dates)) return null;
  const hidden = answer[key].length - rowsShown;
  return { ...answer, [key]: answer[key].slice(0, rowsShown), shown: rowsShown,
    more: { rows: hidden, extract: { ...ask, offset: rowsShown, limit: hidden } } };
}

// The pointer line after a cut list: the rows left and the extract that reads them.
export function rowsPointer(more) {
  if (!record(more) || !whole(more.rows) || !record(more.extract)) return null;
  return `${grouped(more.rows)} more row${more.rows === 1 ? '' : 's'}: extract ${spaced(more.extract)}`;
}

// Runs of data in an eval's value: a data: URL (to the first space, quote, bracket or angle) and a bare run of the
// base64 alphabet, each longer than DATA_RUN_OVER, replaced by "[<what> … N characters elided]".
const DATA_URL = /data:([a-z0-9.+-]+\/[a-z0-9.+-]+)?((?:;[a-z0-9.+-]+=[a-z0-9.+-]+)*)(;base64)?,[^\s"'<>()]*/giu;
const BASE64_RUN = new RegExp(`[A-Za-z0-9+/_-]{${DATA_RUN_OVER + 1},}={0,2}`, 'gu');
const MAX_DEPTH = 64;
const MAX_NODES = 100_000;
// Scan conservatively: method names in identifiers or strings preserve the answer. Unknown syntax,
// escaped tokens, templates and dynamic computed properties are uncertain and preserve it too.
function partOrUncertain(source) {
  const tokens = [];
  for (let i = 0; i < source.length;) {
    const c = source[i];
    if (/\s/u.test(c)) { i += 1; continue; }
    if (c === '/' && source[i + 1] === '/') {
      i += 2; while (i < source.length && source[i] !== '\n' && source[i] !== '\r') i += 1;
      continue;
    }
    if (c === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2); if (end < 0) return true;
      i = end + 2; continue;
    }
    if (c === '"' || c === "'") {
      const quote = c; let value = ''; i += 1;
      while (i < source.length && source[i] !== quote) {
        if (source[i] === '\\' || source[i] === '\n' || source[i] === '\r') return true;
        value += source[i++];
      }
      if (i === source.length) return true;
      i += 1; tokens.push({ kind: 'string', value }); continue;
    }
    if (/[A-Za-z_$]/u.test(c)) {
      let end = i + 1; while (end < source.length && /[A-Za-z0-9_$]/u.test(source[end])) end += 1;
      tokens.push({ kind: 'identifier', value: source.slice(i, end) }); i = end; continue;
    }
    if (/[0-9]/u.test(c)) {
      let end = i + 1; while (end < source.length && /[0-9]/u.test(source[end])) end += 1;
      tokens.push({ kind: 'number', value: source.slice(i, end) }); i = end; continue;
    }
    // Slash may start a regex; backticks, escapes and non-ASCII identifiers need a full parser.
    if (!'(){}[].,;:?+-*%!=<>&|^~'.includes(c)) return true;
    tokens.push({ kind: 'punct', value: c }); i += 1;
  }
  if (tokens.length === 0) return true;
  const stack = [];
  const closing = { ')': '(', ']': '[', '}': '{' };
  for (const token of tokens) {
    if (token.kind !== 'punct') continue;
    if ('([{'.includes(token.value)) stack.push(token.value);
    else if (Object.hasOwn(closing, token.value) && stack.pop() !== closing[token.value]) return true;
  }
  if (stack.length) return true;
  if (tokens.some(token => (token.kind === 'identifier' || token.kind === 'string')
    && /^(?:slice|substring|substr)$/u.test(token.value))) return true;
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i].value !== '[') continue;
    // Numeric and literal-string access is unambiguous. Arrays and computed expressions are uncertain.
    if (!['number', 'string'].includes(tokens[i + 1]?.kind) || tokens[i + 2]?.value !== ']') return true;
  }
  return false;
}

function elideString(text, tally) {
  if (text.length <= DATA_RUN_OVER) return text;
  const urls = text.replace(DATA_URL, (url, type = '', params = '', base64 = '') => {
    if (url.length <= DATA_RUN_OVER) return url;
    const head = `data:${type}${params}${base64}`.slice(0, 80);
    const cut = url.length - head.length;
    tally.runs += 1; tally.characters += cut;
    return `[${head} … ${grouped(cut)} characters elided]`;
  });
  return urls.replace(BASE64_RUN, run => {
    tally.runs += 1; tally.characters += run.length;
    return `[base64 … ${grouped(run.length)} characters elided]`;
  });
}

// An eval's value with its long data runs elided: null (the value as it is) when the setting is not adaptive, when
// the source asks for a part of a value itself (.slice, .substring, .substr — the pointer's own call), or when there is
// nothing to elide; else {value, runs, characters}.
export function dataElision(input) {
  if (!record(input) || input.setting !== 'adaptive') return null;
  if (typeof input.source !== 'string' || partOrUncertain(input.source)) return null;
  const tally = { runs: 0, characters: 0 };
  let nodes = 0;
  const walk = (value, depth) => {
    nodes += 1;
    if (typeof value === 'string') return elideString(value, tally);
    if (value === null || typeof value !== 'object' || depth >= MAX_DEPTH || nodes > MAX_NODES) return value;
    if (Array.isArray(value)) return value.map(item => walk(item, depth + 1));
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, walk(item, depth + 1)]));
  };
  const value = walk(input.value, 0);
  return tally.runs === 0 ? null : { value, runs: tally.runs, characters: tally.characters };
}

// The pointer line after an elided eval: how many runs, how many characters, and how to read one.
export function elisionPointer(elided) {
  if (!record(elided) || !whole(elided.runs) || !whole(elided.characters) || elided.runs < 1) return null;
  return `elided: ${elided.runs} long data run${elided.runs === 1 ? '' : 's'} (${grouped(elided.characters)} characters)`
    + ' — eval returning the value\'s .length, or a .slice(start, end) of it, reads it (an eval with .slice is answered whole)';
}
