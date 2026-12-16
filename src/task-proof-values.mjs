import { corroborateWitness } from './task-proof-corroboration.mjs';
import { factPath, factScope, corroborateFacts } from './task-proof-access.mjs';
// R2 pure projection helpers. PROOF-SPEC derived algorithms are the authority.
// Never import task-verify or any of its heuristic callers into this graph.
import qs from 'qs';
import { parse as parseDomain } from 'tldts';
import { corroborateControlState, TYPE_FORMS, typeName as normalizeTypeName } from './task-proof-controls.mjs';
import { typeNoun } from './pure/task-type-noun.mjs';

// Unicode default folding exceptions to lowercase, generated from Unicode 14
// CaseFolding data exposed by Python's Unicode tables; NFKC runs first.
const FOLD_EXCEPTIONS = {"\u00b5":"\u03bc","\u00df":"ss","\u0149":"\u02bcn","\u017f":"s","\u01f0":"j\u030c","\u0345":"\u03b9","\u0390":"\u03b9\u0308\u0301","\u03b0":"\u03c5\u0308\u0301","\u03c2":"\u03c3","\u03d0":"\u03b2","\u03d1":"\u03b8","\u03d5":"\u03c6","\u03d6":"\u03c0","\u03f0":"\u03ba","\u03f1":"\u03c1","\u03f5":"\u03b5","\u0587":"\u0565\u0582","\u13a0":"\u13a0","\u13a1":"\u13a1","\u13a2":"\u13a2","\u13a3":"\u13a3","\u13a4":"\u13a4","\u13a5":"\u13a5","\u13a6":"\u13a6","\u13a7":"\u13a7","\u13a8":"\u13a8","\u13a9":"\u13a9","\u13aa":"\u13aa","\u13ab":"\u13ab","\u13ac":"\u13ac","\u13ad":"\u13ad","\u13ae":"\u13ae","\u13af":"\u13af","\u13b0":"\u13b0","\u13b1":"\u13b1","\u13b2":"\u13b2","\u13b3":"\u13b3","\u13b4":"\u13b4","\u13b5":"\u13b5","\u13b6":"\u13b6","\u13b7":"\u13b7","\u13b8":"\u13b8","\u13b9":"\u13b9","\u13ba":"\u13ba","\u13bb":"\u13bb","\u13bc":"\u13bc","\u13bd":"\u13bd","\u13be":"\u13be","\u13bf":"\u13bf","\u13c0":"\u13c0","\u13c1":"\u13c1","\u13c2":"\u13c2","\u13c3":"\u13c3","\u13c4":"\u13c4","\u13c5":"\u13c5","\u13c6":"\u13c6","\u13c7":"\u13c7","\u13c8":"\u13c8","\u13c9":"\u13c9","\u13ca":"\u13ca","\u13cb":"\u13cb","\u13cc":"\u13cc","\u13cd":"\u13cd","\u13ce":"\u13ce","\u13cf":"\u13cf","\u13d0":"\u13d0","\u13d1":"\u13d1","\u13d2":"\u13d2","\u13d3":"\u13d3","\u13d4":"\u13d4","\u13d5":"\u13d5","\u13d6":"\u13d6","\u13d7":"\u13d7","\u13d8":"\u13d8","\u13d9":"\u13d9","\u13da":"\u13da","\u13db":"\u13db","\u13dc":"\u13dc","\u13dd":"\u13dd","\u13de":"\u13de","\u13df":"\u13df","\u13e0":"\u13e0","\u13e1":"\u13e1","\u13e2":"\u13e2","\u13e3":"\u13e3","\u13e4":"\u13e4","\u13e5":"\u13e5","\u13e6":"\u13e6","\u13e7":"\u13e7","\u13e8":"\u13e8","\u13e9":"\u13e9","\u13ea":"\u13ea","\u13eb":"\u13eb","\u13ec":"\u13ec","\u13ed":"\u13ed","\u13ee":"\u13ee","\u13ef":"\u13ef","\u13f0":"\u13f0","\u13f1":"\u13f1","\u13f2":"\u13f2","\u13f3":"\u13f3","\u13f4":"\u13f4","\u13f5":"\u13f5","\u13f8":"\u13f0","\u13f9":"\u13f1","\u13fa":"\u13f2","\u13fb":"\u13f3","\u13fc":"\u13f4","\u13fd":"\u13f5","\u1c80":"\u0432","\u1c81":"\u0434","\u1c82":"\u043e","\u1c83":"\u0441","\u1c84":"\u0442","\u1c85":"\u0442","\u1c86":"\u044a","\u1c87":"\u0463","\u1c88":"\ua64b","\u1e96":"h\u0331","\u1e97":"t\u0308","\u1e98":"w\u030a","\u1e99":"y\u030a","\u1e9a":"a\u02be","\u1e9b":"\u1e61","\u1e9e":"ss","\u1f50":"\u03c5\u0313","\u1f52":"\u03c5\u0313\u0300","\u1f54":"\u03c5\u0313\u0301","\u1f56":"\u03c5\u0313\u0342","\u1f80":"\u1f00\u03b9","\u1f81":"\u1f01\u03b9","\u1f82":"\u1f02\u03b9","\u1f83":"\u1f03\u03b9","\u1f84":"\u1f04\u03b9","\u1f85":"\u1f05\u03b9","\u1f86":"\u1f06\u03b9","\u1f87":"\u1f07\u03b9","\u1f88":"\u1f00\u03b9","\u1f89":"\u1f01\u03b9","\u1f8a":"\u1f02\u03b9","\u1f8b":"\u1f03\u03b9","\u1f8c":"\u1f04\u03b9","\u1f8d":"\u1f05\u03b9","\u1f8e":"\u1f06\u03b9","\u1f8f":"\u1f07\u03b9","\u1f90":"\u1f20\u03b9","\u1f91":"\u1f21\u03b9","\u1f92":"\u1f22\u03b9","\u1f93":"\u1f23\u03b9","\u1f94":"\u1f24\u03b9","\u1f95":"\u1f25\u03b9","\u1f96":"\u1f26\u03b9","\u1f97":"\u1f27\u03b9","\u1f98":"\u1f20\u03b9","\u1f99":"\u1f21\u03b9","\u1f9a":"\u1f22\u03b9","\u1f9b":"\u1f23\u03b9","\u1f9c":"\u1f24\u03b9","\u1f9d":"\u1f25\u03b9","\u1f9e":"\u1f26\u03b9","\u1f9f":"\u1f27\u03b9","\u1fa0":"\u1f60\u03b9","\u1fa1":"\u1f61\u03b9","\u1fa2":"\u1f62\u03b9","\u1fa3":"\u1f63\u03b9","\u1fa4":"\u1f64\u03b9","\u1fa5":"\u1f65\u03b9","\u1fa6":"\u1f66\u03b9","\u1fa7":"\u1f67\u03b9","\u1fa8":"\u1f60\u03b9","\u1fa9":"\u1f61\u03b9","\u1faa":"\u1f62\u03b9","\u1fab":"\u1f63\u03b9","\u1fac":"\u1f64\u03b9","\u1fad":"\u1f65\u03b9","\u1fae":"\u1f66\u03b9","\u1faf":"\u1f67\u03b9","\u1fb2":"\u1f70\u03b9","\u1fb3":"\u03b1\u03b9","\u1fb4":"\u03ac\u03b9","\u1fb6":"\u03b1\u0342","\u1fb7":"\u03b1\u0342\u03b9","\u1fbc":"\u03b1\u03b9","\u1fbe":"\u03b9","\u1fc2":"\u1f74\u03b9","\u1fc3":"\u03b7\u03b9","\u1fc4":"\u03ae\u03b9","\u1fc6":"\u03b7\u0342","\u1fc7":"\u03b7\u0342\u03b9","\u1fcc":"\u03b7\u03b9","\u1fd2":"\u03b9\u0308\u0300","\u1fd3":"\u03b9\u0308\u0301","\u1fd6":"\u03b9\u0342","\u1fd7":"\u03b9\u0308\u0342","\u1fe2":"\u03c5\u0308\u0300","\u1fe3":"\u03c5\u0308\u0301","\u1fe4":"\u03c1\u0313","\u1fe6":"\u03c5\u0342","\u1fe7":"\u03c5\u0308\u0342","\u1ff2":"\u1f7c\u03b9","\u1ff3":"\u03c9\u03b9","\u1ff4":"\u03ce\u03b9","\u1ff6":"\u03c9\u0342","\u1ff7":"\u03c9\u0342\u03b9","\u1ffc":"\u03c9\u03b9","\uab70":"\u13a0","\uab71":"\u13a1","\uab72":"\u13a2","\uab73":"\u13a3","\uab74":"\u13a4","\uab75":"\u13a5","\uab76":"\u13a6","\uab77":"\u13a7","\uab78":"\u13a8","\uab79":"\u13a9","\uab7a":"\u13aa","\uab7b":"\u13ab","\uab7c":"\u13ac","\uab7d":"\u13ad","\uab7e":"\u13ae","\uab7f":"\u13af","\uab80":"\u13b0","\uab81":"\u13b1","\uab82":"\u13b2","\uab83":"\u13b3","\uab84":"\u13b4","\uab85":"\u13b5","\uab86":"\u13b6","\uab87":"\u13b7","\uab88":"\u13b8","\uab89":"\u13b9","\uab8a":"\u13ba","\uab8b":"\u13bb","\uab8c":"\u13bc","\uab8d":"\u13bd","\uab8e":"\u13be","\uab8f":"\u13bf","\uab90":"\u13c0","\uab91":"\u13c1","\uab92":"\u13c2","\uab93":"\u13c3","\uab94":"\u13c4","\uab95":"\u13c5","\uab96":"\u13c6","\uab97":"\u13c7","\uab98":"\u13c8","\uab99":"\u13c9","\uab9a":"\u13ca","\uab9b":"\u13cb","\uab9c":"\u13cc","\uab9d":"\u13cd","\uab9e":"\u13ce","\uab9f":"\u13cf","\uaba0":"\u13d0","\uaba1":"\u13d1","\uaba2":"\u13d2","\uaba3":"\u13d3","\uaba4":"\u13d4","\uaba5":"\u13d5","\uaba6":"\u13d6","\uaba7":"\u13d7","\uaba8":"\u13d8","\uaba9":"\u13d9","\uabaa":"\u13da","\uabab":"\u13db","\uabac":"\u13dc","\uabad":"\u13dd","\uabae":"\u13de","\uabaf":"\u13df","\uabb0":"\u13e0","\uabb1":"\u13e1","\uabb2":"\u13e2","\uabb3":"\u13e3","\uabb4":"\u13e4","\uabb5":"\u13e5","\uabb6":"\u13e6","\uabb7":"\u13e7","\uabb8":"\u13e8","\uabb9":"\u13e9","\uabba":"\u13ea","\uabbb":"\u13eb","\uabbc":"\u13ec","\uabbd":"\u13ed","\uabbe":"\u13ee","\uabbf":"\u13ef","\ufb00":"ff","\ufb01":"fi","\ufb02":"fl","\ufb03":"ffi","\ufb04":"ffl","\ufb05":"st","\ufb06":"st","\ufb13":"\u0574\u0576","\ufb14":"\u0574\u0565","\ufb15":"\u0574\u056b","\ufb16":"\u057e\u0576","\ufb17":"\u0574\u056d"};
// TDW2 r2 (latency): normWhole is a pure function of a primitive string and
// three flags. Retain bounded results; long strings are never retained.
const wholeTexts = Array.from({ length: 8 }, () => new Map());
export function normWhole(value, { caseSensitive = false, entity = false, label = false } = {}) {
  if (typeof value !== 'string') return null;
  const retained = value.length <= 256 ? wholeTexts[(caseSensitive ? 1 : 0) | (entity ? 2 : 0) | (label ? 4 : 0)] : null;
  const known = retained?.get(value);
  if (known !== undefined) return known;
  const text = wholeText(value, caseSensitive, entity, label);
  if (retained) { if (retained.size >= 2048) retained.clear(); retained.set(value, text); }
  return text;
}
function wholeText(value, caseSensitive, entity, label) {
  let text = value.normalize('NFKC');
  if (!caseSensitive) text = Array.from(text, c => FOLD_EXCEPTIONS[c] ?? c.toLowerCase()).join('');
  text = text.replace(/\p{White_Space}+/gu, ' ').trim();
  if (entity || label) text = text.replace(/:$/u, '').trim();
  if (entity && /^(?:"[\s\S]*"|'[\s\S]*'|“[\s\S]*”|‘[\s\S]*’)$/u.test(text)) text = text.slice(1, -1).trim();
  return text;
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const nonempty = value => typeof value === 'string' && value.length > 0;
const options = Object.freeze({ depth: 5, parameterLimit: 1000, allowPrototypes: false, arrayLimit: 20, allowSparse: false, parseArrays: true, duplicates: 'combine', allowDots: false, decodeDotInKeys: false, comma: false, charset: 'utf-8', delimiter: '&' });
const forbiddenKeys = new Set(['__proto__', 'prototype', 'constructor', ...Object.getOwnPropertyNames(Object.prototype)]);

/** Full raw query occurrence accounting; any lossy qs representation abstains. */
export function addressLeaves(href, { sameDocumentTargets = [] } = {}) {
  const result = { leaves: [], pathSegments: [], fragment: null, complete: false, losses: [] };
  const loss = code => { if (!result.losses.includes(code)) result.losses.push(code); };
  let url;
  try { url = new URL(href); if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw Error(); }
  catch { loss('invalid_url'); return result; }
  const decode = value => { try { return decodeURIComponent(value.replace(/\+/gu, ' ')); } catch { loss('malformed_decode'); return null; } };
  const addPath = path => { for (const segment of path.split('/').filter(Boolean)) { const value = decode(segment.replace(/\+/gu, '%2B')); if (value != null) result.pathSegments.push(value); } };
  addPath(url.pathname);
  const parseQuery = (query, source) => {
    if (!query) return;
    const raw = query.split('&');
    if (raw.length > options.parameterLimit) { loss('parameter_limit'); return; }
    const local = [], arrays = new Map();
    for (const token of raw) {
      if (!token || !token.includes('=')) { loss('unresolved_occurrence'); continue; }
      const at = token.indexOf('='), key = decode(token.slice(0, at)), value = decode(token.slice(at + 1));
      if (key == null || value == null) continue;
      const match = /^([^\[\]]+)((?:\[[^\[\]]*\])*)$/u.exec(key);
      if (!match) { loss('unresolved_path'); continue; }
      const path = [match[1], ...Array.from(match[2].matchAll(/\[([^\[\]]*)\]/gu), m => m[1])];
      if (path.length - 1 > options.depth) { loss('depth_limit'); continue; }
      if (path.some(p => forbiddenKeys.has(p))) { loss('prototype_loss'); continue; }
      for (let i = 1; i < path.length; i++) {
        if (path[i] === '') {
          // Nested anonymous object arrays have ambiguous cross-occurrence joins.
          if (i !== path.length - 1) { loss('ambiguous_array'); break; }
          const prefix = JSON.stringify(path.slice(0, i));
          const next = arrays.get(prefix) ?? 0; arrays.set(prefix, next + 1); path[i] = String(next);
        }
        if (/^\d+$/u.test(path[i]) && (String(Number(path[i])) !== path[i] || Number(path[i]) > options.arrayLimit)) loss('array_limit');
      }
      const namedPath = path.filter(part => !/^\d+$/u.test(part));
      local.push({ source, path, containerPath: namedPath.slice(0, -1), leaf: namedPath.at(-1), value, occurrence: result.leaves.length + local.length });
    }
    let parsed;
    try { parsed = qs.parse(query, options); } catch { loss('qs_parse'); return; }
    const groups = new Map();
    for (const leaf of local) { const key = JSON.stringify(leaf.path); if (!groups.has(key)) groups.set(key, []); groups.get(key).push(leaf); }
    const represented = new Set();
    for (const leaves of groups.values()) {
      let cursor = parsed;
      for (const segment of leaves[0].path) cursor = cursor != null && Object.hasOwn(cursor, segment) ? cursor[segment] : undefined;
      const values = leaves.length > 1 ? cursor : [cursor];
      if (!Array.isArray(values) || values.length !== leaves.length || values.some((v, i) => typeof v !== 'string' || v !== leaves[i].value)) loss('representation_loss');
      leaves.forEach(leaf => { leaf.multiplicity = leaves.filter(v => v.value === leaf.value).length; represented.add(JSON.stringify(leaf.path)); });
    }
    const flatten = (value, path = []) => {
      if (typeof value === 'string') {
        if (!represented.has(JSON.stringify(path)) && !represented.has(JSON.stringify(path.slice(0, -1)))) loss('unaccounted_representation');
      } else if (value && typeof value === 'object') for (const key of Object.keys(value)) flatten(value[key], [...path, key]);
      else loss('unsupported_leaf');
    };
    flatten(parsed);
    // Reject sparse indices even though qs compacts them into apparently valid arrays.
    const indexed = new Map();
    for (const { path } of local) path.forEach((part, i) => {
      if (i && /^\d+$/u.test(part)) { const prefix = JSON.stringify(path.slice(0, i)); if (!indexed.has(prefix)) indexed.set(prefix, new Set()); indexed.get(prefix).add(Number(part)); }
    });
    for (const set of indexed.values()) if ([...set].sort((a, b) => a - b).some((v, i) => v !== i)) loss('sparse_array');
    result.leaves.push(...local);
    if (result.leaves.length > options.parameterLimit) loss('parameter_limit');
  };
  parseQuery(url.search.slice(1), 'query');
  if (url.hash) {
    const hash = url.hash.slice(1);
    if (hash.startsWith('/')) {
      const at = hash.indexOf('?'); addPath(at < 0 ? hash : hash.slice(0, at));
      result.fragment = { kind: 'route', path: at < 0 ? hash : hash.slice(0, at) };
      if (at >= 0) parseQuery(hash.slice(at + 1), 'fragment');
    } else if (hash.includes('=')) { result.fragment = { kind: 'query' }; parseQuery(hash, 'fragment'); }
    else {
      const target = decode(hash.replace(/\+/gu, '%2B'));
      result.fragment = { kind: 'anchor', target };
      if (!sameDocumentTargets.includes(target)) loss('unresolved_fragment');
    }
  }
  result.complete = result.losses.length === 0;
  return result;
}

// Reviewed N1 numericValue grammar copied as an ordinary function, avoiding
// task-value-match module evaluation (its serialization wrappers use Function).
function proofNumericValue(value) {
  if (typeof value !== 'string') return null;
  const text = value.normalize('NFKC').trim().replace(/−/gu, '-').replace(/’/gu, "'");
  if (/[\r\n\t]/u.test(text)) return null;
  const match = /^([+-])? *(?:(US\$|USD|EUR|GBP|CAD|AUD|JPY|[$€£¥₹₩]) *)?([+-])? *(\d[\d., ']*?)(?: *(US\$|USD|EUR|GBP|CAD|AUD|JPY|[$€£¥₹₩]))?$/iu.exec(text);
  if (!match || match[1] && match[3] || match[2] && match[5]) return null;
  const currencies = { '$': 'USD', 'US$': 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', '₹': 'INR', '₩': 'KRW' };
  const mark = (match[2] ?? match[5] ?? '').toUpperCase();
  const currency = currencies[mark] ?? (mark || null);
  const body = match[4].trim();
  const grouped = (integer, separator) => {
    const groups = integer.split(separator);
    return groups.length > 1 && /^[1-9]\d{0,2}$/u.test(groups[0]) && groups.slice(1).every(group => /^\d{3}$/u.test(group));
  };
  let integer = body, fraction = '';
  if (/[ ']/u.test(body)) {
    const separator = body.includes(' ') ? ' ' : "'";
    if (body.includes(' ') && body.includes("'")) return null;
    const decimal = body.match(/[.,](\d+)$/u);
    if (decimal) { integer = body.slice(0, decimal.index); fraction = decimal[1]; }
    if (!grouped(integer, separator)) return null;
    integer = integer.split(separator).join('');
  } else if (body.includes('.') && body.includes(',')) {
    const decimal = body.lastIndexOf('.') > body.lastIndexOf(',') ? '.' : ',';
    const separator = decimal === '.' ? ',' : '.';
    const at = body.lastIndexOf(decimal);
    integer = body.slice(0, at); fraction = body.slice(at + 1);
    if (!/^\d+$/u.test(fraction) || !grouped(integer, separator)) return null;
    integer = integer.split(separator).join('');
  } else if (/[.,]/u.test(body)) {
    const separator = body.includes(',') ? ',' : '.';
    const groups = body.split(separator);
    if (groups.length > 2) {
      if (!grouped(body, separator)) return null;
      integer = groups.join('');
    } else {
      [integer, fraction] = groups;
      if (!/^\d+$/u.test(integer) || !/^\d+$/u.test(fraction)) return null;
      if (fraction.length === 3 && !/^0+$/u.test(integer)) {
        if (separator !== ',' || !['USD', 'GBP', 'CAD', 'AUD', 'JPY', 'INR', 'KRW'].includes(currency) || !grouped(body, separator)) return null;
        integer += fraction; fraction = '';
      }
    }
  }
  if (!/^\d+$/u.test(integer) || fraction && !/^\d+$/u.test(fraction)) return null;
  integer = integer.replace(/^0+(?=\d)/u, '');
  fraction = fraction.replace(/0+$/u, '');
  const negative = (match[1] ?? match[3]) === '-' && (integer !== '0' || fraction !== '');
  const amount = `${negative ? '-' : ''}${integer}${fraction ? '.' + fraction : ''}`;
  const number = Number(amount);
  // A valid spelling must not silently acquire a different decimal value when
  // projected to Number. Keep the original decimal precision for this check.
  if (!Number.isFinite(number) || Math.abs(number) > Number.MAX_SAFE_INTEGER || fraction.length > 100
    || number.toFixed(fraction.length) !== amount) return null;
  return { currency, amount, number };
}

export function strictNumber(rawText, _localeWitness = null, unitMark = null) {
  if (unitMark != null && typeof unitMark !== 'string') return null;
  let text = rawText;
  const currencies = { '$': 'USD', 'US$': 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', '₹': 'INR', '₩': 'KRW' };
  if (typeof text === 'string' && unitMark) {
    const marks = text.match(/US\$|USD|EUR|GBP|CAD|AUD|JPY|[$€£¥₹₩]/giu) ?? [];
    if (marks.some(mark => (currencies[mark.toUpperCase()] ?? mark.toUpperCase()) !== (currencies[unitMark.toUpperCase()] ?? unitMark.toUpperCase()))) return null;
    if (!marks.length && /^(?:USD|EUR|GBP|CAD|AUD|JPY|[$€£¥₹₩])$/u.test(unitMark)) text = `${text} ${unitMark}`;
  }
  if (typeof text === 'number') return Number.isFinite(text) && Math.abs(text) <= Number.MAX_SAFE_INTEGER ? text : null;
  return proofNumericValue(text)?.number ?? null;
}

/** Equality of complete whole values at exact qs paths, preserving multiplicity. */
export function exactTypedAddress(addressOrHref, expectedLeaves) {
  const address = typeof addressOrHref === 'string' ? addressLeaves(addressOrHref) : addressOrHref;
  if (address?.complete !== true || !Array.isArray(address.leaves) || !Array.isArray(expectedLeaves) || !expectedLeaves.length) return false;
  const paths = new Map();
  for (const expected of expectedLeaves) {
    if (!Array.isArray(expected.path) || !expected.path.length || !expected.path.every(nonempty)) return false;
    const key = JSON.stringify(expected.path); if (!paths.has(key)) paths.set(key, []);
    const count = expected.multiplicity ?? 1; if (!Number.isSafeInteger(count) || count < 1 || count > 1000) return false;
    for (let i = 0; i < count; i++) paths.get(key).push(expected);
  }
  const equals = (actual, expected) => {
    if (expected.source && actual.source !== expected.source) return false;
    // Units/currency/basis are semantic fields: absent projected facts never match.
    if (['unit', 'currency', 'basis'].some(key => expected[key] != null && actual[key] !== expected[key])) return false;
    switch (expected.type) {
      case 'string': return typeof expected.value === 'string' && normWhole(actual.value) === normWhole(expected.value);
      case 'number': { const value = strictNumber(actual.value, null, expected.currency); return Number.isFinite(expected.value) && value != null && value === expected.value; }
      case 'boolean': return typeof expected.value === 'boolean' && actual.value === String(expected.value);
      case 'date': return typeof expected.value === 'string' && validCivil(expected.value) != null && actual.value === expected.value;
      default: return false;
    }
  };
  for (const [key, expectations] of paths) {
    const actual = address.leaves.filter(leaf => JSON.stringify(leaf.path) === key);
    if (actual.length !== expectations.length) return false;
    const remaining = [...actual];
    for (const expected of expectations) { const i = remaining.findIndex(value => equals(value, expected)); if (i < 0) return false; remaining.splice(i, 1); }
  }
  return true;
}

const MONTHS = {jan:1,january:1,feb:2,february:2,mar:3,march:3,apr:4,april:4,may:5,jun:6,june:6,jul:7,july:7,aug:8,august:8,sep:9,sept:9,september:9,oct:10,october:10,nov:11,november:11,dec:12,december:12};
function civil(year, month, day) {
  if (![year, month, day].every(Number.isInteger) || year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31) return null;
  const date = new Date(0); date.setUTCFullYear(year, month - 1, day); date.setUTCHours(0, 0, 0, 0);
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  return { date: `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`, day: date.getTime() / 86400000 };
}
function validCivil(value) { const m = typeof value === 'string' && /^(\d{4})-(\d{2})-(\d{2})$/u.exec(value); return m ? civil(...m.slice(1).map(Number)) : null; }
function parseISO(value, zone) {
  const dateOnly = validCivil(value); if (dateOnly) return { ...dateOnly, instantMs: null, offsetBearing: false };
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|[+-]\d{2}:\d{2})$/u.exec(value ?? '');
  if (!m || !civil(...m.slice(1, 4).map(Number)) || Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6]) > 59) return null;
  if (m[8] !== 'Z' && (Number(m[8].slice(1, 3)) > 23 || Number(m[8].slice(4)) > 59)) return null;
  const instantMs = Date.parse(value); if (!Number.isFinite(instantMs)) return null;
  try {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US-u-ca-gregory-nu-latn', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(instantMs).filter(p => ['year', 'month', 'day'].includes(p.type)).map(p => [p.type, Number(p.value)]));
    return { ...civil(parts.year, parts.month, parts.day), instantMs, offsetBearing: true };
  } catch { return null; }
}
function dateWitness(cell) {
  const witness = cell.localeWitness;
  if (!witness || typeof witness !== 'object' || witness.occurrenceId !== cell.nodeId || !nonempty(cell.nodeId) || !['own-lang', 'nearest-lang', 'data-locale', 'date-source'].includes(witness.source)) return null;
  if (cell.calendar !== 'gregory' || !nonempty(cell.numberingSystem) || witness.calendar !== cell.calendar || witness.numberingSystem !== cell.numberingSystem) return null;
  const witnesses = cell.localeWitnesses ?? [witness];
  if (!Array.isArray(witnesses) || !witnesses.length || witnesses.some(w => w.occurrenceId !== cell.nodeId || w.locale !== witness.locale || w.calendar !== witness.calendar || w.numberingSystem !== witness.numberingSystem)) return null;
  try {
    const locale = new Intl.Locale(witness.locale); if (!locale.region) return null;
    const formatter = new Intl.DateTimeFormat(locale.toString(), { calendar: cell.calendar, numberingSystem: cell.numberingSystem, timeZone: 'UTC', year: 'numeric', month: '2-digit', day: '2-digit' });
    const resolved = formatter.resolvedOptions(); if (resolved.calendar !== cell.calendar || resolved.numberingSystem !== cell.numberingSystem) return null;
    return { locale, formatter };
  } catch { return null; }
}
function yearlessDate(month, dayOfMonth, anchor, context) {
  // A leap year validates every possible Gregorian month/day without assigning
  // that year to a page occurrence. WINDOW checks this recurrence against every
  // admitted weak interval; it can never become a strong page date.
  if (!civil(2000, month, dayOfMonth)) return null;
  if (context !== 'form') return { month, dayOfMonth, yearBearing: false, offsetBearing: false, instantMs: null };
  const bound = validCivil(anchor.date); if (!bound) return null;
  for (let year = Number(anchor.date.slice(0, 4)); year <= Number(anchor.date.slice(0, 4)) + 8; year++) {
    const value = civil(year, month, dayOfMonth);
    if (value && value.day >= bound.day) return { ...value, yearBearing: true, offsetBearing: false, instantMs: null, resolvedYearlessForm: true };
  }
  return null;
}
function visibleDate(cell, anchor, context) {
  const text = normWhole(cell.rawText, { caseSensitive: true }); if (!text) return null;
  const iso = parseISO(text, anchor.zone); if (iso) return { ...iso, yearBearing: true };
  const named = /^(?:([A-Za-z]+)\s+(\d{1,2})(?:,?\s+(\d{4}))?|(\d{1,2})\s+([A-Za-z]+)(?:\s+(\d{4}))?)$/u.exec(text);
  if (named) {
    if (cell.calendar !== 'gregory') return null;
    if (cell.localeWitness?.locale && !/^en(?:-|$)/iu.test(cell.localeWitness.locale)) return null;
    const month = MONTHS[(named[1] ?? named[5]).toLowerCase()], day = Number(named[2] ?? named[4]), yearText = named[3] ?? named[6];
    if (!month) return null;
    if (yearText) { const value = civil(Number(yearText), month, day); return value ? { ...value, yearBearing: true, offsetBearing: false, instantMs: null } : null; }
    return yearlessDate(month, day, anchor, context);
  }
  const witness = dateWitness(cell); if (!witness) return null;
  // Parse only digits from this occurrence's explicitly resolved numbering system.
  const digits = new Map(Array.from({ length: 10 }, (_, n) => [new Intl.NumberFormat(witness.locale.toString(), { numberingSystem: cell.numberingSystem, useGrouping: false }).format(n), String(n)]));
  let ascii = '';
  for (const c of text) { if (digits.has(c)) ascii += digits.get(c); else if (/^[\p{White_Space}\p{Punctuation}\u200e\u200f]$/u.test(c)) ascii += c; else return null; }
  const components = ascii.match(/\d+/gu); if (!components || ![2, 3].includes(components.length)) return null;
  const order = witness.formatter.formatToParts(new Date(Date.UTC(2006, 10, 22))).filter(p => ['year', 'month', 'day'].includes(p.type)).map(p => p.type);
  if (order.length !== 3) return null;
  if (components.length === 2) {
    const partialOrder = order.filter(key => key !== 'year');
    const values = Object.fromEntries(partialOrder.map((key, i) => [key, Number(components[i])]));
    return yearlessDate(values.month, values.day, anchor, context);
  }
  if (components[order.indexOf('year')].length !== 4) return null;
  const values = Object.fromEntries(order.map((key, i) => [key, Number(components[i])])), value = civil(values.year, values.month, values.day);
  return value ? { ...value, yearBearing: true, offsetBearing: false, instantMs: null } : null;
}
// Date interpretation must not enumerate a projection source: copying it would
// mark unrelated supplied channels as consumed by a parser that never checks
// them. Lazy, explicit operands preserve the accessor's actual read boundary.
export function dateInput(source, overrides = {}) {
  return Object.defineProperties(Object.create(null), Object.fromEntries(
    ['role','rawText','datetime','calendar','numberingSystem','nodeId','localeWitness','localeWitnesses']
      .map(key => [key, { enumerable: true, get: () => Object.hasOwn(overrides,key) ? overrides[key] : source?.[key] }])));
}

// TDW2 r2 (latency): whether a zone name constructs and formats is a pure
// function of the name for the life of the process; retain a bounded answer.
const zoneAnswers = new Map();
function formattableZone(zone) {
  let answer = typeof zone === 'string' ? zoneAnswers.get(zone) : undefined;
  if (answer === undefined) {
    try { new Intl.DateTimeFormat('en-US', { timeZone: zone }).format(0); answer = true; } catch { answer = false; }
    if (typeof zone === 'string') { if (zoneAnswers.size >= 64) zoneAnswers.clear(); zoneAnswers.set(zone, answer); }
  }
  return answer;
}
export function strictDate(cell, anchor, { context = 'page' } = {}) {
  if (!cell || !anchor || !validCivil(anchor.date) || !nonempty(anchor.zone) || !nonempty(cell.role) || cell.calendar && cell.calendar !== 'gregory') return null;
  if (!formattableZone(anchor.zone)) return null;
  const occurrenceWitnesses = cell.localeWitnesses ?? (cell.localeWitness ? [cell.localeWitness] : []);
  if (!Array.isArray(occurrenceWitnesses) || occurrenceWitnesses.some(w => w.calendar != null && w.calendar !== 'gregory' || w.occurrenceId != null && w.occurrenceId !== cell.nodeId)) return null;
  const tuples = occurrenceWitnesses.map(w => JSON.stringify([w.locale, w.calendar, w.numberingSystem]));
  if (new Set(tuples).size > 1) return null;
  // A valid Gregorian datetime attribute witnesses this occurrence's calendar.
  const visible = visibleDate(cell.datetime != null && cell.calendar == null ? dateInput(cell, { calendar: 'gregory' }) : cell, anchor, context);
  if (cell.datetime != null) {
    const datetime = parseISO(cell.datetime, anchor.zone);
    if (!datetime || !visible || datetime.instantMs != null && visible.instantMs != null && datetime.instantMs !== visible.instantMs || datetime.day !== visible.day) return null;
    return { ...datetime, yearBearing: true, strong: true, role: cell.role };
  }
  return visible ? { ...visible, strong: visible.yearBearing, role: cell.role } : null;
}

// TDW2 r2 (latency): the serialized form of an admissible http(s) address, or
// null, is a pure function of the supplied string; retain a bounded answer.
const placeHrefs = new Map();
function placeHref(href) {
  let place = typeof href === 'string' && href.length <= 2048 ? placeHrefs.get(href) : undefined;
  if (place === undefined) {
    try { const url = new URL(href); place = !['http:', 'https:'].includes(url.protocol) || url.username || url.password ? null : url.href; } catch { place = null; }
    if (typeof href === 'string' && href.length <= 2048) { if (placeHrefs.size >= 2048) placeHrefs.clear(); placeHrefs.set(href, place); }
  }
  return place;
}
/** Digest fields intentionally never participate in identity. */
export function normalizedIdentity(member) {
  const tuple = member?.identityTuple;
  if (member?.identityComplete !== true || member?.truncated !== false || !tuple || !['place', 'identifier'].includes(tuple.kind) || member.keyKind && member.keyKind !== tuple.kind || tuple.truncated || member.volatile || member.nonceHref) return null;
  const title = normWhole(tuple.title); if (!title) return null;
  if (tuple.kind === 'place') {
    if (!Array.isArray(tuple.hrefs) || !tuple.hrefs.length || !tuple.hrefs.every(nonempty)) return null;
    const hrefs = [];
    for (const href of tuple.hrefs) { const place = placeHref(href); if (place === null) return null; hrefs.push(place); }
    return { kind: 'place', hrefs, title };
  }
  const identifier = normWhole(tuple.identifier, { caseSensitive: true });
  return identifier ? { kind: 'identifier', identifier, title } : null;
}
export function keyComparable(readsOrLedger, inputDispatches = { marks: [] }) {
  const reads = Array.isArray(readsOrLedger) ? readsOrLedger : readsOrLedger?.reads;
  if (!Array.isArray(reads) || reads.length < 2 || !Array.isArray(inputDispatches.marks)) return false;
  let pair = false;
  const sequences = [];
  for (const read of reads) {
    if (read.complete !== true || !Array.isArray(read.sequence) || !read.sequence.length || !read.extent || !nonempty(read.pageId) || !nonempty(read.listId) || read.documentGeneration == null || read.inputGeneration == null || !Number.isFinite(read.a) || !Number.isFinite(read.b) || read.a > read.b) return false;
    const identities = read.sequence.map(normalizedIdentity);
    if (identities.some(x => x == null) || new Set(identities.map(x => JSON.stringify(x))).size !== identities.length || identities.some(x => x.kind !== read.keyKind)) return false;
    sequences.push(identities);
  }
  const previous = new Map();
  for (let i = 0; i < reads.length; i++) {
    const b = reads[i];
    const bucket = JSON.stringify([b.pageId, b.documentGeneration, b.listId, b.keyKind, b.extent]);
    const prior = previous.get(bucket); previous.set(bucket, i);
    if (prior == null) continue;
    const a = reads[prior];
    if (b.a < a.b) return false;
    const input = a.inputGeneration !== b.inputGeneration || inputDispatches.marks.some(mark => mark.listDefining !== false && (mark.pageId == null || mark.pageId === a.pageId) && (mark.listId == null || mark.listId === a.listId) && mark.dispatchedAtMs >= a.b && mark.dispatchedAtMs <= b.a);
    if (input) continue;
    pair = true; if (!same(sequences[prior], sequences[i])) return false;
  }
  return pair;
}

function hostIdentity(value) {
  try {
    const raw = value.includes('://') ? value : `https://${value}`;
    const url = new URL(raw);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    const hostname = url.hostname.toLowerCase().replace(/\.$/u, '');
    if (!hostname || hostname.endsWith('.') || hostname.includes('%')) return null;
    const parsed = parseDomain(hostname, { allowPrivateDomains: true });
    return { hostname, port: url.port, domain: parsed.domain ?? hostname, authority: `${hostname}${url.port ? `:${url.port}` : ''}` };
  } catch { return null; }
}
export function siteIdentity(bindingSite, href, literalDomain = null) {
  const target = hostIdentity(href); if (!target) return false;
  if (!bindingSite) { const literal = typeof literalDomain === 'string' ? hostIdentity(literalDomain) : null; return Boolean(literal && target.authority === literal.authority); }
  const bound = hostIdentity(bindingSite.hostname);
  if (!bound || bindingSite.registrableDomain !== bound.domain || !Array.isArray(bindingSite.permittedHosts) || !Array.isArray(bindingSite.regionalDomains)) return false;
  if (literalDomain != null) { const literal = hostIdentity(literalDomain); if (!literal || literal.authority !== bound.authority) return false; }
  const hosts = [bound, ...bindingSite.permittedHosts.map(hostIdentity)], regions = bindingSite.regionalDomains.map(hostIdentity);
  if (hosts.some(x => !x) || regions.some(x => !x)) return false;
  return hosts.some(allowed => allowed.authority === target.authority) || regions.some(region => region.authority === target.authority);
}

export function entityIdentity(entity, obligation, cells = [], {failures=[],path='P.entity',requireTerminalIdentity=false} = {}) {
  const name=normWhole(obligation?.name,{entity:true}),accessorBacked=factPath(entity)!==null,terminal=requireTerminalIdentity===true;
  const fail=(suffix,observed,expected,reason)=>{
    const sourcePath=`${path}${suffix}`;
    failures.push({path:sourcePath,observed:observed===undefined?null:observed,...(observed===undefined?{absent:true}:{}),expected,reason});
    // Exact failed operands belong to both ENTITY and the terminal's closure
    // requirement. Diagnostic formatting does not establish their consumption.
    if(accessorBacked)factScope(entity,'guard:CLOSED',()=>corroborateFacts(entity,[{path:sourcePath,expected,compare:()=>false,reason}]));
  };
  if(!entity||!name){fail('',entity,{name},'requested entity needs a source and whole identifying name');return false;}
  let valid=true;
  const demand=(condition,suffix,observed,expected,reason)=>{if(!condition){valid=false;fail(suffix,observed,expected,reason);}return condition;};
  const record=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
  const tuple=entity.identityTuple;
  // Value and obligation helpers retain their semantic source contract.
  // The terminal explicitly requests the complete normalized identity used
  // by ROW and the read ledger; membrane presence alone is not that boundary.
  if(terminal){
    demand(entity.identityComplete===true,'.identityComplete',entity.identityComplete,true,'terminal entity identity must be positively complete');
    demand(entity.truncated===false,'.truncated',entity.truncated,false,'terminal entity identity must be positively untruncated');
    if(demand(record(tuple),'.identityTuple',tuple,'complete normalized entity tuple','terminal entity requires its own positive identity tuple')){
      const knownKind=['identifier','place'].includes(tuple.kind);
      demand(knownKind,'.identityTuple.kind',tuple.kind,['identifier','place'],'entity tuple kind must have a reviewed identity comparison');
      if(knownKind&&entity.keyKind!==undefined)demand(entity.keyKind===tuple.kind,'.keyKind',entity.keyKind,tuple.kind,'supplied entity key kind must agree with its identity tuple');
      const peers=(Array.isArray(cells)?cells:[]).map(cell=>cell?.memberIdentityTuple).filter(record);
      const names=peers.map(peer=>peer.title).filter(nonempty),title=normWhole(tuple.title);
      demand(!!title&&names.every(want=>normWhole(want)===title),'.identityTuple.title',tuple.title,names.length?names:'nonempty identity title','entity tuple title must be available and agree with independently retained cell identity');
      if(knownKind)for(const peer of peers)if(['identifier','place'].includes(peer.kind))demand(tuple.kind===peer.kind,'.identityTuple.kind',tuple.kind,peer.kind,'entity tuple kind must agree with independently retained cell identity');
      if(tuple.kind==='identifier'){
        const identifier=normWhole(tuple.identifier,{caseSensitive:true}),expected=peers.filter(peer=>peer.kind==='identifier').map(peer=>peer.identifier).filter(nonempty);
        demand(!!identifier&&expected.every(want=>normWhole(want,{caseSensitive:true})===identifier),'.identityTuple.identifier',tuple.identifier,expected.length?expected:'nonempty whole identifier','entity tuple identifier must agree with independently retained cell identity');
      }else if(tuple.kind==='place'){
        const hrefs=tuple.hrefs,expected=peers.filter(peer=>peer.kind==='place').flatMap(peer=>Array.isArray(peer.hrefs)?[peer.hrefs]:[]);
        const url=value=>{try{const u=new URL(value);return nonempty(value)&&['http:','https:'].includes(u.protocol)&&!u.username&&!u.password?u.href:null;}catch{return null;}};
        demand(Array.isArray(hrefs)&&hrefs.length>0,'.identityTuple.hrefs',hrefs,'nonempty complete place href tuple','entity place tuple needs its explicit href inventory');
        const count=Math.max(1,Array.isArray(hrefs)?hrefs.length:0,...expected.map(values=>values.length));
        for(let index=0;index<count;index++){
          const actual=Array.isArray(hrefs)?hrefs[index]:undefined,wanted=expected.map(values=>values[index]);
          demand(!!url(actual)&&wanted.every(value=>url(value)===url(actual)),`.identityTuple.hrefs[${index}]`,actual,wanted.length?wanted:'nonempty safe HTTP(S) href','entity place href occurrence must agree with independently retained cell identity');
        }
      }
    }
    const keys=(Array.isArray(cells)?cells:[]).map(cell=>cell?.memberKey).filter(nonempty);
    if(keys.length)demand(nonempty(entity.key)&&keys.every(key=>key===entity.key),'.key',entity.key,keys,'entity key must bind the independently retained cell member references');
  }
  demand(nonempty(entity.sectionId),'.sectionId',entity.sectionId,'nonempty entity section','entity identity needs a positive section binding');
  demand(['section','article','contact','offer'].includes(entity.sectionKind),'.sectionKind',entity.sectionKind,['section','article','contact','offer'],'entity source must have a reviewed section kind');
  demand(entity.ownershipComplete===true,'.ownershipComplete',entity.ownershipComplete,true,'entity ownership inventory must be complete');
  demand(Array.isArray(entity.identityNodes),'.identityNodes',entity.identityNodes,'complete identity-node inventory','entity heading inventory is absent');
  if(!Array.isArray(cells)){valid=false;fail('',entity,'complete entity cell inventory','entity cells are unavailable');}
  else for(const [index,cell] of cells.entries()){
    if(!record(cell)){
      valid=false;
      const sourcePath=factPath(cell)??`P.cells[${index}]`,expected='cell source object',reason='entity cell inventory elements must have a reviewed source shape';
      failures.push({path:sourcePath,observed:cell===undefined?null:cell,...(cell===undefined?{absent:true}:{}),expected,reason});
      if(accessorBacked)factScope(entity,'guard:CLOSED',()=>corroborateFacts(entity,[{path:sourcePath,expected,compare:()=>false,reason}]));
    }else if(cell.entitySectionId!==entity.sectionId){
      valid=false;fail('.sectionId',entity.sectionId,cell.entitySectionId,'entity and independently observed cell must name the same section');
      failures.push({path:`P.cells[${index}].entitySectionId`,observed:cell.entitySectionId??null,...(cell.entitySectionId===undefined?{absent:true}:{}),expected:entity.sectionId,reason:'every entity cell must belong to its section'});
    }
  }
  const nodes=Array.isArray(entity.identityNodes)?entity.identityNodes:[],headings=nodes.filter(node=>node?.identifying===true&&node.entitySectionId===entity.sectionId);
  const sourceCustody=(source,suffix)=>{
    if(!terminal)return;
    demand(nonempty(source.nodeId),`${suffix}.nodeId`,source.nodeId,'nonempty observed source node','terminal entity witness must name its own source node');
    demand(source.complete===true,`${suffix}.complete`,source.complete,true,'terminal entity witness must be positively complete');
  };
  for(const [index,node] of nodes.entries()){
    if(!record(node)){valid=false;fail(`.identityNodes[${index}]`,node,'identity source object','identity source is malformed');continue;}
    sourceCustody(node,`.identityNodes[${index}]`);
    if(node.ownerId!==undefined)demand(node.ownerId===entity.sectionId,`.identityNodes[${index}].ownerId`,node.ownerId,entity.sectionId,'supplied identity owner must equal its entity section');
    if(headings.includes(node))demand(normWhole(node.text,{entity:true})===name,`.identityNodes[${index}].text`,node.text,obligation.name,'identifying heading must equal the requested whole entity name');
  }
  demand(!entity.contradictions?.length,'.contradictions',entity.contradictions,[],'entity identity cannot have supplied contradictions');
  const ownedH1=headings.some(node=>node.kind==='h1'&&normWhole(node.text,{entity:true})===name),relation=entity.titleOwnership;
  const relationKinds=['aria-labelledby','itemprop','owned-identity-heading'];
  const ownedTitle=!!relation&&relation.entitySectionId===entity.sectionId&&relationKinds.includes(relation.relation)&&nonempty(relation.targetId)&&normWhole(entity.titleSegment,{entity:true})===name;
  if(relation!==undefined){
    if(demand(record(relation),'.titleOwnership',relation,'owned title relation object','supplied title ownership must have its reviewed source shape')){
      sourceCustody(relation,'.titleOwnership');
      demand(relation.entitySectionId===entity.sectionId,'.titleOwnership.entitySectionId',relation.entitySectionId,entity.sectionId,'title ownership must bind the requested entity section');
      demand(relationKinds.includes(relation.relation),'.titleOwnership.relation',relation.relation,relationKinds,'title ownership must have a reviewed positive relation');
      demand(nonempty(relation.targetId),'.titleOwnership.targetId',relation.targetId,'nonempty source target','title ownership must identify its observed target');
      if(nonempty(relation.nodeId)&&nonempty(relation.targetId))demand(relation.targetId===relation.nodeId,'.titleOwnership.targetId',relation.targetId,relation.nodeId,'title relation target must match the observed title node');
      demand(normWhole(entity.titleSegment,{entity:true})===name,'.titleSegment',entity.titleSegment,obligation.name,'owned title must equal the requested entity name');
    }
  }
  if(!ownedH1&&!ownedTitle){
    valid=false;
    if(!nodes.length)fail('.identityNodes',entity.identityNodes,{wholeName:obligation.name,ownedH1OrTitle:true},'entity needs a positively owned whole-name heading or title');
    for(const [index,node] of nodes.entries())if(record(node)){
      for(const [key,want] of [['entitySectionId',entity.sectionId],['identifying',true],['kind','h1']])demand(node[key]===want,`.identityNodes[${index}].${key}`,node[key],want,'without an owned title, the heading must establish this exact identity conjunct');
      demand(normWhole(node.text,{entity:true})===name,`.identityNodes[${index}].text`,node.text,obligation.name,'identifying heading must equal the requested whole entity name');
    }
    if(relation===undefined)fail('.titleOwnership',undefined,'positive owned title relation as an alternative to an owned H1','no owned heading or title relation supplies entity identity');
  }
  const raw=obligation.disambiguators,disambiguators=Array.isArray(raw)?raw:raw&&typeof raw==='object'&&Object.keys(raw).every(k=>['city','state'].includes(k))?Object.entries(raw).map(([role,value])=>({role,value})):null;
  if(!disambiguators){valid=false;fail('.addressPairs',entity.addressPairs,'defined requested disambiguators','entity disambiguator request is unavailable');}
  const addressKeys=['addressPairs','itempropAddress'],addressEntries=addressKeys.flatMap(key=>(Array.isArray(entity[key])?entity[key]:[]).map((actual,index)=>({actual,suffix:`.${key}[${index}]`})));
  for(const {actual,suffix} of addressEntries)demand(record(actual),suffix,actual,'owned address source object','every supplied address inventory element must have a reviewed source shape');
  const address=addressEntries.filter(({actual})=>record(actual));
  for(const {actual,suffix} of address){
    sourceCustody(actual,suffix);
    if(actual.ownerId!==undefined)demand(actual.ownerId===entity.sectionId,`${suffix}.ownerId`,actual.ownerId,entity.sectionId,'supplied address owner must equal its entity section');
  }
  for(const wanted of disambiguators??[]){
    const sources=address.filter(({actual})=>actual.entitySectionId===entity.sectionId&&actual.role===wanted.role);
    if(!nonempty(wanted.role)||!nonempty(wanted.value)||!sources.length){
      valid=false;
      if(!address.length)for(const key of addressKeys){
        fail(`.${key}`,entity[key],{oneAlternativeMustSupply:{role:wanted.role,value:wanted.value,entitySectionId:entity.sectionId}},'requested disambiguator needs an owned source in one address inventory');
        if(Array.isArray(entity[key])&&!entity[key].length)fail(`.${key}[0]`,undefined,{role:wanted.role,value:wanted.value},'no source occupies this address alternative');
      }
      for(const {actual,suffix} of address){
        const candidate=actual.role===wanted.role||normWhole(actual.value)===normWhole(wanted.value)||address.length===1;
        if(candidate){
          demand(actual.role===wanted.role,`${suffix}.role`,actual.role,wanted.role,'address source role must bind the missing requested disambiguator');
          demand(actual.entitySectionId===entity.sectionId,`${suffix}.entitySectionId`,actual.entitySectionId,entity.sectionId,'requested address source must belong to the identified entity section');
        }
      }
    }
    for(const {actual,suffix} of sources){
      const value=actual.value,reason='owned disambiguator must equal the requested whole value';
      demand(normWhole(value)===normWhole(wanted.value),`${suffix}.value`,value,wanted.value,reason);
      const rejectDescendants=(container,parent)=>{
        if(!container||typeof container!=='object')return;
        for(const [key,child] of Object.entries(container)){
          const component=Array.isArray(container)&&/^(?:0|[1-9]\d*)$/u.test(key)?`[${key}]`:
            /^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`;
          const childSuffix=`${parent}${component}`;
          demand(false,childSuffix,child,'whole textual address value','structured address-value operands have no reviewed textual disambiguator encoding');
          rejectDescendants(child,childSuffix);
        }
      };
      rejectDescendants(value,`${suffix}.value`);
    }
  }
  return valid;
}
const typeName = value => normalizeTypeName(value,normWhole);
// CERT8 (DR-121 R4): an itemtype source matches the requested type by its last path segment's last word (ScholarlyArticle
// names articles, Product names products); every other source kind compares its canonical type name as before.
const typeSourceMatches = (source, wanted) => source?.kind === 'itemtype'
  ? typeNoun({ op: 'matchesItemtype', noun: wanted, itemtype: source.value }).matches === true
  : typeName(source?.value) === wanted;
// Native/ARIA selection is the source fact; projection-supplied `proven`/`active`
// booleans are never witnesses. `section` is an internal SECTION-proof result.
function controlTypeSource(control, listId, requestedType) {
  if (!listId || control.listId !== listId || control.complete !== true || !corroborateControlState(control, { normalize: normWhole, requestedType }).proven) return null;
  if (control.role === 'tab' && control.stateFrom === 'aria' && control.aria?.selected === true) return control.label;
  if (normWhole(control.label, { label: true }) !== 'type' || control.optionUniverseComplete !== true || !Array.isArray(control.selectedOptions)) return null;
  const selected = control.selectedOptions.filter(option => option.selected === true);
  if (selected.length !== 1 || control.selectedOptions.some(option => typeof option.selected !== 'boolean')) return null;
  const option = selected[0];
  if (control.stateFrom === 'native' && control.native?.value === option.value || control.stateFrom === 'aria' && control.aria?.selected === true) return option.label ?? option.value;
  return null;
}
function typeControlIdentity(control) {
  const normalized = (value, key) => {
    if (typeof value === 'string') return ['unit', 'currency', 'basis'].includes(key) ? value : normWhole(value);
    if (Array.isArray(value)) { const items = value.map(item => normalized(item)); return key === 'values' ? items.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))) : items; }
    return value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(k => [k, normalized(value[k], k)])) : value;
  };
  return normalized({
    predicate: control.predicate ?? null,
    selected: control.selected ?? control[control.stateFrom]?.selected ?? null,
    selectedOptions: Array.isArray(control.selectedOptions) ? control.selectedOptions.filter(option => option.selected === true).map(option => ({ value: option.value, label: option.label ?? option.value })).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))) : null,
  });
}
export function typeWitness(requestedType, { members = [], allMembers = members, summary, controls = [], section, listId, failures = [], memberPaths = [], summaryPath = 'P.summary', controlPaths = [], memberInventoryPath = 'context.requiredMembers', memberInventoryValue = members } = {}) {
  const wanted = typeName(requestedType);
  const fail=(path,observed,expected,reason)=>failures.push({path,observed:observed===undefined?null:observed,...(observed===undefined?{absent:true}:{}),expected,reason});
  if (!wanted || !Array.isArray(members) || !members.length || !Array.isArray(allMembers) || !Array.isArray(controls)) {
    fail(memberInventoryPath,memberInventoryValue,{requestedType:wanted,nonemptyRequiredMembers:true},'TYPE requires a complete nonempty required member extent');return false;
  }
  const populationSources = [],duplicates = new Map();let valid=true;
  if (summary?.complete === true && summary.listId === listId && listId && nonempty(summary.noun)) {
    populationSources.push(summary.noun);
    if(typeName(summary.noun)!==wanted){valid=false;fail(`${summaryPath}.noun`,summary.noun,wanted,'owning summary noun must equal the requested type');}
  }
  for (const [index,control] of controls.entries()) {
    if (!listId || control?.listId !== listId || control.role !== 'tab' && normWhole(control.label, { label: true }) !== 'type') continue;
    const path=controlPaths[index]??`P.controls[${index}]`;
    const state=corroborateControlState(control, {path,normalize:normWhole,requestedType:wanted});
    if(control.complete!==true){valid=false;fail(`${path}.complete`,control.complete,true,'type control must be positively complete');}
    if(!state.proven){valid=false;failures.push(...state.failures);}
    if(control.role!=='tab'){
      if(control.optionUniverseComplete!==true){valid=false;fail(`${path}.optionUniverseComplete`,control.optionUniverseComplete,true,'type option inventory must be complete');}
      if(!Array.isArray(control.selectedOptions)||control.selectedOptions.some(option=>!option||typeof option.selected!=='boolean')||control.selectedOptions.filter(option=>option.selected===true).length!==1){valid=false;fail(`${path}.selectedOptions`,control.selectedOptions,{oneSelected:true,explicitStates:true},'type requires exactly one explicitly selected option');}
      for(const [optionIndex,option] of (Array.isArray(control.selectedOptions)?control.selectedOptions:[]).entries()){
        const optionPath=`${path}.selectedOptions[${optionIndex}]`;
        if(!option||typeof option!=='object'){valid=false;fail(optionPath,option,'explicit labelled option object','type option source must be an object');continue;}
        if(typeof option.selected!=='boolean'||control.selectedOptions.length===1&&option.selected!==true){valid=false;fail(`${optionPath}.selected`,option.selected,true,'sole type option must be explicitly selected');}
        if(option.selected!==false){
          for(const channel of ['native','aria']){
            const observed=control[channel]?.value;
            if(observed!==undefined&&(typeof observed==='number'?option.value!==observed:normWhole(option.value)!==normWhole(observed))){valid=false;fail(`${optionPath}.value`,option.value,observed,'selected type option value must corroborate each native and ARIA state');}
          }
          const name=option.label??option.value;
          if(typeName(name)!==wanted){valid=false;const key=option.label!==undefined?'label':'value';fail(`${optionPath}.${key}`,option[key],wanted,'selected type option whole label must equal the requested type');}
        }
      }
    }
    const duplicateKey=JSON.stringify([control.role,normWhole(control.label,{label:true})]),identity=typeControlIdentity(control);
    if(duplicates.has(duplicateKey)&&!same(duplicates.get(duplicateKey),identity)){valid=false;fail(path,control,{sameAs:duplicates.get(duplicateKey)},'duplicate type controls must agree on their entire committed selection');}
    duplicates.set(duplicateKey,identity);
    const source=controlTypeSource(control,listId,wanted);
    if(source!=null){populationSources.push(source);if(typeName(source)!==wanted){valid=false;const key=control.role==='tab'?'label':'selectedOptions';fail(`${path}.${key}`,control[key],wanted,'committed type selection must equal the requested type');}}
  }
  if(section?.proven===true&&section.listId===listId&&listId&&nonempty(section.name)){
    const sectionType=typeName(section.name);
    if(sectionType===wanted||TYPE_FORMS.some(forms=>forms.includes(normWhole(section.name)))||['video','videos'].includes(normWhole(section.name))){populationSources.push(section.name);if(sectionType!==wanted){valid=false;for(const fact of section.sourceFacts??[])fail(fact.path,fact.observed,wanted,'type-bearing section name must equal the requested type');}}
  }
  const ownSources=member=>(member.typeSources??[]).filter(source=>['itemtype','label','labelled_type'].includes(source.kind)&&source.complete===true&&nonempty(source.ownerId)&&[member.rootNodeId,member.id].includes(source.ownerId));
  const ownerOperands=(member,source,path,sourcePath)=>{
    const candidates=['rootNodeId','id'].map(key=>({key,value:member[key]})).filter(candidate=>nonempty(candidate.value));
    const known=nonempty(source.ownerId)&&candidates.some(candidate=>candidate.value===source.ownerId);
    if(!known){
      fail(`${sourcePath}.ownerId`,source.ownerId,candidates.map(candidate=>candidate.value),'nested member type source has unresolved ownership and cannot be ignored');
      // These are the actual expected-side operands of the failed membership
      // comparison. An absent optional alias is not a candidate when another
      // anchor is present; only an entirely absent route needs both alternatives.
      for(const {key,value} of candidates.length?candidates:['rootNodeId','id'].map(key=>({key,value:member[key]})))
        fail(`${path}.${key}`,value,source.ownerId,'this member ownership candidate does not corroborate its nested type source owner');
    }
    return known;
  };
  for(const [memberIndex,member] of allMembers.entries())for(const [sourceIndex,source] of (member.typeSources??[]).entries()){
    if(!['itemtype','label','labelled_type'].includes(source.kind)||source.complete!==true)continue;
    const ownerKnown=nonempty(source.ownerId)&&[member.rootNodeId,member.id].filter(nonempty).includes(source.ownerId),path=memberPaths[memberIndex];
    const sourcePath=`${path}.typeSources[${sourceIndex}]`;
    const sourceFailure=(suffix,observed,expected,reason)=>{valid=false;fail(suffix,observed,expected,reason);};
    // A supplied positive TYPE source participates even outside the requested
    // prefix: its own text and owner availability must be coherent before it
    // can corroborate (or contradict) the requested population type. These
    // source checks do not extend FIRST's N+1 ordering requirement.
    if(Object.hasOwn(member,'id')){
      if(!nonempty(member.id))sourceFailure(`${path}.id`,member.id,'nonempty member owner alias','a supplied member ID must name its positive TYPE source owner');
    }
    if(Object.hasOwn(source,'nodeId')&&!nonempty(source.nodeId))sourceFailure(`${sourcePath}.nodeId`,source.nodeId,'nonempty type source node','a supplied positive TYPE node reference cannot be empty or unavailable');
    if(Object.hasOwn(source,'rawText')&&(!nonempty(source.rawText)||typeName(source.rawText)!==typeName(source.value)))sourceFailure(`${sourcePath}.rawText`,source.rawText,source.value,'the supplied whole displayed TYPE text must corroborate its typed value');
    for(const [key,expected] of [['materialised',true],['skeleton',false],['undrawn',false]])if(Object.hasOwn(member,key)&&member[key]!==expected)
      sourceFailure(`${path}.${key}`,member[key],expected,'a supplied positive TYPE source requires an available materialized owner');
    if(Object.hasOwn(member,'box')){
      const box=member.box;
      if(!box||typeof box!=='object'||Array.isArray(box))sourceFailure(`${path}.box`,box,'observed finite source geometry','a supplied positive TYPE owner geometry must have the reviewed source shape');
      else {
        for(const key of ['x','y','w','h','width','height'])if(Object.hasOwn(box,key)&&
          (typeof box[key]!=='number'||!Number.isFinite(box[key])||!['x','y'].includes(key)&&box[key]<=0))
          sourceFailure(`${path}.box.${key}`,box[key],['x','y'].includes(key)?'finite coordinate':'positive finite dimension','a supplied positive TYPE owner geometry must be available');
        for(const [alias,canonical] of [['width','w'],['height','h']])if(Object.hasOwn(box,alias)&&Object.hasOwn(box,canonical)&&box[alias]!==box[canonical]){
          sourceFailure(`${path}.box.${alias}`,box[alias],box[canonical],'supplied TYPE owner geometry aliases must agree');
          sourceFailure(`${path}.box.${canonical}`,box[canonical],box[alias],'supplied TYPE owner geometry aliases must agree');
        }
      }
    }
    if(!ownerKnown||!typeSourceMatches(source,wanted)){
      valid=false;
      if(path){
        if(!typeSourceMatches(source,wanted))fail(`${path}.typeSources[${sourceIndex}].value`,source.value,wanted,'member type source conflicts with requested type');
        if(!ownerKnown)ownerOperands(member,source,path,`${path}.typeSources[${sourceIndex}]`);
      }
    }
  }
  const positive=populationSources.length>0||members.every(member=>{const sources=ownSources(member);return sources.length>0&&sources.every(source=>typeSourceMatches(source,wanted));});
  if(!positive)for(const member of members){
    const index=allMembers.indexOf(member),path=memberPaths[index]??`context.requiredMembers[${index}]`,sources=member.typeSources??[];
    if(ownSources(member).length)continue;
    if(!sources.length){fail(`${path}.typeSources`,member.typeSources,{requestedType:wanted,ownedSource:true},'required member has no positive owned type source or population witness');continue;}
    for(const [sourceIndex,source] of sources.entries()){
      const sourcePath=`${path}.typeSources[${sourceIndex}]`;
      if(!source||typeof source!=='object'||Array.isArray(source)){fail(sourcePath,source,'owned structural type source object','required member type evidence must have its declared source shape');continue;}
      const kindKnown=['itemtype','label','labelled_type'].includes(source.kind),complete=source.complete===true;
      // Accepted structural sources were already checked above. The original
      // filter rejected these candidates; expose each missing/failed operand
      // only after that required positive route has actually failed.
      if(kindKnown&&complete)continue;
      if(!kindKnown)fail(`${sourcePath}.kind`,source.kind,['itemtype','label','labelled_type'],'required member type evidence needs a reviewed structural kind');
      if(!complete)fail(`${sourcePath}.complete`,source.complete,true,'required member type evidence must be positively complete');
      ownerOperands(member,source,path,sourcePath);
      if(!typeSourceMatches(source,wanted))fail(`${sourcePath}.value`,source.value,wanted,'member type source conflicts with requested type');
    }
  }
  return valid&&positive;
}
