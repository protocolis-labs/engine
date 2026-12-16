// COUNT33 (FC-0298): extract's conditions and the names of an item's own parts.
// Self-contained (no imports, no outer names): the isolated page reader runs this
// same function (composeSecretPageFunction's __APC_EXTRACT_CONDITION__), and the
// owner and the browser-free tests call it here. See its tests: tests/count33-rule.test.mjs.
// ONE NAME FORM (0.10.5, main 19 Nov 18:43Z point 3): every word this reader compares, an item's and the call's, is
// read in the one TEXT form (src/pure/control-name.mjs: format characters out, every space a space; no hint is split
// off page words) before its own fold; its source holds controlName's own (withControlName).
import { withControlName } from './pure/control-name.mjs';

export const extractCondition = withControlName(function extractCondition(input = {}) {
  const controlName = __APC_CONTROL_NAME__;
  const fold = value => controlName(`${value ?? ''}`.normalize('NFKC')).text.toLowerCase();
  const wordChar = /[\p{L}\p{N}]/u;
  // Words said whole, any case: "Einstein" in "by Albert Einstein (about)", never in "Einsteinium".
  const says = (text, words) => {
    const hay = fold(Array.isArray(text) ? text.join(' ') : text);
    const needle = fold(words);
    if (needle.length === 0) return false;
    for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, at + 1)) {
      const before = at > 0 ? hay[at - 1] : '';
      const after = hay[at + needle.length] ?? '';
      if (!(wordChar.test(needle[0]) && wordChar.test(before)) && !(wordChar.test(needle[needle.length - 1]) && wordChar.test(after))) return true;
    }
    return false;
  };
  // The numbers a value says, each read whole: its sign kept ("-$1,200" is -1200), thousands grouped by commas, spaces
  // or several dots ("1,200", "1 200", "1.200.000"), a decimal after the last other separator ("1.200,50"); a reading
  // that could be either ("1.200": 1.2 or 1200) is null, and a null never matches.
  // (`tokensIn` also says each number's own words and whether a currency stands with it: a price is such a token.)
  let tokens = [];
  const tokensIn = text => { numbersIn(text); return tokens; };
  const numbersIn = text => {
    const out = [];
    tokens = [];
    const value = `${text ?? ''}`.normalize('NFKC');
    const readBody = body => {
      if (/^\d+$/u.test(body)) return Number(body);
      if (/^\.\d+$/u.test(body)) return Number(`0${body}`);
      const commas = body.includes(','), dots = body.includes('.');
      if (commas && dots) {
        const decimal = body.lastIndexOf(',') > body.lastIndexOf('.') ? ',' : '.';
        const group = decimal === ',' ? '.' : ',';
        const grouped = decimal === ',' ? /^\d{1,3}(?:\.\d{3})*,\d+$/u : /^\d{1,3}(?:,\d{3})*\.\d+$/u;
        return grouped.test(body) ? Number(body.split(group).join('').replace(decimal, '.')) : null;
      }
      if (commas) {
        if (/^\d{1,3}(?:,\d{3})+$/u.test(body)) return Number(body.replace(/,/gu, ''));
        // Lakh grouping ("1,23,456"): twos, then a three.
        if (/^\d{1,2}(?:,\d{2})+,\d{3}$/u.test(body)) return Number(body.replace(/,/gu, ''));
        if (/^\d+,(?:\d{1,2}|\d{4,})$/u.test(body)) return Number(body.replace(',', '.'));
        return null;
      }
      if (dots) {
        if (/^\d{1,3}(?:\.\d{3}){2,}$/u.test(body)) return Number(body.replace(/\./gu, ''));
        if (/^\d{1,3}\.\d{3}$/u.test(body)) return null;
        if (/^\d+\.\d+$/u.test(body)) return Number(body);
        return null;
      }
      return null;
    };
    // Each token in place, so what stands right after it is known: spaced groups join into one number only beside a
    // currency ("€1 200", "1 200 kr"), never two numbers that merely stand side by side ("Size 10 100% cotton").
    // A minus is a sign only when it touches the number or its currency ("-$5", "−5", "$-5") and stands after no word;
    // a dash with a space after it ("Field kettle – $12.99", "2 L - $12.99") is punctuation. A currency is a sign
    // ($ € £ ¥ ₹ ₩) or a code ("USD 5.00", "EUR 5") before the number, or either after it ("1 200 €", "5 kr").
    // (A number may begin at its decimal point: ".99", "$.99", "-.99". A dash of another kind, or a minus after a word or
    // a mark — "SKU-5", "20%-$15" — touching a number is not read as a sign either way: the number is undecided.)
    const CODES = 'USD|EUR|GBP|CAD|AUD|CHF|SEK|NOK|DKK|PLN|CZK|HUF|JPY|CNY|INR';
    const tokenPattern = new RegExp(`(?:[\\u2012-\\u2015]|[^\\s(\\[{:'"\\u201c\\u2018$\\u20ac\\u00a3\\u00a5\\u20b9\\u20a9][-\\u2212])?(?:(?<![\\p{L}\\p{N}])[-\\u2212](?=[$\\u20ac\\u00a3\\u00a5\\u20b9\\u20a9\\d.]|US\\$|(?:${CODES})))?(?:(?:[$\\u20ac\\u00a3\\u00a5\\u20b9\\u20a9]|(?<![\\p{L}])(?:${CODES}|US\\$))\\s?(?:[-\\u2212](?=[\\d.]))?)?(?:\\d|\\.\\d)[\\d.,'\\u00a0\\u202f\\u2009 ]*`, 'gu');
    for (let found = tokenPattern.exec(value); found; found = tokenPattern.exec(value)) {
      const token = found[0];
      // A dash of another kind touching it ("–5") or a hyphen after a word ("SKU-5"): which sign is not known.
      const at = { index: found.index, end: found.index + token.trimEnd().length };
      if (/^(?:[\u2012-\u2015]|[^\s(\[{:'"\u201c\u2018$\u20ac\u00a3\u00a5\u20b9\u20a9][-\u2212])/u.test(token)) {
        // (Unread, but its currency is still its own, before or after: "–$10", "5–10 €".)
        const after = value.slice(at.end);
        const trail = /^[^\S\n]?((?:[$\u20ac\u00a3\u00a5\u20b9\u20a9])|(?:kr|zł|z\u0142|Kč|Ft|lei|CHF|EUR|USD|GBP|SEK|NOK|DKK|PLN|CZK|HUF|RUB|UAH|INR|JPY|CNY|AUD|CAD)(?![\p{L}]))/u.exec(after)?.[1] ?? '';
        out.push(null);
        tokens.push({ ...at, raw: `${token.trim()}${trail ? ` ${trail}` : ''}`, currency: /[$\u20ac\u00a3\u00a5\u20b9\u20a9]|[A-Z]{3}/u.test(token) || trail.length > 0, value: null,
          percent: /^[^\S\n]?%/u.test(after), unread: true });
        continue;
      }
      const sign = /^[-\u2212]|^(?:[$\u20ac\u00a3\u00a5\u20b9\u20a9]|[A-Z]{3}|US\$)\s?[-\u2212]/u.test(token) ? -1 : 1;
      const start = token.search(/\.?\d/u);
      const body = token.slice(start).replace(/[.,'\s\u00a0\u202f\u2009]+$/u, '');
      const rest = value.slice(found.index + token.trimEnd().replace(/[.,']+$/u, '').length);
      // A magnitude touching the number ("$1.2M", "5K") or said after it ("1.2 million"): never read as the bare number;
      // it stays in the amount's words, and a currency after it is still its currency.
      const mag = /^(?:[KkMmBb](?![\p{L}])|[^\S\n]?(?:thousand|million|billion|bn|mn|tn)(?![\p{L}]))/u.exec(rest)?.[0] ?? '';
      const magnitude = mag.length > 0;
      const after = rest.slice(mag.length);
      // A percentage is never an amount ("20% off").
      const percent = /^[^\S\n]?%/u.test(after);
      const currency = /[$\u20ac\u00a3\u00a5\u20b9\u20a9]|[A-Z]{3}/u.test(token.slice(0, start))
        || /^[^\S\n]?(?:[$\u20ac\u00a3\u00a5\u20b9\u20a9]|(?:kr|zł|z\u0142|Kč|Ft|lei|CHF|EUR|USD|GBP|SEK|NOK|DKK|PLN|CZK|HUF|RUB|UAH|INR|JPY|CNY|AUD|CAD)(?![\p{L}]))/u.test(after);
      // (A currency after the number is kept in its words: "1 200 €" reads as one amount again.)
      const trail = /^[^\S\n]?((?:[$\u20ac\u00a3\u00a5\u20b9\u20a9])|(?:kr|zł|z\u0142|Kč|Ft|lei|CHF|EUR|USD|GBP|SEK|NOK|DKK|PLN|CZK|HUF|RUB|UAH|INR|JPY|CNY|AUD|CAD)(?![\p{L}]))/u.exec(after)?.[1] ?? '';
      if (/['\s\u00a0\u202f\u2009]/u.test(body)) {
        const grouped = /^\d{1,3}(?:(?:'|[\s\u00a0\u202f\u2009])\d{3})+(?:[.,]\d+)?$/u.test(body)
          && (currency || /'/u.test(body) || /^\d{1,3}(?:[\u00a0\u202f\u2009]\d{3})+/u.test(body)) && !/^[^\S\n]?%/u.test(after);
        if (grouped) { const read = magnitude ? null : sign * Number(body.replace(/['\s\u00a0\u202f\u2009]/gu, '').replace(',', '.')); out.push(read); tokens.push({ ...at, raw: `${token.slice(0, start)}${body}${mag}${trail ? ` ${trail}` : ''}`.trim(), currency, value: read, percent }); continue; }
        const pieces = body.split(/['\s\u00a0\u202f\u2009]+/u).filter(Boolean);
        pieces.forEach((piece, index) => { const read = readBody(piece); const number = read === null || (magnitude && index === pieces.length - 1) ? null : (index === 0 ? sign : 1) * read; out.push(number); tokens.push({ ...at, raw: index === 0 ? `${token.slice(0, start)}${piece}`.trim() : piece, currency: currency && index === 0, value: number, percent: percent && index === pieces.length - 1 }); });
        continue;
      }
      const read = readBody(body);
      const number = read === null || magnitude ? null : sign * read;
      out.push(number);
      tokens.push({ ...at, raw: `${token.slice(0, start)}${body}${mag}${trail ? ` ${trail}` : ''}`.trim(), currency, value: number, percent });
    }
    return out;
  };
  // A part's name as a person says it: camel case and joiners as spaces, one case, at most four words of letters.
  const nameOf = raw => {
    const name = fold(`${raw ?? ''}`.replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, '$1 $2').replace(/[_\-.]+/gu, ' ').replace(/[:：]\s*$/u, ''));
    return name.length > 0 && name.length <= 40 && /^\p{L}+(?: \p{L}+){0,3}$/u.test(name) ? name : null;
  };
  // The common names of the parts extract types itself (its `fields` aliases).
  const ALIASES = {
    published: 'date', 'publication date': 'date', posted: 'date', updated: 'date', 'release date': 'date',
    stars: 'rating', score: 'rating', 'average rating': 'rating', byline: 'author', by: 'author', writer: 'author',
    'start time': 'time', 'review count': 'reviews', 'ratings count': 'reviews',
    url: 'href', urls: 'href', link: 'href', links: 'href', address: 'href', 'web address': 'href',
  };
  if (input.op === 'says') return { says: says(input.text, input.words) };
  // A row of stars: ★ full, ½ half, ☆ empty ("★★★★½" is 4.5/5). A row with a star glyph it cannot account for has no
  // score (`score: null`): what it says is undecided. (Read from the words as given, with ½ as itself: NFKC spells it 1⁄2.)
  const starRows = raw => {
    const given = `${raw ?? ''}`.replace(/1\u20442/gu, '\u00bd');
    return [...given.matchAll(/[\u2605\u2606\u00bd\u2729-\u2730\u2b50\u2be8-\u2beb\u2bee\u2bef](?:\s*[\u2605\u2606\u00bd\u2729-\u2730\u2b50\u2be8-\u2beb\u2bee\u2bef]){1,10}/gu)].map(([run]) => {
      const glyphs = [...run.replace(/\s+/gu, '')];
      if (glyphs.some(glyph => !['\u2605', '\u2606', '\u00bd'].includes(glyph))) return { run: run.replace(/\s+/gu, ''), score: null };
      const full = glyphs.filter(glyph => glyph === '\u2605').length;
      const half = glyphs.filter(glyph => glyph === '\u00bd').length;
      return { run, score: [full + half * 0.5, glyphs.length].join('/') };
    });
  };
  // A value's one number, or undecided: a score on a scale is its first number ("4.5 out of 5", "3/5"); an aside in
  // parentheses ("$12.99 ($1.08/oz)") does not count when the rest says a number; else the value must say exactly one
  // number, read without doubt. Never a guess: undecided is said by the caller, never counted as a miss.
  const numberOf = raw => {
    let given = `${Array.isArray(raw) ? raw.join(' ') : raw ?? ''}`.replace(/1\u20442/gu, '\u00bd');
    // A number said beside a row of stars ("4.6 ★★★★½", "★★★★½ 4.6", "4.6 out of 5 ★★★★½") is the value; the stars only
    // corroborate it, and a row that disagrees by more than half a star leaves it undecided. A row alone is its score
    // (an aside in parentheses beside it, "★★★★½ (120)", is no number of its own); a row with a glyph the star reader
    // cannot account for, alone, is undecided.
    const stars = starRows(given);
    if (stars.length > 0) {
      let rest = given;
      for (const row of stars) rest = rest.replace(row.run, ' ');
      const bare = rest.normalize('NFKC').replace(/\([^)]*\)/gu, ' ').replace(/(?<![\d.,])\d+(?:[.,]\d+)?\s?%/gu, ' ');
      // (Said as a score — a decimal "4.6", on a scale "4 out of 5", "4/5", "rated 4" — never a bare count beside it: "★★★★½ 4".)
      if (numbersIn(bare).length > 0 && /\d[.,]\d|out\s+of|\d\s*\/\s*\d|\brated\b/iu.test(bare)) {
        const read = numberOf(rest);
        if (!read.decided) return read;
        const scores = stars.filter(row => row.score !== null).map(row => Number(row.score.split('/')[0]));
        return scores.some(score => Math.abs(score - read.number) > 0.5) ? { number: null, decided: false } : read;
      }
      if (stars.length > 1 || stars[0].score === null) return { number: null, decided: false };
      return { number: Number(stars[0].score.split('/')[0]), decided: true };
    }
    const text = given.normalize('NFKC');
    // Asides first: what parentheses hold ("$12 (rated 4/5)", "$12.99 ($1.08/oz)") is not the value's number when the
    // rest says one; then a score on a scale is its first number; then exactly one number, read without doubt.
    const outside = text.replace(/\([^)]*\)/gu, ' ');
    const plain = outside.replace(/(?<![\d.,])\d+(?:[.,]\d+)?\s?%/gu, ' ');
    // (A percentage beside the number is not it: "$15.00 20% off" says $15.00. A value that says only a percentage
    // keeps it.)
    const said = numbersIn(plain).length > 0 ? plain : numbersIn(outside).length > 0 ? outside : text;
    const scales = [...said.matchAll(/(?:^|[^\d.,])((?:(?<![\p{L}\p{N}])[-\u2212])?\d+(?:[.,]\d+)?)\s*(?:out\s+of|\/)\s*\d+(?:[.,]\d+)?/giu)];
    // Two scores ("4.5 out of 5 stars and 3.2 out of 5 stars") are not one: undecided.
    if (scales.length > 1) return { number: null, decided: false };
    const scale = scales[0];
    if (scale) {
      const first = numbersIn(scale[1]);
      if (first.length === 1 && first[0] !== null) return { number: first[0], decided: true };
    }
    const numbers = numbersIn(said);
    return numbers.length === 1 && numbers[0] !== null ? { number: numbers[0], decided: true } : { number: null, decided: false };
  };
  if (input.op === 'number') return numberOf(input.value);
  // The isolated table reader and the owner's page merge must compare exactly the same pair.
  // IDs are strings, not numbers or locale-dependent words. Only the primary changes direction.
  if (input.op === 'tableOrder') {
    const names = (input.columns ?? []).map(fold);
    const unique = name => names.indexOf(name) === names.lastIndexOf(name) ? names.indexOf(name) : -1;
    const spec = fold(input.sort);
    const key = spec.replace(/^-/u, '');
    const column = unique(key), tie = unique(fold(input.tieBreak));
    if (!key || column < 0 || tie < 0 || column === tie) return null;
    const valueOf = row => {
      const id = row?.[tie];
      const read = numberOf(row?.[column]);
      if (!read.decided || !Number.isFinite(read.number) || typeof id !== 'string' || !id.trim()
        || id.includes('[masked]') || id.endsWith('…') || `${row[column]}`.endsWith('…')) return null;
      return { primary: read.number, id };
    };
    const compare = (a, b) => (spec.startsWith('-') ? b.primary - a.primary : a.primary - b.primary)
      || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    return { key, column, tie, valueOf, compare };
  }
  // The amounts a text says with a currency, each in its own words ("-$1,200", "€1 200"), asides left out.
  if (input.op === 'amounts') {
    // (Several lines are read together — `lines` — so what one line says decides about another's amount; nothing joins
    // across a line's end.)
    const text = (Array.isArray(input.lines) ? input.lines.map(line => `${line ?? ''}`).join('\n') : `${input.text ?? ''}`)
      .normalize('NFKC').replace(/\([^)\n]*\)/gu, ' ');
    // Two amounts joined by a dash or "to" ("$5–$10", "£5–£10", "$5—$10", "$5-10", "$5 to $10") are one range, said
    // whole: a condition on it is undecided, never one end taken as the price. An amount with a dash of another kind
    // touching it ("save–$10") stays in, unread, so the value is undecided rather than another amount alone.
    // A range needs a joiner — a dash written between them or touching the second ("5–10 €"), or "to"; a space alone
    // never joins two numbers, and a percentage is never an amount ("$15.00 20% off" is $15.00).
    // An amount saved or taken off ("Save $5", "$5 off", "you save $5") is no price candidate; one alone is said apart
    // (`saved`), so the price is undecided, never missing. An amount priced by a unit ("$2.50/lb", "$1 each", "$129 per
    // night") is the price only alone ("$3.50 each" is 3.50); beside any other amount — a price, a fee, a total, "$0
    // down" — both stand, and the price is undecided.
    const lineBefore = token => text.slice(Math.max(0, token.index - 32), token.index).split('\n').at(-1);
    const lineAfter = token => text.slice(token.end).split('\n')[0];
    const saved = token => /(?:\bsave|\byou save|\bsaving|\bspare|\béconomisez|\bsparen|\bahorra)\s*:?\s*(?:up to\s*)?$/iu.test(lineBefore(token))
      || /^\s*(?:off|discount|savings?)(?![\p{L}])/iu.test(lineAfter(token).replace(/^\s?(?:[$\u20ac\u00a3\u00a5\u20b9\u20a9]|[A-Z]{3})/u, ''));
    const tokens = [...tokensIn(text)].filter(token => !token.percent);
    // (An amount left unread by its dash — "save–$10" — stays in whatever stands beside it: the value is undecided.)
    const found = tokens.filter(token => token.unread || !saved(token));
    const savedAlone = tokens.filter(token => !token.unread && token.currency && saved(token)).map(token => token.raw);
    const amounts = [];
    for (let index = 0; index < found.length; index += 1) {
      const one = found[index];
      const next = found[index + 1];
      const gap = next ? text.slice(one.end, next.index) : null;
      const joined = next && (/^[^\S\n]*(?:[-\u2012-\u2015\u2212]|to)[^\S\n]*$/iu.test(gap) || (/^[^\S\n]*$/u.test(gap) && /^[-\u2012-\u2015\u2212]/u.test(next.raw)));
      if (joined && (one.currency || next.currency)) {
        amounts.push(`${text.slice(one.index, next.index)}${next.raw}`.trim());
        index += 1;
        continue;
      }
      if (one.currency) amounts.push(one.raw);
    }
    return { amounts, ...(amounts.length === 0 && savedAlone.length > 0 ? { saved: savedAlone } : {}) };
  }
  // Every score a text says: "4.5 out of 5", "3/5", "4 stars", "rated 4"; star glyphs as filled/total.
  if (input.op === 'scores') {
    const text = `${input.text ?? ''}`.normalize('NFKC');
    const found = [...text.matchAll(/(?<![\d./$%+-])\d+(?:\.\d+)?\s*(?:out of\s+|\/)\d+(?:\.\d+)?(?![\d./-])|(?<![\d.])\d+(?:\.\d+)?\s+stars?\b|\brated\s+\d+(?:\.\d+)?(?![\d.])/giu)].map(match => match[0].replace(/\s+/gu, ' ').trim());
    const rows = starRows(input.text).map(row => row.score ?? row.run);
    // (A number beside the row — "4.6 ★★★★½" — is the score; the whole of such a short line is said, for the one reader.)
    if (rows.length > 0) {
      let rest = `${input.text ?? ''}`.replace(/1\u20442/gu, '\u00bd');
      for (const row of starRows(input.text)) rest = rest.replace(row.run, ' ');
      const plain = rest.normalize('NFKC');
      if (/^\s*(?:rated\s+)?\d+(?:[.,]\d+)?(?:\s*(?:out of|\/)\s*\d+(?:[.,]\d+)?)?\s*(?:stars?)?\s*(?:\([^)]*\))?\s*$/iu.test(plain)
        && /\d[.,]\d|out\s+of|\d\s*\/\s*\d|\brated\b/iu.test(plain)) {
        return { scores: [`${input.text ?? ''}`.replace(/\s+/gu, ' ').trim()] };
      }
    }
    return { scores: [...found, ...rows] };
  }
  if (input.op === 'matches') {
    // A number matches a value whose one number equals it; a value with no number read without doubt is undecided.
    // Words are said whole in it. A value that is not there matches nothing (the caller counts it as lacking).
    const value = input.value;
    if (value === undefined || value === null) return { matches: false };
    if (typeof input.wanted === 'number') {
      const read = numberOf(value);
      return read.decided ? { matches: read.number === input.wanted } : { matches: false, undecided: true };
    }
    return { matches: says(value, input.wanted) };
  }
  if (input.op === 'numbers') return { numbers: numbersIn(input.text) };
  if (input.op === 'name') return { name: nameOf(input.raw) };
  if (input.op === 'className') {
    // A class names a part only when one of its tokens is the part's name asked for ("author" for author, "in-stock"
    // for in stock): a class that says how a thing looks ("text-red", "font-semibold") names nothing.
    const token = `${input.token ?? ''}`;
    const name = fold(input.name);
    return { matches: name.length > 0 && token.length <= 40 && /^[A-Za-z]+(?:[-_]+[A-Za-z]+){0,4}$/u.test(token) && fold(token.replace(/[-_]+/gu, ' ')) === name };
  }
  if (input.op === 'line') {
    // A labelled line: "Price: $12.99", "In stock: 22", "by NAME" (the author's). Each value ends where the next label
    // begins ("Brand: Acme Seller: Contoso" is brand Acme and seller Contoso): a later label is the fewest words before
    // its colon that begin with a capital letter.
    const line = `${input.line ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
    let first = null;
    let rest = '';
    const by = /^by\s+(?=\S)/iu.exec(line);
    if (by) {
      // "by NAME": the name ends at a comma, a semicolon, a separator, a parenthesis or "with" ("by Ben Marsh, with a
      // foreword by Ada Quill" is Ben Marsh's); what follows is read as a line of its own.
      const said = line.slice(by[0].length);
      const stop = /\s*(?:[,;\u00b7|\u2022(\u2014]|\s-\s|\swith\s)/iu.exec(said);
      const name = (stop ? said.slice(0, stop.index) : said).trim();
      const after = stop ? said.slice(stop.index).replace(/^[\s,;\u00b7|\u2022\u2014-]+/u, '') : '';
      return { parts: [...(name ? [{ name: 'author', value: name }] : []),
        ...(after ? extractCondition({ op: 'line', line: after }).parts.filter(part => part.name !== 'author') : [])] };
    } else {
      const labelled = /^(\p{L}[\p{L}' &/]{0,30}?)\s*[:\uff1a]\s*(?=\S)/u.exec(line);
      if (!labelled || /^(?:https?|mailto|tel|ftp|file|data|javascript)$/iu.test(labelled[1].trim())) return { parts: [] };
      first = nameOf(labelled[1]);
      rest = line.slice(labelled[0].length);
      if (!first || rest.startsWith('//')) return { parts: [] };
    }
    const parts = [];
    let name = first;
    let from = 0;
    let ambiguousNext = false;
    const colon = /\s*[:\uff1a](?=\s|$)/gu;
    for (let found = colon.exec(rest); found; found = colon.exec(rest)) {
      const before = rest.slice(from, found.index);
      const words = before.split(' ');
      let label = null;
      // The fewest words before the colon that begin with a capital ("In stock", "Seller"); else, in any case, the fewest
      // ("editor") — a split the caller is told is not sure.
      const candidates = [];
      for (let count = 1; count <= Math.min(4, words.length - 1); count += 1) {
        const phrase = words.slice(words.length - count).join(' ');
        if (/^\p{L}[\p{L}'&/]*(?: [\p{L}'&/]+)*$/u.test(phrase) && nameOf(phrase)) candidates.push(phrase);
      }
      label = candidates.find(phrase => /^\p{Lu}/u.test(phrase)) ?? candidates[0] ?? null;
      if (label === null) continue;
      const value = before.slice(0, before.length - label.length).trim();
      if (value.length === 0) continue;
      // A label in lower case may be prose ("the reason: unclear"): the split is made, and both sides say it is not sure.
      const unsure = !/^\p{Lu}/u.test(label);
      parts.push({ name, value, ...(unsure || ambiguousNext ? { ambiguous: true } : {}) });
      ambiguousNext = unsure;
      name = nameOf(label);
      from = found.index + found[0].length;
    }
    const last = rest.slice(from).trim();
    if (last.length > 0) parts.push({ name, value: last, ...(ambiguousNext ? { ambiguous: true } : {}) });
    return { parts };
  }
  if (input.op === 'resolve') {
    // As `field`, and saying why there is no key: none holds the name, or several do (`ambiguous`, with them).
    const keys = Array.isArray(input.keys) ? input.keys : [];
    const asked = fold(input.name);
    const canonical = ALIASES[asked] ?? asked;
    // Two keys of the very same name ("Author", "Author") are as ambiguous as two that hold it: never the first taken.
    for (const name of [canonical, asked]) {
      const exact = keys.filter(key => fold(key) === name);
      if (exact.length > 1) return { key: null, ambiguous: exact.slice(0, 6) };
      if (exact.length === 1) return { key: exact[0] };
    }
    const wanted = canonical.split(' ').filter(Boolean);
    const holding = keys.filter(key => { const have = new Set(fold(key).split(/[^\p{L}\p{N}]+/u)); return wanted.every(word => have.has(word)); });
    return holding.length === 1 ? { key: holding[0] } : holding.length > 1 ? { key: null, ambiguous: holding.slice(0, 6) } : { key: null };
  }
  if (input.op === 'field') {
    // The key of the records' that a condition's name means: the name itself, its alias, else the one key whose words
    // hold all of the name's ("price" of "price color"); several such keys, or none, is null.
    const keys = Array.isArray(input.keys) ? input.keys : [];
    const asked = fold(input.name);
    const canonical = ALIASES[asked] ?? asked;
    const exact = keys.find(key => fold(key) === canonical) ?? keys.find(key => fold(key) === asked);
    if (exact !== undefined) return { key: exact };
    const wanted = canonical.split(' ').filter(Boolean);
    const holding = keys.filter(key => { const have = new Set(fold(key).split(/[^\p{L}\p{N}]+/u)); return wanted.every(word => have.has(word)); });
    return { key: holding.length === 1 ? holding[0] : null };
  }
  if (input.op === 'conditions') {
    // A call's conditions, checked: where {field: words | number | {min, max}}, has: words, count: true. Words and
    // numbers the reader applies; a bound ({min, max}) is applied to what the reader kept (its field's values carried
    // whole), by the owner. Anything else is refused by name.
    const where = input.where;
    const out = [];
    const bounds = [];
    let strict = false;
    if (where !== undefined && where !== null) {
      if (typeof where !== 'object' || Array.isArray(where)) return { error: 'where is {"field": "words"} (a number, or {"min": …, "max": …})' };
      const entries = Object.entries(where);
      if (entries.length > 6) return { error: 'where takes at most six fields' };
      for (const [name, wanted] of entries) {
        if (fold(name).length === 0 || name.length > 40) return { error: 'where names a field in at most 40 characters' };
        if (typeof wanted === 'number' && Number.isFinite(wanted)) { out.push([fold(name), wanted]); continue; }
        if (typeof wanted === 'string' && fold(wanted).length > 0 && wanted.length <= 200) { out.push([fold(name), wanted]); continue; }
        if (wanted !== null && typeof wanted === 'object' && !Array.isArray(wanted) && ('gt' in wanted || 'lt' in wanted)) {
          const low = wanted.gt ?? wanted.min, high = wanted.lt ?? wanted.max;
          if (Object.entries(wanted).some(([end, value]) => !['gt', 'lt', 'min', 'max'].includes(end) || !Number.isFinite(value))
            || ('gt' in wanted && 'min' in wanted) || ('lt' in wanted && 'max' in wanted) || low > high) {
            return { error: `where ${JSON.stringify(name)} strict bounds take numbers: one lower (gt or min), one upper (lt or max), lower no greater than upper` };
          }
          strict = true;
          bounds.push(fold(name));
          continue;
        }
        if (wanted !== null && typeof wanted === 'object' && !Array.isArray(wanted) && ('min' in wanted || 'max' in wanted)) {
          // A bound's ends are checked here too, before anything runs: numbers (or words the number reader reads as one)
          // or ISO days, of one kind, and nothing else beside them.
          const ends = ['min', 'max'].filter(end => wanted[end] !== undefined && wanted[end] !== null).map(end => wanted[end]);
          // An ISO day that is a day of the calendar ("2026-02-30" is none).
          const day = value => {
            const found = typeof value === 'string' ? /^(\d{4})-(\d{2})-(\d{2})$/u.exec(value) : null;
            if (!found) return false;
            const date = new Date(Date.UTC(Number(found[1]), Number(found[2]) - 1, Number(found[3])));
            return date.getUTCFullYear() === Number(found[1]) && date.getUTCMonth() === Number(found[2]) - 1 && date.getUTCDate() === Number(found[3]);
          };
          const shapedDay = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(value);
          const number = value => (typeof value === 'number' && Number.isFinite(value)) || (typeof value === 'string' && !shapedDay(value) && numberOf(value).decided);
          if (Object.keys(wanted).some(key => key !== 'min' && key !== 'max') || ends.length === 0
            || !(ends.every(number) || ends.every(day))) {
            return { error: `where ${JSON.stringify(name)} bounds take "min" and "max": numbers, or ISO days ("2026-10-01"), of one kind` };
          }
          bounds.push(fold(name));
          continue;
        }
        return { error: `where ${JSON.stringify(name)} takes words, a number or {"min": …, "max": …}` };
      }
    }
    let has = null;
    if (input.has !== undefined && input.has !== null) {
      if (typeof input.has !== 'string' || fold(input.has).length === 0 || input.has.length > 200) return { error: 'has is the words an item says (at most 200 characters)' };
      has = input.has;
    }
    if (input.count !== undefined && typeof input.count !== 'boolean') return { error: 'count takes true or false' };
    return { where: out, bounds, has, count: input.count === true, ...(strict ? { strict } : {}) };
  }
  return { error: 'unknown op' };
});
