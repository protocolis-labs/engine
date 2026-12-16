import { pressReach } from './pure/press-reach.mjs';
import { requireKeyTarget } from './browser-page-key-target.mjs';
// Dates (2026-09-26): a calendar widget filled in one call. `fill {label,
// value}` on a date picker's trigger — a read-only box that opens a popup, a
// button that says it opens one, a combobox whose popup is a grid, a box
// beside a calendar icon — reads the value as one day or two (a range), opens
// the picker with trusted input, reads it (its month captions, its day grids,
// the days it greys out or leaves outside the month, its next and previous
// controls, its month and year selects), goes to the month by its selects or
// its arrows (at most 24 moves), clicks the day, closes the picker only when
// the page waits for that before it shows the day, and verifies: the press
// changed the field, and the field says the day in its own order with its
// year (or its weekday); a day the calendar only marks is pending, never
// filled. Numbers that could each be the month are read in the order the box
// declares, else refused. A text box that says its form (MM/DD/YYYY,
// DD.MM.YYYY) gets the date typed in that form, sent on and checked once it
// holds still — unless pressing it opens a calendar.
//
// Every rule here is for a class of widget, never a site. The page side is
// self-contained functions read unwatched through the kernel's isolated
// world only — never the page's own; with no such reader nothing here runs
// and fill keeps its older path. An act finds its element again by the path
// a look gave it and presses it through the driver's locator (whose engine
// runs in the driver's own world), or types with the driver's keyboard;
// nothing is clicked, dispatched or set by script, and a read-only box is
// never typed in.
import { gatherSurfaceFacts, readControlText } from './browser-kernel-surface-model.mjs';
import { stepToward, wheelBy } from './browser-page-overlays.mjs';
import { CLICK_DELIVERED, controlActivationInfo, coverEvidence, resolvePressHolderInPage, frameLabelOf, headingAbove, heldBySaying, inFrontOf, pageShape, peerRegions, pendingSignals, saysWords }
  from './browser-page-surface-actions.mjs';
import { nameKey, nameKeys } from './pure/control-name.mjs'; // ONE NAME FORM (0.10.5 switch 2)

const frozen = value => Object.freeze(value);
const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const two = number => `${number}`.padStart(2, '0');
const isoOf = day => `${day.y}-${two(day.m)}-${two(day.d)}`;
function within(promise, ms, fallback = null) {
  let timer = null;
  const settled = Promise.resolve(promise).catch(() => fallback);
  return Promise.race([settled, new Promise(resolve => {
    timer = setTimeout(() => resolve(fallback), Math.max(1, ms));
    timer.unref?.();
  })]).finally(() => clearTimeout(timer));
}

// ---------------------------------------------------------------------------
// Words: pure functions, no page. The first two also run in the page, so
// each closes over nothing.

/**
 * A day as words or numbers say it, as { y, m, d }, else null: year first
 * ("2026-10-12"), numbers alone ("13/10/2026": a part above 12 settles the
 * order; `order` 'mdy' or 'dmy' reads two that could each be the month, as
 * a box declares it), or a month by name beside its day ("12 Oct 2026",
 * "October 12th, 2026", "Choose Sunday, October 12th, 2026, available").
 * `strict`: the words are a day and nothing else (a value a person gave) —
 * two numbers that could each be the month, with no order given, and a year
 * of two figures, are no day; else the first day the words hold (a label a
 * page wrote, read month first: its cell's own number checks it).
 * `yearless`: a month and a day with no year ("Sun, Oct 12") answer y: null.
 */
export function dateInWords(text, { strict = false, yearless = false, order = null } = {}) {
  const MONTHS = { january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4, may: 5, june: 6, jun: 6,
    july: 7, jul: 7, august: 8, aug: 8, september: 9, sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11,
    december: 12, dec: 12 };
  const WEEKDAYS = new Set(['monday', 'mon', 'tuesday', 'tue', 'tues', 'wednesday', 'wed', 'thursday', 'thu', 'thur', 'thurs',
    'friday', 'fri', 'saturday', 'sat', 'sunday', 'sun']);
  const valid = (y, m, d) => {
    if (!(m >= 1 && m <= 12 && d >= 1 && d <= 31)) return null;
    if (y === null) return yearless && d <= [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1] ? { y: null, m, d } : null;
    if (!(y >= 1900 && y <= 2199)) return null;
    const date = new Date(Date.UTC(y, m - 1, d));
    return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 && date.getUTCDate() === d ? { y, m, d } : null;
  };
  // Two numbers and a year: what the numbers settle, else the order given.
  const ordered = (a, b, year, dayFirst) => {
    if (a > 12 && b <= 12) return valid(year, b, a);
    if (b > 12 && a <= 12) return valid(year, a, b);
    if (a === b) return valid(year, a, b);
    if (order === 'dmy') return valid(year, b, a);
    if (order === 'mdy') return valid(year, a, b);
    if (strict) return null;
    return dayFirst ? valid(year, b, a) : valid(year, a, b);
  };
  const value = `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  if (value.length === 0 || value.length > 200) return null;
  const yearFirst = strict ? /^(\d{4})([-/.])(\d{1,2})\2(\d{1,2})$/u : /(?<![\d.])(\d{4})([-/.])(\d{1,2})\2(\d{1,2})(?![\d])/u;
  let match = yearFirst.exec(value);
  if (match) return valid(Number(match[1]), Number(match[3]), Number(match[4]));
  const numbers = strict ? /^(\d{1,2})([-/.])(\d{1,2})\2(\d{4}|\d{2})$/u : /(?<![\d/.-])(\d{1,2})([-/.])(\d{1,2})\2(\d{4})(?![\d])/u;
  match = numbers.exec(value);
  // A year of two figures could be any century: never guessed.
  if (match) return match[4].length === 4 ? ordered(Number(match[1]), Number(match[3]), Number(match[4]), match[2] === '.') : null;
  if (strict && /^[\d\s/.-]+$/u.test(value)) return null;
  // A month by name: its day beside it (after it, else before it), a year of
  // four figures after the day (else anywhere, for a page's words).
  const words = value.replace(/(\d)(?:st|nd|rd|th)\b/gu, '$1').split(/[^a-z0-9]+/u).filter(Boolean);
  const at = words.findIndex(word => Object.hasOwn(MONTHS, word));
  if (at < 0) return null;
  const month = MONTHS[words[at]];
  const dayWord = word => /^\d{1,2}$/u.test(word ?? '') && Number(word) >= 1 && Number(word) <= 31;
  const yearWord = word => /^\d{4}$/u.test(word ?? '');
  const skip = new Set(['the', 'of']);
  let dayAt = -1;
  for (let index = at + 1; index < words.length && index <= at + 2; index += 1) {
    if (dayWord(words[index])) { dayAt = index; break; }
    if (!skip.has(words[index])) break;
  }
  if (dayAt < 0) {
    for (let index = at - 1; index >= 0 && index >= at - 2; index -= 1) {
      if (dayWord(words[index])) { dayAt = index; break; }
      if (!skip.has(words[index])) break;
    }
  }
  if (dayAt < 0) return null;
  const yearAt = [...words.keys()].find(index => index > Math.max(at, dayAt) && index <= Math.max(at, dayAt) + 3 && yearWord(words[index]))
    ?? (strict ? undefined : [...words.keys()].find(index => yearWord(words[index])));
  if (strict) {
    // Nothing else said: weekday names and "the"/"of" only.
    const rest = words.filter((word, index) => index !== at && index !== dayAt && index !== yearAt);
    if (rest.some(word => !WEEKDAYS.has(word) && !skip.has(word))) return null;
    if (words.filter(word => Object.hasOwn(MONTHS, word)).length !== 1) return null;
  }
  return valid(yearAt === undefined ? null : Number(words[yearAt]), month, Number(words[dayAt]));
}

/** A month and its year as a caption says them ("October 2026", "Oct, 2026", "2026 October", "2026-10"), as { y, m }, else null. */
export function monthInWords(text) {
  const MONTHS = { january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4, may: 5, june: 6, jun: 6,
    july: 7, jul: 7, august: 8, aug: 8, september: 9, sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11,
    december: 12, dec: 12 };
  const value = `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  if (value.length === 0 || value.length > 120) return null;
  const words = value.split(/[^a-z0-9]+/u).filter(Boolean);
  const months = words.filter(word => Object.hasOwn(MONTHS, word));
  const years = words.filter(word => /^(?:19|20|21)\d{2}$/u.test(word));
  if (months.length === 1 && years.length === 1) return { y: Number(years[0]), m: MONTHS[months[0]] };
  const numeric = /(?<!\d)(\d{4})-(\d{1,2})(?![\d-])/u.exec(value);
  if (months.length === 0 && numeric && Number(numeric[2]) >= 1 && Number(numeric[2]) <= 12) {
    return { y: Number(numeric[1]), m: Number(numeric[2]) };
  }
  return null;
}

const dayOf = date => ({ y: date.y, m: date.m, d: date.d, iso: isoOf(date) });

/**
 * A value a person gave as one day or a range of two ("2026-10-12 to
 * 2026-10-15", joined also by – — / or " - "), as { days, read } — `read`
 * says the day or days as they were understood (ISO) — else null. Numbers
 * that could each be the month are read in `order` (the box's), else they
 * answer { ambiguous: true, readings } — never guessed; a year of two
 * figures answers { twoDigitYear: true }. A range that ends before it
 * begins is no range.
 */
export function parseDateValue(text, { order = null } = {}) {
  const value = `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  if (value.length === 0 || value.length > 80) return null;
  const read = new Map();
  for (const way of order ? [order] : ['mdy', 'dmy']) {
    const found = valueRead(value, way);
    if (found) read.set(found.read, found);
  }
  if (read.size === 1) return [...read.values()][0];
  if (read.size > 1) return { ambiguous: true, readings: [...read.keys()] };
  return /(?<!\d)\d{1,2}[-/.]\d{1,2}[-/.]\d{2}(?!\d)/u.test(value) ? { twoDigitYear: true } : null;
}

// A value read with numbers alone in one order.
function valueRead(value, order) {
  const one = dateInWords(value, { strict: true, order });
  if (one) return { days: [dayOf(one)], read: isoOf(one) };
  const NAMES = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  for (const joint of [/\s+(?:to|until|through|thru|till)\s+/giu, /\s*[–—]\s*/gu, /\s+-\s+/gu, /\s*\/\s*/gu]) {
    for (const found of value.matchAll(joint)) {
      const head = value.slice(0, found.index);
      const last = dateInWords(value.slice(found.index + found[0].length), { strict: true, order });
      if (!last) continue;
      // A first day that leaves its year, or its month and year, to the last
      // ("Oct 12 to Oct 15, 2026", "12–15 Oct 2026").
      const first = dateInWords(head, { strict: true, order })
        ?? (head.length <= 12 ? dateInWords(`${head} ${last.y}`, { strict: true, order })
          ?? (/^\d{1,2}(?:st|nd|rd|th)?$/iu.test(head.trim()) ? dateInWords(`${head} ${NAMES[last.m - 1]} ${last.y}`, { strict: true, order }) : null) : null);
      if (!first) continue;
      if (isoOf(last) < isoOf(first)) return null;
      return { days: [dayOf(first), dayOf(last)], read: `${isoOf(first)} to ${isoOf(last)}` };
    }
  }
  return null;
}

// The order a box declares for numbers alone: its form's, when the day and
// the month come before the year ("DD/MM/YYYY" is 'dmy').
export function orderOfFormat(format) {
  if (!format || format.order[2] !== 'y') return null;
  return format.order[0] === 'd' ? 'dmy' : 'mdy';
}

// The order a page's own words settle: a date in them whose numbers can be
// read only one way ("25/12/2026" is day first).
export function orderShown(texts) {
  for (const text of texts) {
    for (const found of `${text ?? ''}`.matchAll(/(?<![\d])(\d{1,2})([-/.])(\d{1,2})\2(\d{4}|\d{2})(?![\d])/gu)) {
      const [a, b] = [Number(found[1]), Number(found[3])];
      if (a > 12 && a <= 31 && b >= 1 && b <= 12) return 'dmy';
      if (b > 12 && b <= 31 && a >= 1 && a <= 12) return 'mdy';
    }
  }
  return null;
}

/**
 * The dates words a page shows name (a field's value, a button's words), in
 * the order they stand: numbers (both readings when either could be the
 * month and `order` does not say; a two-figure year as its last figures) and
 * months by name, with the weekday said before them. Each: its place, its
 * readings, whether it says its year, and its weekday (0 is Sunday).
 */
export function dateMentions(text, { order = null } = {}) {
  const MONTHS = { january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4, may: 5, june: 6, jun: 6,
    july: 7, jul: 7, august: 8, aug: 8, september: 9, sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11,
    december: 12, dec: 12 };
  const WEEKDAYS = { sunday: 0, sun: 0, monday: 1, mon: 1, tuesday: 2, tue: 2, tues: 2, wednesday: 3, wed: 3, thursday: 4, thu: 4,
    thur: 4, thurs: 4, friday: 5, fri: 5, saturday: 6, sat: 6 };
  const value = `${text ?? ''}`.normalize('NFKC').toLowerCase();
  const mentions = [];
  const taken = [];
  for (const found of value.matchAll(/(?<![\d])(\d{1,4})([-/.])(\d{1,2})\2(\d{1,4})(?![\d])/gu)) {
    const [a, b, c] = [found[1], found[3], found[4]].map(Number);
    const readings = [];
    if (found[1].length === 4) readings.push({ y: a, y2: null, m: b, d: c });
    else if (found[4].length === 4 || found[4].length === 2) {
      const y = found[4].length === 4 ? c : null;
      const y2 = found[4].length === 2 ? c : null;
      const month = { y, y2, m: a, d: b };
      const day = { y, y2, m: b, d: a };
      // The same number twice is the same day in either order.
      if (a === b) {
        if (a >= 1 && a <= 12) readings.push(month);
      } else {
        if (order !== 'dmy' && a >= 1 && a <= 12 && b >= 1 && b <= 31) readings.push(month);
        if (order !== 'mdy' && b >= 1 && b <= 12 && a >= 1 && a <= 31) readings.push(day);
      }
    }
    if (readings.length > 0) mentions.push({ at: found.index, readings, year: true, weekday: null });
    taken.push([found.index, found.index + found[0].length]);
  }
  // A day's number keeps its ordinal ("12th", "1st", "23rd": one word).
  const tokens = [...value.matchAll(/\d+(?:st|nd|rd|th)?|[a-z]+/gu)].map(found => ({ word: found[0].replace(/(?<=\d)(?:st|nd|rd|th)$/u, ''), at: found.index }))
    .filter(token => !taken.some(([from, to]) => token.at >= from && token.at < to));
  const dayWord = token => token && /^\d{1,2}$/u.test(token.word) && Number(token.word) >= 1 && Number(token.word) <= 31;
  const filler = token => token && (token.word === 'of' || token.word === 'the');
  for (let index = 0; index < tokens.length; index += 1) {
    if (!Object.hasOwn(MONTHS, tokens[index].word)) continue;
    // Its day after it ("October the 12th"), else before it ("12th of October").
    let after = index + 1;
    while (filler(tokens[after]) && after < index + 3) after += 1;
    let before = index - 1;
    while (filler(tokens[before]) && before > index - 3) before -= 1;
    const dayAt = dayWord(tokens[after]) ? after : dayWord(tokens[before]) ? before : -1;
    if (dayAt < 0) continue;
    // Its year: four figures after its day, before another month is named.
    let y = null;
    for (let next = Math.max(index, dayAt) + 1; next < tokens.length && next <= Math.max(index, dayAt) + 2; next += 1) {
      if (Object.hasOwn(MONTHS, tokens[next].word)) break;
      if (/^\d{4}$/u.test(tokens[next].word)) { y = Number(tokens[next].word); break; }
    }
    const first = Math.min(index, dayAt);
    const said = [tokens[first - 1], tokens[first - 2]].find(token => token && Object.hasOwn(WEEKDAYS, token.word));
    mentions.push({ at: tokens[first].at, readings: [{ y, y2: null, m: MONTHS[tokens[index].word], d: Number(tokens[dayAt].word) }],
      year: y !== null, weekday: said ? WEEKDAYS[said.word] : null });
  }
  return mentions.sort((a, b) => a.at - b.at);
}

const weekdayOf = day => new Date(Date.UTC(day.y, day.m - 1, day.d)).getUTCDay();

/**
 * How words a page shows name a day: 'strict' (one reading, its year of four
 * figures said), 'ambiguous' (numbers that could each be the month, the year
 * said, one reading the day: `other` is the other), 'yearless' (the month
 * and the day without a year of four figures — a weekday recurs, and two
 * figures leave the century open: only a witness beside the words can say
 * the year), else null. A weekday that is not the day's own says another
 * day. `year` stands in for a year the words leave to a later date ("Oct
 * 12 – Oct 15, 2026").
 */
export function dayEvidence(text, day, { order = null, year = null } = {}) {
  let best = null;
  const rank = { strict: 3, ambiguous: 2, yearless: 1 };
  for (const mention of dateMentions(text, { order })) {
    if (mention.weekday !== null && mention.weekday !== weekdayOf(day)) continue;
    for (const reading of mention.readings) {
      if (reading.m !== day.m || reading.d !== day.d) continue;
      const y = reading.y ?? (reading.y2 === null ? year : null);
      if (y !== null && y !== day.y) continue;
      if (reading.y2 !== null && reading.y2 !== day.y % 100) continue;
      const level = y === null ? 'yearless' : mention.readings.length > 1 ? 'ambiguous' : 'strict';
      const other = mention.readings.find(item => item !== reading) ?? null;
      const found = { level, at: mention.at, ...(other ? { other: { y: other.y ?? day.y, m: other.m, d: other.d } } : {}) };
      if (!best || rank[level] > rank[best.level]) best = found;
    }
  }
  return best;
}

/** Whether words a page shows say this day beyond doubt, its year of four figures with it (see dayEvidence). */
export function showsDate(text, day, options = {}) {
  return dayEvidence(text, day, options)?.level === 'strict';
}

/**
 * The form a box says it takes, from its placeholder, its hint or its label
 * ("MM/DD/YYYY", "DD.MM.YYYY", "YYYY-MM-DD", "TT.MM.JJJJ", "jj/mm/aaaa"):
 * the order of its parts, their widths and the mark between them — else
 * null. The part of four letters is the year, the part of m's the month,
 * the other the day.
 */
export function dateFormatOf(text) {
  const value = `${text ?? ''}`.normalize('NFKC');
  const match = /(?<![A-Za-z])([dDmMyYjJtTaA]{1,4})([/.\-])([dDmMyYjJtTaA]{1,4})\2([dDmMyYjJtTaA]{1,4})(?![A-Za-z])/u.exec(value);
  if (!match) return null;
  const parts = [match[1], match[3], match[4]];
  const kinds = parts.map(part => (part.length === 4 ? 'y' : /^m+$/iu.test(part) ? 'm' : null));
  if (kinds.filter(kind => kind === 'y').length > 1 || kinds.filter(kind => kind === 'm').length !== 1) return null;
  // A two-letter year (YY) when no part has four letters.
  if (!kinds.includes('y')) {
    const at = parts.findIndex((part, index) => kinds[index] === null && /^[yYaAjJ]{2}$/u.test(part) && parts.some((other, j) => j !== index && kinds[j] === null));
    if (at < 0) return null;
    kinds[at] = 'y';
  }
  const dayAt = kinds.findIndex(kind => kind === null);
  if (dayAt < 0 || kinds.filter(kind => kind === null).length !== 1) return null;
  kinds[dayAt] = 'd';
  return { order: kinds, widths: parts.map(part => part.length), mark: match[2], said: match[0] };
}

/** A day written in a box's form. */
export function formatDate(format, day) {
  return format.order.map((kind, index) => {
    const width = format.widths[index];
    if (kind === 'y') return width === 2 ? two(day.y % 100) : `${day.y}`;
    const number = kind === 'm' ? day.m : day.d;
    return width === 1 ? `${number}` : two(number);
  }).join(format.mark);
}

// The words of a day cell a person reads as its date: from the first word
// that is part of it to its year ("Choose Sunday, October 12th, 2026,
// available" says "Sunday, October 12th, 2026").
export function dateSpan(label) {
  const value = `${label ?? ''}`.replace(/\s+/gu, ' ').trim();
  const part = '(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*\\.?,?\\s+';
  const month = '(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\\.?';
  const found = new RegExp(`(?:${part})?(?:${month}\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{4}|\\d{1,2}(?:st|nd|rd|th)?\\s+(?:of\\s+)?${month},?\\s+\\d{4})`, 'iu')
    .exec(value);
  return (found ? found[0] : value).slice(0, 80);
}

// ---------------------------------------------------------------------------
// The page side. Self-contained functions, composed with the pieces they
// share and read only through the kernel's isolated reader.

// Where an element is, as the driver's selector engine finds it again: a path
// of tags from the document's root (open shadow roots crossed as their hosts'
// children), each counted among its own kind.
function elementPath(element) {
  const steps = [];
  for (let at = element, depth = 0; at && depth < 256; depth += 1) {
    const container = at.parentNode;
    if (!container || container.nodeType === Node.DOCUMENT_NODE) { steps.unshift(CSS.escape(at.localName)); break; }
    let place = 0;
    for (const child of container.children) {
      if (child.localName === at.localName) place += 1;
      if (child === at) break;
    }
    steps.unshift(`${CSS.escape(at.localName)}:nth-of-type(${Math.max(1, place)})`);
    at = container instanceof ShadowRoot ? container.host : container;
  }
  return steps.join(' > ');
}

// What an element is, checked before it is pressed: its tag, type, name, id,
// ARIA name and first words — hashed, so no words travel with it.
function elementFingerprint(element) {
  const text = [element.localName, element.getAttribute('type') ?? '', element.getAttribute('name') ?? '', element.id ?? '',
    element.getAttribute('aria-label') ?? '', `${element.textContent ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, 80)].join('\u0001');
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16);
}

// The element at a look's path, found once, or null.
function elementAtPath(path) {
  const steps = typeof path === 'string' && path.length > 0 && path.length < 20_000 ? path.split(' > ') : [];
  if (steps.length === 0) return null;
  const parse = step => {
    const match = /^(.*?)(?::nth-of-type\((\d+)\))?$/u.exec(step);
    return { tag: match[1], n: match[2] ? Number(match[2]) : 1 };
  };
  const nth = (list, tag, n) => {
    let seen = 0;
    for (const child of list) if (CSS.escape(child.localName) === tag && (seen += 1) === n) return child;
    return null;
  };
  const root = document.documentElement;
  let matches = root && CSS.escape(root.localName) === parse(steps[0]).tag ? [root] : [];
  for (const step of steps.slice(1)) {
    const { tag, n } = parse(step);
    const next = [];
    for (const parent of matches) {
      const light = nth(parent.children, tag, n);
      if (light) next.push(light);
      const inner = parent.shadowRoot ? nth(parent.shadowRoot.children, tag, n) : null;
      if (inner) next.push(inner);
    }
    matches = next;
    if (matches.length === 0) return null;
  }
  return matches.length === 1 ? matches[0] : null;
}

/**
 * The page side of finding the trigger: the surface model's own look (every
 * field and control a person could name, as describe and fill read them),
 * run in the isolated world and narrowed to those whose name holds the
 * caller's words — each with where it is (a path) and a fingerprint, what
 * makes it a picker's trigger (read-only, a popup it says it opens), the
 * words it says its form in, and, when several match or `words` (within)
 * names one, the words of its own region and the heading it sits under.
 */
// A semantic day label/gridcell can be nested inside the real button. Prefer
// that button to the inner cell, while never crossing into another control.
export function dateControlOwner(element) {
  const semantic = 'button, a[href], input[type="button"], [role~="button"], [role~="link"]';
  let cell = null;
  for (let at = element, depth = 0; at && depth < 6; at = at.parentElement, depth += 1) {
    if (at.matches?.(semantic)) return at;
    if (!cell && at.matches?.('td, [role~="gridcell"], [role~="option"], [role~="radio"], [tabindex]')) cell = at;
    if (at.matches?.('table, [role~="grid"], form, dialog')) break;
  }
  return cell ?? element;
}

// A labelled date field rendered as a button. Its small holder can provide
// a targeting alias, never a committed value: sibling text can be helper or
// constraint prose. Whole forms and multi-field groups never supply aliases.
export function dateControlField(element) {
  for (let at = element.parentElement, depth = 0; at && depth < 3; at = at.parentElement, depth += 1) {
    if (at.matches?.('form, fieldset, [role~="group"], dialog, main, section, article, nav, header, footer')) break;
    const controls = [...at.querySelectorAll('button, input, select, textarea, [role~="button"], [role~="combobox"]')];
    if (controls.length !== 1 || controls[0] !== element) break;
    // Only a field label/value beside the control can own it. Words inside
    // the trigger ("Pick a date") do not turn surrounding page prose into
    // a field; the first qualifying holder is the entire ownership scope.
    const text = [...at.childNodes].filter(node => node !== element && !node.contains?.(element))
      .map(node => node.textContent ?? '').join(' ').replace(/\s+/gu, ' ').trim();
    if (text.length > 160) break;
    if (/\b(?:dates?|calendar|check[\s_-]?in|check[\s_-]?out|depart\w*|arriv\w*|return\w*)\b/iu.test(text)) return at;
  }
  return element;
}

function dateTriggerLookSource({ wanted, stem = null, words = null } = {}) {
  const gather = __APC_GATHER__;
  const peerRegions = __APC_PEER_REGIONS__;
  const headingAbove = __APC_HEADING_ABOVE__;
  const heldBySaying = __APC_HELD_BY_SAYING__;
  const pathOf = __APC_PATH_OF__;
  const fingerprintOf = __APC_FINGERPRINT__;
  const fieldOf = __APC_CONTROL_FIELD__;
  // ONE NAME FORM (0.10.5 switch 2): a field's or a control's label and the wanted label in the one name form, on both
  // sides (the wanted label comes keyed: nameKey).
  const nameKey = __APC_NAME_KEY__, nameKeys = __APC_NAME_KEYS__;
  const norm = value => nameKey(value);
  const says = label => {
    const said = norm(label);
    return said.length > 0 && (nameKeys(label).includes(wanted) || said.includes(wanted) || (stem !== null && stem.length >= 8 && said.startsWith(stem)));
  };
  const result = gather({ withElements: true, linkLimit: 1 });
  const picked = [];
  result.facts.fields.forEach((field, index) => {
    if (says(field.label) || (field.alias && nameKeys(field.alias).includes(wanted))) picked.push({ kind: 'field', facts: field, element: result.fieldElements[index] });
  });
  result.facts.activations.forEach((control, index) => {
    const element = result.activationElements[index];
    if (!element) return;
    const owner = fieldOf(element);
    const labelled = [...(element.labels ?? [])].map(label => label.textContent).join(' ');
    const alias = says(labelled) ? labelled : owner !== element && says(owner.textContent) ? norm(owner.textContent) : null;
    if (says(control.phrase) || alias) picked.push({ kind: 'control', facts: control, element, owner, alias });
  });
  const kept = picked.filter(item => item.element).slice(0, 16);
  const elements = kept.map(item => item.element);
  const several = elements.length > 1 || words !== null;
  const regions = several && elements.length > 0 ? peerRegions(elements[0], elements.slice(1)) : [];
  const unders = several && elements.length > 0 ? headingAbove(elements[0], elements.slice(1)) : [];
  const held = words !== null && elements.length > 0 ? heldBySaying(elements[0], { rest: elements.slice(1), words }) : [];
  // The words a box says its form in: its placeholder, its name, its title,
  // its label and the hint it points to.
  const hintsOf = element => {
    const parts = [element.getAttribute('placeholder'), element.getAttribute('aria-label'), element.getAttribute('title'),
      element.getAttribute('aria-placeholder'), ...[...(element.labels ?? [])].map(label => label.textContent)];
    for (const id of `${element.getAttribute('aria-describedby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)) {
      parts.push(element.ownerDocument.getElementById(id)?.textContent);
    }
    return parts.filter(Boolean).map(part => `${part}`.replace(/\s+/gu, ' ').trim()).join(' | ').slice(0, 300);
  };
  return {
    candidates: kept.map((item, at) => {
      const { element, facts } = item;
      return {
        kind: item.kind,
        label: item.kind === 'field' ? facts.label : facts.phrase,
        ...(item.alias || facts.alias ? { alias: item.alias ?? facts.alias } : {}),
        type: item.kind === 'field' ? facts.type : 'button',
        ...(item.kind === 'control' ? { submits: facts.structuralSubmit === true || facts.type === 'submit' || facts.type === 'image',
          link: element.matches('a, [role~="link"]'), shows: norm(element.textContent).slice(0, 80) } : {}),
        group: item.kind === 'field' ? facts.group ?? null : facts.fieldset ?? null,
        name: element.getAttribute('name'),
        // Words that say what the field is for, a developer's too ("startDate").
        about: [element.getAttribute('name'), element.id, element.getAttribute('autocomplete')].filter(Boolean)
          .map(word => `${word}`.replace(/([a-z])([A-Z])/gu, '$1 $2')).join(' ').slice(0, 120),
        value: item.kind === 'field' && !facts.sensitiveKind ? `${facts.value ?? ''}`.slice(0, 80) : '',
        disabled: facts.disabled === true,
        ...(facts.foreground ? { foreground: true } : {}), ...(facts.layer ? { layer: true } : {}),
        ...(facts.sensitiveKind ? { sensitiveKind: facts.sensitiveKind } : {}),
        region: regions[at] ?? '', under: unders[at] ?? '', held: held[at] === true,
        tag: element.localName,
        readOnly: element.readOnly === true || element.getAttribute('aria-readonly') === 'true',
        popup: `${element.getAttribute('aria-haspopup') ?? ''}`.toLowerCase(),
        expanded: element.getAttribute('aria-expanded'),
        controls: element.hasAttribute('aria-controls') || element.hasAttribute('aria-owns'),
        autocomplete: `${element.getAttribute('aria-autocomplete') ?? ''}`.toLowerCase(),
        role: element.getAttribute('role'),
        inputMode: element.getAttribute('inputmode'),
        hints: hintsOf(element),
        path: pathOf(element), sig: fingerprintOf(element),
      };
    }),
  };
}

/**
 * The page side of a date picker: every calendar the page shows — its day
 * grids (a grid role, a table, or buttons laid out in weeks: a run of day
 * numbers 1, 2, 3… to the month's end), each grid's month (the days' own
 * labels, else the caption above it, else its month and year selects), the
 * days it disables and the ones outside its month, its next and previous
 * controls (by their names, else an unnamed pair in its header: left goes
 * back, right goes on), its month and year selects or year box, the control
 * that commits it (Done, Apply, OK, Close) — and, for the field (by its
 * path), what it shows, what it says it controls, the icon button beside it
 * and the dates the fields beside it show. For each wanted day: where its
 * cell is, whether it is disabled or chosen, its words, and, when disabled,
 * the nearest days that are not. `before` names the calendars shown before
 * the field was pressed (the ones it opened are new).
 */
function datePickerInDocumentSource({ field = null, want = [], before = null } = {}) {
  const dateInWords = __APC_DATE_WORDS__;
  const monthInWords = __APC_MONTH_WORDS__;
  const readText = __APC_READ_CONTROL_TEXT__;
  const pathOf = __APC_PATH_OF__;
  const fingerprintOf = __APC_FINGERPRINT__;
  const elementAt = __APC_ELEMENT_AT__;
  const controlOwner = __APC_CONTROL_OWNER__;
  const began = performance.now();
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const up = node => node.parentElement ?? (node.parentNode instanceof ShadowRoot ? node.parentNode.host : null);
  const holds = (outer, inner) => {
    for (let at = inner; at; at = up(at)) if (at === outer) return true;
    return false;
  };
  const boxOf = element => {
    const rect = element.getBoundingClientRect();
    return { x: Math.round(rect.x), y: Math.round(rect.y), w: Math.round(rect.width), h: Math.round(rect.height) };
  };
  const shown = element => {
    if (!element?.isConnected) return false;
    const rect = element.getBoundingClientRect();
    if (!(rect.width > 0 && rect.height > 0)) return false;
    return typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true, opacityProperty: true });
  };
  const union = boxes => {
    if (boxes.length === 0) return { x: 0, y: 0, w: 0, h: 0 };
    const left = Math.min(...boxes.map(box => box.x));
    const top = Math.min(...boxes.map(box => box.y));
    return { x: left, y: top, w: Math.max(...boxes.map(box => box.x + box.w)) - left, h: Math.max(...boxes.map(box => box.y + box.h)) - top };
  };
  const gap = (a, b) => Math.hypot(Math.max(0, a.x - (b.x + b.w), b.x - (a.x + a.w)), Math.max(0, a.y - (b.y + b.h), b.y - (a.y + a.h)));
  const handleOf = element => ({ path: pathOf(element), sig: fingerprintOf(element) });
  const nameOf = element => norm(element.getAttribute('aria-label') || element.getAttribute('title') || readText(element)
    || element.querySelector?.('svg title')?.textContent || element.querySelector?.('img[alt]')?.getAttribute('alt')
    || element.querySelector?.('[aria-label]')?.getAttribute('aria-label') || element.querySelector?.('[title]')?.getAttribute('title') || '').slice(0, 80);
  const classOf = element => `${element.getAttribute?.('class') ?? ''}`;

  // The field: what it shows now, and the controls it names.
  const fieldNode = field?.path ? elementAt(field.path) : null;
  const valueOf = node => (['INPUT', 'TEXTAREA', 'SELECT'].includes(node.tagName)
    ? (node.type === 'password' ? '' : `${node.value ?? ''}`) : (node.getAttribute('aria-valuetext') ?? readText(node)));
  let fieldState = { found: false };
  const controlled = [];
  if (fieldNode) {
    let active = document.activeElement;
    for (let depth = 0; active?.shadowRoot?.activeElement && depth < 20; depth += 1) active = active.shadowRoot.activeElement;
    // Only the field's own value can witness a commit. Its naming holder
    // may also contain constraints, helper prose, and unrelated dates.
    fieldState = { found: true, value: norm(valueOf(fieldNode)).slice(0, 160), expanded: fieldNode.getAttribute('aria-expanded'),
      focused: active === fieldNode, box: boxOf(fieldNode), shown: shown(fieldNode) };
    for (const id of [fieldNode.getAttribute('aria-controls'), fieldNode.getAttribute('aria-owns')].filter(Boolean).flatMap(ids => ids.split(/\s+/u))) {
      const named = fieldNode.getRootNode().getElementById?.(id) ?? document.getElementById(id);
      if (named) controlled.push(named);
    }
  }

  // Every number a day cell shows, every label that names a whole day, the
  // words that may be a month's caption, the selects and the year boxes.
  const MONTHISH = /\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b/iu;
  const CELLISH = 'button, a, td, [role~="gridcell"], [role~="button"], [role~="option"], [role~="link"], [role~="radio"], [tabindex]';
  // A day's cell: the pressable thing its number sits in, small as a day is
  // (never a popup that holds the focus).
  const cellOf = element => {
    const owner = controlOwner(element);
    if (owner !== element) {
      const size = owner.getBoundingClientRect();
      if (size.width <= 160 && size.height <= 160) return owner;
    }
    for (let at = element, depth = 0; at && depth < 4; at = up(at), depth += 1) {
      if (!at.matches?.(CELLISH)) continue;
      const size = at.getBoundingClientRect();
      if (size.width <= 160 && size.height <= 160) return at;
    }
    return element;
  };
  const numbered = new Map();
  const labelled = new Map();
  const captionHolders = new Set();
  const selects = [];
  const yearBoxes = [];
  const roots = [document];
  let visited = 0;
  for (let index = 0; index < roots.length && index < 64 && visited < 150_000; index += 1) {
    const walker = document.createTreeWalker(roots[index], NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node && visited < 150_000; node = walker.nextNode()) {
      visited += 1;
      if (node.nodeType === 3) {
        const parent = node.parentElement;
        if (!parent || ['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'OPTION'].includes(parent.tagName)) continue;
        const text = node.data;
        if (text.length <= 8 && /^\s*\d{1,2}\s*$/u.test(text)) {
          const number = Number(text.trim());
          const cell = cellOf(parent);
          if (number >= 1 && number <= 31 && !numbered.has(cell)) numbered.set(cell, number);
        } else if (text.length <= 60 && captionHolders.size < 400 && MONTHISH.test(text)) captionHolders.add(parent);
        continue;
      }
      if (node.shadowRoot) roots.push(node.shadowRoot);
      if (node.tagName === 'SELECT') selects.push(node);
      else if (node.tagName === 'INPUT' && /^(?:19|20|21)\d{2}$/u.test(node.value ?? '')) yearBoxes.push(node);
      const label = node.getAttribute('aria-label');
      if (label !== null && label.length <= 160 && /\d{4}/u.test(label) && MONTHISH.test(label)) {
        const date = dateInWords(label);
        if (date) labelled.set(node, date);
      }
    }
  }
  // A cell's whole day: its own label, else its holder's (a table cell's),
  // else an attribute that holds the day as ISO.
  const isoIn = element => {
    for (const attribute of element.attributes ?? []) {
      const value = attribute.value;
      if (value.length >= 10 && value.length <= 32 && /^\d{4}-\d{2}-\d{2}(?:$|T)/u.test(value)) return dateInWords(value.slice(0, 10));
    }
    return null;
  };
  const used = new Set();
  const cells = [];
  for (const [element, number] of numbered) {
    let date = null;
    for (let at = element, depth = 0; at && depth < 3 && !date; at = up(at), depth += 1) {
      if (labelled.has(at)) { date = labelled.get(at); used.add(at); } else date = isoIn(at);
    }
    for (const inner of element.querySelectorAll?.('[aria-label]') ?? []) {
      if (!date && labelled.has(inner)) { date = labelled.get(inner); used.add(inner); }
    }
    if (date && date.d !== number) date = null;
    cells.push({ element, number, date });
  }
  // A cell that says its day only in its label (its number shares its words
  // with a price or a note).
  for (const [element, date] of labelled) {
    if (used.has(element) || !element.matches?.(CELLISH)) continue;
    const box = element.getBoundingClientRect();
    if (box.width > 160 || box.height > 160 || cells.some(cell => holds(element, cell.element) || holds(cell.element, element))) continue;
    cells.push({ element, number: date.d, date });
  }
  const shownCells = cells.filter(cell => shown(cell.element));
  shownCells.sort((a, b) => (a.element === b.element ? 0 : a.element.compareDocumentPosition(b.element) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));

  // A grid: the nearest holder of 28 days or more, compact as a month is.
  const counts = new Map();
  for (const cell of shownCells) {
    for (let at = up(cell.element), depth = 0; at && depth < 12; at = up(at), depth += 1) counts.set(at, (counts.get(at) ?? 0) + 1);
  }
  const gridCells = new Map();
  for (const cell of shownCells) {
    for (let at = up(cell.element), depth = 0; at && depth < 12; at = up(at), depth += 1) {
      if ((counts.get(at) ?? 0) < 28) continue;
      const box = at.getBoundingClientRect();
      if (at !== document.body && at !== document.documentElement && box.width <= 1_600 && box.height <= 1_400) {
        if (!gridCells.has(at)) gridCells.set(at, []);
        gridCells.get(at).push(cell);
      }
      break;
    }
  }
  // A month: a run of days from 1 to its end in the page's order (a week's
  // number between them is passed over); days before or after it are
  // another month's (outside).
  const runs = [];
  for (const [grid, list] of gridCells) {
    let run = null;
    for (const cell of list) {
      if (cell.number === 1) {
        if (run && run.cells.length >= 28) runs.push(run);
        run = { grid, cells: [cell] };
      } else if (run && cell.number === run.cells.at(-1).number + 1) run.cells.push(cell);
    }
    if (run && run.cells.length >= 28) runs.push(run);
  }
  // Captions: words that name a month and its year (the smallest holder that
  // says both), and a month select beside its year (a select, a box, words)
  // — looked for only above a month whose days do not say it.
  const MONTH_START = /^(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)/iu;
  const monthSelects = selects.filter(select => {
    const named = [...select.options].filter(option => MONTH_START.test(norm(option.textContent))).length;
    return shown(select) && named >= 3 && named >= select.options.length * 0.75;
  });
  const yearSelects = selects.filter(select => shown(select)
    && [...select.options].filter(option => /^(?:19|20|21)\d{2}$/u.test(norm(option.textContent))).length >= 2);
  const yearOf = element => (element.tagName === 'SELECT' ? norm(element.selectedOptions?.[0]?.textContent) : norm(element.value));
  const captions = [];
  const findCaptions = bands => {
    const near = box => bands.some(band => box.y + box.h <= band.y + 6 && box.y >= band.y - 240 && box.x < band.x + band.w + 20 && box.x + box.w > band.x - 20);
    for (const holder of captionHolders) {
      if (!near(boxOf(holder))) continue;
      for (let at = holder, depth = 0; at && depth < 4 && at.childElementCount <= 12; at = up(at), depth += 1) {
        const text = norm(at.textContent);
        if (text.length > 48) break;
        const month = monthInWords(text);
        if (month) {
          if (shown(at) && !captions.some(caption => caption.element === at)) captions.push({ element: at, ...month, box: boxOf(at), text });
          break;
        }
      }
    }
    for (const select of monthSelects) {
      const chosen = norm(select.selectedOptions?.[0]?.textContent);
      const box = boxOf(select);
      const line = other => Math.abs((other.y + other.h / 2) - (box.y + box.h / 2)) <= 30 && gap(other, box) <= 320;
      const year = [...yearSelects, ...yearBoxes.filter(shown)].map(element => ({ element, box: boxOf(element) }))
        .filter(entry => line(entry.box)).sort((a, b) => gap(a.box, box) - gap(b.box, box))[0] ?? null;
      const said = `${chosen} ${year ? yearOf(year.element) : ''}`.trim();
      const month = monthInWords(said);
      if (month) captions.push({ element: select, ...month, box: union([box, ...(year ? [year.box] : [])]), text: said });
    }
  };
  const explicitCaption = grid => {
    for (let at = grid, depth = 0; at && depth < 3; at = up(at), depth += 1) {
      // Stop at a shared wrapper. Its heading cannot name a sibling panel.
      if (runs.some(run => run.grid !== grid && holds(at, run.grid))) break;
      for (const id of `${at.getAttribute?.('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)) {
        const named = at.getRootNode().getElementById?.(id) ?? document.getElementById(id);
        const month = named ? monthInWords(norm(named.textContent)) : null;
        if (month) return { ...month, text: norm(named.textContent) };
      }
      const month = monthInWords(at.getAttribute?.('aria-label') ?? '');
      if (month) return { ...month, text: norm(at.getAttribute('aria-label')) };
      const caption = at.tagName === 'TABLE' ? at.querySelector(':scope > caption') : null;
      if (caption && monthInWords(norm(caption.textContent))) return { ...monthInWords(norm(caption.textContent)), text: norm(caption.textContent) };
      // A month heading belongs to its own panel, even when a neighbouring
      // panel's heading is geometrically closer to the first row of days.
      const headings = [...at.querySelectorAll('h1, h2, h3, h4, h5, h6, [role~="heading"]')]
        .filter(shown).map(node => ({ ...monthInWords(norm(node.textContent)), text: norm(node.textContent) })).filter(item => item.y);
      if (headings.length === 1) return headings[0];
      // The nearest holder of this one grid is its panel. A higher holder's
      // heading is not explicit ownership; geometric captions still apply.
      if (at !== grid) break;
    }
    return null;
  };
  for (const run of runs) {
    run.box = union(run.cells.map(cell => boxOf(cell.element)));
    const tally = new Map();
    for (const cell of run.cells) if (cell.date?.y) tally.set(cell.date.y * 12 + cell.date.m - 1, (tally.get(cell.date.y * 12 + cell.date.m - 1) ?? 0) + 1);
    const best = [...tally].sort((a, b) => b[1] - a[1])[0];
    if (best && best[1] >= Math.min(5, run.cells.length / 2)) {
      run.y = Math.floor(best[0] / 12);
      run.m = (best[0] % 12) + 1;
    }
  }
  const unlabelled = runs.filter(run => run.y === undefined);
  if (unlabelled.length > 0) findCaptions(unlabelled.map(run => run.box));
  for (const run of runs) {
    const sameGrid = runs.filter(other => other.grid === run.grid).length === 1;
    const caption = (sameGrid ? explicitCaption(run.grid) : null) ?? captions
      .filter(entry => entry.box.y + entry.box.h <= run.box.y + 6 && entry.box.y >= run.box.y - 240
        && entry.box.x < run.box.x + run.box.w + 20 && entry.box.x + entry.box.w > run.box.x - 20)
      .sort((a, b) => (run.box.y - (a.box.y + a.box.h)) - (run.box.y - (b.box.y + b.box.h)))[0] ?? null;
    if (run.y === undefined && caption) { run.y = caption.y; run.m = caption.m; }
    run.caption = caption?.text ?? null;
  }
  const months = runs.filter(run => run.y !== undefined && run.cells.length <= 31);

  // A calendar: the grids of known months held by one widget — its root the
  // highest holder no bigger than they are (a header, a footer, a margin).
  const monthGrids = [...new Set(months.map(run => run.grid))];
  const gridBoxes = new Map(monthGrids.map(grid => [grid, boxOf(grid)]));
  const rootOf = grid => {
    let root = grid;
    for (let at = up(grid), depth = 0; at && depth < 12; at = up(at), depth += 1) {
      if (at === document.body || at === document.documentElement) break;
      const box = at.getBoundingClientRect();
      const inner = union(monthGrids.filter(other => holds(at, other)).map(other => gridBoxes.get(other)));
      if (box.width > inner.w + 280 || box.height > inner.h + 360) break;
      root = at;
    }
    return root;
  };
  const calendars = new Map();
  for (const grid of monthGrids) {
    const root = rootOf(grid);
    if (!calendars.has(root)) calendars.set(root, { root, grids: [] });
    calendars.get(root).grids.push(grid);
  }

  const DISABLED_CLASS = /(?:^|[\s_-])(?:disabled|unavailable|unselectable|blocked|booked|soldout)(?=$|[\s_-])/iu;
  const DISABLED_WORDS = /\b(?:not available|unavailable|disabled|sold out|blocked|booked)\b/iu;
  const disabledOne = element => element.disabled === true || element.getAttribute?.('aria-disabled') === 'true'
    || DISABLED_CLASS.test(classOf(element)) || DISABLED_WORDS.test(element.getAttribute?.('aria-label') ?? '')
    || getComputedStyle(element).pointerEvents === 'none';
  const SELECTED_TOKEN = /(?:^|[_-])(?:selected|range-start|range-end|range_start|range_end|start-date|end-date)$/iu;
  const selectedOne = element => ['aria-selected', 'aria-pressed', 'aria-checked'].some(name => element.getAttribute?.(name) === 'true')
    || classOf(element).split(/\s+/u).some(token => SELECTED_TOKEN.test(token) && !/keyboard|pre/iu.test(token));
  const around = (cell, grid) => [cell, ...[...(cell.querySelectorAll?.('button, a, [role]') ?? [])].slice(0, 3),
    ...[up(cell), up(up(cell) ?? cell)].filter(element => element && element !== grid && holds(grid, element))];
  const NEXT = /\b(?:next|forward|following|later)\b|[›»→⟩❯▶▸⏵]|^>+$/iu;
  const PREV = /\b(?:prev|previous|back|earlier)\b|[‹«←⟨❮◀◂⏴]|^<+$/iu;
  // A commit says only that (Done, Apply, OK, Close, "Select dates") — never
  // "Select month", which opens a list.
  const COMMIT = /^(?:(?:done|apply|ok|okay|confirm|save|close)(?:\s+dates?)?|(?:select|set|choose)\s+(?:the\s+)?dates?)$/iu;
  const monthKey = run => `${run.y}-${String(run.m).padStart(2, '0')}`;
  const isoOf = (run, day) => `${monthKey(run)}-${String(day).padStart(2, '0')}`;
  const answer = [];
  const rootsByKey = new Map();
  for (const calendar of [...calendars.values()].slice(0, 6)) {
    const { root } = calendar;
    const runsHere = months.filter(run => calendar.grids.includes(run.grid)).sort((a, b) => (a.y * 12 + a.m) - (b.y * 12 + b.m));
    const inGrid = element => calendar.grids.some(grid => holds(grid, element) || holds(element, grid));
    const box = boxOf(root);
    let popup = false;
    for (let at = root, depth = 0; at && depth < 4 && at !== document.body; at = up(at), depth += 1) {
      const position = getComputedStyle(at).position;
      if (position === 'fixed' || position === 'absolute' || at.matches?.('dialog, [role~="dialog"], [popover]')) { popup = true; break; }
    }
    const key = pathOf(root);
    rootsByKey.set(key, root);
    const entry = { key, box, popup, months: runsHere.map(monthKey),
      ...(before !== null ? { isNew: !before.includes(key) } : {}),
      ...(fieldNode ? { distance: Math.round(gap(fieldState.box, box)),
        controlled: controlled.some(named => named === root || holds(named, root) || holds(root, named)) } : {}) };
    // Its controls: the outermost pressable things outside its grids —
    // named for going on or back, else an unnamed pair in its header.
    const pressable = [];
    const found = root.querySelectorAll('button, a, [role~="button"], [role~="link"], [tabindex], span, div, i, svg');
    for (let index = 0; index < found.length && index < 800 && pressable.length < 40; index += 1) {
      const element = controlOwner(found[index]);
      if (pressable.includes(element)) continue;
      if (inGrid(element) || element.matches('select, input, option, label, textarea')) continue;
      const clickable = element.matches('button, a, [role~="button"], [role~="link"]') || element.getAttribute('tabindex') === '0'
        || getComputedStyle(element).cursor === 'pointer';
      if (!clickable || !shown(element)) continue;
      const size = element.getBoundingClientRect();
      if (size.width > 240 || size.height > 90) continue;
      pressable.push(element);
    }
    const outer = pressable.filter(element => !pressable.some(other => other !== element && holds(other, element)))
      .map(element => ({ element, name: nameOf(element), box: boxOf(element),
        disabled: disabledOne(element) || getComputedStyle(element).visibility === 'hidden' }));
    const gridsTop = Math.min(...calendar.grids.map(grid => gridBoxes.get(grid).y));
    const middle = box.x + box.w / 2;
    const byName = pattern => outer.filter(control => pattern.test(control.name) && !/\b(?:year|years|decade)\b/iu.test(control.name))
      .sort((a, b) => Number(/month/iu.test(b.name)) - Number(/month/iu.test(a.name)) || a.name.length - b.name.length)[0] ?? null;
    let next = byName(NEXT);
    let prev = byName(PREV);
    // Unnamed arrows in the header — never a box's own spinner.
    const unnamed = outer.filter(control => control.name === '' && control.box.y + control.box.h / 2 <= gridsTop + 8
      && ![...(control.element.parentElement?.children ?? [])].some(sibling => sibling.matches('input, select')));
    if (!next) next = unnamed.filter(control => control.box.x + control.box.w / 2 > middle).sort((a, b) => b.box.x - a.box.x)[0] ?? null;
    if (!prev) prev = unnamed.filter(control => control.box.x + control.box.w / 2 < middle).sort((a, b) => a.box.x - b.box.x)[0] ?? null;
    const control = item => (item ? { ...handleOf(item.element), name: item.name, disabled: item.disabled, box: item.box } : null);
    entry.next = control(next);
    entry.prev = control(prev);
    const monthSelect = monthSelects.find(select => holds(root, select));
    if (monthSelect) {
      entry.monthSelect = { ...handleOf(monthSelect), options: [...monthSelect.options].map(option => norm(option.textContent).slice(0, 20)),
        disabled: [...monthSelect.options].map(option => option.disabled === true), selected: monthSelect.selectedIndex };
    }
    const yearSelect = yearSelects.find(select => holds(root, select));
    if (yearSelect) {
      entry.yearSelect = { ...handleOf(yearSelect), options: [...yearSelect.options].map(option => norm(option.textContent).slice(0, 12)),
        selected: yearSelect.selectedIndex };
    }
    const yearBox = yearBoxes.find(element => holds(root, element) && shown(element) && !element.readOnly && !element.disabled);
    if (yearBox) entry.yearBox = { ...handleOf(yearBox), value: norm(yearBox.value) };
    entry.commit = outer.filter(item => COMMIT.test(item.name) && !item.disabled)
      .slice(0, 3).map(item => ({ ...handleOf(item.element), name: item.name }));
    // The days asked for, and the nearest open ones when one is disabled.
    const targets = {};
    const nearest = {};
    for (const run of runsHere) {
      for (const cell of run.cells) {
        const iso = isoOf(run, cell.number);
        if (!want.includes(iso)) continue;
        const near = around(cell.element, run.grid);
        const label = norm(cell.element.getAttribute('aria-label') || near.find(element => element.getAttribute?.('aria-label'))?.getAttribute('aria-label') || '');
        targets[iso] = { ...handleOf(cell.element), box: boxOf(cell.element), disabled: near.some(disabledOne), selected: near.some(selectedOne),
          ...(label ? { label: label.slice(0, 120) } : {}), caption: run.caption ?? null };
        if (targets[iso].disabled) {
          const open = runsHere.flatMap(other => other.cells.filter(day => !around(day.element, other.grid).some(disabledOne))
            .map(day => isoOf(other, day.number)));
          nearest[iso] = [open.filter(day => day < iso).at(-1), open.find(day => day > iso)].filter(Boolean);
        }
      }
    }
    entry.targets = targets;
    if (Object.keys(nearest).length > 0) entry.nearest = nearest;
    // The days marked chosen now, as a span: its first and last, and how
    // many (a range marks the days between its ends too).
    const marked = runsHere.flatMap(run => run.cells.filter(cell => around(cell.element, run.grid).some(selectedOne))
      .map(cell => isoOf(run, cell.number))).sort();
    entry.marked = { first: marked[0] ?? null, last: marked.at(-1) ?? null, count: marked.length };
    entry.sig = [entry.months.join(','), ...Object.entries(targets).map(([iso, target]) => `${iso}@${target.box.x},${target.box.y}`),
      entry.next ? `n${entry.next.box.x}` : '', `${entry.marked.first}-${entry.marked.last}-${entry.marked.count}`].join('|');
    answer.push(entry);
  }

  // The icon beside the field that opens its calendar (a box's adornment):
  // one that says it opens something or says a date — never one that sends
  // a form or goes somewhere — and the fields beside it, by where they are,
  // with what they show (a range's other end).
  const beside = [];
  const peers = [];
  if (fieldNode) {
    let holder = up(fieldNode);
    for (let depth = 0; holder && depth < 3 && beside.length === 0; depth += 1, holder = up(holder)) {
      if ([...holder.querySelectorAll('input, select, textarea')].some(other => other !== fieldNode)) break;
      for (const control of holder.querySelectorAll('button, [role~="button"], input[type="button"], input[type="submit"], input[type="image"], a')) {
        if (control === fieldNode || holds(control, fieldNode) || !shown(control)) continue;
        const name = nameOf(control);
        const type = `${control.getAttribute('type') ?? ''}`.toLowerCase();
        const sends = (control.tagName === 'BUTTON' && (type === '' || type === 'submit') && control.form !== null)
          || (control.tagName === 'INPUT' && (type === 'submit' || type === 'image'));
        const goes = control.matches('a[href], [role~="link"]');
        const opens = (control.hasAttribute('aria-haspopup') && control.getAttribute('aria-haspopup') !== 'false')
          || control.hasAttribute('aria-expanded') || control.hasAttribute('aria-controls');
        if (sends || goes || /\b(?:clear|reset|remove|delete|cancel)\b|[×✕✖]/iu.test(name)) continue;
        if (opens || /\b(?:dates?|calendar)\b|📅|🗓/iu.test(name)) beside.push({ ...handleOf(control), name });
      }
    }
    let scope = fieldNode.closest?.('form') ?? null;
    for (let at = up(fieldNode), depth = 0; !scope && at && depth < 5; at = up(at), depth += 1) {
      if (at.querySelectorAll('input, button, [role~="combobox"]').length >= 3) scope = at;
    }
    // Who owns a field beside it as a range's other end: the trigger or a
    // calendar that names it (aria-controls, aria-owns — from the calendar's
    // root or anything in it) or holds it, or the one other field of a group
    // (a fieldset, a group) that holds just the two. A hint they share, or
    // a form they are both in, is no such tie.
    const namesIt = (source, other) => `${source.getAttribute('aria-controls') ?? ''} ${source.getAttribute('aria-owns') ?? ''}`
      .split(/\s+/u).filter(Boolean).some(id => {
        const named = source.getRootNode().getElementById?.(id) ?? document.getElementById(id);
        return named !== null && (named === other || named.contains(other));
      });
    const FIELDS = 'input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="reset"]):not([type="image"])'
      + ':not([type="checkbox"]):not([type="radio"]), select, textarea, [role~="combobox"], [role~="textbox"]';
    const group = fieldNode.closest?.('fieldset, [role~="group"]') ?? null;
    const fields = group === null ? [] : [...group.querySelectorAll(FIELDS)].filter(shown);
    // Calendar-opening adornments are controls for the input fields, not
    // extra fields. Button-only widgets still count their two date triggers.
    const pair = fields.length > 0 ? fields : group === null ? []
      : [...group.querySelectorAll('button[aria-haspopup], button[aria-controls]')].filter(shown);
    const ownersOf = other => [
      ...(namesIt(fieldNode, other) ? ['trigger'] : []),
      ...(pair.length === 2 && pair.includes(fieldNode) && pair.includes(other) ? ['pair'] : []),
      ...[...rootsByKey].filter(([, root]) => holds(root, other) || namesIt(root, other)
        || [...root.querySelectorAll('[aria-controls], [aria-owns]')].slice(0, 60).some(node => namesIt(node, other))).map(([key]) => key)];
    for (const other of scope?.querySelectorAll('input:not([type="hidden"]):not([type="password"]), button, [role~="combobox"], [role~="button"]') ?? []) {
      if (other === fieldNode || peers.length >= 8 || !shown(other) || /^cc-/iu.test(other.getAttribute('autocomplete') ?? '')) continue;
      const said = norm(valueOf(other)).slice(0, 160);
      const owners = ownersOf(other);
      if (said === '' || /\d/u.test(said) || owners.length > 0) peers.push({ path: pathOf(other), value: said, owners });
    }
  }
  return { field: fieldState, calendars: answer, beside: beside.slice(0, 2), peers, ms: Math.round(performance.now() - began) };
}

// A field as it stands: what it shows, whether it holds the focus.
function dateFieldSource({ path }) {
  const elementAt = __APC_ELEMENT_AT__;
  const readText = __APC_READ_CONTROL_TEXT__;
  const node = elementAt(path);
  if (!node) return { found: false };
  let active = document.activeElement;
  for (let depth = 0; active?.shadowRoot?.activeElement && depth < 20; depth += 1) active = active.shadowRoot.activeElement;
  const value = ['INPUT', 'TEXTAREA', 'SELECT'].includes(node.tagName) ? `${node.value ?? ''}` : (node.getAttribute('aria-valuetext') ?? readText(node));
  return { found: true, value: `${value}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 160), focused: active === node,
    readOnly: node.readOnly === true || node.getAttribute('aria-readonly') === 'true' };
}

// The page side of an act's check: the element at a look's path, found
// once, still the element the look named (its fingerprint), shown.
function dateTargetSource({ path, sig }) {
  const elementAt = __APC_ELEMENT_AT__;
  const fingerprintOf = __APC_FINGERPRINT__;
  const activationInfo = __APC_ACTIVATION_INFO__;
  const resolveHolder = __APC_RESOLVE_HOLDER__;
  const node = elementAt(path);
  if (!node) return { found: false };
  const rect = node.getBoundingClientRect();
  const x = rect.x + rect.width / 2, y = rect.y + rect.height / 2;
  // Offscreen controls first take the driver's ordinary scroll and hit-test.
  // An isolated preflight can only name a covering layer at a visible point.
  const visiblePoint = x >= 0 && y >= 0 && x < innerWidth && y < innerHeight;
  return { found: true, same: fingerprintOf(node) === sig, shown: rect.width > 0 && rect.height > 0,
    ...(visiblePoint ? resolveHolder(node, activationInfo(node)) : {}) };
}

/**
 * For fill's older path: whether the field a look named (its place among the
 * look's fields, its label and kind) takes no typing — read by the surface
 * model's own look, run in the isolated world; null when it is not the same
 * field there.
 */
function fieldReadOnlyAtSource({ index, label, type }) {
  const gather = __APC_GATHER__;
  const result = gather({ withElements: true, linkLimit: 200 });
  const facts = result.facts.fields[index];
  const element = result.fieldElements[index];
  if (!facts || !element || facts.label !== label || facts.type !== type) return null;
  // (aria-readonly says it too, as does inputmode none with aria-autocomplete none: a select-only widget's stand-in input.)
  return { readOnly: element.readOnly === true || element.getAttribute('aria-readonly') === 'true'
    || (`${element.getAttribute('inputmode') ?? ''}`.toLowerCase() === 'none' && `${element.getAttribute('aria-autocomplete') ?? ''}`.toLowerCase() === 'none') };
}

let composedPieces = null;
// Composed on first use: the surface model's look and the region readers
// come from modules that load beside this one.
function pieces() {
  if (composedPieces !== null) return composedPieces;
  const compose = (source, parts) => {
    let text = `${source}`.replace(/function ([A-Za-z0-9_]+)Source\(/u, 'function $1(');
    for (const [mark, part] of Object.entries(parts)) text = text.replace(mark, () => `(${part})`);
    return new Function(`return (${text});`)();
  };
  composedPieces = {
    look: compose(dateTriggerLookSource, { __APC_GATHER__: gatherSurfaceFacts, __APC_PEER_REGIONS__: peerRegions,
      __APC_HEADING_ABOVE__: headingAbove, __APC_HELD_BY_SAYING__: heldBySaying, __APC_PATH_OF__: elementPath,
      __APC_FINGERPRINT__: elementFingerprint, __APC_CONTROL_FIELD__: dateControlField, __APC_NAME_KEY__: nameKey, __APC_NAME_KEYS__: nameKeys }),
    picker: compose(datePickerInDocumentSource, { __APC_DATE_WORDS__: dateInWords, __APC_MONTH_WORDS__: monthInWords,
      __APC_READ_CONTROL_TEXT__: readControlText, __APC_PATH_OF__: elementPath, __APC_FINGERPRINT__: elementFingerprint,
      __APC_ELEMENT_AT__: elementAtPath, __APC_CONTROL_OWNER__: dateControlOwner }),
    field: compose(dateFieldSource, { __APC_ELEMENT_AT__: elementAtPath, __APC_READ_CONTROL_TEXT__: readControlText }),
    // PRESS27-A: every date press reads main's target; the cover reader and its secret contract ship only on the
    // holder read, which runs only when the activation marked a foreign holder.
    target: compose(dateTargetSource, { __APC_ELEMENT_AT__: elementAtPath, __APC_FINGERPRINT__: elementFingerprint,
      __APC_ACTIVATION_INFO__: controlActivationInfo, __APC_RESOLVE_HOLDER__: '(node, info) => info' }),
    holder: compose(`${dateTargetSource}`.replace('function dateTargetSource(', 'function dateHolderSource('), {
      __APC_ELEMENT_AT__: elementAtPath, __APC_FINGERPRINT__: elementFingerprint,
      __APC_ACTIVATION_INFO__: controlActivationInfo, __APC_RESOLVE_HOLDER__: resolvePressHolderInPage }),
    readOnlyAt: compose(fieldReadOnlyAtSource, { __APC_GATHER__: gatherSurfaceFacts }),
  };
  return composedPieces;
}
// Where an element is and what it is, for other page readers (the widget
// drivers) that find again, in the isolated world, what a look named.
export { elementAtPath, elementFingerprint, elementPath };
export const dateTriggerLook = () => pieces().look;
export const datePickerInDocument = () => pieces().picker;
export const fieldReadOnlyAt = () => pieces().readOnlyAt;

// ---------------------------------------------------------------------------
// The act.

const TYPED_KINDS = new Set(['text', 'tel', 'textbox', 'combobox']);
const CHOICE_KINDS = new Set(['checkbox', 'radio', 'switch', 'file', 'color']);
// (Select all: a native editing act asked of the BROWSER, so the HOST's modifier, never the profile's; KEYS 0.10.5, main's answer 7.)
const SELECT_ALL = process.platform === 'darwin' ? 'Meta+A' : 'Control+A';
const MONTH_NAMES = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
// Words that say a field takes a day ("Date of Birth", "Check-in", "dob").
const DATE_FIELD = /\b(?:dates?|day|birth(?:day|date)?|dob|bday|calendar|check[\s_-]?in|check[\s_-]?out|depart\w*|arriv\w*|return\w*|when|expir\w*|due)\b/iu;
// A control's name that says it opens a calendar ("Choose date", "Add dates").
const DATE_NAME = /\b(?:dates?|calendar)\b|📅|🗓/iu;
// What a trigger opens when it says it opens options: a list, never a calendar.
const LISTS = new Set(['listbox', 'menu', 'tree', 'true']);
const monthKeyOf = day => `${day.y}-${two(day.m)}`;
// A caption's "2026-10" as a month to count moves by.
const keyIndex = key => Number(key.slice(0, 4)) * 12 + Number(key.slice(5, 7)) - 1;
// Thrown when the time left cannot hold the next act.
const LATE = Symbol('late');

// A value written in a box's form, read back in that form: the day it says.
function inFormat(value, format) {
  const parts = `${value ?? ''}`.trim().split(format.mark);
  if (parts.length !== 3 || parts.some(part => !/^\d{1,4}$/u.test(part))) return null;
  const day = {};
  format.order.forEach((kind, index) => { day[kind] = Number(parts[index]); });
  if (format.widths[format.order.indexOf('y')] === 2) day.y += 2000;
  return day;
}

/**
 * Fill a date picker by its label in one call (see the head of this file).
 * `readers.readDocument` is the kernel's isolated reader; without it, or
 * for a value that is no date, a native date box, a field that is not a
 * text box, a list's trigger, a label several fields answer, or a text box
 * that nothing marks as a date's or that opens no calendar, this answers
 * null and fill takes its own path.
 */
export async function fillDateByLabel(page, input = {}, readers = {}) {
  if (typeof readers.readDocument !== 'function' || typeof input.value !== 'string' || input.typeOnly === true) return null;
  const asked = parseDateValue(input.value);
  if (asked === null) return null;
  const wanted = nameKey(input.label ?? input.phrase); // ONE NAME FORM (0.10.5 switch 2): the label's key
  if (wanted.length === 0 || wanted.length > 128) return null;
  const group = input.group === undefined || input.group === null ? null : normalize(input.group);
  const words = typeof input.within === 'string' && normalize(input.within).length > 0 ? normalize(input.within) : null;
  const stem = /\s*\.\.\.$/u.test(wanted) ? wanted.replace(/\s*\.\.\.$/u, '').trim() : null;
  const deadlineAtMs = Number.isSafeInteger(input.deadlineAtMs) ? input.deadlineAtMs : Date.now() + 15_000;
  const remaining = () => Math.max(1, deadlineAtMs - Date.now());
  // Nothing is pressed or typed when the time left cannot hold the act, nor
  // once the caller's op has ended (input.signal).
  const guard = (ms = 300) => { if (deadlineAtMs - Date.now() < ms || input.signal?.aborted === true) throw LATE; };
  // Reads go through the isolated reader only, each waited on for `ms`; the
  // kernel's own bound on a read is wider (a read past it marks the page
  // unresponsive: only a page truly stuck should be).
  const read = (fn, argument, ms) => within(Promise.resolve().then(() => readers.readDocument(fn, argument, Date.now() + Math.max(ms, 8_000))),
    Math.max(1, Math.min(ms, remaining() - 200)), null);
  const until = async (check, ms) => {
    const end = Math.min(deadlineAtMs - 400, Date.now() + ms);
    for (;;) {
      const result = await check();
      if (result) return result;
      if (Date.now() >= end) return null;
      await pause(60);
    }
  };

  // The trigger, as fill names fields: an exact name before one that holds
  // the words, the group, the layer in front, `within`, `pick` — a field
  // before a control. A control is a trigger only when it says it opens
  // something (a popup, an expanded state, what it controls) or says a
  // date — never one that sends a form or goes somewhere.
  const choose = look => {
    const candidates = (look?.candidates ?? []).filter(candidate => !CHOICE_KINDS.has(candidate.type));
    const opens = candidate => candidate.kind === 'field' || (!candidate.submits && !candidate.link && (
      (candidate.popup !== '' && candidate.popup !== 'false') || candidate.expanded !== null || candidate.controls
      || DATE_NAME.test(`${candidate.label} ${candidate.shows ?? ''}`) || dateInWords(candidate.shows ?? '', { yearless: true }) !== null));
    const poolOf = kind => {
      const list = candidates.filter(candidate => candidate.kind === kind && !candidate.disabled && opens(candidate)
        && (group === null || normalize(candidate.group).includes(group) || normalize(candidate.name) === group));
      const exact = list.filter(candidate => nameKeys(candidate.label).includes(wanted) || nameKeys(candidate.alias).includes(wanted));
      return exact.length > 0 ? exact : list;
    };
    let pool = poolOf('field');
    if (pool.length === 0) pool = poolOf('control');
    pool = inFrontOf(pool, input);
    if (words !== null) {
      const named = pool.filter(candidate => saysWords(candidate.region, words) || saysWords(candidate.under, words));
      pool = named.length > 0 ? named : pool.filter(candidate => candidate.held);
    }
    if (pool.length > 1 && Number.isSafeInteger(input.pick) && input.pick >= 0 && input.pick < Math.min(pool.length, 8)) pool = [pool[input.pick]];
    return pool;
  };
  const lookArgs = { wanted, stem, words };
  // Where a trigger may be: the page, and each frame it shows (an embedded
  // booking widget), read through the kernel's isolated frame reader.
  const scopes = [{ scope: page, read }];
  if (typeof readers.readFrame === 'function') {
    const main = page.mainFrame();
    for (const frame of page.frames().filter(frame => frame !== main && /^https?:/iu.test(frame.url())).slice(0, 6)) {
      scopes.push({ scope: frame, frame, read: (fn, argument, ms) => within(Promise.resolve().then(() => readers.readFrame(frame, fn, argument)),
        Math.max(1, Math.min(ms, remaining() - 200)), null) });
    }
  }
  const lookAll = async () => {
    const looks = await Promise.all(scopes.map(async entry => ({ entry, look: await entry.read(dateTriggerLook(), lookArgs, 4_000) })));
    if (looks[0].look === null) return null;
    return { candidates: looks.flatMap(({ entry, look }) => (look?.candidates ?? []).map(candidate => ({ ...candidate, at: entry }))) };
  };
  let look = await lookAll();
  if (look === null) return null;
  let pool = choose(look);
  const shape = () => pageShape(page, fn => readers.readDocument(fn, null, Date.now() + 2_000));
  // Only a look that found nothing waits (one that found a disabled or an
  // unsuitable match is fill's own answer) — while the page moves or says it
  // is at work, its frames read unwatched too.
  for (let last = await shape(), still = 0, end = Math.min(deadlineAtMs - 4_000, Date.now() + 3_000);
    (look?.candidates ?? []).length === 0 && Date.now() < end;) {
    await pause(250);
    const now = await shape();
    still = now !== null && now === last ? still + 1 : 0;
    last = now;
    if (still >= 2) {
      const pending = await pendingSignals(page, { deadlineAtMs: Date.now() + 600 }, {
        readDocument: (fn, argument) => readers.readDocument(fn, argument, Date.now() + 2_000),
        ...(typeof readers.readFrame === 'function' ? { readFrame: readers.readFrame } : {}),
        ...(typeof readers.frameBox === 'function' ? { frameBox: readers.frameBox } : {}) }).catch(() => null);
      if (pending !== null && pending.lines.length === 0 && !(pending.bars > 0) && !(pending.busy > 0)) break;
    }
    look = await lookAll();
    pool = choose(look);
  }
  if (pool.length !== 1) return null;
  const trigger = pool[0];
  if (trigger.kind === 'field' && !TYPED_KINDS.has(trigger.type)) return null;
  if (trigger.sensitiveKind && trigger.sensitiveKind !== 'personal-address') return null;
  // A trigger that opens options (a select-like combobox, a menu, a list of
  // suggestions) is chosen from by fill's own path.
  if (LISTS.has(trigger.popup) || (trigger.role === 'combobox' && !['grid', 'dialog'].includes(trigger.popup))
    || ['list', 'both'].includes(trigger.autocomplete)) return null;
  // Every read and act from here is in the trigger's own document.
  const here = trigger.at;
  const frameOf = here.frame ? (() => { try { return new URL(here.frame.url()).origin; } catch { return null; } })() : null;
  const frameName = here.frame ? (await within(Promise.resolve().then(() => readers.frameTitle?.(here.frame)), 500, '') || frameLabelOf(here.frame)) : null;
  const described = { type: trigger.type, label: trigger.label, group: trigger.group ?? null,
    ...(frameOf ? { frame: frameOf } : {}), ...(frameName ? { frameName } : {}),
    ...(words !== null && trigger.region ? { context: trigger.region } : {}) };
  const fieldNow = () => here.read(pieces().field, { path: trigger.path }, 2_000);
  const format = trigger.kind === 'field' ? dateFormatOf(trigger.hints) : null;
  // What says the trigger opens something a person picks a day in.
  const signals = trigger.kind === 'control' || trigger.readOnly || (trigger.popup !== '' && trigger.popup !== 'false')
    || trigger.expanded !== null || trigger.controls || trigger.inputMode === 'none';
  let parsed = asked;
  let want = [];
  const pickerRead = (extra = {}) => here.read(pieces().picker, { field: { path: trigger.path, valuePath: trigger.valuePath }, want, ...extra }, 3_000);
  let seen = await pickerRead();
  if (seen === null) return null;
  // A field is a date's when something says so: its words, its form, what
  // it opens, a calendar's icon beside it. A plain box is typed in by fill.
  const dated = signals || format !== null || DATE_FIELD.test(`${trigger.label} ${trigger.hints} ${trigger.about}`)
    || (seen.beside ?? []).length > 0;
  if (!dated) return null;
  // Numbers alone that could each be the month are read in the order the
  // box declares (its form, or a date it shows that settles it), else
  // refused; a year of two figures is never given a century.
  const order = orderOfFormat(format) ?? orderShown([trigger.value, seen.field?.value]);
  if (parsed.ambiguous && order !== null) parsed = parseDateValue(input.value, { order });
  if (parsed === null || parsed.ambiguous || parsed.twoDigitYear) {
    return frozen({ filled: false, matched: 1, ...described, refused: 'date_format', expected: format?.said ?? 'YYYY-MM-DD',
      ...(asked.ambiguous ? { readings: frozen(asked.readings) } : { reason: 'a year of four figures' }) });
  }
  want = parsed.days.map(day => day.iso);
  seen = await pickerRead() ?? seen;
  const base = { filled: false, matched: 1, ...described, read: parsed.read };
  const [start, end = null] = parsed.days;
  const said = [];
  // DATECOVER: how a layer over the field's centre was got around before the press, said in the reply.
  let recovered = null;
  try {
    return await fillWith();
  } catch (error) {
    if (error?.code === 'page_key_focus_elsewhere') return frozen({ ...base, unconfirmed: true, reason: 'focus_elsewhere', focus: error.focus });
    if (error?.dateCovered) return frozen({ ...base, refused: 'control_covered', reason: 'control_covered',
      coveredBy: error.coveredBy, ...(error.next ? { next: error.next } : {}), value: seen?.field?.value ?? '' });
    if (error !== LATE) throw error;
    return frozen({ ...base, unconfirmed: true, reason: 'deadline', value: seen?.field?.value ?? '',
      ...(said.length > 0 ? { pressed: said.join(' – ') } : {}) });
  }

  async function fillWith() {
    // A press as a person makes it: only while the element is still the one
    // the look named (its fingerprint, checked in the isolated world), then
    // through the driver's locator at that path.
    const press = async (handle, { ms = 3_000 } = {}) => {
      guard(700);
      if (handle.sig) {
        const targetArgs = { path: handle.path, sig: handle.sig };
        let check = await here.read(pieces().target, targetArgs, 1_500);
        guard(700);
        // PRESS27-A a foreign holder is never an uncover/wheel candidate. Its names are read once it is marked.
        const holderGate = async value => {
          if (!value?.visibleControl) return value;
          const unknown = { role: 'control', complete: false, roleOnly: false, same: false, graphic: true };
          const resolved = await here.read(pieces().holder, targetArgs, Math.max(300, Math.min(1_500, deadlineAtMs - 700 - Date.now())));
          guard(700);
          const now = resolved ?? { ...value, visibleControl: unknown };
          if (now.visibleControl && now.visibleControl.same !== true) {
            const control = now.visibleControl.same === false ? now.visibleControl : unknown;
            throw { dateCovered: true, coveredBy: { ...now.coveredBy, control },
              ...pressReach({ op: 'coverNext', control }) };
          }
          return now;
        };
        check = await holderGate(check);
        // A calendar can keep its old cells over the new ones while a
        // transition finishes. Re-read before input, retaining the same
        // identity and a single short budget; unknown reads never clear it.
        const uncoverBy = Math.min(Date.now() + 1_000, deadlineAtMs - 700);
        while (check?.found && check.same && check.covered && !(check.top && check.visibleBox)
          && Date.now() < uncoverBy) {
          guard(700);
          await pause(Math.min(60, uncoverBy - Date.now()));
          guard(700);
          const left = uncoverBy - Date.now();
          if (left <= 0) break;
          const next = await here.read(pieces().target, targetArgs, left);
          guard(700);
          if (next !== null) check = next;
          check = await holderGate(check);
        }
        if (!check?.found) return { pressed: false, gone: true };
        if (!check.same) return { pressed: false, stale: true };
        // DATECOVER (17 Oct 2026): a fixed bar at the view's edge over the field's centre — a bottom banner over the
        // "to" date of a scrolled filter panel refused this fill on every tier and in every round since pre2 — is the
        // recoverable cover the click path already scrolls around: one wheel step into the band the layer leaves
        // free, then the same isolated re-read. Never around a modal dialog or a consent tool, never in a frame.
        if (check.covered && !(check.top && check.visibleBox) && check.top === true && check.rect && check.point
          && check.coveredBy?.rect && check.coveredBy.modal !== true && check.coveredBy.consent !== true
          && Date.now() < deadlineAtMs - 1_400) {
          const look = { view: { height: check.viewport?.height || 0 },
            evidence: { found: true, inView: true, covered: true, top: check.rect.top, bottom: check.rect.bottom,
              height: check.rect.bottom - check.rect.top, aim: check.point, coveredBy: { modal: false, box: check.coveredBy.rect } } };
          const step = stepToward(look, []);
          if (step?.aim && Number.isFinite(step.delta) && Math.abs(step.delta) >= 2) {
            guard(700);
            input.onPhase?.('input');
            await wheelBy(page, step.aim, step.delta, () => Date.now() >= deadlineAtMs - 700);
            await pause(200);
            guard(700);
            const next = await here.read(pieces().target, targetArgs, Math.max(300, Math.min(1_000, deadlineAtMs - 700 - Date.now())));
            guard(700);
            if (next !== null) check = next;
            check = await holderGate(check);
            if (!check?.found) return { pressed: false, gone: true };
            if (!check.same) return { pressed: false, stale: true };
            if (!check.covered) recovered = 'scrolled';
          }
        }
        if (check.covered && check.top && check.visibleBox) {
          // A degenerate control (its own box collapsed to a point or a
          // sliver — a next/previous arrow whose glyph a sibling or a
          // pseudo-element paints over it) is pressed at that visible
          // holder instead: trusted mouse input at its own centre, never a
          // page script — only in the top document (a covered frame stays
          // the ordinary refusal: a harder, differently shaped problem).
          guard(700);
          input.onPhase?.('input');
          await page.mouse.move(check.visibleBox.x, check.visibleBox.y, { steps: 2 });
          await page.mouse.down();
          await new Promise(resolve => setTimeout(resolve, 30 + Math.floor(Math.random() * 40)));
          await page.mouse.up();
          return { pressed: true };
        }
        if (check.covered) throw { dateCovered: true, coveredBy: coverEvidence(check.coveredBy) };
      }
      guard(700);
      try {
        input.onPhase?.('input');
        await here.scope.locator(handle.path).click({ timeout: Math.max(300, Math.min(ms, remaining() - 400)) });
        return { pressed: true };
      } catch (error) {
        return CLICK_DELIVERED.test(String(error?.message ?? error)) ? { pressed: true, navigating: true } : { pressed: false };
      }
    };
    const keys = async (type, text, handle = trigger) => {
      const target = here.scope.locator(handle.path);
      const send = async value => {
        guard();
        await requireKeyTarget(target);
        guard();
        input.onPhase?.('input');
        if (type === 'press') await page.keyboard.press(value);
        else await page.keyboard.type(value, { delay: 15 });
      };
      if (type === 'press') await send(text);
      else for (const character of text) await send(character);
    };
    const usable = calendar => calendar.months.length > 0;
    // The calendar the field opened: a new one (nearest first), one the
    // field says it controls, else a popup near a field that says it is
    // open — or, after a press, one right beside the field (a picker two
    // fields share). Never another field's popup left open further off.
    const openedIn = (sight, before, afterPress) => {
      const list = sight.calendars.filter(usable).filter(calendar => (afterPress && calendar.isNew) || calendar.controlled
        || (calendar.popup && (calendar.distance ?? Infinity) <= 400 && sight.field.expanded === 'true')
        || (afterPress && calendar.popup && (calendar.distance ?? Infinity) <= 60));
      const rank = calendar => [afterPress && calendar.isNew ? 0 : 1, calendar.controlled ? 0 : 1, calendar.distance ?? 1e9];
      return list.sort((a, b) => {
        const [x, y] = [rank(a), rank(b)];
        return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
      })[0] ?? null;
    };
    const before = seen.calendars.map(calendar => calendar.key);
    const lookAgain = async () => {
      const sight = await pickerRead({ before });
      if (sight !== null) seen = sight;
      return sight;
    };
    const opensAfterPress = async ms => until(async () => {
      const sight = await lookAgain();
      return sight === null ? null : openedIn(sight, before, true);
    }, ms);

    let calendar = openedIn(seen, before, false);
    // A box that says its form takes the day typed in that form, then sent
    // on (Tab: the page reads it as it loses the focus) and read once it
    // holds still — unless pressing it opens a calendar, whose day it takes.
    if (calendar === null && format !== null && trigger.kind === 'field' && !trigger.readOnly) {
      if (parsed.days.length > 1) return frozen({ ...base, refused: 'date_format', expected: format.said });
      const pressed = await press(trigger);
      if (pressed.navigating) return frozen({ ...base, unconfirmed: true, reason: 'navigated' });
      calendar = pressed.pressed ? await opensAfterPress(400) : null;
      if (calendar === null) {
        const day = parsed.days[0];
        const holds = value => {
          const found = inFormat(value, format);
          return found !== null && found.y === day.y && found.m === day.m && found.d === day.d;
        };
        const settledValue = async () => {
          let last = null;
          let lastAt = 0;
          const found = await until(async () => {
            const now = await fieldNow();
            if (!now?.found) return null;
            if (last !== null && now.value === last && Date.now() - lastAt >= 120) return { value: now.value };
            if (now.value !== last) { last = now.value; lastAt = Date.now(); }
            return null;
          }, 1_200);
          return found?.value ?? last;
        };
        const typeIn = async text => {
          await keys('press', SELECT_ALL);
          await keys('type', text);
          await keys('press', 'Tab');
          return settledValue();
        };
        const text = formatDate(format, day);
        let value = pressed.pressed ? await typeIn(text) : null;
        // A mask that takes figures only (it writes its own marks) holds them
        // wrongly; a box the page emptied has dropped the day — never typed again.
        if (value !== null && value !== '' && !holds(value) && (await press(trigger)).pressed) value = await typeIn(text.replace(/\D+/gu, '')) ?? value;
        const shown = `${value ?? ''}`;
        return frozen({ ...base, filled: holds(shown), value: shown, typed: format.said, ...(recovered ? { recovered } : {}),
          ...(holds(shown) ? {} : { unconfirmed: true }) });
      }
    }

    // The day already shown beyond doubt: nothing to do.
    if (calendar === null && end === null && showsDate(seen.field?.value ?? '', start, { order })) {
      return frozen({ ...base, filled: true, value: seen.field.value, already: true });
    }
    if (calendar === null) {
      // Pressed at most twice (a page may ignore the first press while it
      // wakes) when the trigger says it opens something; a date's text box
      // once; its calendar icon once, when the box opens nothing.
      const tries = [{ handle: trigger, wait: signals ? 1_600 : 800 },
        ...(seen.beside ?? []).slice(0, 1).map(handle => ({ handle, wait: 1_000 })),
        ...(signals ? [{ handle: trigger, wait: 1_500 }] : [])];
      for (const attempt of tries) {
        const pressed = await press(attempt.handle, { ms: 1_500 });
        if (pressed.navigating) return frozen({ ...base, unconfirmed: true, reason: 'navigated' });
        calendar = pressed.pressed ? await opensAfterPress(attempt.wait) : null;
        if (calendar !== null) break;
      }
    }
    if (calendar === null) {
      // A box a person types in: fill types the value (its own path).
      if (trigger.kind === 'field' && !trigger.readOnly) return null;
      return frozen({ ...base, refused: 'no_calendar', value: seen.field?.value ?? '' });
    }

    // The picker's witness for a field that shows no year of four figures:
    // its latest look once every day asked was pressed — while it stays open,
    // each look replaces the one before (after a commit, only the committed
    // state counts); once it closes, the look taken as it was committed
    // stands. A range's other end is the field its trigger or picker owns
    // (see the reader), as any look while it was open says.
    const pressedDays = new Set();
    let lastOpen = null;
    const owned = new Set();
    const witness = (found, sight) => {
      if (found && pressedDays.size === want.length) lastOpen = found;
      for (const peer of sight.peers ?? []) {
        if ((peer.owners ?? []).some(owner => owner === 'trigger' || owner === 'pair' || (found && owner === found.key))) owned.add(peer.path);
      }
    };
    // The calendar as it holds still (a popup that slides in, days drawn
    // anew): two looks that agree.
    let key = calendar.key;
    let box = calendar.box;
    const current = async () => {
      const sight = await lookAgain();
      if (sight === null) return null;
      const list = sight.calendars.filter(usable);
      const found = list.find(item => item.key === key)
        ?? list.filter(item => Math.abs(item.box.x - box.x) < 40 && Math.abs(item.box.y - box.y) < 40)[0] ?? null;
      if (found) { key = found.key; box = found.box; }
      witness(found, sight);
      return found;
    };
    const settled = async (prior = null, ms = 1_600) => {
      let last = null;
      let lastAt = 0;
      const result = await until(async () => {
        const now = await current();
        if (now === null) return { closed: true };
        if (prior !== null && now.sig === prior) { last = null; return null; }
        if (last !== null && last.sig === now.sig && Date.now() - lastAt >= 80) return { calendar: now };
        if (last === null || last.sig !== now.sig) { last = now; lastAt = Date.now(); }
        return null;
      }, ms);
      return result ?? (last ? { calendar: last, moving: true } : null);
    };
    const steady = await settled();
    if (steady?.calendar) calendar = steady.calendar;

    // To a day's month: the picker's month and year selects when it has them
    // (set as a person does, by keys), else its arrows — at most 24 moves. A
    // control redrawn since the look is looked for again, once.
    let moves = 0;
    const title = word => `${word.slice(0, 1).toUpperCase()}${word.slice(1)}`;
    const shownAs = item => (item?.months ?? []).map(month => `${title(MONTH_NAMES[Number(month.slice(5, 7)) - 1])} ${month.slice(0, 4)}`).join(', ');
    const monthOfOption = text => {
      const word = normalize(text).split(/[^a-z]+/u).find(Boolean) ?? '';
      return word.length >= 3 ? MONTH_NAMES.findIndex(name => name.startsWith(word)) + 1 : 0;
    };
    const pressAgain = async (handle, find) => {
      const pressed = await press(handle);
      if (!pressed.stale && !pressed.gone) return pressed;
      calendar = await current();
      const fresh = calendar === null ? null : find(calendar);
      return fresh ? press(fresh) : pressed;
    };
    const typeInto = async (handle, text, find, { box: isBox = false } = {}) => {
      if (!(await pressAgain(handle, find)).pressed) return false;
      if (isBox) await keys('press', SELECT_ALL, handle);
      await keys('type', text, handle);
      await keys('press', isBox ? 'Tab' : 'Enter', handle);
      return true;
    };
    // One select or box set by keys; the calendar as it then holds still.
    const setBy = async (handle, text, find, isBox = false) => {
      const prior = calendar.sig;
      if (!(await typeInto(handle, text, find, { box: isBox }))) return false;
      moves += 1;
      const moved = await settled(prior);
      calendar = moved?.closed ? null : moved?.calendar ?? calendar;
      return true;
    };
    const bySelects = async day => {
      const option = calendar.monthSelect.options.findIndex(text => monthOfOption(text) === day.m);
      if (option < 0 || calendar.monthSelect.disabled[option]) return { unreachable: true };
      if (day.y !== Number(calendar.months[0].slice(0, 4))) {
        if (calendar.yearSelect) {
          if (!calendar.yearSelect.options.includes(`${day.y}`)) return { unreachable: true };
          await setBy(calendar.yearSelect, `${day.y}`, item => item.yearSelect);
        } else if (calendar.yearBox) await setBy(calendar.yearBox, `${day.y}`, item => item.yearBox, true);
        else return {};
        if (calendar === null) return { closed: true };
      }
      if (calendar.monthSelect && calendar.months[0] !== monthKeyOf(day)) {
        await setBy(calendar.monthSelect, calendar.monthSelect.options[option], item => item.monthSelect);
        if (calendar === null) return { closed: true };
      }
      return {};
    };
    const toMonth = async day => {
      const goal = monthKeyOf(day);
      let selects = true;
      for (let stuck = 0; ;) {
        if (calendar === null) return { closed: true };
        if (calendar.targets[day.iso]) return { calendar };
        if (remaining() < 1_500) throw LATE;
        if (moves >= 24) return { unreachable: true };
        if (selects && calendar.monthSelect) {
          // Once; the arrows go on from wherever the selects left it.
          selects = false;
          const reached = await bySelects(day);
          if (reached.unreachable || reached.closed) return reached;
          continue;
        }
        const forward = goal > calendar.months.at(-1);
        // The month is shown and the day is not in it: no such day here.
        if (!forward && !(goal < calendar.months[0])) return { unreachable: true };
        const control = forward ? calendar.next : calendar.prev;
        if (!control || control.disabled) return { unreachable: true };
        const prior = calendar.sig;
        if (!(await pressAgain(control, item => (forward ? item.next : item.prev))).pressed) return { unreachable: true };
        moves += 1;
        // A month's own transition can render slower than the ordinary
        // settle wait; give this one press the fuller run of what time is
        // left (settled/until already never reach past the op's own
        // deadline) before treating a still-unmoved calendar as the edge.
        const moved = await settled(prior, Math.min(6_000, Math.max(1_600, remaining() - 900)));
        if (moved?.closed) return { closed: true };
        if (!moved || moved.calendar.sig === prior) {
          // A press that moved nothing: once more, then it is the calendar's edge.
          stuck += 1;
          if (stuck >= 2) return { unreachable: true };
          continue;
        }
        stuck = 0;
        calendar = moved.calendar;
      }
    };

    // The field and the fields beside it as they were before any day was
    // pressed, and the months the calendar showed as each was: what a press
    // changed, and what else a date the field shows could be.
    const fieldBefore = seen.field?.value ?? '';
    const peersBefore = new Map((seen.peers ?? []).map(peer => [peer.path, peer.value]));
    const shownMonths = new Set();
    for (const [at, day] of parsed.days.entries()) {
      const reached = await toMonth(day);
      if (reached.unreachable) {
        return frozen({ ...base, refused: 'month_unreachable', ...(calendar ? { shown: shownAs(calendar) } : {}), value: seen.field?.value ?? '' });
      }
      if (reached.closed) {
        // A picker that took one day and closed: the range's other day is
        // another field's (fill it there).
        return frozen({ ...base, unconfirmed: true, value: seen.field?.value ?? '', ...(said.length > 0 ? { pressed: said.join(' – ') } : {}),
          reason: at > 0 ? 'one_day_picker' : 'closed' });
      }
      calendar = reached.calendar;
      let target = calendar.targets[day.iso];
      if (target.disabled) {
        return frozen({ ...base, refused: 'day_unavailable', nearest: frozen(calendar.nearest?.[day.iso] ?? []), value: seen.field?.value ?? '' });
      }
      for (const month of calendar.months) shownMonths.add(month);
      said.push(target.label && dateInWords(target.label) ? dateSpan(target.label) : `${day.d} ${target.caption ?? MONTH_NAMES[day.m - 1]}`);
      const prior = calendar.sig;
      const priorValue = seen.field?.value ?? '';
      // Still the day the look named, else looked for again: a grid redrawn
      // since (the months moved after a range's first day) is read anew.
      let pressed = await press(target);
      if (pressed.stale || pressed.gone) {
        calendar = await current();
        target = calendar?.targets?.[day.iso] ?? null;
        if (target && !target.disabled) {
          for (const month of calendar.months) shownMonths.add(month);
          pressed = await press(target);
        }
      }
      if (!pressed.pressed) return frozen({ ...base, unconfirmed: true, value: priorValue, pressed: said.join(' – '), reason: 'day_not_pressed' });
      pressedDays.add(day.iso);
      // What the press did: the field shows the day, the day is marked, the
      // calendar closed or moved.
      await until(async () => {
        const now = await current();
        if (now === null) return true;
        if ((seen.field?.value ?? '') !== priorValue) return true;
        return now.sig !== prior && now.targets[day.iso]?.selected ? true : null;
      }, 1_200);
      calendar = await current();
    }

    // Verified, from the state after any commit: the press changed the
    // field, and the field says the day in its own order (the box's form,
    // else a date it shows that settles the order, else the one reading a
    // day the calendar showed) with its year of four figures — or, when it
    // shows no such year (a weekday, two figures), the picker's witness marks
    // the day as an end of its marked span (never a day inside a wider one)
    // in the day's own month and year, a range as exactly its span. A range:
    // its first day in the field and its last after it, or its last in the
    // range's own end field, which the presses changed.
    const orderIn = sight => order ?? orderShown([fieldBefore, ...peersBefore.values(), sight.field?.value ?? '',
      ...(sight.peers ?? []).map(peer => peer.value)]);
    const dayWitnessed = day => lastOpen !== null && lastOpen.months.includes(monthKeyOf(day)) && lastOpen.targets?.[day.iso]?.selected === true
      && (lastOpen.marked.first === day.iso || lastOpen.marked.last === day.iso);
    const spanWitnessed = () => lastOpen !== null && end !== null && lastOpen.marked.first === start.iso && lastOpen.marked.last === end.iso
      && lastOpen.months.includes(monthKeyOf(start)) && lastOpen.months.includes(monthKeyOf(end));
    const accept = (evidence, witnessed) => evidence !== null
      && (evidence.other === undefined || !shownMonths.has(monthKeyOf(evidence.other)))
      && (evidence.level === 'strict' || evidence.level === 'ambiguous' || (evidence.level === 'yearless' && witnessed));
    const markedExactly = item => item !== null && item.marked.first === start.iso && item.marked.last === (end ?? start).iso
      && (end !== null || item.marked.count === 1);
    const verdictOf = sight => {
      const value = sight.field?.value ?? '';
      const changed = value !== fieldBefore;
      const orderNow = orderIn(sight);
      if (end === null) return { value, ok: changed && accept(dayEvidence(value, start, { order: orderNow }), dayWitnessed(start)) };
      const span = spanWitnessed();
      const last = dayEvidence(value, end, { order: orderNow });
      const first = dayEvidence(value, start, { order: orderNow, year: last?.level === 'strict' ? end.y : null });
      if (changed && accept(first, span) && accept(last, span) && (first.at < last.at || (start.iso === end.iso && first.at === last.at))) {
        return { value, ok: true };
      }
      for (const peer of sight.peers ?? []) {
        if (!owned.has(peer.path) || !peersBefore.has(peer.path) || peersBefore.get(peer.path) === peer.value) continue;
        if (changed && accept(dayEvidence(value, start, { order: orderNow }), span) && accept(dayEvidence(peer.value, end, { order: orderNow }), span)) {
          return { value, ok: true, endValue: peer.value };
        }
      }
      return { value, ok: false };
    };
    let verdict = verdictOf(seen);
    // Not shown: the picker's commit (Done, Apply, OK, Close) — the page
    // waits for it — else, with nothing marked, Escape.
    if (!verdict.ok && calendar !== null) {
      const commit = calendar.commit?.[0] ?? null;
      if (commit !== null || !markedExactly(calendar)) {
        if (commit !== null) await pressAgain(commit, item => item.commit?.[0] ?? null);
        else await keys('press', 'Escape');
        await until(async () => {
          calendar = await current();
          return verdictOf(seen).ok || null;
        }, commit !== null ? 1_500 : 1_000);
        calendar = await current();
        verdict = verdictOf(seen);
      }
    }
    const pressedWords = said.join(' – ');
    if (verdict.ok) {
      return frozen({ ...base, filled: true, value: verdict.value, chosen: pressedWords, ...(recovered ? { recovered } : {}),
        ...(verdict.endValue ? { endValue: verdict.endValue } : {}), ...(moves > 0 ? { moves } : {}) });
    }
    // The calendar holds the days, the field does not show them: nothing is
    // filled until the page commits them (its Done, the other day).
    if (markedExactly(calendar)) {
      return frozen({ ...base, marked: true, pending: 'commit', value: verdict.value, pressed: pressedWords });
    }
    return frozen({ ...base, unconfirmed: true, value: verdict.value, pressed: pressedWords });
  }
}

/**
 * The calendars the page shows now, by where each is (for a look before and
 * after a press), read through the isolated reader; null when unreadable.
 */
export async function calendarsShown(page, readers = {}) {
  if (typeof readers.readDocument !== 'function') return null;
  const seen = await within(Promise.resolve().then(() => readers.readDocument(pieces().picker, { want: [] }, Date.now() + 8_000)), 3_000, null);
  return seen === null ? null : seen.calendars.filter(calendar => calendar.months.length > 0).map(calendar => calendar.key);
}
