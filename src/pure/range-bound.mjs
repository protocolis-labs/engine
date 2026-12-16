// Range bounds that are days or years (15 Oct 2026, the completion frontier: refine's range boxes refused a bound that
// was not a plain number, so "released in 2022" and "published after 2022-01-01" never reached a site's own date or year
// boxes).
//
// Spec. Plain JSON in and out; no clock, no randomness, no I/O. One entry, rangeBound({ op, … }); the ops:
//   read    { bound }                      → { kind: 'day' | 'year' | 'unread', day?, year?, number? }
//   text    { bound, box }                 → { text, as: 'day' | 'year' | 'number', format? } | { error }
//   holds   { value, bound, side, as?, box? } → { holds: true | false, read? } | { error }
// A bound reads as a day when it is an ISO day (2022-01-01), as a year when it is four figures (2022, as a number or
// as text) between 1900 and 2199; a plain quantity is the caller's (its own number grammar) and reads `unread` here.
// `text` says what to type for a bound into a box, from the box's own facts: `type` ('date' takes the ISO day), its
// `placeholder`, `value` and `label` (a date format in them — mm/dd/yyyy, dd.mm.yyyy, yyyy-mm-dd, or a date already in
// the box, "4/15/2027" — takes the day in that format, the order the format or the shown date settles, month first by
// default; "yyyy", "year" or a four-figure `maxlength` takes the year); a box that says nothing is a number box: it
// takes the number of a year bound and refuses a day bound (a day reduced to its year in a numeric range would claim a
// precision the box cannot hold). A day bound's edge in a year box is its year (2022-01-01 → 2022; the caller keeps
// both bounds' years, which may coincide). `holds` reads a box's value back the same way: a day box holds when
// the day it shows is at or inside the bound on its side; a year or number box when its number is.
// The spec is range-bound.spec.md beside this file; golden vectors: tests/vectors/range-bound.vectors.json.

const two = number => `${number}`.padStart(2, '0');
const ISO_DAY = /^(\d{4})-(\d{2})-(\d{2})$/u;
const YEAR = /^(?:19|20|21)\d{2}$/u;

function validDay(y, m, d) {
  if (!(y >= 1900 && y <= 2199 && m >= 1 && m <= 12 && d >= 1 && d <= 31)) return null;
  const date = new Date(Date.UTC(y, m - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 && date.getUTCDate() === d ? `${y}-${two(m)}-${two(d)}` : null;
}

export function readBound(bound) {
  if (typeof bound === 'number') return Number.isSafeInteger(bound) && YEAR.test(`${bound}`) ? { kind: 'year', year: bound, number: bound } : { kind: 'unread' };
  if (typeof bound !== 'string') return { kind: 'unread' };
  const text = bound.trim();
  const iso = ISO_DAY.exec(text);
  if (iso) { const day = validDay(+iso[1], +iso[2], +iso[3]); return day ? { kind: 'day', day, year: +iso[1], number: +iso[1] } : { kind: 'unread' }; }
  if (YEAR.test(text)) return { kind: 'year', year: Number(text), number: Number(text) };
  return { kind: 'unread' };
}

// The date format a box's words show: its order (y, m, d first) and separator, from a placeholder ("MM/DD/YYYY",
// "dd.mm.yyyy", "yyyy-mm-dd") or a date it already holds ("4/15/2027", "15/04/2027", "2027-04-15").
export function formatOf(words) {
  for (const text of words.map(word => `${word ?? ''}`.toLowerCase().trim()).filter(Boolean)) {
    let m = /(?<![a-z])(yyyy|mm|dd)([-/.])(mm|dd|yyyy)\2(dd|yyyy|mm)(?![a-z])/u.exec(text);
    if (m) {
      const parts = [m[1], m[3], m[4]].map(part => part[0]);
      if (new Set(parts).size === 3) return { order: parts.join(''), separator: m[2], padded: true };
    }
    m = /(?<!\d)(\d{1,4})([-/.])(\d{1,2})\2(\d{1,4})(?!\d)/u.exec(text);
    if (m) {
      const [a, b, c] = [m[1], m[3], m[4]];
      if (a.length === 4) return { order: 'ymd', separator: m[2], padded: b.length === 2 && c.length === 2 };
      if (c.length === 4) {
        const settled = Number(a) > 12 || Number(b) > 12 || m[2] === '.';
        const dayFirst = Number(a) > 12 || (m[2] === '.' && Number(b) <= 12);
        return { order: dayFirst ? 'dmy' : 'mdy', separator: m[2], padded: a.length === 2 && b.length === 2, ...(settled ? {} : { ambiguous: true }) };
      }
    }
  }
  return null;
}

function dayAs(day, format) {
  const [y, m, d] = day.split('-').map(Number);
  const part = { y: `${y}`, m: format.padded ? two(m) : `${m}`, d: format.padded ? two(d) : `${d}` };
  return format.order.split('').map(letter => part[letter]).join(format.separator);
}

// What a box is: a date box, a year box, or a number box, from its facts alone.
export function boxKind(box = {}) {
  const words = [box.placeholder, box.label, box.name, box.title].map(word => `${word ?? ''}`.toLowerCase());
  if (box.type === 'date') return { kind: 'day', format: null };
  // Its own words first; a box that shows no format takes its sibling's (`alike`: the other bound of the same
  // range, "4/15/2027" in the To box while From is empty) — a range's two boxes share one format.
  // One format per range: the box's own when it settles the order (a part above 12, a pattern, a point), else its
  // sibling's when that settles it; a date neither settles ("4/5/2027" alone) is a day box of ambiguous format.
  const own = formatOf([box.placeholder, box.value]);
  const alike = box.alike ? formatOf([box.alike.placeholder, box.alike.value]) : null;
  const format = own && !own.ambiguous ? own : alike && !alike.ambiguous ? alike : own ?? alike;
  if (format) return { kind: 'day', format };
  if (box.alike?.type === 'date') return { kind: 'day', format: null };
  if (words.some(word => /\byyyy\b|\by​y​y​y\b|\byear\b/u.test(word)) || box.maxlength === 4 || box.maxLength === 4) return { kind: 'year', format: null };
  if (words.some(word => /\bdate\b/u.test(word))) return { kind: 'day', format: null };
  return { kind: 'number', format: null };
}

function text({ bound, box = {} }) {
  const read = readBound(bound);
  if (read.kind === 'unread') return { error: 'bound_unread' };
  const kind = boxKind(box);
  if (kind.kind === 'day') {
    if (read.kind !== 'day') return { error: 'day_box_needs_day' };
    if (kind.format?.ambiguous) return { error: 'date_format_ambiguous' };
    return kind.format ? { text: dayAs(read.day, kind.format), as: 'day', format: `${kind.format.order}${kind.format.separator}` } : { text: read.day, as: 'day' };
  }
  if (kind.kind === 'number' && read.kind === 'day') return { error: 'day_needs_date_or_year_box' };
  return { text: `${read.year}`, as: kind.kind === 'year' ? 'year' : 'number' };
}

// A box's value read back: a day in any order its words settle (the format given, else the order the numbers settle,
// else month first), ISO, or a year.
function readValue(value, format) {
  const raw = `${value ?? ''}`.trim();
  const iso = ISO_DAY.exec(raw);
  if (iso) return { day: validDay(+iso[1], +iso[2], +iso[3]) };
  const m = /^(\d{1,4})([-/.])(\d{1,2})\2(\d{1,4})$/u.exec(raw);
  if (m) {
    const [a, b, c] = [Number(m[1]), Number(m[3]), Number(m[4])];
    if (m[1].length === 4) return { day: validDay(a, b, c) };
    if (m[4].length !== 4) return { day: null };
    const order = format?.order ?? (a > 12 ? 'dmy' : b > 12 ? 'mdy' : m[2] === '.' ? 'dmy' : 'mdy');
    return { day: order === 'dmy' ? validDay(c, b, a) : validDay(c, a, b) };
  }
  return YEAR.test(raw) ? { year: Number(raw) } : { day: null };
}

function holds({ value, bound, side, as = null, box = {} }) {
  const read = readBound(bound);
  if (read.kind === 'unread') return { error: 'bound_unread' };
  const kind = as ?? boxKind(box).kind;
  if (kind === 'day' && boxKind(box).format?.ambiguous) return { holds: false, ambiguous: true };
  const shown = readValue(value, boxKind(box).format);
  const inside = (have, want) => (side === 'max' ? have <= want : side === 'min' ? have >= want : have === want);
  if (kind === 'day') return shown.day ? { holds: inside(shown.day, read.day ?? (side === 'max' ? `${read.year}-12-31` : `${read.year}-01-01`)), read: shown.day } : { holds: false };
  const number = shown.year ?? (shown.day ? Number(shown.day.slice(0, 4)) : null);
  return number === null ? { holds: false } : { holds: inside(number, read.year), read: number };
}

export function rangeBound(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { error: 'unknown_op' };
  switch (input.op) {
    case 'read': return readBound(input.bound);
    case 'text': return text(input);
    case 'holds': return holds(input);
    default: return { error: 'unknown_op' };
  }
}
