import { MONTHS, NUMBER_WORDS, WEEKDAYS } from './task-lexicon.mjs';

const months = Object.keys(MONTHS).sort((a, b) => b.length - a.length).join('|');
const weekdays = Object.keys(WEEKDAYS).join('|');
const counts = `(?:\\d+|${Object.keys(NUMBER_WORDS).join('|')})`;
const ordinals = { first: 1, second: 2, third: 3, fourth: 4, fifth: 5, last: -1, '1st': 1, '2nd': 2, '3rd': 3, '4th': 4, '5th': 5 };
const overlaps = (a, b) => a.start < b.end && b.start < a.end;
const count = word => NUMBER_WORDS[word.toLowerCase()] ?? Number(word);
const iso = date => Number.isFinite(date.getTime()) && date.getUTCFullYear() >= 100 && date.getUTCFullYear() <= 9999 ? date.toISOString().slice(0, 10) : null;
function advance(anchor, amount, unit) {
  if (!anchor || !Number.isSafeInteger(amount) || amount < 0 || amount > 100000) return null;
  const date = new Date(`${anchor}T00:00:00Z`);
  if (unit === 'month') {
    const day = date.getUTCDate();
    date.setUTCDate(1); date.setUTCMonth(date.getUTCMonth() + amount);
    date.setUTCDate(Math.min(day, new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0)).getUTCDate()));
  } else date.setUTCDate(date.getUTCDate() + amount * (unit === 'week' ? 7 : 1));
  return iso(date);
}
function ordinalDate(year, month, weekday, ordinal) {
  const first = new Date(Date.UTC(year, month, ordinal === -1 ? 0 : 1));
  if (ordinal === -1) {
    first.setUTCMonth(month + 1, 0);
    first.setUTCDate(first.getUTCDate() - (first.getUTCDay() - weekday + 7) % 7);
  } else first.setUTCDate(1 + (weekday - first.getUTCDay() + 7) % 7 + (ordinal - 1) * 7);
  return first.getUTCMonth() === month ? iso(first) : null;
}

/** Collect longer expressions before the legacy day parser. Every record reserves
 * its complete span, so a weekday/time nested inside cannot acquire another date.
 * Weekends stay proposed because a day cannot represent the requested interval.
 */
export function scanTaskDateSafety(text, today) {
  const dates = [], times = [];
  const add = (match, value, extra = {}) => {
    const span = { start: match.index, end: match.index + match[0].length };
    if (!dates.some(d => overlaps(d.span, span))) dates.push({ span, value, extra });
  };
  for (const m of text.matchAll(/\b(\d{1,2})(?::(\d{2}))?\s*([ap])\.?m\.?(?!\w)|\b(\d{1,2}):(\d{2})(?!\w)/giu)) {
    const hour = +(m[1] ?? m[4]), minute = +(m[2] ?? m[5] ?? 0), meridiem = m[3]?.toLowerCase();
    const valid = minute < 60 && (meridiem ? hour >= 1 && hour <= 12 : hour <= 23);
    const hh = meridiem ? hour % 12 + (meridiem === 'p' ? 12 : 0) : hour;
    times.push({ span: { start: m.index, end: m.index + m[0].length }, value: valid ? `${String(hh).padStart(2, '0')}:${String(minute).padStart(2, '0')}` : null,
      extra: { strength: 'proposed', rule: 'time', ...(valid ? {} : { invalid: true }) } });
  }
  const ordinal = new RegExp(`\\b(${Object.keys(ordinals).join('|')})\\s+(${weekdays}|weekend)\\s+(?:of|in)\\s+(${months})\\.?(?:\\s+(\\d{4}))?\\b`, 'giu');
  for (const m of text.matchAll(ordinal)) {
    const weekend = m[2].toLowerCase() === 'weekend', year = m[4] ? +m[4] : today ? +today.slice(0, 4) : null;
    const get = y => ordinalDate(y, MONTHS[m[3].toLowerCase()], weekend ? 6 : WEEKDAYS[m[2].toLowerCase()], ordinals[m[1].toLowerCase()]);
    let value = year === null ? null : get(year);
    if (!m[4] && value && value < today) value = get(year + 1);
    add(m, value, { rule: 'date-ordinal', ...(!m[4] ? { requiresPicker: true } : {}), ...(weekend ? { strength: 'proposed', period: 'weekend', end: value && advance(value, 1, 'day') } : {}), ...(!value ? { strength: 'proposed' } : {}) });
  }
  // Unsupported ordinal/month qualifiers must never fall through to bare Tuesday.
  for (const m of text.matchAll(new RegExp(`\\b(?:${Object.keys(ordinals).join('|')})\\s+(?:${weekdays}|weekend)\\b`, 'giu'))) add(m, null, { strength: 'proposed', rule: 'date-ordinal', ambiguous: true });
  for (const m of text.matchAll(new RegExp(`\\bin\\s+(${counts})\\s+(weeks?|months?)\\b`, 'giu'))) {
    const value = advance(today, count(m[1]), m[2].toLowerCase().replace(/s$/u, ''));
    add(m, value, { rule: 'date-offset', ...(!value ? { strength: 'proposed', needsToday: !today } : {}) });
  }
  const role = '(?:check[ -]?in|arrival|departure|departing|check[ -]?out|return)';
  const relative = new RegExp(`\\b(?:(?:(${counts})\\s+(days?|nights?|weeks?)\\s+(later|after))|(?:the\\s+)?(day|week)\\s+after)(?:\\s+(?:the\\s+)?(${role}))?\\b`, 'giu');
  for (const m of text.matchAll(relative)) {
    // Existing compound expression has a known reference-date meaning.
    if (!m[1] && m[4]?.toLowerCase() === 'day' && !m[5] && /^\s+tomorrow\b/iu.test(text.slice(m.index + m[0].length))) continue;
    add(m, null, { rule: 'date-task-relative', strength: 'proposed', taskRelative: { amount: m[1] ? count(m[1]) : 1, unit: (m[2] ?? m[4]).toLowerCase().replace(/s$/u, ''), role: m[5]?.toLowerCase().replace(/ /gu, '-') ?? null, relation: m[3]?.toLowerCase() ?? 'after' } });
  }
  return { dates, times };
}

function precedingRole(text, span) {
  const before = text.slice(0, span.start).split(/[.!?;]|\band\b/iu).at(-1);
  const roles = [...before.matchAll(/\b(check(?:ing)?[ -]?in|arrival|depart(?:ure|ing)?|leav(?:e|ing)|check(?:ing)?[ -]?out|return(?:ing)?)\b/giu)];
  const word = roles.at(-1)?.[1].toLowerCase();
  if (!word) return null;
  return /check.*in|arrival/u.test(word) ? 'check-in' : /check.*out/u.test(word) ? 'check-out' : /return/u.test(word) ? 'return' : 'depart';
}
const canonicalRole = role => /check.*in|arrival/u.test(role ?? '') ? 'check-in' : /check.*out/u.test(role ?? '') ? 'check-out' : /return/u.test(role ?? '') ? 'return' : role ? 'depart' : null;

/** Resolve task-relative records after absolute/ordinary relative dates have been
 * collected. Multiple candidate anchors are intentionally left proposed. */
export function resolveTaskDateAnchors(text, dates) {
  const sorted = [...dates].sort((a, b) => a.span.start - b.span.start);
  for (const d of sorted) {
    const relative = d.extra.taskRelative;
    if (!relative) continue;
    const forward = relative.relation === 'after' ? sorted.find(a => !a.extra.taskRelative && a.span.start >= d.span.end
      && /^\s+(?:on\s+)?$/iu.test(text.slice(d.span.end, a.span.start))) : null;
    let candidates = sorted.filter(a => dates.includes(a) && a !== d && a.span.end <= d.span.start);
    if (relative.role) candidates = candidates.filter(a => precedingRole(text, a.span) === canonicalRole(relative.role));
    else {
      const sentence = text.slice(0, d.span.start).search(/[^.!?;]*$/u);
      candidates = candidates.filter(a => a.span.start >= sentence);
    }
    const tail = text.slice(d.span.end);
    const unsupportedReference = !relative.role && !forward && (
      relative.relation === 'after' && /^\s+[\p{L}\d]/u.test(tail)
      || relative.relation === 'later' && /^\s+(?:than|after|before|from|since)\b/iu.test(tail));
    const anchor = unsupportedReference ? null : forward ?? (candidates.length === 1 ? candidates[0] : null);
    const prefix = anchor ? text.slice(Math.max(0, anchor.span.start - 50), anchor.span.start) : '';
    const beforeRelative = text.slice(0, d.span.start).split(/[.!?;]|\band\b/iu).at(-1);
    const destinationRoleMissing = relative.role && !forward && !precedingRole(text, d.span)
      && /\b(?:hotel|room|stay)\b/iu.test(beforeRelative);
    const unsafe = !anchor || d.extra.contextUncertain || d.extra.dateSafety || destinationRoleMissing || anchor.extra.strength === 'proposed' || /\b(?:not|never|avoid|maybe|approximately|preferably)\s+(?:\w+\s+){0,2}$/iu.test(prefix);
    d.value = anchor?.value ? advance(anchor.value, relative.amount, relative.unit) : null;
    d.extra = { ...d.extra, ...(anchor?.extra.requiresPicker ? { requiresPicker: true } : {}), ...(anchor ? { anchorSpan: { ...anchor.span } } : { ambiguous: true }) };
    if (forward) {
      d.span.end = forward.span.end;
      dates.splice(dates.indexOf(forward), 1);
    }
    if (d.value && !unsafe) delete d.extra.strength;
  }
  return dates;
}

/** A recognized subphrase must not discard a surrounding date qualifier. These
 * guards preserve the candidate for review when the full calendar expression is
 * outside the compiler's supported grammar. They never depend on corpus text. */
export function sanitizeTaskDates(text, dates) {
  const weekdayOnly = new RegExp(`^(?:(?:next|this)\\s+)?(?:${weekdays})$`, 'iu');
  const monthPrefix = new RegExp(`^[\\s,(-]*(?:${months})\\b`, 'iu');
  const weekdayAny = new RegExp(`\\b(?:${weekdays})\\b`, 'iu');
  const qualifiedWeek = /\b(?:next|last|previous|this|current|following)\s+week\b/iu;
  for (const d of dates) {
    const words = text.slice(d.span.start, d.span.end), before = text.slice(0, d.span.start), after = text.slice(d.span.end);
    const lead = before.slice(-100), tail = after.slice(0, 100);
    const withoutMonthStops = value => value.replace(new RegExp(`\\b(${months})\\.(?=\\s)`, 'giu'), '$1');
    const clause = `${withoutMonthStops(before).split(/[;!?]|\.\s+/u).at(-1)}${words}${withoutMonthStops(after).split(/[;!?]|\.\s+/u)[0]}`;
    let reason = null;
    if (weekdayOnly.test(words)) {
      if (/\b(?:black|good|easter|cyber|palm|ash|maundy|whit)\s*$/iu.test(lead)) reason = 'named-calendar-event';
      else if (/\b(?:every|each|daily|weekly)\b[^;.!?]*$/iu.test(lead) || /^\s+(?:mornings|afternoons|evenings|nights)\b/iu.test(tail)) reason = 'recurring-date';
      else if (qualifiedWeek.test(clause) || /\b(?:first|second|third|fourth|fifth|\d+(?:st|nd|rd|th))\s+week\b/iu.test(clause)) reason = 'qualified-week';
      else if (new RegExp(`\\b${counts}\\s*$`, 'iu').test(lead) && /^\s+later\b/iu.test(tail)) reason = 'counted-weekday';
      else if (/\b(?:previous|past|following|coming)\s*$/iu.test(lead)) reason = 'qualified-weekday';
      else if (monthPrefix.test(tail) || /^\s+(?:the\s+)?(?:\d{1,2}(?:st|nd|rd|th)?(?!\d)(?!\s*(?::|[ap]\.?m))|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty)\b/iu.test(tail)) reason = 'weekday-calendar-suffix';
    }
    if (/\b(?:twenty|thirty)[ -]$/iu.test(lead) && /^(?:first|second|third)\s+of\b/iu.test(words)) reason = 'partial-spelled-ordinal';
    if (/^\d/u.test(words) && /[\d.,]$/u.test(lead)) reason = 'partial-number-date';
    if (/^\s*(?:(?:,|of|in)\s*)(?:\d{2,4}\b|(?:nineteen|eighteen|seventeen|sixteen|twenty|two thousand)\b)/iu.test(tail)
      || /^\s+(?:nineteen|eighteen|seventeen|sixteen|two thousand)\b/iu.test(tail)
      || /^\s+\d{1,2}:\d{2}(?::\d{2})?\s+\d{4}\b/iu.test(tail)) reason = 'unparsed-year';
    if (/\b(?:weeks?|months?|years?)\s+(?:of|commencing|beginning|starting)\s+(?:on\s+)?$/iu.test(lead) || /\bw\/c\s*$/iu.test(lead)) reason = 'period-anchor';
    if (new RegExp(`\\b${counts}\\s+(?:days?|weeks?|months?|years?)\\s+(?:before|from|after)\\s*$`, 'iu').test(lead)) reason = 'unresolved-offset-anchor';
    if (new RegExp(`\\b(?:in\\s+${counts}\\s+days?\\s+on\\s+(?:${weekdays})|(?:${weekdays})[,\\s]+${counts}\\s+(?:days?|weeks?|months?|years?))\\b`, 'iu').test(clause)) reason = 'compound-calendar-offset';
    if (/\b(?:days?|weeks?|months?|years?)\s+(?:from|after|before)\b/iu.test(clause) && weekdayAny.test(words)
      && !/^date-task-relative$/u.test(d.extra.rule ?? '')) reason = 'compound-calendar-offset';
    if (/\b\d{1,2}\/\d{1,2}\s*[-–—]\s*$/u.test(lead)) reason = 'partial-calendar-range';
    if (/^\s+(?:and|to|through|until)\s+now\b/iu.test(tail)) reason = 'historical-range';
    if (d.extra.rule === 'date-offset' && /^\s+(?:since|before|after|from)\b/iu.test(tail)) reason = 'offset-reference-qualifier';
    if (d.extra.taskRelative && /\b(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred(?:\s+and)?)[ -]+$/iu.test(lead)) reason = 'partial-relative-count';
    const previous = dates.filter(a => a.span.end <= d.span.start).sort((a, b) => b.span.end - a.span.end)[0];
    const closedEnd = previous && /^\s*(?:to|through|until|[-–—])\s*$/iu.test(text.slice(previous.span.end, d.span.start));
    const ownRelativeAnchor = dates.some(a => a.extra.taskRelative?.relation === 'after' && a.span.end <= d.span.start && /^\s+$/u.test(text.slice(a.span.end, d.span.start)));
    if ((!closedEnd && /\b(?:before|after|by|since|until|earlier than|later than|as late as|as early as|ending with|starting from|beginning from)(?:\s+(?:or|equal to|at|on|the))*\s*$/iu.test(lead) && !ownRelativeAnchor)
      || /^\s+and\s+(?:later|after|earlier|before)\b/iu.test(tail)
      || d.extra.taskRelative && /\b(?:more than|less than|at least|at most|no more than|no less than|over|under|within|up to|approximately|about|around)\s*$/iu.test(lead)) reason = 'open-date-bound';
    if (new RegExp(`\\b${counts}\\s+(?:minutes?|hours?)\\s+(?:before|from|after)\\s*$`, 'iu').test(lead)) reason = 'unresolved-offset-anchor';
    if (reason === 'unresolved-offset-anchor' && dates.some(a => a.extra.taskRelative?.relation === 'after' && /^\s+$/u.test(text.slice(a.span.end, d.span.start)) && a.span.end <= d.span.start)) reason = null;
    if (reason) d.extra = { ...d.extra, strength: 'proposed', dateSafety: reason };
  }
  // Alternatives are candidates, not simultaneously required calendar dates.
  const alternatives = [...dates].sort((a, b) => a.span.start - b.span.start);
  for (let i = 1; i < alternatives.length; i++) {
    const a = alternatives[i - 1], b = alternatives[i];
    if (/^\s*(?:or|alternatively)\s*$/iu.test(text.slice(a.span.end, b.span.start))) {
      a.extra = { ...a.extra, strength: 'proposed', dateSafety: 'alternative-dates' };
      b.extra = { ...b.extra, strength: 'proposed', dateSafety: 'alternative-dates' };
    }
  }
  // A weekday endpoint in a connected range follows the starting weekday.
  const ordered = [...dates].sort((a, b) => a.span.start - b.span.start);
  for (let i = 1; i < ordered.length; i++) {
    const a = ordered[i - 1], b = ordered[i];
    if (!a.value || !b.value || !weekdayOnly.test(text.slice(b.span.start, b.span.end))
      || !/^\s*(?:to|through|until|[-–—])\s*$/iu.test(text.slice(a.span.end, b.span.start))) continue;
    while (b.value < a.value) b.value = advance(b.value, 1, 'week');
    if (a.extra.strength === 'proposed') b.extra = { ...b.extra, strength: 'proposed', dateSafety: 'uncertain-range-anchor' };
  }
  // Independently rolling yearless endpoints forward can invert an interval
  // already in progress. Choosing ongoing versus next-year requires the caller.
  for (let i = 1; i < ordered.length; i++) {
    const a = ordered[i - 1], b = ordered[i];
    if (a.extra.requiresPicker && b.extra.requiresPicker && a.value && b.value && b.value < a.value
      && /^\s*(?:to|through|until|[-–—])\s*$/iu.test(text.slice(a.span.end, b.span.start))) {
      a.extra = { ...a.extra, strength: 'proposed', dateSafety: 'ambiguous-yearless-range' };
      b.extra = { ...b.extra, strength: 'proposed', dateSafety: 'ambiguous-yearless-range' };
    }
  }
  // A year attached to an unsupported endpoint also governs the other endpoint.
  for (const d of dates) if (d.extra.dateSafety === 'unparsed-year') {
    for (const a of dates) if (a !== d && /^\s*(?:to|through|until|[-–—])\s*$/iu.test(text.slice(a.span.end, d.span.start))) a.extra = { ...a.extra, strength: 'proposed', dateSafety: 'shared-unparsed-year' };
  }
  return dates;
}
