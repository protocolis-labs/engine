import { taskRadii } from './task-radius.mjs';
import { scanTaskDateSafety, sanitizeTaskDates, resolveTaskDateAnchors } from './task-date-safety.mjs';
import { finishGaps } from './pure/finish-gaps.mjs';
import { compileReadScopes } from './pure/task-read-scope.mjs';
import { yearWindow } from './pure/year-window.mjs';
import { taskPathSpans } from './pure/task-path-spans.mjs';
import { PLACE_WORDS, STATE_CODES, TASK_STOP_WORDS, UNPARSED_CUES, MONTHS, NUMBER_WORDS, WEEKDAYS,
  UNITS, COUNT_NAMES, SORT_WORDS, SORT_PHRASE_FIELDS, SORT_PHRASE_WAYS, SORT_FIELD_WAY, TOGGLES, COLORS, SHOW_ATTRIBUTES, TASK_COUNT_CUES, TASK_DETAIL_CUES, ANSWER_MEMBER_NOUNS } from './task-lexicon.mjs';

export const TASK_SCHEMA = 'apc-task.v1';
const escape = s => s.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const clean = s => s.normalize('NFKC').replace(/\s+/gu, ' ').trim();
// `words` is advisory grounding for a subject the page should contain.  It is
// not a record of the instruction used to get there, nor a description of the
// page chrome that might contain it.  Keep this local to the fallback: these
// words can still be meaningful to other compiler rules and to `unparsed`.
const WORDS_INSTRUCTION_WORDS = new Set(`visit locate extract retrieve report check go navigate open read tell give provide return display select choose click press fill submit filter filters sort refine search browse explore inspect review compare add remove use make create find list show look get analyze identify summarize record note mention indicate see help buy output advanced published publish`.split(' '));
const WORDS_GENERIC_PAGE_NOUNS = new Set(`page pages section sections article articles title titles heading headings result results website websites site sites list lists tab tabs menu menus button buttons link links homepage table function tool bar academic area block blocks calendar calendars challenge challenges channel channels class classes code codes episode episodes feature features game games event events news blog hotel hotels job jobs listing listings location locations match matches movie movies program programs sale seat seats station stations training trainings update updates business businesses week weeks trip trips zip`.split(' '));
// These connective and procedural words often survive the main parser because
// they sit beside a real subject. They cannot themselves ground page evidence.
const WORDS_BOILERPLATE = new Set(`about added airing along also are before after around at broadcast by can change checking current down during for from global has help highest how if in including into is its last least leaving live local month months most much next no of on operating or our out outbound present public related release released returning scheduled specific the their then there those through to today top total upcoming up using were within with what when where which who you your doesn't brief listed`.split(' '));
// Output and contingency language stays visible to the compiler as an open
// residue. It must not be silently promoted into a page-content requirement.
const WORDS_OPEN_CUES = new Set(`answer answers author authors available availability average contact customer daily date dates deadline deadlines description descriptions detail details duration durations fee fees flight flights genre genres headline headlines hour hours if information membership name names opponent opponents price prices publication publications rating ratings registration required requirement requirements reservation reservations result results room rooms rule rules start station stations tax taxes time times title titles topic topics user users no`.split(' '));
const fallbackRoot = word => word.replace(/[’']s$/u, '');
const wordsFallbackGeneric = word => WORDS_GENERIC_PAGE_NOUNS.has(fallbackRoot(word));
const wordsFallbackExcluded = word => WORDS_INSTRUCTION_WORDS.has(fallbackRoot(word)) || wordsFallbackGeneric(word) || WORDS_BOILERPLATE.has(fallbackRoot(word));
const wordsFallbackOpenCue = word => WORDS_OPEN_CUES.has(fallbackRoot(word)) || /^(?:results?|availability)$/iu.test(word);
const DISTINCTIVE_COMPOUND_TAILS = new Set(['rule', 'rules', 'deadline', 'deadlines', 'requirement', 'requirements']);
// Unlike title/page vocabulary, function words and task boilerplate do not
// become subjects through capitalization. Explicit quoted content still wins.
const WORDS_TASK_NOISE = new Set(`achieve achieved achievable accomplish accomplished task tasks assignment assignments other don't don’t just navigation website websites site sites only use go do does did not without because they them we us all as can could should must will would been being was were it's it’s that's that’s`.split(' '));
const WORDS_SCOPE_LANGUAGE = new Set(`please only use using visit browse browsing navigate navigating navigation work working stay remain restrict limit confine your you must should may can do not don't don’t never go leave leaving without to on in from at within through throughout by with for and the this that these those any other no external current given provided supplied designated specified allowed same entire website websites site sites domain domains achieve accomplish complete finish task assignment just solely exclusively`.split(' '));
const scopeLanguageOnly = value => (value.toLowerCase().match(/[\p{L}'’]+/gu) ?? []).every(word => WORDS_SCOPE_LANGUAGE.has(word));

function taskWordExclusions(text) {
  // Mask addresses before finding clause boundaries: dots and URL punctuation
  // are not sentence breaks. All masks preserve UTF-16 offsets into the input.
  const addresses = [...text.matchAll(/\b(?:[a-z][a-z0-9+.-]*:\/\/[^\s<>"“”'‘’]+|(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?\.)+[\p{L}]{2,}(?::\d+)?(?:[/?#][^\s<>"“”'‘’]*)?)/giu)]
    .map(m => ({ start: m.index, end: m.index + m[0].replace(/[.!?,;:]+$/u, '').length }));
  // An apostrophe inside a word is not the start of a quotation (don't ...).
  const quotes = [...text.matchAll(/(?:"([^"\r\n]+)"|“([^”\r\n]+)”|‘([^’\r\n]+)’|(?<![\p{L}\p{N}])'([^'\r\n]+)')/gu)]
    .map(m => {
      const phrase = m[1] ?? m[2] ?? m[3] ?? m[4];
      const start = m.index + m[0].indexOf(phrase);
      return { start, end: start + phrase.length };
    });
  const masked = text.split('');
  for (const span of addresses) {
    for (let i = span.start; i < span.end; i++) masked[i] = 'site'[i - span.start] ?? ' ';
  }
  for (const span of quotes) {
    if (addresses.some(address => address.start === span.start && address.end === span.end)) continue;
    // A quoted destination is still scope; a quoted subject stays opaque.
    if (/\b(?:sites?|websites?|domains?)\b/iu.test(text.slice(span.start, span.end))
      && scopeLanguageOnly(text.slice(span.start, span.end))) continue;
    for (let i = span.start; i < span.end; i++) masked[i] = 'x';
  }
  const scope = [];
  const destination = /\b(?:sites?|websites?|domains?)\b/iu;
  const scopeLead = /^(?:please\s+)?(?:you\s+(?:must|should|may|can)\s+)?(?:(?:only\s+)?(?:use|visit|browse|navigate|work|stay|remain|restrict|limit|confine)\b|(?:do\s+not|don['’]t|never)\s+(?:go|visit|browse|navigate|leave)\b|without\s+leaving\b|(?:complete|finish|accomplish)\s+(?:the|this|your)\s+(?:task|assignment)\b)/iu;
  const achievable = /^(?:(?:the|this|your)\s+(?:task|assignment)\s+(?:is\s+(?:\w+ly\s+)?(?:achievable|possible)|can\s+be\s+(?:completed|achieved|accomplished|done))|it\s+is\s+possible\s+to\s+(?:complete|achieve|accomplish)\s+(?:the|this|your)\s+(?:task|assignment))\b/iu;
  const content = /\b(?:(?:to|and|then)\s+(?:also\s+)?(?:find|search|look|locate|extract|retrieve|return|list|show|report|compare|identify|read|collect|summarize)\b|about\s+|for\s+(?!(?:(?:the|this|your)\s+)?(?:task|assignment)\b))/iu;
  for (const clause of masked.join('').matchAll(/[^.!?;\n,]+/gu)) {
    const inline = /\bwithout\s+leaving\b/iu.exec(clause[0]);
    const offset = inline?.index ?? clause[0].search(/\S/u);
    if (offset < 0) continue;
    const value = clause[0].slice(offset), start = clause.index + offset;
    const meta = achievable.test(value), site = destination.exec(value);
    if (!meta && !(scopeLead.test(value) && site && scopeLanguageOnly(value.slice(0, site.index)))) continue;
    // A scope instruction may precede a real request in the same clause.
    const continuation = content.exec(value);
    const siteEnd = site ? site.index + site[0].length : 0;
    // Unknown words after a destination may be a substantive target. Consume
    // only the destination unless the remainder is wholly procedural.
    const end = meta || scopeLanguageOnly(value.slice(siteEnd)) ? value.length : siteEnd;
    const subjectQuote = quotes.find(q => q.start >= start && q.start < start + end
      && !addresses.some(address => overlap(address, q))
      && !(destination.test(text.slice(q.start, q.end)) && scopeLanguageOnly(text.slice(q.start, q.end))));
    scope.push({ start, end: start + Math.min(end, continuation?.index ?? end, subjectQuote ? subjectQuote.start - start : end) });
  }
  return { excluded: [...addresses, ...scope], quotes };
}
function dateISO(year, month, day) {
  const value = new Date(Date.UTC(year, month, day));
  return value.getUTCFullYear() === year && value.getUTCMonth() === month && value.getUTCDate() === day ? value.toISOString().slice(0, 10) : null;
}
function validAnchor(today) {
  if (today === undefined || today === null) return null;
  if (typeof today !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(today) || dateISO(+today.slice(0, 4), +today.slice(5, 7) - 1, +today.slice(8)) !== today) throw new TypeError('today must be a valid YYYY-MM-DD date');
  return today;
}
const numeric = text => {
  const raw = text.trim(), suffix = /[kKmM]$/u.exec(raw)?.[0].toLowerCase();
  const value = Number(raw.replace(/[,$€£¥\s]|[kKmM]$/gu, '')) * (suffix === 'k' ? 1000 : suffix === 'm' ? 1e6 : 1);
  return Number.isFinite(value) ? value : null;
};
const numberWord = word => NUMBER_WORDS[word.toLowerCase()] ?? Number(word);
const overlap = (a, b) => a.start < b.end && b.start < a.end;
const daysAfter = (today, days) => { const d = new Date(`${today}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + days); return Number.isFinite(d.getTime()) && d.getUTCFullYear() <= 9999 ? d.toISOString().slice(0, 10) : null; };

/** Deterministic English compiler. No wall clock: relative dates require today.
 * Native refine wants are strings, numbers, booleans, arrays, or {min,max}.
 * Date/field wants are ISO strings/scalars. `exclusive` names strict bound sides;
 * a yearless date carries requiresPicker. Proposed conditions never authorize a
 * mutation. Every span uses exact UTF-16 source offsets. `unparsed` contains
 * consequential tokens unclaimed by any rule; ordinary object words have their
 * own advisory condition, so do not masquerade as lost task requirements.
 */
export function compileTask(input, { today: suppliedToday, hasResults } = {}) {
  if (typeof input !== 'string') throw new TypeError('task text must be a string');
  // Every semantic pass reads the same in-place mask. Output grounding always
  // uses the original input, including its exact UTF-16 source offsets.
  const { masked: text, spans: pathSpans } = taskPathSpans({ op: 'scan', text: input });
  const today = validAnchor(suppliedToday), conditions = [], claimed = [];
  const { excluded: wordExclusions, quotes: quotedPhrases } = taskWordExclusions(text);
  const excludedWords = span => wordExclusions.some(excluded => overlap(excluded, span));
  const each = (pattern, fn) => { for (const match of text.matchAll(pattern)) fn(match); };
  const add = (kind, name, want, start, end, extra = {}) => {
    while (start < end && /\s/u.test(text[start])) start++;
    while (end > start && /\s/u.test(text[end - 1])) end--;
    if (start >= end || pathSpans.some(path => overlap(path, { start, end }))
      || conditions.some(c => c.kind === kind && c.name === name && c.span.start === start && c.span.end === end)) return;
    // Ranking needs a collection on the compiled page. Keep the phrase's
    // span claimed so a single announcement's "latest" is not a words test.
    // Without page evidence, retain the text-only compiler's conditions.
    if (hasResults === false && ['sort', 'pick'].includes(kind)) { claimed.push({ start, end }); return; }
    if (kind === 'words' && excludedWords({ start, end })) return;
    const condition = { id: '', kind, name, want, words: input.slice(start, end), span: { start, end }, strength: 'firm', rule: kind, ...extra };
    // Unsupported negation/preferences must not authorize an affirmative fix.
    // Toggle rules handle their own explicit yes/no semantics below.
    if (!['toggle', 'words'].includes(kind) && (negated(start) || optional(start))) condition.strength = 'proposed';
    // Mentioning a feature in a query, example, or question is not selecting it.
    if (kind !== 'words' && querySpans.some(s => overlap(s, condition.span))) condition.strength = 'proposed';
    if (['facet', 'toggle'].includes(kind)
      && /(?:\be\.g\.,?|\bfor example|\bsuch as|\bwhether|\bverify if|\bcheck if)[^;!?]*$/iu.test(prefix(start))) condition.strength = 'proposed';
    if (kind === 'facet' && conditions.some(c => c.kind === kind && c.name === name && c.want === want)) condition.strength = 'proposed';
    conditions.push(condition); claimed.push(condition.span);
    return condition;
  };
  const prefix = index => text.slice(Math.max(0, index - 60), index);
  const negated = index => /\b(?:not|never|no|without|exclude|excluding|hide|avoid)\s+(?:\w+\s+){0,2}$/iu.test(prefix(index));
  const optional = index => /\b(?:preferably|ideally|maybe|approximately)\s+(?:(?:with|a|an|the)\s+)*$/iu.exec(prefix(index));
  const querySpans = [...text.matchAll(/\b(?:search|look|query)\s+(?:for\s+)?(?:"[^"]+"|“[^”]+”|'[^']+'|‘[^’]+’)/giu)]
    .map(m => ({ start: m.index, end: m.index + m[0].length }));

  for (const { start, end, want, ...extra } of taskRadii(text)) {
    if (pathSpans.some(path => overlap(path, { start, end }))) continue;
    const radius = add('range', 'distance', want, start, end, { rule: 'radius', ...extra });
    if (extra.radius.center) add('location', 'location', extra.radius.center,
      extra.radius.span.start, extra.radius.span.end,
      { strength: radius.strength === 'firm' && /^\d{5}(?:-\d{4})?$/u.test(extra.radius.center) ? 'firm' : 'proposed' });
  }

  // An explicit sort phrase (C9): a field and the words of its direction ("sort by price low to high", "price: high to
  // low", "sorted by rating, highest first", "oldest to newest") is one sort, the way sortWanted reads its want. It is
  // asked where a sort verb leads it, or, without one, where it ends its clause after a clause opening (start, , ; : or
  // an opening parenthesis; never a quote) and no negation stands earlier in its sentence; a direction that
  // names its own field and way ("oldest to newest") needs no verb. Mentioned (a participle after "is"/"already"), asked
  // about (a question), allowed ("can sort"), negated, inside a search query or of an unknown field: nothing, as before.
  const sortPhrases = [];
  const near = (index, size = 80) => text.slice(Math.max(0, index - size), index);
  const verbAt = (index, link) => {
    const before = near(index), m = new RegExp(`(?<![\\p{L}\\p{N}])(sort|order|arrange|rank)(ed)?(?:\\s+[^\\s.,;:!?()]+){0,4}?\\s+${link}$`, 'iu').exec(before);
    return m ? { start: index - before.length + m.index, participle: Boolean(m[2]) } : null;
  };
  const fieldOf = words => SORT_PHRASE_FIELDS.find(([, pattern]) => new RegExp(`^(?:${pattern})$`, 'iu').test(words.trim()))?.[0] ?? null;
  const fieldWords = SORT_PHRASE_FIELDS.map(([, pattern]) => `(?:${pattern})`).join('|');
  const ways = SORT_PHRASE_WAYS.flatMap(([pattern, way, named = null, form = null]) =>
    [...text.matchAll(new RegExp(`(?<![\\p{L}\\p{N}])(?:${pattern})(?![\\p{L}\\p{N}])`, 'giu'))].map(m => ({ start: m.index, end: m.index + m[0].length, way, named, form })))
    .sort((a, b) => a.start - b.start || b.end - a.end);
  const phraseAt = way => {
    const before = new RegExp(`(?<![\\p{L}\\p{N}])(${fieldWords})\\s*(?:[:,(]|[\\u2010-\\u2014-](?=\\s))?\\s*(?:(?:from|in)\\s+)?$`, 'iu').exec(near(way.start));
    const after = !before && way.form === 'pair' && !way.named ? new RegExp(`^\\s+(${fieldWords})(?![\\p{L}\\p{N}])`, 'iu').exec(text.slice(way.end)) : null;
    const given = before ? fieldOf(before[1]) : after ? fieldOf(after[1]) : null;
    if (given && way.named && given !== way.named && !(way.named === 'date' && given === 'year')) return null;
    const field = given ?? way.named;
    if (!field || !SORT_FIELD_WAY[field]) return null;
    const fieldStart = before ? way.start - near(way.start).length + before.index + before[0].indexOf(before[1]) : null;
    const verb = before ? verbAt(fieldStart, '(?:by|on|of):?\\s+') : verbAt(way.start, '(?:(?:by|from|in)\\s+)?');
    const start = verb ? verb.start : fieldStart ?? way.start, end = after ? way.end + after[0].length : way.end;
    const clause = text.slice(Math.max(...['.', ';', '!', '?', ','].map(mark => text.lastIndexOf(mark, start - 1))) + 1, start);
    const sentence = text.slice(Math.max(...['.', ';', '!', '?'].map(mark => text.lastIndexOf(mark, start - 1))) + 1, start);
    // Without a verb a quote opens no clause (a quoted title or option is not asked), and a negation anywhere earlier
    // in the sentence turns the phrase down ("Do not list the posts from oldest to newest").
    if (!verb) {
      if (after || (!before && way.form !== 'bare')) return null;
      if (!/^\s*(?:$|[.,;:!?)\]]|(?:and|then|but)(?![\p{L}\p{N}]))/iu.test(text.slice(end))) return null;
      if (before && !/(?:^|[,;:(\n])\s*$/u.test(text.slice(0, fieldStart))) return null;
      if (/(?<![\p{L}\p{N}])(?:not|never|no|without|exclude|excluding|hide|avoid)(?![\p{L}\p{N}])|n['’]t(?![\p{L}\p{N}])/iu.test(sentence)) return null;
    }
    if (negated(start) || /n['’]t\s+(?:\p{L}+\s+){0,2}$/iu.test(prefix(start)) || /\b(?:can|could|may|might)\s+(?:\p{L}+\s+)?$/iu.test(prefix(start))
      || (verb?.participle && /\b(?:is|are|was|were|be|been|being|already|currently)\b/iu.test(clause))
      || (/^[^.!?]*\?/u.test(text.slice(end)) && /^\s*(?:(?:and|then|but|so)\s+)?(?:is|are|was|were|does|do|did|can|could|how|why|what|which|where|when|should|would|will)(?![\p{L}\p{N}])/iu.test(sentence))) return null;
    // A search query's own words stay the query's.
    if (querySpans.some(span => overlap(span, { start, end }))) return null;
    const example = /(?:\be\.g\.,?|\bi\.e\.,?|\bfor (?:example|instance)|\bsuch as)[^;!?]*$/iu.test(prefix(start));
    const want = way.way === SORT_FIELD_WAY[field] ? field : `-${field}`;
    const condition = add('sort', 'sort', want, start, end, { rule: 'sort-phrase', ...(example ? { strength: 'proposed' } : {}) });
    return condition || hasResults === false ? { start, end, want, strength: condition?.strength ?? 'firm', pair: way.form ? { start: way.start, end: way.end } : null } : null;
  };
  for (const way of ways) {
    if (sortPhrases.some(phrase => overlap(phrase, way))) continue;
    const phrase = phraseAt(way);
    if (phrase) sortPhrases.push(phrase);
  }
  // A superlative keeps its own reading beside a sort phrase; the phrase's order is not asked a second time by a
  // superlative inside it or of the same want, and the ends of a "this to that" order are not superlatives at all.
  for (const [phrase, want, strength = 'firm'] of SORT_WORDS) each(new RegExp(`\\b${escape(phrase).replace(/ /gu, '[\\s\\u2010-\\u2014-]+')}\\b`, 'giu'), m => {
    if (negated(m.index)) return;
    const span = { start: m.index, end: m.index + m[0].length };
    if (sortPhrases.some(phrase => phrase.pair && overlap(phrase.pair, span))) return;
    if (!sortPhrases.some(phrase => overlap(phrase, span) || (phrase.want === want && (phrase.strength === 'firm' || phrase.strength === strength))))
      add('sort', 'sort', want, m.index, m.index + m[0].length, { strength });
    add('pick', 'result', 'first', m.index, m.index + m[0].length, { strength });
  });
  each(/\bbased on\s+(?:(?:user|guest|customer)\s+)?ratings?\b/giu, m => {
    add('sort', 'sort', 'rating', m.index, m.index + m[0].length, { strength: 'proposed' });
    add('pick', 'result', 'first', m.index, m.index + m[0].length, { strength: 'proposed' });
  });
  each(/\bnext\s+(?:\d+|one|two|three|four|five)\s+(?:[\p{L}-]+\s+)?events?\b/giu, m => {
    add('sort', 'sort', 'start time', m.index, m.index + m[0].length, { strength: 'proposed' });
    add('pick', 'result', 'first', m.index, m.index + m[0].length, { strength: 'proposed' });
  });

  // Absolute dates first; explicit year requires no anchor. Yearless dates are
  // resolved forward but still require a picker mark before verification.
  const dateSafety = scanTaskDateSafety(text, today);
  const dates = dateSafety.dates;
  for (const t of dateSafety.times) add('words', 'time', t.value, t.span.start, t.span.end, t.extra);
  const pushDate = (m, value, extra = {}) => {
    if (dateSafety.times.some(t => overlap(t.span, { start: m.index, end: m.index + m[0].length }))) return;
    if (dates.some(d => overlap(d.span, { start: m.index, end: m.index + m[0].length }))) return;
    dates.push({ span: { start: m.index, end: m.index + m[0].length }, value, extra });
  };
  each(/\b(\d{4})-(\d{2})-(\d{2})\b/gu, m => { const v = dateISO(+m[1], +m[2] - 1, +m[3]); pushDate(m, v, v ? {} : { strength: 'proposed', invalid: true }); });
  each(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/gu, m => { const v = dateISO(+m[3], +m[1] - 1, +m[2]); pushDate(m, v, v ? { dateOrder: 'MDY' } : { strength: 'proposed', invalid: true }); });
  const monthPattern = Object.keys(MONTHS).sort((a, b) => b.length - a.length).join('|');
  // Periods are deliberately unresolved: a single day must not stand in for
  // an interval or a hemisphere-dependent season in verification.
  each(new RegExp(`\\b(${monthPattern})\\.?\\s+(\\d{4})\\b`, 'giu'), m => {
    if (/\b\d{1,2}(?:st|nd|rd|th)?\s+$/iu.test(prefix(m.index))) return;
    pushDate(m, dateISO(+m[2], MONTHS[m[1].toLowerCase()], 1), { strength: 'proposed', period: 'month' });
  });
  each(/\b(?:spring|summer|autumn|fall|winter)\s+\d{4}\b/giu, m => pushDate(m, null, { strength: 'proposed', period: 'season' }));
  const periodNumbers = Object.keys(NUMBER_WORDS).join('|');
  each(new RegExp(`\\b(current|this|past|last|next)\\s+(?:(\\d+|${periodNumbers})\\s+)?(hours?|days?|weeks?|months?|years?)\\b`, 'giu'), m => {
    // Preserve the existing next-week/month anchor convention below.
    if (/^next (?:week|month)$/iu.test(m[0])) return;
    const n = m[2] ? numberWord(m[2]) : 1, unit = m[3].toLowerCase().replace(/s$/u, '');
    let value = null;
    if (today && /^(?:last|past)$/iu.test(m[1])) {
      if (unit === 'day' || unit === 'week') value = daysAfter(today, -n * (unit === 'week' ? 7 : 1));
      // Calendar month subtraction clamps to the final valid day.
      if (unit === 'month' || unit === 'year') {
        const d = new Date(`${today}T00:00:00Z`), day = d.getUTCDate();
        d.setUTCDate(1); d.setUTCMonth(d.getUTCMonth() - n * (unit === 'year' ? 12 : 1));
        const last = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
        value = dateISO(d.getUTCFullYear(), d.getUTCMonth(), Math.min(day, last));
      }
    }
    pushDate(m, value, { strength: 'proposed', period: m[2] ? `${n} ${unit}${n === 1 ? '' : 's'}` : unit });
  });
  const named = (m, month, day, year) => {
    let y = year ? +year : today ? +today.slice(0, 4) : null;
    let v = y === null ? null : dateISO(y, MONTHS[month.toLowerCase()], +day);
    if (!year && v && v < today) v = dateISO(++y, MONTHS[month.toLowerCase()], +day);
    pushDate(m, v, { ...(!year ? { requiresPicker: true } : {}), ...(!v ? { strength: 'proposed' } : {}) });
  };
  each(new RegExp(`\\b(${monthPattern})\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?(?:,?\\s+(\\d{4}))?\\b`, 'giu'), m => named(m, m[1], m[2], m[3]));
  each(new RegExp(`\\b(\\d{1,2})(?:st|nd|rd|th)?\\s+(${monthPattern})\\.?(?:\\s+(\\d{4}))?\\b`, 'giu'), m => named(m, m[2], m[1], m[3]));
  // Shared-month endpoints inherit the first date's year, never the clock.
  each(new RegExp(`\\b(${monthPattern})\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?\\s*[-–—→]\\s*(\\d{1,2})(?:st|nd|rd|th)?(?:,?\\s+(\\d{4}))?\\b`, 'giu'), m => {
    const first = dates.find(d => d.span.start === m.index);
    if (!first) return;
    if (m[4]) { first.value = dateISO(+m[4], MONTHS[m[1].toLowerCase()], +m[2]); first.extra = {}; }
    const at = m.index + m[0].search(/[-–—→]/u) + 1;
    const tail = /^\s*(\d{1,2})(?:st|nd|rd|th)?/u.exec(text.slice(at));
    const value = first.value ? dateISO(+first.value.slice(0, 4), MONTHS[m[1].toLowerCase()], +m[3]) : null;
    const invalid = !first.value || !value || +m[3] < +m[2];
    if (invalid) first.extra = { ...first.extra, strength: 'proposed', invalid: true };
    const endpoint = at + tail[0].indexOf(tail[1]);
    pushDate({ index: endpoint, 0: text.slice(endpoint, m.index + m[0].length) }, value,
      { ...first.extra, ...(invalid ? { strength: 'proposed', invalid: true } : {}) });
  });
  each(new RegExp(`\\b(first|second|third)\\s+of\\s+(${monthPattern})\\b`, 'giu'), m => named(m, m[2], ({ first: 1, second: 2, third: 3 })[m[1].toLowerCase()]));
  const weekdays = Object.keys(WEEKDAYS).join('|');
  const numbers = Object.keys(NUMBER_WORDS).filter(n => !['a', 'an'].includes(n)).join('|');
  const relative = new RegExp(`\\b(day after tomorrow|today|tonight|tomorrow|this weekend|next week|next month|(?:(?:next|this)\\s+)?(?:${weekdays})|in\\s+(?:${numbers}|\\d+)\\s+days?|(?:${numbers}|\\d+)\\s+days?\\s+from now)\\b`, 'giu');
  each(relative, m => {
    const phrase = m[0].toLowerCase();
    // Named events and phrases like Black Friday are not relative dates.
    if (/\b(?:Black|Good)\s$/u.test(prefix(m.index))) return;
    const period = phrase === 'this weekend' ? 'weekend' : phrase === 'next week' ? 'week' : phrase === 'next month' ? 'month' : null;
    if (!today || period === 'weekend') { pushDate(m, null, { strength: 'proposed', ...(period ? { period } : { needsToday: true }) }); return; }
    const base = new Date(`${today}T00:00:00Z`);
    let delta;
    if (phrase === 'today' || phrase === 'tonight') delta = 0;
    else if (phrase === 'tomorrow') delta = 1;
    else if (phrase === 'day after tomorrow') delta = 2;
    else if (period === 'week') delta = (8 - base.getUTCDay()) % 7 || 7;
    else if (period === 'month') {
      pushDate(m, dateISO(base.getUTCFullYear(), base.getUTCMonth() + 1, 1) ?? dateISO(base.getUTCFullYear() + 1, 0, 1), { strength: 'proposed', period }); return;
    } else if (/\bdays?\b/u.test(phrase)) delta = numberWord(phrase.replace(/^in\s+/u, '').split(/\s/u)[0]);
    else {
      const day = WEEKDAYS[phrase.replace(/^(?:next|this)\s+/u, '')];
      delta = (day - base.getUTCDay() + 7) % 7;
      if (phrase.startsWith('next ') && delta === 0) delta = 7;
    }
    pushDate(m, daysAfter(today, delta), period ? { strength: 'proposed', period } : {});
  });
  // Propagate the same uncertainty that add() applies before using an anchor.
  for (const d of dates) if (negated(d.span.start) || optional(d.span.start)
    || querySpans.some(s => overlap(s, d.span))) {
    d.extra.strength = 'proposed';
    d.extra.contextUncertain = true;
  }
  sanitizeTaskDates(text, dates);
  resolveTaskDateAnchors(text, dates);
  dates.sort((a, b) => a.span.start - b.span.start);
  for (let i = 1; i < dates.length; i++) {
    const a = dates[i - 1], b = dates[i];
    if (!a.extra.requiresPicker || !a.value || !b.value || b.extra.requiresPicker
      || !/\b\d{4}\b/u.test(text.slice(b.span.start, b.span.end))
      || !/^\s*(?:through|to|until|[-–—→])\s*$/iu.test(text.slice(a.span.end, b.span.start))) continue;
    let year = +b.value.slice(0, 4);
    if (a.value.slice(5) > b.value.slice(5)) year--;
    a.value = dateISO(year, +a.value.slice(5, 7) - 1, +a.value.slice(8));
    if (!a.value) a.extra.strength = 'proposed';
  }
  let priorDate = null, priorRole = null;
  for (const d of dates) {
    const before = prefix(d.span.start);
    const context = text.slice(0, d.span.start).split(/[;!?]|\.\s+/u).at(-1);
    const roles = [['check-in', /\b(?:check(?:ing)?[ -]?in|arrival)\b/giu], ['check-out', /\bcheck(?:ing)?[ -]?out\b/giu],
      ['return', /\b(?:return(?:ing)?|com(?:e|ing) back)\b/giu], ['depart', /\b(?:depart(?:ure|ing)?|leave|leaving|fly out|outbound)\b/giu]];
    const explicit = roles.flatMap(([name, re]) => [...before.matchAll(re)].map(m => ({ name, index: m.index }))).sort((a, b) => b.index - a.index)[0];
    let name = explicit?.name ?? (/\b(?:flights?|fly|travel)\b/iu.test(context) ? 'depart' : /\b(?:stays?|rooms?|hotels?)\b/iu.test(context) ? 'check-in' : 'date');
    if (/\b(?:stay|room|hotel)\b/iu.test(before) && /\b(?:ending|ends)\s+(?:on\s+)?$/iu.test(before)) name = 'check-out';
    const between = priorDate ? text.slice(priorDate.span.end, d.span.start) : '';
    if (priorDate && /^\s*(?:through|to|until|[-–—→])\s*$/iu.test(between)) name = priorRole === 'depart' ? 'return' : 'check-out';
    else if (/\bfrom\s*$/iu.test(before) && dates.length > 1 && name === 'date') name = 'check-in';
    // A return weekday follows departure, rather than accidentally preceding it.
    if (name === 'return' && priorDate?.value && d.value && d.value < priorDate.value && new RegExp(`^(?:(?:next|this)\\s+)?(?:${weekdays})$`, 'iu').test(text.slice(d.span.start, d.span.end))) {
      while (d.value < priorDate.value) d.value = daysAfter(d.value, 7);
    }
    add('date', name, d.value, d.span.start, d.span.end, d.extra);
    priorDate = d; priorRole = name;
  }
  each(new RegExp(`\\b(\\d+|${numbers})[ \\u2010-\\u2014-]+nights?\\b(?=\\s+stay)`, 'giu'), m => {
    const starts = conditions.filter(c => c.kind === 'date' && c.name === 'check-in');
    const start = starts.length === 1 ? starts[0] : null, n = numberWord(m[1]);
    const bridge = start && start.span.start > m.index ? text.slice(m.index + m[0].length, start.span.start) : '';
    const linked = /^\s+stay\s+(?:starting|beginning|from|(?:with\s+)?check(?:ing)?[ -]?in)\b[^.;!?]*$/iu.test(bridge);
    const bounded = /\b(?:at least|at most|minimum(?: of)?|maximum(?: of)?|about|around|over|under|up to)\s+(?:a\s+)?$/iu.test(prefix(m.index));
    const end = linked && start?.want && n > 0 && n < 3660 ? daysAfter(start.want, n) : null;
    const explicitEnd = conditions.some(c => c.kind === 'date' && c.name === 'check-out');
    add('date', 'check-out', end, m.index, m.index + m[0].length,
      { ...(start?.requiresPicker ? { requiresPicker: true } : {}),
        ...(!end || bounded || explicitEnd || start?.strength !== 'firm' ? { strength: 'proposed' } : {}) });
  });

  // Named numbers require currency, a unit, or a known metric. Capture a range
  // as one span, preserving strictness outside refine's inclusive want shape.
  each(/\b(\d(?:\.\d+)?)[\u2010-\u2014-]star\b/giu, m => {
    if (/^\s+(?:and|or)\s+(?:above|up|below|under|more|less|higher|lower|greater|fewer|over)\b/iu.test(text.slice(m.index + m[0].length))
      || /\b(?:at least|at most|under|over|above|below|minimum of|up to)\s*$/iu.test(prefix(m.index))) return;
    add('facet', 'stars', +m[1], m.index, m.index + m[0].length);
  });
  each(/\b(\d{3}0)s\b/gu, m => add('range', 'publication year', { min: +m[1], max: +m[1] + 9 }, m.index, m.index + m[0].length, { strength: 'proposed', unit: 'year' }));
  // Year windows ("released in 2022", "published between 2019 and 2021", "2019 films"), as the decade rule
  // (src/pure/year-window.mjs): never over a date, a query or a quotation, nor words another rule holds.
  for (const window of yearWindow({ op: 'scan', text }).windows) {
    const span = { start: window.start, end: window.end };
    if (dates.some(d => overlap(d.span, span)) || querySpans.some(s => overlap(s, span))
      || quotedPhrases.some(q => overlap(q, span)) || claimed.some(c => overlap(c, span))) continue;
    add('range', 'publication year', { ...(window.min !== undefined ? { min: window.min } : {}), ...(window.max !== undefined ? { max: window.max } : {}) },
      window.start, window.end, { strength: 'proposed', unit: 'year' });
  }
  each(new RegExp(`\\b(?:a\\s+)?(?:minimum of|at least)\\s+(${numbers})\\s+years?\\b(?=\\s+(?:of\\s+)?(?:relevant\\s+)?experience)`, 'giu'), m =>
    add('range', 'experience', { min: numberWord(m[1]) }, m.index, m.index + m[0].length, { strength: 'proposed', unit: 'yr' }));
  const numberPattern = '\\d[\\d,]*(?:\\.\\d+)?(?:[kKmM](?![A-Za-z]))?';
  const unitPattern = UNITS.map(u => `(?:${u[2]})`).join('|');
  const measureUnitPattern = UNITS.filter(u => u[1] !== 'price').map(u => `(?:${u[2]})`).join('|');
  const amount = `[$€£¥]?\\s*${numberPattern}(?:\\+)?(?:\\s*(?:${unitPattern})|[\\u2010-\\u2014-](?:${measureUnitPattern}))?`;
  const comparator = 'no longer than|not more than|no more than|no less than|at least|at most|minimum of|exactly|up to|under|below|over|above|less than|more than|shorter than|longer than|around|between|from';
  const rangePattern = new RegExp(`(?<![\\p{L}\\p{N}])(?:(?:${comparator})\\s+)?${amount}(?:\\s*(?:and|to|[-–—])\\s*${amount})?(?:\\+)?(?:\\s*(?:${unitPattern}))?(?:\\s+(?:and|or)\\s+(?:less|more|above|up|below|under|greater|equal|higher|lower|fewer|over)(?:\\s+to)?(?!\\s+(?:(?:than|to)\\s+)?[$€£¥]?\\s*\\d))?(?:\\s+radius)?(?:/(?:yr|year|hr|hour))?`, 'giu');
  // Keep duration alternatives advisory on both unit paths. A bound's own
  // trailing "or less/more" is already inside its span, so is not an alternative.
  const durationAlternative = (start, end) => /\b(?:or|either)\b[^.!?;]*$/iu.test(prefix(start))
    || /^\s*,?\s+or\b[^.!?;]*\b(?:\d+(?:\.\d+)?|a|an|one|two|three|four|five|six|seven|eight|nine|ten)\s+(?:minutes?|mins?|hours?|hrs?|days?|weeks?|wks?|months?)\b/iu.test(text.slice(end));
  each(rangePattern, m => {
    const span = { start: m.index, end: m.index + m[0].length };
    if (claimed.some(c => overlap(c, span))) return;
    const words = clean(m[0]);
    const unitSpans = [];
    for (const u of UNITS) for (const hit of words.matchAll(new RegExp(`(?<![A-Za-z])(?:${u[2]})`, 'giu'))) {
      const span = { start: hit.index, end: hit.index + hit[0].length };
      if (!unitSpans.some(s => overlap(s, span))) unitSpans.push({ ...span, unit: u });
    }
    const unit = unitSpans[0]?.unit;
    const mixedUnits = new Set(unitSpans.filter(s => words[s.start - 1] !== '/').map(s => s.unit[0])).size > 1;
    const before = prefix(m.index), after = text.slice(span.end, span.end + 28);
    // A number followed by the location preposition is not an inch measure.
    if (unit?.[0] === 'in' && /\bin$/iu.test(words) && /^\s+\p{L}/u.test(after)
      && !/^\s+(?:wide|tall|long|thick|deep|diameter)\b/iu.test(after)) return;
    let name = unit?.[1];
    if (!name) name = /\b(?:price|cost|budget|rate)\s*(?:of|to|is|:)?\s*$/iu.test(before) ? 'price'
      : /\bmetascore\s*(?:of|is|:)?\s*$/iu.test(before) ? 'metascore'
      : /\b(?:rating|rated|score|scoring)\s*(?:of|is|:)?\s*$/iu.test(before) ? 'rating' : null;
    if (!name) return;
    if (name === 'rating' && /\bscoring\s*$/iu.test(before) && /\bmetascores?\b/iu.test(before)) name = 'metascore';
    if (name === 'price' && /\/(?:yr|year|hr|hour)$/iu.test(words) && /\b(?:job|salary|paying|pays?|wage)\b/iu.test(before)) name = 'salary';
    if (unit?.[0] === 'yr' && /\bexperience\b/iu.test(after)) name = 'experience';
    if (unit?.[0] === 'in') name = /\b(?:screens?|monitors?|televisions?|displays?)\b/iu.test(before) ? 'screen size' : 'size';
    let unboundDistance = false;
    if (['mi', 'km'].includes(unit?.[0])) {
      // A trailing 'near ZIP' locates the product, not its odometer bound.
      const spatial = /\b(?:within|near|radius(?:\s+of)?)\s*$/iu.test(before)
        || /^\s+(?:of|from)\b/iu.test(after) || /\bradius$/iu.test(words);
      if (spatial) name = 'distance';
      else if (/\brange\s+(?:of\s+)?$/iu.test(before)) name = 'range';
      else if (/\b(?:mileage|odometer|cars?|vehicles?)\b/iu.test(before)) name = 'mileage';
      else unboundDistance = true;
    }
    if (/\bwide\b/iu.test(after)) name = 'width';
    if (/\btall\b/iu.test(after)) name = 'height';
    const nums = [...words.matchAll(new RegExp(numberPattern, 'gu'))].map(n => numeric(n[0]));
    if (!nums.length || nums.some(v => v === null)) return;
    const pair = nums.length === 2 && /\b(?:and|to)\b|[-–—]/u.test(words);
    // "N or higher" / "N and over" leave the top open; "N or lower" / "N or fewer" the bottom (no other bound is implied).
    const lower = /^(?:at least|minimum of|no less than|over|above|more than|longer than)\b|\+|\b(?:and|or) (?:more|above|up|greater|higher|over)\b/iu.test(words);
    const upper = /^(?:under|below|no longer than|not more than|no more than|at most|up to|less than|shorter than)\b|\b(?:(?:and|or) (?:less|below|under|lower|fewer)|radius)\b/iu.test(words) || /\blimit\b[^.!?]*\bto\s*$/iu.test(before)
      || (name === 'distance' && /\bwithin\s*$/iu.test(before));
    // Partial numeric expressions cannot establish an exact value. Preserve the
    // parsed cue as proposed until compound/sign/scale syntax is resolved.
    const approx = /\baround\b/iu.test(words);
    const partialNumber = /[-−+./]\s*$/u.test(before)
      || /(?:\d|\b(?:minus|negative|plus))\s*$/iu.test(before)
      || /^\s*(?:cents?|pence|penn(?:y|ies)|hundred|thousand|million|billion|trillion|dozen|half|quarters?)\b/iu.test(after)
      || /^\s*(?:and\s+)?\d+(?:\.\d+)?\s*(?:feet|ft|inches|inch|in|cm|kg|lb|pounds?|ounces?|cents?|pence|hours?|hrs?|minutes?|mins?|seconds?)\b/iu.test(after)
      || /\b(?:feet|ft|inches|inch|cm|kg|lb|pounds?|ounces?|dollars?|euros?|days?|hours?|hrs?|minutes?|mins?)\s+(?:and\s+)?$/iu.test(before)
      || /\b(?:or|either)\b[^.!?;]*$/iu.test(before)
      || /^\s+or\s+(?:(?:under|over|above|below|greater than|less than|equal to)\s+)?[$€£¥]?\s*\d/iu.test(after)
      || /^(?:[eE][+-]?\d|[.,]\d)/u.test(after)
      || (unit?.[0] === 'in' && /\bin$/iu.test(words) && /^\s+\d/u.test(after))
      || (name === 'price' && (/\b(?:c|ca|cad|a|au|aud|hk|hkd|nz|nzd|sg|sgd|rmb|cny)\s*$/iu.test(before)
        || /^\s*(?:and\s+)?\d/u.test(after) || (!unit && /^\p{L}/u.test(after))))
      || (unit?.[0] === 'W' && /\b(?:last|lasted|duration|weeks?)\b/iu.test(before))
      || (['mi', 'km', 'cm', 'ft', 'in'].includes(unit?.[0]) && (/^\s*(?:\/|per\b|an?\s+hour\b)/iu.test(after) || /\/(?:hr|hour)$/iu.test(words)))
      || (name === 'duration' && (/\b(?:in|within|next|last|past|previous|upcoming)\s*$/iu.test(before)
        || /^\s*(?:later|ago|past|to|from now|before|after)\b/iu.test(after)))
      || (pair && !/^(?:between|from)\b/iu.test(words) && /\band\b/iu.test(words))
      || (pair && /^(?:at least|at most|over|under|above|below|more than|less than)\b/iu.test(words));
    const want = pair ? { min: nums[0], max: nums[1] } : lower ? { min: nums[0] } : upper ? { max: nums[0] } : { min: nums[0], max: nums[0] };
    const exclusive = /\bor equal(?: to)?$/iu.test(words) ? null : /^(?:under|below|less than|shorter than)\b/iu.test(words) ? { max: true } : /^(?:over|above|more than|longer than)\b/iu.test(words) ? { min: true } : null;
    add('range', name, want, span.start, span.end, { ...(unit ? { unit: unit[0] } : {}), ...(exclusive ? { exclusive } : {}),
      ...(mixedUnits ? { mixedUnits: true } : {}),
      ...(unboundDistance || approx || partialNumber || mixedUnits || (name === 'duration' && durationAlternative(span.start, span.end)) || negated(m.index) || ['yr', 'letters', 'critics'].includes(unit?.[0]) || /\bscoring\s*$/iu.test(before) || (pair && nums[0] > nums[1]) ? { strength: 'proposed' } : {}) });
  });
  // DURATION UNITS (0.10.4): a course, trip or task length in days, weeks or months ("less than 5 weeks", "3 to 6
  // months", "a trip of 7 days", "a 3-month course"), and "a/an/one" as 1 of a unit ("under an hour"). Units as the
  // range module reads them (src/pure/task-range-options.spec.md): day, week, month; hours and minutes keep h and min
  // and are read here only from a number word (a digit is the rule above). A duration is a CONDITION only with a bound
  // ("under", "at most", "or less", "between", "3 to 6"), a length cue before a bare number ("lasting", "takes", "a
  // trip of", "a duration of") or after it ("6 weeks long"), or a hyphened unit before a course or trip noun ("3-month
  // course"). A date or a description is never one: "within 2 weeks", "in 3 days", "3 days ago", "the past week", "a
  // 7-day free trial", "open 7 days a week", "30-day return policy". Where it cannot be told, nothing is emitted.
  // Additive: it runs after every rule above and never takes words another rule holds.
  {
    const DURATION_UNIT = [[/^(?:days?)$/iu, 'day'], [/^(?:weeks?|wks?)$/iu, 'week'], [/^(?:months?)$/iu, 'month'],
      [/^(?:hours?|hrs?)$/iu, 'h'], [/^(?:minutes?|mins?)$/iu, 'min']];
    const durationUnit = word => DURATION_UNIT.find(([pattern]) => pattern.test(word))?.[1] ?? null;
    const unitWords = 'days?|weeks?|wks?|months?|hours?|hrs?|minutes?|mins?';
    const word = `(?:\\d+(?:\\.\\d+)?|a|an|${numbers})`, pairWord = `(?:\\d+(?:\\.\\d+)?|${numbers})`;
    const bounds = 'no longer than|not more than|less than|fewer than|shorter than|under|below|at most|no more than|up to|maximum of|more than|longer than|over|above|at least|no less than|minimum of';
    const subject = 'courses?|programs?|programmes?|class(?:es)?|bootcamps?|trips?|tours?|cruises?|stays?|vacations?|holidays?|internships?|itinerar(?:y|ies)|workshops?|trainings?|specializations?|certificates?';
    const durationPattern = new RegExp(`(?<![\\p{L}\\p{N}.,])(?:(${bounds})\\s+)?(?:(between|from)\\s+)?(${word})(?:\\s*([-–—]|to|and)\\s*(${pairWord}))?([\\s\\u2010-\\u2014-]+)(${unitWords})(?![\\p{L}\\p{N}])(?:\\s+(?:or|and)\\s+(less|under|below|fewer|shorter|lower|more|over|above|up|longer|greater|higher)(?![\\p{L}])(?!\\s+(?:than|to)\\b))?`, 'giu');
    const numberOf = value => /^\d/u.test(value) ? Number(value) : numberWord(value);
    each(durationPattern, m => {
      const [whole, bound, opener, first, joiner, second, separator, unitWord, trail] = m;
      const span = { start: m.index, end: m.index + whole.length };
      if (claimed.some(c => overlap(c, span))) return;
      const unit = durationUnit(unitWord);
      if (!unit) return;
      const lowered = s => s?.toLowerCase();
      const before = prefix(m.index), after = text.slice(span.end, span.end + 40);
      const hyphened = /^[‐-—-]$/u.test(separator);
      // Hours and minutes with a digit belong to the rule above.
      if (['h', 'min'].includes(unit) && /\d/u.test(`${first}${second ?? ''}`)) return;
      // Dates and periods: "in / within / for / every / the next / the past ...", "... ago / old / from now / a week".
      if (/(?:\b(?:in|within|for|every|each|per|after|before|since|until|till|by|than|first|last|final|next|past|coming|following|previous|recent|other|half|and)\s*|[/+\-–—\d]\s*|[.,])$/iu.test(before)) return;
      if (/^\s*(?:\/|(?:a|an|per|each|every)\s+(?:day|night|week|month|year)\b|(?:and\s+)?(?:a\s+)?half\b)/iu.test(after)) return;
      // Another quantity's time: delivery, shipping, processing, a reply, a refund, a warranty, a battery ("Delivery
      // takes three days", "lasts 2 days on battery"); an age ("for babies under 6 months").
      if (/\b(?:deliver(?:y|ed|s)?|ship(?:s|ped|ping|ment)?|dispatch(?:ed|es)?|arriv(?:e|es|al)|process(?:ed|ing)?|turnaround|respon(?:d|ds|se)|repl(?:y|ies)|refunds?|returns?|warrant(?:y|ies)|guarantee|battery)\b[^.;!?]*$/iu.test(before)
        || /\b(?:bab(?:y|ies)|infants?|toddlers?|newborns?|kids?|child(?:ren)?|pupp(?:y|ies)|kittens?|aged?|ages)\s+(?:(?!(?:lasting|lasts|last|takes|taking|runs|running)\b)\S+\s+){0,2}$/iu.test(before)
        || /^\s+on\s+(?:a\s+)?(?:single\s+|full\s+)?(?:battery|charge)\b/iu.test(after)) return;
      if (/^\s+(?:ago|later|earlier|old|of\s+age|away|before|after|from|prior|since|until|till|left|remaining|out|early|late|notice|in\s+advance|behind|overdue|apart|in\s+a\s+row|straight|warranty|guarantee|trials?|free|returns?|refunds?|money|experience|of\s+(?:experience|age|battery|notice)|to\s+(?:ship|deliver|arrive|process|respond|reply|expire|go))\b/iu.test(after)) return;
      // Two units in one amount ("2 days and 3 hours", "1 year 3 months") are not read.
      if (new RegExp(`\\b(?:years?|yrs?|${unitWords})\\s+(?:and\\s+)?$`, 'iu').test(before)
        || new RegExp(`^\\s*(?:,\\s*)?(?:and\\s+)?(?:\\d+(?:\\.\\d+)?|a|an|${numbers})[\\s\\u2010-\\u2014-]+(?:years?|yrs?|${unitWords})\\b`, 'iu').test(after)) return;
      const pair = second !== undefined;
      if (pair && (/^(?:a|an)$/iu.test(first) || bound || trail || hyphened)) return;
      if (pair && lowered(joiner) === 'and' && lowered(opener) !== 'between') return;
      if (pair && lowered(opener) === 'between' && lowered(joiner) !== 'and') return;
      if (!pair && opener) return;
      if (bound && trail) return;
      const a = numberOf(first), b = pair ? numberOf(second) : null;
      if (!Number.isFinite(a) || (pair && (!Number.isFinite(b) || a > b))) return;
      // A length cue before the number ("lasting", "takes", "a trip of", "a duration of") or "long" after it.
      const lengthVerb = /\b(?:lasting|lasts|last|takes|take|taking|runs|run|running)\s+$/iu.test(before);
      const cueBefore = lengthVerb || new RegExp(`\\b(?:duration|length|${subject})\\s+of\\s+$`, 'iu').test(before);
      const longAfter = /^\s+long\b/iu.test(after);
      // "over a week" is as often a preposition ("spread over a week") as a bound: with "a/an" it needs a cue.
      if (/^(?:a|an)$/iu.test(first) && /^(?:over|above|below)$/iu.test(bound ?? '') && !(lengthVerb || longAfter)) return;
      let want, exclusive = null;
      if (pair) want = { min: a, max: b };
      else if (bound) {
        const kind = lowered(bound);
        if (/^(?:less than|fewer than|shorter than|under|below)$/u.test(kind)) { want = { max: a }; exclusive = { max: true }; }
        else if (/^(?:at most|no longer than|not more than|no more than|up to|maximum of)$/u.test(kind)) want = { max: a };
        else if (/^(?:more than|longer than|over|above)$/u.test(kind)) { want = { min: a }; exclusive = { min: true }; }
        else want = { min: a };
      } else if (trail) want = /^(?:less|under|below|fewer|shorter|lower)$/iu.test(trail) ? { max: a } : { min: a };
      else {
        // A bare length: a cue before it, "long" after it, or a hyphened unit before a course or trip noun.
        const nounAfter = hyphened && new RegExp(`^\\s+(?:[\\p{L}]+\\s+)?(?:${subject})(?![\\p{L}])`, 'iu').test(after);
        if (hyphened ? !nounAfter : !(cueBefore || longAfter)) return;
        if (hyphened && /^(?:a|an)$/iu.test(first)) return;
        want = { min: a, max: a };
      }
      // The words run from the bound to the unit, or to the "or less" after it.
      add('range', 'duration', want, span.start, span.end, { unit, ...(exclusive ? { exclusive } : {}),
        ...(durationAlternative(span.start, span.end) ? { strength: 'proposed' } : {}) });
    });
  }

  // Explicit postal cues and valid shapes; five-digit numeric bounds/dates are
  // already claimed, so cannot be silently reinterpreted as ZIP codes.
  each(/\b(?:in|to|under)\s+(?:the\s+)?["“]?([\p{L}][\p{L}'’-]*(?:\s+(?!(?:and|in|to|navigate|filter|extract|list)\b)[\p{L}][\p{L}'’-]*){0,5})["”]?\s+category\b/giu, m => {
    const start = m.index + m[0].indexOf(m[1]);
    add('facet', 'category', clean(m[1]).replace(/['’]s$/u, ''), start, start + m[1].length);
  });
  const placeRole = index => {
    const before = text.slice(0, index);
    if (/\bvia\s*$/iu.test(before)) return 'via';
    if (/→\s*$/u.test(before)) return 'destination';
    if (/\bfrom\s*$/iu.test(before) && /\bto\s+\p{Lu}/u.test(text.slice(index))) return 'origin';
    if (/\bto\s*$/iu.test(before) && /\b[Ff]rom\s+\p{Lu}/u.test(before)) return 'destination';
    return 'location';
  };
  const place = m => {
    // Sentence-initial locatives are grammar, not a city's first token.
    const leading = /^(?:From|To|In|Near|Around|Within)\s+/u.exec(m[0]);
    if (leading) m = { index: m.index + leading[0].length, 0: m[0].slice(leading[0].length) };
    const span = { start: m.index, end: m.index + m[0].length };
    if (claimed.some(c => overlap(c, span))) return;
    const postal = /^\d{5}/u.test(m[0]);
    const placeContext = /\b(?:in|near|to|from|around|within|zip|postcode|postal code)\s*(?:code\s*|:\s*)?$/iu.test(prefix(m.index));
    const topical = /\b(?:war|news|articles?|stories?|reports?|books|book\s+(?:about|on))\b[^.!?;]*\bin\s*$/iu.test(prefix(m.index));
    const role = /^\s*→/u.test(text.slice(span.end)) ? 'origin' : placeRole(m.index);
    add('location', role, clean(m[0]), span.start, span.end, topical || (postal && !placeContext && text.trim() !== m[0]) ? { strength: 'proposed' } : {});
  };
  each(/\b\d{5}(?:-\d{4})?\b|\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]?\d[ABCEGHJ-NPRSTV-Z]\d\b|\b[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}\b/gu, place);
  const regions = [...STATE_CODES, ...PLACE_WORDS].sort((a, b) => b.length - a.length).map(escape).join('|');
  each(new RegExp(`\\b[A-Z][\\p{L}'’-]*(?:[ -][A-Z][\\p{L}'’-]*){0,3},\\s*(?:${regions})\\b`, 'gu'), place);
  for (const name of PLACE_WORDS) each(new RegExp(`\\b${escape(name)}\\b`, 'giu'), m => {
    // Lowercase homographs (turkey, china, etc.) need a location preposition.
    if (/^\s+\p{Lu}[\p{L}'’-]*/u.test(text.slice(m.index + m[0].length))) return;
    if (/\b(?:in|near|to|from|around|within|across)\s+(?:the\s+)?$/iu.test(prefix(m.index))) place(m);
    else if (/^\p{Lu}/u.test(m[0]) && !claimed.some(c => overlap(c, { start: m.index, end: m.index + m[0].length })))
      add('location', placeRole(m.index), clean(m[0]), m.index, m.index + m[0].length, { strength: 'proposed' });
  });
  // Capitalization and route syntax provide candidates, never authority. No
  // city/airport gazetteer or spelling correction is used here.
  const capitalWord = "\\p{Lu}[\\p{L}'’\\-]*";
  const capitalPhrase = `${capitalWord}(?:\\s+${capitalWord}){0,5}(?:\\s*\\([A-Z]{3}\\))?`;
  const nonPlaceTail = /^\s*(?:category|section|page|site|website|homepage|brand|language|button|tab)\b/iu;
  const candidate = (words, start, role) => {
    // A following month is a date boundary, not part of a route endpoint.
    const boundary = words.search(new RegExp(`\\s+(?:${monthPattern})\\b`, 'iu'));
    if (boundary >= 0) words = words.slice(0, boundary);
    const end = start + words.length;
    if (!words || new RegExp(`^(?:${monthPattern})\\b`, 'iu').test(words)
      || nonPlaceTail.test(text.slice(end)) || /^(?:Pick Up|In Stock|In-Person)$/iu.test(words)
      || claimed.some(c => overlap(c, { start, end }))) return;
    // Language names after from/to cannot be distinguished by capitalization.
    // Translation context keeps them as unresolved words, never locations.
    if (/\b(?:translate|translation|dictionary)\b/iu.test(text.slice(0, start))) return;
    add('location', role ?? placeRole(start), clean(words), start, end, { strength: 'proposed' });
  };
  each(new RegExp(`\\b(?:[Ii]n|[Nn]ear|[Ff]rom|[Tt]o|[Vv]ia|[Aa]round|[Ww]ithin|[Ff]or)\\s+(?:the\\s+)?(${capitalPhrase})`, 'gu'), m => {
    if (/^for\b/iu.test(m[0]) && m.index > 0 && !/\b(?:regional|local|news|guides?|destinations?|time|weather|air quality|locations?|cit(?:y|ies)|countr(?:y|ies)|embassy|data)\b/iu.test(prefix(m.index))) return;
    const start = m.index + m[0].lastIndexOf(m[1]);
    candidate(m[1], start);
    // Lists in a locative phrase inherit its advisory location interpretation.
    let at = start + m[1].length, next;
    const continuation = new RegExp(`^\\s*,\\s*(?:and\\s+)?(${capitalPhrase})`, 'u');
    while ((next = continuation.exec(text.slice(at)))) {
      const s = at + next[0].lastIndexOf(next[1]); candidate(next[1], s, 'location'); at += next[0].length;
    }
  });
  each(new RegExp(`(${capitalPhrase})\\s*→\\s*(${capitalPhrase})`, 'gu'), m => {
    candidate(m[1], m.index, 'origin'); candidate(m[2], m.index + m[0].lastIndexOf(m[2]), 'destination');
  });
  each(new RegExp(`(${capitalPhrase})\\s*\\(([A-Z]{3})\\)`, 'gu'), m => candidate(m[0], m.index));

  for (const [name, nouns] of COUNT_NAMES) each(new RegExp(`\\b(\\d+|${Object.keys(NUMBER_WORDS).filter(n => name === 'infants' || !['a', 'an'].includes(n)).join('|')})[ -]+(?:${nouns})\\b`, 'giu'), m => {
    if (claimed.some(c => overlap(c, { start: m.index, end: m.index + m[0].length }))) return;
    const bounded = /\b(?:at least|at most|no more than|no less than|more than|less than|over|under|up to)\s*$/iu.test(prefix(m.index));
    add('count', name, numberWord(m[1]), m.index, m.index + m[0].length, bounded || /(?:[-‐‑–—]|\b(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred)\s+)$/iu.test(prefix(m.index)) ? { strength: 'proposed' } : {});
  });
  each(new RegExp(`\\b(?:party|table)\\s+(?:of|for)\\s+(\\d+|${numbers})\\b`, 'giu'), m => {
    const at = m.index + m[0].lastIndexOf(m[1]);
    if (!claimed.some(c => overlap(c, { start: at, end: at + m[1].length }))) add('count', 'guests', numberWord(m[1]), at, at + m[1].length);
  });

  for (const [name, phrase, normal] of TOGGLES) each(new RegExp(`\\b${phrase}\\b`, 'giu'), m => {
    if (conditions.some(c => c.kind === 'facet' && c.name === 'category' && m.index >= c.span.start && m.index + m[0].length <= c.span.end)) return;
    const opt = optional(m.index), start = opt ? m.index - opt[0].length : m.index;
    const unclearScope = negated(m.index) && /\b(?:and|or)\s+(?:\w+\s+)?$/iu.test(prefix(m.index));
    add('toggle', name, negated(m.index) ? !normal : normal, start, m.index + m[0].length, opt || unclearScope || /\bnot only\s*$/iu.test(prefix(m.index)) ? { strength: 'proposed' } : {});
  });
  // Trip type is an exclusive choice (one way / round trip / multi-city), not
  // an independent yes/no amenity. Keep this representation in every context.
  each(/\bround[ \u2010-\u2014-]trip\b/giu, m => add('facet', 'trip type', 'round trip', m.index, m.index + m[0].length));
  each(/\bpick[ -]?up\b/giu, m => {
    if (/^["”]?\s+section\b/iu.test(text.slice(m.index + m[0].length)) || /\b(?:available|availability)\s+for\s*$/iu.test(prefix(m.index)))
      add('toggle', 'pick up', !negated(m.index), m.index, m.index + m[0].length, { strength: 'proposed' });
  });
  each(/\bused\b/giu, m => { if (negated(m.index)) add('toggle', 'used', false, m.index, m.index + m[0].length); });
  each(/\badd\s+(?:(?:this|the|that)\s+)?(?:[\p{L}-]+\s+){0,4}to\s+(?:the\s+)?(?:cart|basket)\b/giu, m => {
    const target = clean(m[0].replace(/^add\s+/iu, '').replace(/\s+to\s+(?:the\s+)?(?:cart|basket)$/iu, '').replace(/^(?:this|the|that)\s+/iu, ''));
    if (!negated(m.index)) add('act', 'add to cart', true, m.index, m.index + m[0].length, target ? { target } : {});
  });
  each(/\bcompare(?:\s+[^.!?;]+)?/giu, m => {
    const target = clean(m[0].replace(/^compare\s*/iu, '').replace(/^the\s+/iu, ''));
    if (!negated(m.index)) add('act', 'compare', true, m.index, m.index + m[0].length, target ? { target } : {});
  });
  each(/\b(?:reserve it|book it)\b/giu, m => { if (!negated(m.index)) add('act', m[0].toLowerCase(), true, m.index, m.index + m[0].length); });
  // Closed color/material vocabulary; proper-noun compounds remain object words.
  each(new RegExp(`\\b(${COLORS.join('|')})\\b`, 'giu'), m => {
    if (claimed.some(c => overlap(c, { start: m.index, end: m.index + m[0].length })) || (/^[A-Z]/u.test(m[0]) && /^\s+[A-Z][a-z]+/u.test(text.slice(m.index + m[0].length))) || negated(m.index)) return;
    const opt = optional(m.index);
    add('facet', 'color', m[1].toLowerCase(), opt ? m.index - opt[0].length : m.index, m.index + m[0].length, opt ? { strength: 'proposed' } : {});
  });
  each(/\bsize\s+(small|medium|large|extra large|XS|XL|XXL)\b/giu, m => add('facet', 'size', m[1].toLowerCase(), m.index, m.index + m[0].length));
  each(/\b(?:leather|cotton|wool|linen|silk|polyester)\b/giu, m => { if (!negated(m.index)) add('facet', 'material', m[0].toLowerCase(), m.index, m.index + m[0].length); });
  // Explicit output cardinality is separate from input counts (adults, rooms,
  // tickets, etc.). Restrict interpretation to a requested result noun or an
  // adjacent compiled superlative; unsupported cardinality remains unparsed.
  const answerNumbers = Object.keys(NUMBER_WORDS).filter(n => !['a', 'an'].includes(n)).join('|');
  each(new RegExp(`\\b(\\d+|${answerNumbers})\\b`, 'giu'), m => {
    const start = m.index, end = start + m[0].length;
    if (claimed.some(c => overlap(c, { start, end }))) return;
    const before = prefix(start), after = text.slice(end);
    const directRequest = /\b(?:list|show|display|find|give|provide|return|select|pick|choose)\s+(?:me\s+)?(?:(?:the|exactly|first|top)\s+)*$/iu.exec(before);
    const adjacentSort = conditions.some(c => c.kind === 'sort' && /^\s+$/u.test(text.slice(end, c.span.start)) && c.span.start > end);
    const member = new RegExp(`^\\s+(?:${ANSWER_MEMBER_NOUNS.join('|')})\\b`, 'iu').test(after);
    if (!(directRequest && (member || adjacentSort))) return;
    const want = numberWord(m[1]);
    // Partial quantities such as 2-3, 3.5, 3,000, and 'twenty one' never
    // authorize a smaller exact count.
    if (!Number.isSafeInteger(want) || want < 1 || /[\d.,+−–—-]\s*$/u.test(before)
      || /^\s*[-–—.,+]\s*\d/u.test(after) || /^\s+(?:or|to)\s+(?:\d|one\b|two\b|three\b)/iu.test(after)) return;
    const requestAt = start - before.length + directRequest.index;
    add('answer-count', 'answers', want, start, end, negated(requestAt) || optional(requestAt) ? { strength: 'proposed' } : {});
  });

  // FGAPS: the counted-list and exhaustion cues (src/pure/finish-gaps.mjs) as
  // typed conditions, so the ▸ line shows them as it shows every typed
  // condition and a finish may be refused against them. A span another typed
  // condition already owns is not re-claimed (a date's "three days", a
  // count's "2 adults"); a sort or a pick orders the feed but never owns its
  // end, so the oldest ask keeps its exhaustion cue beside them.
  {
    const gaps = finishGaps({ op: 'compileCues', text });
    const owned = (span, except = []) => conditions.some(c => !except.includes(c.kind)
      && c.span.start < span.end && c.span.end > span.start);
    if (gaps.listCount && !owned(gaps.listCount.span)) {
      // READSCOPE (src/pure/task-read-scope.mjs): a counted front a question asks one aggregate over ("in the top 20")
      // is the set the answer rests on, added in the counted list's place, on its span and with its N.
      const span = gaps.listCount.span;
      const set = compileReadScopes(text, { recordWords: ANSWER_MEMBER_NOUNS })
        .find(one => one.span.start === span.start && one.span.end === span.end && one.want === gaps.listCount.want);
      if (set) add('scope', 'records', set.want, span.start, span.end, { rule: 'read-scope', scopeMode: set.mode });
      else add('listCount', 'items', gaps.listCount.want, span.start, span.end);
    }
    if (gaps.exhaustion && !owned(gaps.exhaustion.span, ['sort', 'pick'])) {
      add('exhaustion', 'list', true, gaps.exhaustion.span.start, gaps.exhaustion.span.end);
    }
  }

  const attributes = SHOW_ATTRIBUTES.map(escape).join('|');
  const showDetail = (m, inheritedStrength) => {
    const start = m.index + m[0].lastIndexOf(m[1]), end = start + m[1].length;
    if (claimed.some(c => overlap(c, { start, end }))) return;
    add('show', m[1].toLowerCase(), true, start, end, inheritedStrength === 'proposed' || negated(m.index) || optional(m.index) ? { strength: 'proposed' } : {});
  };
  each(new RegExp(`\\b(?:show|display|view|tell|give|provide|report)\\s+(?:me\\s+)?(?:(?:the|its|their)\\s+)?(${attributes})\\b`, 'giu'), showDetail);
  each(new RegExp(`\\b(?:with|including)\\s+(?:its|their)\\s+(${attributes})\\b`, 'giu'), showDetail);
  // A coordinated detail inherits only a preceding explicit show request.
  each(new RegExp(`\\b(?:and|along with)\\s+(?:(?:the|its|their)\\s+)?(${attributes})\\b`, 'giu'), m => {
    const preceding = conditions.find(c => c.kind === 'show' && c.span.end <= m.index && /^\s*$/u.test(text.slice(c.span.end, m.index)));
    if (preceding) showDetail(m, preceding.strength);
  });

  // A non-procedural modifier plus a subject tail is one content term even
  // when the tail can also name output (for example, rules or deadlines).
  // This class deliberately excludes plain output pairs such as publication
  // dates, whose tail remains an open cue below.
  each(/(?=(\b([\p{L}][\p{L}'’-]*)\s+([\p{L}][\p{L}'’-]*)\b))/giu, m => {
    const modifier = m[2].toLowerCase();
    const tail = m[3].toLowerCase();
    const end = m.index + m[1].length;
    if (DISTINCTIVE_COMPOUND_TAILS.has(tail)
      && !WORDS_TASK_NOISE.has(modifier)
      && !wordsFallbackExcluded(modifier) && !wordsFallbackOpenCue(modifier)
      && !claimed.some(span => overlap(span, { start: m.index, end }))) {
      add('words', 'words', m[1], m.index, end, { strength: 'proposed' });
    }
  });

  // A quoted phrase is an explicit content term even when its individual words
  // would otherwise look like an instruction or generic page noun.  Retain it
  // as one exact advisory condition rather than leaking its pieces.
  const quoted = span => quotedPhrases.some(phrase => span.start >= phrase.start && span.end <= phrase.end);
  const residual = [];
  each(/[\p{L}\p{N}]+(?:[.'’-][\p{L}\p{N}]+)*/gu, m => {
    const span = { start: m.index, end: m.index + m[0].length };
    const word = m[0].toLowerCase();
    const instructionWord = WORDS_INSTRUCTION_WORDS.has(fallbackRoot(word));
    const titleToken = /^\p{Lu}[\p{L}\p{N}'’-]*$/u.test(m[0]);
    const titleLead = /(?:\p{Lu}[\p{L}\p{N}'’-]*\s+)+$/u.exec(text.slice(0, m.index))?.[0] ?? '';
    const titleLeadWords = titleLead.trim().split(/\s+/u).filter(Boolean).map(part => part.toLowerCase());
    const titleLeadWord = titleLeadWords[0] ?? '';
    const titleFollows = /^\s+\p{Lu}[\p{L}\p{N}'’-]*/u.test(text.slice(span.end));
    const titleEntity = /^[A-Z]{2,}$/u.test(m[0]) || titleToken
      && (titleFollows || titleLead)
      && (!WORDS_INSTRUCTION_WORDS.has(fallbackRoot(titleLeadWord))
        || titleFollows && !TASK_STOP_WORDS.has(word)
        || titleLeadWords.length > 1 && !titleLeadWords.slice(1).some(part => TASK_STOP_WORDS.has(fallbackRoot(part))));
    if (quoted(span) || excludedWords(span) || WORDS_TASK_NOISE.has(word)) return;
    if ((TASK_STOP_WORDS.has(word) && !wordsFallbackOpenCue(word))
      || instructionWord
      || wordsFallbackExcluded(word) && !wordsFallbackOpenCue(word) && !titleEntity
      || claimed.some(c => span.start >= c.start && span.end <= c.end)) return;
    residual.push({ words: m[0], span });
  });
  const unparsed = [], groups = [];
  let group;
  for (const part of residual) {
    if (UNPARSED_CUES.has(part.words.toLowerCase()) || wordsFallbackOpenCue(part.words.toLowerCase())
      || part.words.toLowerCase().split(/[-’']/u).some(word => TASK_COUNT_CUES.has(word) || TASK_DETAIL_CUES.has(word))
      || /^\d/u.test(part.words)) { unparsed.push(part); if (group) groups.push(group); group = null; continue; }
    if (group && /^\s+$/u.test(text.slice(group.end, part.span.start))
      && !pathSpans.some(path => overlap(path, { start: group.end, end: part.span.start }))) group.end = part.span.end;
    else { if (group) groups.push(group); group = { ...part.span }; }
  }
  if (group) groups.push(group);
  for (const span of groups) add('words', 'words', text.slice(span.start, span.end), span.start, span.end, { strength: 'proposed' });
  for (const span of quotedPhrases) {
    if (conditions.some(c => c.kind !== 'words' && c.span.start <= span.start && c.span.end >= span.end)) continue;
    add('words', 'words', text.slice(span.start, span.end), span.start, span.end, { strength: 'proposed' });
  }
  conditions.sort((a, b) => a.span.start - b.span.start || a.span.end - b.span.end || a.kind.localeCompare(b.kind));
  conditions.forEach((c, i) => { c.id = `c${i + 1}`; });
  const cues = [];
  for (const [kind, re] of [['superlative', /\b\w+(?:est)\b|\b(?:most|least|highest|lowest)\s+\w+\b/giu],
    ['date', /\b(?:today|tomorrow|next|\d{4}-\d{2}-\d{2})\b/giu], ['zip', /\b\d{5}(?:-\d{4})?\b/gu],
    ['unit', new RegExp(`(?:[$€£¥]\\s*\\d[\\d,]*(?:\\.\\d+)?|\\b\\d+(?:\\.\\d+)?\\s*(?:${unitPattern}))`, 'giu')]]) {
    each(re, m => { if (!pathSpans.some(path => overlap(path, { start: m.index, end: m.index + m[0].length }))
      && !conditions.some(c => c.kind !== 'words' && m.index >= c.span.start && m.index + m[0].length <= c.span.end)) cues.push({ kind, words: m[0], span: { start: m.index, end: m.index + m[0].length } }); });
  }
  return { schema: TASK_SCHEMA, text: input, today, conditions, unparsed, cues };
}
