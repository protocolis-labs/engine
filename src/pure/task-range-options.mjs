// NUMERIC REACH (0.10.4 candidate): a task's number against a page's labelled ranges and thresholds.
// One compiled range condition of the task ("less than 5 weeks", "4.5 stars or higher") and the page's filter groups
// ("1-4 Weeks", "4 Stars & Up") give the options of the one group about the same quantity whose whole range lies inside
// the condition's range, or the one looser option that only narrows the list (`partial`), or nothing with its reason.
// Pure: JSON in, JSON out. No page read, model, clock or state. Unknown is silent. Spec: task-range-options.spec.md.

// The condition's name gives its quantity; any other name is not judged.
const QUANTITY = Object.freeze({ price: 'price', salary: 'salary', rating: 'rating', duration: 'duration', distance: 'distance',
  mileage: 'mileage', 'publication year': 'year', size: 'size', 'screen size': 'size', area: 'area', weight: 'weight' });
// Units: [family, factor to the family's base]. Conversions happen only inside a family, by these exact factors.
// `time` is minutes (60 a hour, 24 hours a day, 7 days a week); `months` is months (12 a year). A month is not a whole
// number of weeks, so the two families never meet.
const UNIT = Object.freeze({
  USD: ['cur:USD', 1], EUR: ['cur:EUR', 1], GBP: ['cur:GBP', 1], CAD: ['cur:CAD', 1], JPY: ['cur:JPY', 1],
  stars: ['stars', 1],
  min: ['time', 1], minute: ['time', 1], h: ['time', 60], hour: ['time', 60], d: ['time', 1440], day: ['time', 1440],
  wk: ['time', 10080], week: ['time', 10080], mo: ['months', 1], month: ['months', 1], yr: ['months', 12],
  year: ['year', 1], mi: ['mi', 1], km: ['km', 1], in: ['in', 1], 'sq ft': ['sqft', 1], kg: ['kg', 1], lb: ['lb', 1],
  reviews: ['reviews', 1],
});
const FAMILY_QUANTITIES = Object.freeze({ stars: ['rating'], time: ['duration'], months: ['duration'], year: ['year'],
  mi: ['distance', 'mileage'], km: ['distance', 'mileage'], in: ['size'], sqft: ['area'], kg: ['weight'], lb: ['weight'], reviews: ['reviews'] });
const quantitiesOf = family => family.startsWith('cur:') ? ['price', 'salary'] : FAMILY_QUANTITIES[family] ?? [];
// A group's title names a quantity by these words. "Reviews" alone names none: Amazon's "Customer Reviews" is a star
// filter, a "Reviews" count filter is not; the options' own units decide. "Size" alone names none.
const TITLE = [
  ['price', /(?<![\p{L}])(?:prices?|pricing|cost|budget|fees?|tuition|preis|prix|precio)(?![\p{L}])/u],
  ['salary', /(?<![\p{L}])(?:salary|pay|wages?|compensation)(?![\p{L}])/u],
  ['rating', /(?<![\p{L}])(?:ratings?|rated|stars?)(?![\p{L}])/u],
  ['duration', /(?<![\p{L}])(?:duration|length|time to complete|hours to complete|(?:total|cook|cooking|prep|preparation) time|length of stay)(?![\p{L}])/u],
  ['distance', /(?<![\p{L}])(?:distance|radius)(?![\p{L}])/u],
  ['mileage', /(?<![\p{L}])(?:mileage|odometer)(?![\p{L}])/u],
  ['year', /(?<![\p{L}])(?:year|model year|release year|publication year|published|decade)(?![\p{L}])/u],
  ['size', /(?<![\p{L}])(?:screen size|display size|screen)(?![\p{L}])/u],
  ['area', /(?<![\p{L}])(?:square feet|sq\.? ?ft|area)(?![\p{L}])/u],
  ['weight', /(?<![\p{L}])weight(?![\p{L}])/u],
  ['reviews', /(?<![\p{L}])(?:number of reviews|review count|reviews count)(?![\p{L}])/u],
];
const CURRENCY_SIGN = Object.freeze({ $: 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', usd: 'USD', eur: 'EUR', gbp: 'GBP', cad: 'CAD', jpy: 'JPY',
  dollar: 'USD', dollars: 'USD', euro: 'EUR', euros: 'EUR' });
const UNIT_WORD = [
  [/^(?:minutes?|mins?)$/u, 'min'], [/^(?:hours?|hrs?|h)$/u, 'h'], [/^days?$/u, 'd'], [/^(?:weeks?|wks?)$/u, 'wk'],
  [/^(?:months?|mos?)$/u, 'mo'], [/^(?:years?|yrs?)$/u, 'yr'], [/^stars?$/u, 'stars'], [/^(?:miles?|mi)$/u, 'mi'],
  [/^(?:km|kilomet(?:er|re)s?)$/u, 'km'], [/^(?:inches|inch|in|")$/u, 'in'], [/^(?:sq\.? ?ft|square feet)$/u, 'sq ft'],
  [/^kg$/u, 'kg'], [/^(?:lbs?|pounds?)$/u, 'lb'], [/^(?:reviews?|ratings?)$/u, 'reviews'],
];
const UNIT_PATTERN = '(?:minutes?|mins?|miles?|mi|hours?|hrs?|h|days?|weeks?|wks?|months?|mos?|years?|yrs?|stars?|km|kilomet(?:er|re)s?|inches|inch|in|"|sq\\.? ?ft|square feet|kg|lbs?|pounds?|reviews?|ratings?|usd|eur|gbp|cad|jpy|dollars?|euros?|[$€£¥])';
const AMOUNT = new RegExp(`(?:([$€£¥])|(usd|eur|gbp|cad|jpy)\\s)?\\s*(\\d[\\d.,]*\\d|\\d)(\\s*k(?![\\p{L}]))?(\\s*\\+)?(?:\\s*(${UNIT_PATTERN})(?![\\p{L}]))?`, 'gu');
const unitOfWord = word => {
  if (!word) return null;
  if (Object.hasOwn(CURRENCY_SIGN, word)) return CURRENCY_SIGN[word];
  for (const [pattern, unit] of UNIT_WORD) if (pattern.test(word)) return unit;
  return null;
};

// Numbers. A label's figures are read by the group's own style: a decimal comma or point-grouped thousands anywhere in
// the group make it European; a decimal point or comma-grouped thousands with decimals make it English; both is unknown.
// "1,000" is a thousand (English) unless the group is European; "1.000" is a thousand only in a European group, else
// unknown (it is "one" in English). Anything else unread is unknown.
const STYLE = {
  europe: [/^\d{1,3}(?:\.\d{3})+,\d+$/u, /^\d+,\d{1,2}$/u, /^\d{1,3}(?:\.\d{3}){2,}$/u],
  english: [/^\d{1,3}(?:,\d{3})+\.\d+$/u, /^\d+\.(?:\d{1,2}|\d{4,})$/u, /^\d{1,3}(?:,\d{3}){2,}$/u],
};
const styleOf = raws => {
  const europe = raws.some(raw => STYLE.europe.some(pattern => pattern.test(raw)));
  const english = raws.some(raw => STYLE.english.some(pattern => pattern.test(raw)));
  return europe && english ? 'mixed' : europe ? 'europe' : english ? 'english' : null;
};
const readNumber = (raw, style) => {
  if (/^\d+$/u.test(raw)) return Number(raw);
  if (/^\d{1,3}(?:,\d{3})+$/u.test(raw)) return style === 'europe' ? null : Number(raw.replace(/,/gu, ''));
  if (/^\d{1,3}(?:,\d{3})+\.\d+$/u.test(raw)) return style === 'europe' ? null : Number(raw.replace(/,/gu, ''));
  if (/^\d{1,3}\.\d{3}$/u.test(raw)) return style === 'europe' ? Number(raw.replace('.', '')) : null;
  if (/^\d{1,3}(?:\.\d{3}){2,}$/u.test(raw) || /^\d{1,3}(?:\.\d{3})+,\d+$/u.test(raw)) return style === 'english' ? null : Number(raw.replace(/\./gu, '').replace(',', '.'));
  if (/^\d+\.\d+$/u.test(raw)) return style === 'europe' ? null : Number(raw);
  if (/^\d+,\d+$/u.test(raw)) return style === 'english' ? null : Number(raw.replace(',', '.'));
  return null;
};
// A condition whose words hold a figure the compiler cannot have read right ("1.000 €" read as 1, "4,5 stars" as 45).
const CONDITION_FIGURE_DOUBT = /\d\.\d{3}(?![\d.,])|\d,\d{1,2}(?!\d)/u;

// One label as a skeleton of forms around its amounts.
const labelText = label => String(label ?? '').normalize('NFKC').toLowerCase()
  .replace(/\s*\((?:\d[\d.,]*)\)\s*$/u, '')
  .replace(/★+/gu, stars => ` ${stars.length} stars `).replace(/[☆✩]/gu, ' ')
  .replace(/[‐-―−]/gu, '-').replace(/[″“”]/gu, '"')
  .replace(/(?<![\p{L}])(?:an?|one)\s+(minute|hour|day|week|month|year|mile)(?![\p{L}])/gu, '1 $1')
  .replace(/\s+/gu, ' ').trim();
const FORMS = [
  [/^#$/u, 'point'],
  [/^#\+$/u, 'min'],
  [/^(?:under|less than|below|fewer than|shorter than|lower than|<)\s?#$/u, 'max-open'],
  [/^before\s?#$/u, 'max-open'],
  [/^(?:up to|within|at most|max(?:imum)?|no more than|≤|<=)\s?#$/u, 'max'],
  [/^# (?:and|or) (?:under|below|less|lower|fewer|shorter|older|earlier)$/u, 'max'],
  [/^(?:over|more than|above|greater than|longer than|>|after|newer than|later than)\s?#$/u, 'min-open'],
  [/^(?:at least|min(?:imum)?|from|no less than|≥|>=)\s?#$/u, 'min'],
  [/^# (?:and|or) (?:up|above|over|more|higher|greater|newer|later|longer)$/u, 'min'],
  [/^(?:between |from )?# (?:-|to|and) #$/u, 'between'],
];
function parseLabel(label) {
  const text = labelText(label);
  const tokens = [];
  const skeleton = text.replace(AMOUNT, (whole, sign, code, raw, kilo, plus, unitWord) => {
    tokens.push({ raw, kilo: Boolean(kilo), unit: unitOfWord(sign ?? code ?? unitWord ?? null) });
    return plus ? ' #+ ' : ' # ';
  }).replace(/&/gu, ' and ').replace(/\s*-\s*/gu, ' - ').replace(/\s+/gu, ' ').replace(/^[\s:,.]+|[\s:,.]+$/gu, '').replace(/# \+/gu, '#+');
  const form = tokens.length ? FORMS.find(([pattern]) => pattern.test(skeleton))?.[1] ?? null : null;
  return { tokens, form: form && (form === 'between') === (tokens.length === 2) ? form : null };
}

// Intervals in a family's base unit: { lo, loOpen, hi, hiOpen }. An absent side is the quantity's floor (0, closed;
// a year has none) or no ceiling. Years are whole: an open year bound is the next whole year, closed.
const interval = (lo, loOpen, hi, hiOpen, whole) => {
  if (whole) {
    if (loOpen && Number.isFinite(lo)) { lo = Math.floor(lo) + 1; loOpen = false; }
    if (hiOpen && Number.isFinite(hi)) { hi = Math.ceil(hi) - 1; hiOpen = false; }
  }
  return { lo, loOpen: lo === -Infinity ? true : loOpen, hi, hiOpen: hi === Infinity ? true : hiOpen };
};
const inside = (outer, inner) => (inner.lo > outer.lo || (inner.lo === outer.lo && (!outer.loOpen || inner.loOpen)))
  && (inner.hi < outer.hi || (inner.hi === outer.hi && (!outer.hiOpen || inner.hiOpen)));
const covers = (task, parts, whole) => {
  const sorted = [...parts].sort((a, b) => a.lo - b.lo || Number(a.loOpen) - Number(b.loOpen));
  if (!sorted.length || sorted[0].lo !== task.lo || (sorted[0].loOpen && !task.loOpen)) return false;
  let reach = { hi: sorted[0].hi, hiOpen: sorted[0].hiOpen };
  for (const part of sorted.slice(1)) {
    const joins = part.lo < reach.hi || (part.lo === reach.hi && !(part.loOpen && reach.hiOpen)) || (whole && part.lo <= reach.hi + 1);
    if (!joins) return false;
    if (part.hi > reach.hi || (part.hi === reach.hi && !part.hiOpen)) reach = { hi: part.hi, hiOpen: part.hiOpen };
  }
  return reach.hi === task.hi && (!reach.hiOpen || task.hiOpen);
};

const none = reason => ({ options: [], reason });
const finite = value => typeof value === 'number' && Number.isFinite(value);

// (The words of another window of time or money: a delivery, a posting date, a warranty, an age, a return, a trial.)
const OTHER_WINDOW = /\b(?:delivery|shipping|posted|date|warrant(?:y|ies)|age|ages|returns?|trials?)\b/u;
// Is this group about the condition's quantity? '' when it is, else the reason it is not (or cannot be told).
function sameQuantity(quantity, group, parsed) {
  const families = new Set(parsed.flatMap(option => option.tokens.map(token => token.unit && UNIT[token.unit]?.[0]).filter(Boolean)));
  const titles = TITLE.filter(([, pattern]) => pattern.test(String(group.title ?? '').normalize('NFKC').toLowerCase())).map(([name]) => name);
  const title = titles.length > 1 ? 'ambiguous' : titles[0] ?? null;
  // A time unit alone also describes age, delivery, warranty and trial windows.
  // Require a duration title, and let an explicitly different time quantity win.
  if (quantity === 'duration') {
    const text = String(group.title ?? '').normalize('NFKC').toLowerCase();
    if (OTHER_WINDOW.test(text)) return 'other-quantity';
    if (title !== 'duration') return title ? 'other-quantity' : 'quantity-not-told';
  }
  if (families.size) {
    if ([...families].some(family => !quantitiesOf(family).includes(quantity))) return 'other-quantity';
    return title && title !== quantity ? 'other-quantity' : '';
  }
  return title === quantity ? '' : title ? 'other-quantity' : 'quantity-not-told';
}

/**
 * taskRangeOptions({ condition, groups }) → see task-range-options.spec.md.
 * condition: { kind: 'range', name, want: { min?, max? }, unit?, exclusive?: { min?, max? }, words?, mixedUnits? }
 * groups: [{ title, options: [{ label, applied: true | false | null }] }]
 */
export function taskRangeOptions(input) {
  const condition = input?.condition, groups = input?.groups;
  if (!condition || typeof condition !== 'object' || (condition.kind !== undefined && condition.kind !== 'range') || !Array.isArray(groups)) return none('bad-input');
  const want = condition.want;
  if (!want || typeof want !== 'object' || (!finite(want.min) && !finite(want.max)) || (want.min !== undefined && !finite(want.min))
    || (want.max !== undefined && !finite(want.max)) || (finite(want.min) && finite(want.max) && want.min > want.max)) return none('bad-input');
  const name = String(condition.name ?? '').toLowerCase();
  const quantity = Object.hasOwn(QUANTITY, name) ? QUANTITY[name] : null;
  if (!quantity) return none('quantity-unknown');
  if (condition.mixedUnits === true) return none('condition-mixed-units');
  if (typeof condition.words === 'string' && CONDITION_FIGURE_DOUBT.test(condition.words)) return none('condition-number-ambiguous');
  // The condition's unit: its own, else the quantity's only one (stars for a rating, the calendar year for a year).
  let unit = condition.unit ?? null;
  if (unit === 'year' && quantity === 'duration') unit = 'yr';
  if (unit === null && quantity === 'rating') {
    if ([want.min, want.max].some(value => finite(value) && value > 5)) return none('rating-scale-unknown');
    unit = 'stars';
  }
  if (unit === null && quantity === 'year') unit = 'year';
  if (unit !== null && (typeof unit !== 'string' || !Object.hasOwn(UNIT, unit))) return none('unit-unknown');
  if (unit !== null && !quantitiesOf(UNIT[unit][0]).includes(quantity)) return none('unit-unknown');
  const valid = groups.filter(group => group && typeof group.title === 'string' && Array.isArray(group.options) && group.options.length <= 256);
  if (!valid.length) return none('no-group');
  const judged = valid.map(group => judge(group, quantity, unit, condition));
  const about = judged.filter(answer => answer.reason !== 'other-quantity' && answer.reason !== 'quantity-not-told' && answer.reason !== 'no-number');
  if (about.length > 1) return none('two-groups');
  if (about.length === 1) return about[0];
  if (judged.length === 1) return judged[0].reason === 'no-number' ? none('no-option-read') : judged[0];
  return none('no-group');
}

function judge(group, quantity, unit, condition) {
  const options = group.options.filter(option => option && typeof option.label === 'string' && option.label.length <= 120);
  const parsed = options.map(option => ({ label: option.label, applied: option.applied === true ? true : option.applied === false ? false : null, ...parseLabel(option.label) }));
  if (!parsed.some(option => option.tokens.length)) return none('no-number');
  const reason = sameQuantity(quantity, group, parsed);
  if (reason) return none(reason);
  const style = styleOf(parsed.flatMap(option => option.tokens.map(token => token.raw)));
  if (style === 'mixed') return none('number-format-ambiguous');
  for (const option of parsed) for (const token of option.tokens) {
    const value = readNumber(token.raw, style);
    if (value === null) return none('number-format-ambiguous');
    token.value = token.kilo ? value * 1000 : value;
  }
  // Currency: never converted. The group's signs must be the condition's; a group without any must name it in its title.
  const groupUnits = new Set(parsed.flatMap(option => option.tokens.map(token => token.unit).filter(Boolean)));
  const currencies = [...groupUnits].filter(name => UNIT[name][0].startsWith('cur:'));
  const titleText = String(group.title).normalize('NFKC').toLowerCase();
  const titleCurrency = [...new Set([...titleText.matchAll(/[$€£¥]|(?<![\p{L}])(?:usd|eur|gbp|cad|jpy)(?![\p{L}])/gu)].map(hit => CURRENCY_SIGN[hit[0]]))];
  if (['price', 'salary'].includes(quantity)) {
    const seen = [...new Set([...currencies, ...titleCurrency])];
    if (seen.length > 1 || (unit !== null && seen.length === 1 && seen[0] !== unit)) return none('currency-mismatch');
    if (unit !== null && seen.length === 0) return none('currency-unknown');
    if (unit === null && seen.length === 1) unit = seen[0];
  }
  // A rating read without stars on the page is on a five-star scale only when every figure of the group is at most 5.
  if (quantity === 'rating' && !groupUnits.has('stars') && parsed.some(option => option.tokens.some(token => token.value > 5))) return none('rating-scale-unknown');
  const whole = quantity === 'year';
  const [family, factor] = unit === null ? [null, 1] : UNIT[unit];
  const floor = whole ? -Infinity : 0;
  const exclusive = condition.exclusive ?? {};
  const task = interval(finite(condition.want.min) ? condition.want.min * factor : floor, finite(condition.want.min) ? exclusive.min === true : floor === -Infinity,
    finite(condition.want.max) ? condition.want.max * factor : Infinity, finite(condition.want.max) ? exclusive.max === true : true, whole);
  // One unit for the group's figures without one: the label's only unit, else the group's only unit, else (a group
  // with no unit at all) the condition's.
  const read = [], incomparable = [];
  for (const option of parsed) {
    if (!option.form) continue;
    const labelUnits = new Set(option.tokens.map(token => token.unit).filter(Boolean));
    const fallback = labelUnits.size === 1 ? [...labelUnits][0] : labelUnits.size === 0 && groupUnits.size === 1 ? [...groupUnits][0] : null;
    if (labelUnits.size === 0 && groupUnits.size > 1) continue;
    const units = option.tokens.map(token => token.unit ?? fallback ?? (groupUnits.size === 0 ? unit : null));
    if (units.some(name => name === null && groupUnits.size > 0)) continue;
    const families = new Set(units.map(name => name === null ? family : UNIT[name][0]));
    if (families.size !== 1) continue;
    if ([...families][0] !== family) { incomparable.push(option.label); continue; }
    const values = option.tokens.map((token, index) => token.value * (units[index] === null ? 1 : UNIT[units[index]][1]));
    const [a, b] = values;
    const range = { point: interval(a, false, a, false, whole), min: interval(a, false, Infinity, true, whole),
      'min-open': interval(a, true, Infinity, true, whole), max: interval(floor, floor === -Infinity, a, false, whole),
      'max-open': interval(floor, floor === -Infinity, a, true, whole), between: b >= a ? interval(a, false, b, false, whole) : null }[option.form];
    if (!range) continue;
    // A bare star count ("4 stars") reads as the point 4 or the band from 4 up to 5; it must hold both ways.
    const band = option.form === 'point' && quantity === 'rating' ? interval(a, false, a + 1, true, false) : null;
    read.push({ option, range, band });
  }
  if (!read.length) return none(incomparable.length ? 'incomparable-unit' : 'no-option-read');
  let chosen = read.filter(entry => inside(task, entry.range) && (!entry.band || inside(task, entry.band)));
  // Keep every inside option: a multi-choice call must carry the whole selected set.
  let partial = false;
  if (!chosen.length) {
    // Nothing inside: the one tightest option that holds the whole task range narrows the list without satisfying it.
    const wider = read.filter(entry => inside(entry.range, task));
    const tightest = wider.filter(entry => wider.every(other => inside(other.range, entry.range)));
    if (!wider.length) return none('no-option-inside');
    if (tightest.length !== 1) return none('ambiguous-partial');
    chosen = tightest; partial = true;
  }
  const states = chosen.map(entry => entry.option.applied);
  return {
    group: group.title, quantity,
    options: chosen.map(entry => ({ label: entry.option.label, applied: entry.option.applied })),
    partial,
    narrower: partial ? false : !covers(task, chosen.map(entry => entry.range), whole),
    applied: states.includes(true) ? true : states.every(state => state === false) ? false : null,
    incomparable,
  };
}

// CONDLINE (0.10.4): one LINE of a page against a range condition. A record's own page has no filter control for the
// task's range; it states the value in a line of its own ("Approx. 4 hours to complete", "$39.99", "Rated 4.8 out of 5").
// The line is read as a group of its own by the rules above: its words are the title that names the quantity, and each
// figure it holds (with its sign or unit) is one option. It states the condition's value when EVERY figure it holds
// lies inside the wanted range (never the looser `partial`): the same units, conversions, currency and number rules.
// A line is held to more than a group's labels are, because nothing on it says it is a filter:
//  - it names the quantity by the title words above, or holds nothing but its figures ("$39.99", "4.8 stars"): a figure
//    among other words that do not name the quantity ("Save $10 today") is `quantity-not-told`. A NAMED LIMIT (main's
//    ruling, 17 Nov 2026): for a rating, "stars" is both the unit and a title word, so a short line with an in-range
//    star figure is held whatever its other words say ("5-star hotel", "Lesson 4.8 stars left");
//  - the words of another window (a delivery, a posting date, a warranty, a return) make it `other-quantity`, whatever
//    the quantity (a group's title is asked this only for a duration);
//  - a quantity with no unit to fall back on (all but a rating and a calendar year) carries a unit on the line: `no-unit`;
//  - a rating's figures are all at most 5 (a share or a count beside the stars is `rating-scale-unknown`);
//  - at most 120 characters and six figures (`no-line`); no figure at all is `no-number`.
// taskRangeLine({ condition, line }) answers { inside: true } or { inside: false, reason }.
const LINE_LENGTH = 120, LINE_FIGURES = 6;
export function taskRangeLine(input) {
  const off = reason => ({ inside: false, reason });
  if (typeof input?.line !== 'string') return off('no-line');
  const text = labelText(input.line);
  if (!text || text.length > LINE_LENGTH) return off('no-line');
  const figures = [...text.matchAll(AMOUNT)].map(hit => hit[0].trim()).filter(Boolean);
  if (figures.length > LINE_FIGURES) return off('no-line');
  const answer = taskRangeOptions({ condition: input.condition, groups: [{ title: text, options: figures.map(label => ({ label, applied: null })) }] });
  if (answer.reason === 'bad-input' || answer.reason === 'quantity-unknown') return off(answer.reason);
  if (figures.length === 0) return off('no-number');
  if (OTHER_WINDOW.test(text)) return off('other-quantity');
  if (answer.reason) return off(answer.reason === 'no-option-read' ? 'no-number' : answer.reason);
  if (answer.partial !== false || answer.options.length !== figures.length) return off('no-option-inside');
  const tokens = parseLabel(text).tokens;
  if (!TITLE.some(([name, pattern]) => name === answer.quantity && pattern.test(text)) && /\p{L}/u.test(text.replace(AMOUNT, ' '))) return off('quantity-not-told');
  if (!['rating', 'year'].includes(answer.quantity) && !tokens.some(token => token.unit !== null)) return off('no-unit');
  const style = styleOf(tokens.map(token => token.raw));
  if (answer.quantity === 'rating' && tokens.some(token => !(readNumber(token.raw, style) * (token.kilo ? 1000 : 1) <= 5))) return off('rating-scale-unknown');
  return { inside: true };
}

// The page's lines for the conditions no control holds. `conditions`: [{ condition, held? }] (at most 8; `held: true`
// when a control on the page already shows it: no line is looked for). `lines`: [{ text, top, bottom }] (at most 200)
// and `answer`: the answer's boxes (1-20), in one set of coordinates. For each condition in turn, the line nearest the
// answer's own place (the gap between the line and the nearest answer box, above or below; equally near, the one higher
// on the page) that states its value inside the range. Of two such lines one of whose boxes holds the other's (a list of
// facts and the one fact in it), the inner one is the line. One line a condition, at most two lines.
// Answers { lines: [{ condition, line }] } (the indexes given); bad input: none.
export function taskRangeLines(input) {
  const out = { lines: [] };
  const box = one => one !== null && typeof one === 'object' && finite(one.top) && finite(one.bottom) && one.bottom >= one.top;
  if (!input || typeof input !== 'object' || !Array.isArray(input.conditions) || input.conditions.length > 8
    || !Array.isArray(input.lines) || input.lines.length > 200
    || !Array.isArray(input.answer) || input.answer.length < 1 || input.answer.length > 20 || !input.answer.every(box)) return out;
  const gap = one => Math.min(...input.answer.map(answer => Math.max(0, one.top - answer.bottom, answer.top - one.bottom)));
  const near = input.lines.map((one, index) => ({ one, index })).filter(({ one }) => box(one) && typeof one.text === 'string')
    .sort((a, b) => gap(a.one) - gap(b.one) || a.one.top - b.one.top || a.index - b.index);
  for (const [index, entry] of input.conditions.entries()) {
    if (out.lines.length >= 2) break;
    if (entry === null || typeof entry !== 'object' || entry.held === true) continue;
    const stating = near.filter(({ one }) => taskRangeLine({ condition: entry.condition, line: one.text }).inside === true);
    const holds = (outer, inner) => outer.top <= inner.top && outer.bottom >= inner.bottom && (outer.top < inner.top || outer.bottom > inner.bottom);
    const hit = stating.find(({ one }) => !stating.some(other => holds(one, other.one)));
    if (hit) out.lines.push({ condition: index, line: hit.index });
  }
  return out;
}

// CARD WORDS (VALUEREAD, 0.10.4): the same reading of figures and units for the words of a results list's cards (the
// sort reader, src/browser-page-facets.mjs). Spec: task-range-options.spec.md, section 4.
/**
 * amountsRead(texts) → { style, texts: [{ text, amounts: [{ raw, value, unit, family, factor, kilo, plus, at, end }] }] }
 * texts: strings read as one group (their figures' style is decided together). Each text as labelText spells it, and
 * each amount in it: its figure as written (`raw`) and as read (`value`: null where the group's style cannot read it; a
 * mixed group reads whole figures only), its unit and that unit's family and factor (null: none), where the figure
 * begins (`at`) and where it and its unit end (`end`) in that spelling.
 */
export function amountsRead(texts) {
  const spelled = (Array.isArray(texts) ? texts : []).map(text => labelText(text));
  const found = spelled.map(text => [...text.matchAll(AMOUNT)].map(match => {
    const [whole, sign, code, raw, kilo, plus, unitWord] = match;
    const unit = unitOfWord(sign ?? code ?? unitWord ?? null);
    const [family, factor] = unit !== null && Object.hasOwn(UNIT, unit) ? UNIT[unit] : [null, null];
    return { raw, kilo: Boolean(kilo), plus: Boolean(plus), unit, family, factor, at: match.index + whole.indexOf(raw), end: match.index + whole.length };
  }));
  const style = styleOf(found.flat().map(amount => amount.raw));
  const read = raw => (style === 'mixed' ? (/^\d+$/u.test(raw) ? Number(raw) : null) : readNumber(raw, style));
  return { style, texts: spelled.map((text, index) => ({ text, amounts: found[index].map(amount => {
    const value = read(amount.raw);
    return { ...amount, value: value === null ? null : amount.kilo ? value * 1_000 : value };
  }) })) };
}
