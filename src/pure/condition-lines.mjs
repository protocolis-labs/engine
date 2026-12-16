// GAPD01428/01431, the NARROW rule (routing seat's rulings, 4-5 Dec 2026). A reply never says a condition is met. For each
// condition the task states, the reply says "<condition>: not checked" exactly when the ANSWER's own values do not show it
// in range. Nothing here reads a page's words, a filter, a sort setting or a panel: every line is true by construction,
// since the engine checked nothing. The line must never accuse a right answer, and silence must never vouch for a wrong one.
//   - Conditions are the agent's own `stated` entries that the task states (the task is never parsed for conditions of its
//     own). With no stated entries: no line. Kinds: a range, words (a category or diet word), a location, a sort or pick.
//     Never a count, a facet, a toggle or a date.
//   - Never the SITE: a location whose words name a page the run visited (its host or its title), or that the agent names
//     as the site (site, website, source, platform). Its words inside an answer value show nothing.
//   - Never a FIELD the task asks to report. A field is a noun phrase of the definite object of a reporting verb (tell,
//     provide, report, give, return, state, look up, find) or of "check <site> for the ...", with each definite or bare noun
//     phrase of its "of" chain; an indefinite one ends it. A stated word condition is that field only when it lies within
//     one of those phrases AND holds the phrase's head noun ("baggage allowance", "final scores", "British pronunciation");
//     a word that selects the thing ("vegan" in "the cheapest vegan restaurant") stays a condition. A stated location is a
//     condition wherever it stands. A pick stated as words ("latest", "cheapest") is lined like a sort.
//   - A RANGE is read from its own phrase in the task: the bound number next to the condition's own name or unit word (a
//     currency sign for a price), strict for "less/fewer/more/greater/higher/lower/shorter/longer/cheaper than", "under",
//     "below", "over", "above"; inclusive for "no more/no less than", "at least", "at most", "or higher/more", "up to". It is
//     SHOWN by a number in an answer value next to the condition's own name or unit (light stems; unit abbreviations; a
//     currency sign for a price; K and M suffixes; decimal commas), or by a rating's usual shapes (stars or a star sign,
//     "N/5", "N out of 5", a number followed by its count in brackets) for a rating, or by a bare number when exactly one
//     range condition fits it.
//   - WORDS or a LOCATION are shown by each of their words in one value, unless a negation GOVERNS them there: joined to the
//     word ("non-vegetarian"), before it with only articles or "suitable for" between ("not vegetarian", "isn't vegetarian",
//     "not a vegetarian dish", "not suitable for vegetarians"), or as its value after it ("Vegetarian: No"). A negation
//     joined to another word ("No-Bake") governs nothing.
//   - A SORT or PICK (cheapest, latest, highest; or the agent's own word for it, "price") is never shown: always a line.
//     (VERIFIEDCONDITIONS01431, 6 Dec: where the caller says the run WITNESSED that sort entry, by an act on the page's own sort
//     or by the page's address, the line says how, "cheapest: by the page's sort", in place of "not checked". A pick stated
//     as words is never witnessed and keeps its line.)
// Pure: plain JSON in, strings out.

// VERIFIEDCONDITIONS01431: what a sort's line says where the run witnessed the sort (the caller says which entries, by id).
export const SORT_BY_ACT = 'by the page\'s sort', SORT_BY_ADDRESS = 'by the page\'s address';
// (what every other line ends with; the loop reads it to keep the verified flag and the lines in agreement)
export const CONDITION_NOT_CHECKED = 'not checked';
const FUNCTION = new Set(['a', 'an', 'the', 'of', 'for', 'in', 'on', 'at', 'to', 'by', 'with', 'from', 'and', 'or', 'its', 'their', 'that', 'which']);
const NEGATIONS = new Set(['non', 'not', 'no', 'without', 'isnt', 'arent', 'wasnt', 'werent', 'doesnt', 'dont', 'never', 'neither', 'nor']);
const BETWEEN = new Set(['a', 'an', 'the', 'suitable', 'for', 'really', 'very', 'strictly', 'fully', '100', '%']);
const VALUE_NO = new Set(['no', 'false', 'none']);
const CURRENCY = new Set(['$', '€', '£', '¥', '₹']);
// Unit abbreviations, read as their unit.
const ABBREVIATIONS = new Map([['wk', 'week'], ['wks', 'week'], ['hr', 'hour'], ['hrs', 'hour'], ['min', 'minute'],
  ['mins', 'minute'], ['mo', 'month'], ['mos', 'month'], ['yr', 'year'], ['yrs', 'year'], ['lb', 'lbs'], ['bd', 'bed'], ['br', 'bedroom']]);
// One closed equivalence: a rating is said in stars.
const KIN = new Map([['rating', ['rated', 'stars', 'star', '★']], ['rated', ['rating', 'stars', 'star', '★']], ['stars', ['rating', 'rated', '★']]]);

// Tokens: words, numbers (thousands commas joined, a decimal comma read as a point, K/M suffixes multiplied), currency signs,
// the star sign, a slash and brackets kept as tokens of their own; an apostrophe joins ("isn't" -> "isnt").
function tokens(text) {
  let said = `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/['’ʼ]/gu, '');
  said = said.replace(/(\d),(\d{3})(?!\d)/gu, '$1$2').replace(/(\d),(\d{1,2})(?!\d)/gu, '$1.$2');
  said = said.replace(/(\d+(?:\.\d+)?)\s?([km])\+?(?![a-z])/gu, (all, n, k) => String(Math.round(Number(n) * (k === 'k' ? 1_000 : 1_000_000))));
  said = said.replace(/\[/gu, '(').replace(/\]/gu, ')'); // (round 6: square brackets read as round ones, "Hannah Green [Australia]")
  said = said.replace(/([$€£¥₹★/()%])/gu, ' $1 ');
  return said.replace(/[^\p{L}\p{N}.$€£¥₹★/()%]+/gu, ' ').replace(/(?<!\d)\.|\.(?!\d)/gu, ' ').trim().split(' ').filter(Boolean)
    .map(word => ABBREVIATIONS.get(word) ?? word);
}
const ENDS = ['ing', 'es', 'ed', 's', 'd'];
const stems = word => { const out = [word]; for (const end of ENDS) if (word.endsWith(end) && word.length - end.length >= 3 && !(end === 's' && word.endsWith('ss'))) out.push(word.slice(0, -end.length)); return out; };
const same = (a, b) => a === b || stems(a).some(one => stems(b).includes(one));
const NUMBER = /^\d+(?:\.\d+)?$/u;
const SIGNS = new Set(['(', ')', '/', '%', '★']);
const wordsOf = text => tokens(text).filter(word => !FUNCTION.has(word) && !SIGNS.has(word) && !CURRENCY.has(word));
const kinOf = word => [word, ...(KIN.get(word) ?? KIN.get(stems(word).find(one => KIN.has(one)) ?? '') ?? [])];
const phraseAt = (words, phrase) => { if (!phrase.length) return -1;
  for (let at = 0; at + phrase.length <= words.length; at += 1) if (phrase.every((word, k) => same(word, words[at + k]))) return at; return -1; };
const plain = value => (Array.isArray(value) ? value.flatMap(plain) : typeof value === 'string' ? [value]
  : typeof value === 'number' && Number.isFinite(value) ? [String(value)] : value && typeof value === 'object' ? Object.values(value).flatMap(plain) : []);

// ---- the fields the task asks to report (routing seat's ruling (c), refined 13:20Z): the HEAD NOUN of the definite object
// of a reporting verb, and its "of" chain ("Find the weight of the baggage allowance": "weight", "baggage allowance"). The
// adjectives and modifiers that select it stay conditions ("Find the cheapest vegetarian lasagna recipe": the field is
// "recipe"; "vegetarian" a word condition, "cheapest" a pick). "Check <site> for the <field> ..." is a report of the field
// (round 1). An indefinite noun phrase after "of" starts the selection, whose words are conditions.
const REPORT_VERBS = [['tell'], ['provide'], ['report'], ['give'], ['return'], ['state'], ['look', 'up'], ['find', 'out'], ['find']];
const STOPS = new Set(['and', 'or', 'that', 'which', 'who', 'where', 'with', 'for', 'in', 'on', 'at', 'near', 'under', 'over', 'from', 'to', 'by', 'about']);
const sentencesOf = task => `${task ?? ''}`.split(/[.?!;\n]+/u).map(tokens).filter(words => words.length);
// The noun phrase from `from` (after its article): its words up to a stop word or "of".
const phraseFrom = (words, from) => { const out = []; for (let k = from; k < words.length && out.length < 8; k += 1) { if (words[k] === 'of' || STOPS.has(words[k])) break; out.push(words[k]); } return out; };
// The field's noun phrases: the object's, and each definite or bare one of its "of" chain (an indefinite one ends it).
function fieldOf(words, from) {
  const phrases = [];
  for (let start = from; ; ) {
    const phrase = phraseFrom(words, start);
    if (!phrase.length) break;
    phrases.push(phrase);
    const k = start + phrase.length;
    if (words[k] !== 'of' || ['a', 'an', 'any', 'some', 'one'].includes(words[k + 1])) break;
    start = words[k + 1] === 'the' ? k + 2 : k + 1;
  }
  return phrases;
}
function reportFields(task) {
  const fields = [];
  for (const words of sentencesOf(task)) {
    for (let at = 0; at < words.length; at += 1) {
      if (words[at] === 'check') {
        for (let k = at + 1; k < Math.min(words.length - 1, at + 8); k += 1) if (words[k] === 'for' && words[k + 1] === 'the') { fields.push(...fieldOf(words, k + 2)); break; }
        continue;
      }
      const verb = REPORT_VERBS.find(one => one.every((word, k) => words[at + k] === word));
      if (!verb) continue;
      let from = at + verb.length;
      if (words[from] === 'me' || words[from] === 'us') from += 1;
      if (words[from] !== 'the') continue; // (a definite object is the field; "Give me a vegetarian lasagna" seeks a thing)
      fields.push(...fieldOf(words, from + 1));
    }
  }
  return fields.filter(field => field.length);
}

// ---- a range's own phrase in the task
const UNIT_STOPS = new Set(['or', 'and', 'than', 'fewer', 'more', 'less', 'higher', 'lower', 'per', 'each', 'that', 'which', 'who',
  'is', 'are', 'was', 'were', 'has', 'have', 'with', 'but', 'plus', 'total', 'times', 'stars', 'star'].filter(word => !['stars', 'star'].includes(word)));
const STRICT_BEFORE = /\b(?:less|fewer|more|greater|higher|lower|shorter|longer|cheaper|smaller|larger|bigger|older|newer) than$|\b(?:under|below|over|above)$/u;
const INCLUSIVE_BEFORE = /\b(?:no|not) (?:more|less|fewer|greater|higher|lower|longer|shorter) than$|\bat (?:least|most)$|\bup to$|\bmaximum(?: of)?$|\bminimum(?: of)?$/u;
function rangeInTask(task, entry) {
  const words = tokens(task);
  const bounds = [entry.want?.min, entry.want?.max].filter(n => typeof n === 'number' && Number.isFinite(n));
  const ours = [...wordsOf(entry.name ?? ''), ...wordsOf(entry.unit ?? '')].flatMap(kinOf);
  const currency = CURRENCY.has(`${entry.unit ?? ''}`.trim()) ? `${entry.unit}`.trim() : null;
  const isOurs = word => ours.some(one => same(word, one));
  for (let at = 0; at < words.length; at += 1) {
    if (!NUMBER.test(words[at]) || !bounds.includes(Number(words[at]))) continue;
    const before = words.slice(Math.max(0, at - 4), at), after = words.slice(at + 1, at + 3);
    const priced = CURRENCY.has(words[at - 1]) && (currency !== null || ours.some(word => ['price', 'cost', 'fee', 'fare', 'rate'].some(p => same(word, p))));
    const near = priced || isOurs(after[0] ?? '') || before.some(isOurs) || (after[0] === 'or' && words.slice(at + 2, at + 6).some(isOurs))
      || words.slice(at + 1, at + 5).some(isOurs);
    if (!near) continue;
    const lead = before.filter(word => !CURRENCY.has(word)).join(' ');
    const strict = !INCLUSIVE_BEFORE.test(lead) && STRICT_BEFORE.test(lead);
    // (a range stated without a unit takes it from its own phrase, the word after the bound: "less than 5 weeks")
    const unitLike = word => /^\p{L}{2,}$/u.test(word ?? '') && !FUNCTION.has(word) && !UNIT_STOPS.has(word) && !word.endsWith('ly');
    const unit = priced ? words[at - 1] : isOurs(after[0] ?? '') || unitLike(after[0]) ? after[0] : null;
    return { strict, unit, priced };
  }
  return null;
}
function rangeWords(entry, said) {
  const name = wordsOf(entry.name ?? '').join(' ');
  const { min, max } = entry.want ?? {};
  const num = n => (said.priced ? `${said.unit}${n}` : `${n}`);
  const u = !said.priced && said.unit && !same(said.unit, name) && !kinOf(name).some(kin => same(kin, said.unit)) ? ` ${said.unit}` : '';
  const bound = typeof min === 'number' && typeof max === 'number' ? `${num(min)} to ${num(max)}${u}`
    : typeof min === 'number' ? (said.strict ? `over ${num(min)}${u}` : `${num(min)}${u} or higher`)
      : (said.strict ? `under ${num(max)}${u}` : `${num(max)}${u} or lower`);
  return `${name ? `${name} ` : said.priced ? 'price ' : ''}${bound}`.trim();
}
const inRange = (n, want, strict) => (typeof want?.min !== 'number' || (strict ? n > want.min : n >= want.min))
  && (typeof want?.max !== 'number' || (strict ? n < want.max : n <= want.max));
const isRating = entry => [...wordsOf(entry.name ?? ''), ...wordsOf(entry.unit ?? '')].some(word => kinOf(word).some(kin => ['rating', 'stars', 'rated'].includes(kin)));
// Whether one value shows this condition in range: a number beside its own words, a price after its currency sign, or (for a
// rating) a rating's usual shape.
function rangeShownIn(words, entry, said) {
  const ours = [...wordsOf(entry.name ?? ''), ...(said.unit && !CURRENCY.has(said.unit) ? [said.unit] : []), ...wordsOf(entry.unit ?? '')].flatMap(kinOf);
  const isOurs = word => ours.some(one => same(word, one));
  const rating = isRating(entry);
  for (let at = 0; at < words.length; at += 1) {
    if (!NUMBER.test(words[at])) continue;
    const n = Number(words[at]), next = words[at + 1], prev = words.slice(Math.max(0, at - 2), at);
    if (said.priced) { if (CURRENCY.has(words[at - 1]) && inRange(n, entry.want, said.strict)) return true; continue; }
    const shape = rating && (next === '/' || (next === 'out' && words[at + 2] === 'of') || prev.includes('★') || next === '★'
      || (next === '(' && NUMBER.test(words[at + 2] ?? '') && words[at + 3] === ')'));
    const nextOurs = next !== undefined && isOurs(next);
    const nextOther = next !== undefined && /^\p{L}/u.test(next) && !nextOurs && !FUNCTION.has(next);
    if ((shape || nextOurs || (prev.some(isOurs) && !nextOther)) && inRange(n, entry.want, said.strict)) return true;
  }
  return false;
}

// ---- words and locations: shown unless a negation governs them in that value
function governed(words, at, length) {
  for (let k = at - 1, gap = 0; k >= 0 && gap < 4; k -= 1, gap += 1) {
    if (NEGATIONS.has(words[k])) return true;
    if (!BETWEEN.has(words[k])) break;
  }
  const after = words.slice(at + length, at + length + 2);
  return VALUE_NO.has(after[0] ?? '') || (after[0] === 'n' && after.length === 1);
}
// (a hyphenated condition word is shown by its base: "beginner-level" by "Beginner")
// (13:50Z: only when the second part adds nothing: level, style, type, grade, based. "gluten-free", "all-inclusive" and
//  "one-way" keep their whole meaning)
const EMPTY_SUFFIXES = new Set(['level', 'style', 'type', 'grade', 'based']);
const wantWords = want => `${want ?? ''}`.split(/\s+/u).flatMap(part => (/^\p{L}+-\p{L}+$/u.test(part) && EMPTY_SUFFIXES.has(part.split('-')[1].toLowerCase())
  && !NEGATIONS.has(part.split('-')[0].toLowerCase()) ? wordsOf(part.split('-')[0]) : wordsOf(part)));
// (13:41Z: one bounded equivalence, a country's name or code and its demonym, from this fixed table only; "us" is left out,
//  as a pronoun it would vouch for "American")
// A pick word: a superlative or ordering word; "top" only before a number or as "top rated".
const PICKS = new Set(['cheapest', 'lowest', 'highest', 'latest', 'newest', 'oldest', 'most', 'least', 'best', 'fewest', 'biggest', 'largest', 'smallest', 'recent']);
const PICK_WORD = (word, next) => PICKS.has(word) || (word === 'top' && (NUMBER.test(next ?? '') || next === 'rated'));
const DEMONYMS = new Map(Object.entries({ british: ['uk', 'britain', 'united kingdom', 'great britain'], american: ['usa', 'america', 'united states'],
  canadian: ['canada'], australian: ['australia'], irish: ['ireland'], french: ['france'], german: ['germany'], italian: ['italy'],
  spanish: ['spain'], portuguese: ['portugal'], dutch: ['netherlands', 'holland'], swiss: ['switzerland'], swedish: ['sweden'],
  norwegian: ['norway'], danish: ['denmark'], finnish: ['finland'], polish: ['poland'], greek: ['greece'], turkish: ['turkey'],
  russian: ['russia'], japanese: ['japan'], chinese: ['china'], korean: ['korea', 'south korea'], indian: ['india'],
  mexican: ['mexico'], brazilian: ['brazil'], argentine: ['argentina'], 'new zealander': ['new zealand', 'nz'] }));
const DEMONYM_OF = new Map([...DEMONYMS].flatMap(([demonym, places]) => places.map(place => [place, demonym])));
function wordsShownIn(words, want) {
  const phrase = wantWords(want);
  if (!phrase.length) return true;
  // (14:05Z: the country name or code, or the demonym, shows the other only when it stands as the value on its own or in
  //  brackets, "UK", "(USA)"; never inside a longer name: "French Quarter Inn", "Bank of America Plaza")
  const alone = other => { const parts = tokens(other); const plainWords = words.filter(word => !SIGNS.has(word));
    if (plainWords.length === parts.length && parts.every((part, k) => plainWords[k] === part)) return true;
    for (let at = 0; at < words.length; at += 1) if (words[at] === '(' && parts.every((part, k) => words[at + 1 + k] === part) && words[at + 1 + parts.length] === ')') return true;
    return false; };
  const kin = word => [...(DEMONYMS.get(word) ?? []), ...(DEMONYM_OF.has(word) ? [DEMONYM_OF.get(word)] : [])];
  return phrase.every(word => words.some((one, at) => same(word, one) && !governed(words, at, 1))
    || kin(word).some(alone));
}

// ---------------------------------------------------------------- READ as a witness (VERIFIEDCONDITIONS01431)
// The routing seat's ruling of 6 Dec 2026, 09:08Z: a filter or a date that nothing on the page witnessed (no act of the run,
// not the address) is confirmed when the answer's OWN page-verified values say it. For the loop's returned verified flag
// only. Strict, because a wrong yes here is a verified:true that is false:
//   - a filter: each wanted value's words stand TOGETHER, word for word and in their order (a plural aside), in one value
//     that holds no negation at all ("Non-vegetarian", "Not in stock", "Vegetarian: No", "No-Bake Vegetarian", "...
//     unavailable", "N/A" show nothing; so does "Free parking; cancellation fee" for "free cancellation", and "Dairy-free"
//     for "Dairy"). A wanted value is read only when it is plain words, each part of three letters at least: a size "M",
//     a count "2", "Size M", "2 bedrooms", "In stock" are never read from a value. A country is not read from its
//     demonym here.
//   - a date: a value holds a day inside the wanted range: 2026-12-02, "Dec 2, 2026", "2 December 2026"; or a day written
//     without its year, as a page's own dated headings are ("Wednesday, December 2"), taken in the wanted year, only in a
//     value that names no year at all. Month names are whole words ("Marriott 12", "4 decks" are no dates); a bare run of
//     digits ("Order #20261206"), a slashed date (two readings) and the task's own words for the day ("today", "Saturday")
//     show nothing.
//   - never an order (an order is no value), never a switch (its name inside a value does not say which way it stands),
//     never a range, a place, a count or words (the lines above judge those, or nothing does).
// Known and left: a one-word filter value that is also an ordinary word of another name ("New" inside "New Balance"); a
// day of another year that the value writes without its year ("reviewed Dec 6", of 2019); any day inside the range that
// the value holds counts, whatever it dates ("Updated Dec 6, 2026" beside the value).
const MONTHS = new Map([['jan', 1], ['january', 1], ['feb', 2], ['february', 2], ['mar', 3], ['march', 3], ['apr', 4], ['april', 4], ['may', 5], ['jun', 6], ['june', 6],
  ['jul', 7], ['july', 7], ['aug', 8], ['august', 8], ['sep', 9], ['sept', 9], ['september', 9], ['oct', 10], ['october', 10], ['nov', 11], ['november', 11], ['dec', 12], ['december', 12]]);
const MONTH_WORD = [...MONTHS.keys()].sort((a, b) => b.length - a.length).join('|');
const isoOf = (year, month, day) => { const date = new Date(Date.UTC(year, month - 1, day));
  return year >= 1900 && year <= 2200 && date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
    ? `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}` : null; };
function daysWritten(text, years = []) {
  const said = `${text ?? ''}`.slice(0, 2_000), out = [];
  for (const m of said.matchAll(/(?<![\d-])(\d{4})-(\d{2})-(\d{2})(?![\d-])/gu)) out.push(isoOf(+m[1], +m[2], +m[3]));
  for (const m of said.matchAll(new RegExp(`(?<![\\p{L}\\p{N}])(${MONTH_WORD})\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?,?\\s+(\\d{4})(?!\\d)`, 'giu'))) out.push(isoOf(+m[3], MONTHS.get(m[1].toLowerCase()), +m[2]));
  for (const m of said.matchAll(new RegExp(`(?<![\\p{L}\\p{N}])(\\d{1,2})(?:st|nd|rd|th)?\\s+(${MONTH_WORD})\\.?,?\\s+(\\d{4})(?!\\d)`, 'giu'))) out.push(isoOf(+m[3], MONTHS.get(m[2].toLowerCase()), +m[1]));
  // (a day written without its year, as a page's own dated headings are, "Wednesday, December 2": taken in the wanted
  //  year, only in a value that names no year at all)
  // ("may" written small is the verb: "Children under 12 may stay free", "Up to 4 may share")
  const month = word => (word === 'may' ? null : MONTHS.get(word.toLowerCase()));
  if (years.length && !/(?<!\d)(?:19|20)\d{2}(?!\d)/u.test(said)) {
    for (const m of said.matchAll(new RegExp(`(?<![\\p{L}\\p{N}])(${MONTH_WORD})\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?(?![\\p{L}\\p{N}])`, 'giu'))) for (const year of years) if (month(m[1])) out.push(isoOf(year, month(m[1]), +m[2]));
    for (const m of said.matchAll(new RegExp(`(?<![\\p{L}\\p{N}])(\\d{1,2})(?:st|nd|rd|th)?\\s+(${MONTH_WORD})\\.?(?![\\p{L}\\p{N}])`, 'giu'))) for (const year of years) if (month(m[2])) out.push(isoOf(year, month(m[2]), +m[1]));
  }
  return out.filter(Boolean);
}
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/u;
const VALUE_NEGATES = new Set(['unavailable', 'excluding', 'except', 'excluded', 'excludes', 'exclude', 'excl']);
export function valuesSay(entry, values, { typed = [] } = {}) {
  if (!entry || typeof entry !== 'object' || !Array.isArray(values)) return false;
  const texts = values.filter(value => typeof value === 'string' && value.trim() !== '').slice(0, 64).map(value => value.slice(0, 2_000));
  if (!texts.length) return false;
  if (entry.kind === 'facet') {
    const wants = Array.isArray(entry.want) ? entry.want : [entry.want];
    if (wants.length < 1 || wants.length > 4) return false;
    // (a wanted value is read only when it is plain words: each part of three letters at least and no number, no negation
    //  in it, and neither its first nor its last word one this file leaves out when it compares, so "In stock" (an "in"
    //  that "Out of stock" would not show), "Size M", "2 bedrooms" are never read from a value)
    const clean = words => words.filter(word => !SIGNS.has(word) && !CURRENCY.has(word));
    const readable = want => { if (typeof want !== 'string') return false;
      const all = clean(tokens(want)), parts = want.trim().split(/\s+/u).filter(Boolean);
      return all.length > 0 && !FUNCTION.has(all[0]) && !FUNCTION.has(all.at(-1)) && !all.some(word => NEGATIONS.has(word) || VALUE_NEGATES.has(word))
        && parts.every(part => !NUMBER.test(part) && (part.match(/\p{L}/gu) ?? []).length >= 3); };
    if (!wants.every(readable)) return false;
    // (a value that holds a negation anywhere is not read at all: "Not in stock", "Vegetarian options unavailable", "N/A")
    const words = texts.filter(text => !/\bn\s*\/\s*a\b/iu.test(text)).map(tokens).filter(value => !value.some(word => NEGATIONS.has(word) || VALUE_NEGATES.has(word)));
    // (the wanted words stand TOGETHER in the value, word for word and in their order, a plural aside: "Free parking;
    //  cancellation fee" does not say "free cancellation", "Pets in a friendly area" does not say "pet friendly", "Easy to
    //  use" does not say "used"; and what follows them does not take them back: "Dairy-free" says nothing of "Dairy")
    const eq = (a, b) => a === b || `${a}s` === b || `${b}s` === a;
    const together = (value, want) => { const hay = clean(value), needle = clean(tokens(want));
      for (let at = 0; at + needle.length <= hay.length; at += 1) {
        if (!needle.every((word, k) => eq(word, hay[at + k]))) continue;
        if (hay[at + needle.length] === 'free' || hay[at + needle.length] === 'less') continue;
        return true;
      }
      return false; };
    // ECHOWITNESS01015 (the routing seat, 7 Dec 2026, amended 10:40Z on the mythos seat's design attack): what the agent put in
    // is not evidence; only what the page produced in answer to it is. The unit is the VALUE against the agent's WHOLE input:
    // where a value reproduces an input whole ("20 results for: “Calvin Klein menswear”" for the search "Calvin Klein
    // menswear", a breadcrumb or a chip that repeats it), that run is cut out and only what is left is read. Relational, by
    // the run's own record of its input, never a phrase list: any language, any heading shape. A value that is more than the
    // echo still witnesses with what is left: "Men's Calvin Klein 3-Pack ..." still says Calvin Klein after the search
    // "Calvin Klein menswear" (the whole input does not stand in it). The stated cost: an item whose own title holds the
    // whole input ("Calvin Klein Menswear Boxer Brief" after that search; "Menswear trunks" after "menswear") no longer
    // witnesses those words (rows E9, E11).
    // A FIELDED input is not an echo: a fill into a field whose label names the condition ("Destination": Paris) is the
    // criterion applied, and the page saying it back is the page saying what it applied.
    // (Round 2, M2: the label names the condition BY MEANING: a word of the label and a word of the name share a stem or a
    //  plural ("Search destinations" for destination); function words never count ("of", "the"). A free-text SEARCH box is
    //  never fielded, even where its label holds a condition word: a label that is only "search", or a field named q, query,
    //  search or keywords. The page's own field association does not reach this record: a label such as "Where" for a
    //  destination is not read as fielded (a stated limit).)
    const stemOf = word => word.replace(/(?:ations?|ings?|ies|es|s)$/u, '') || word;
    const meaning = text => clean(tokens(text)).filter(word => !FUNCTION.has(word) && word.length >= 3);
    const nameWords = meaning(typeof entry.name === 'string' ? entry.name : '');
    const namesCondition = label => meaning(label).some(word => nameWords.some(name => eq(word, name) || stemOf(word) === stemOf(name)));
    const searchBox = label => { const words = meaning(label); const bare = `${label}`.trim().replace(/^#/u, '').toLowerCase();
      return (words.length === 1 && words[0] === 'search') || /^(?:q|query|search|keywords?)$/u.test(bare); };
    const inputs = (Array.isArray(typed) ? typed : []).slice(-64).map(one => (typeof one === 'string' ? { text: one } : one))
      .filter(one => one && typeof one.text === 'string' && one.text.trim()
        && !(typeof one.label === 'string' && nameWords.length > 0 && !searchBox(one.label) && namesCondition(one.label)))
      .map(one => clean(tokens(one.text.slice(0, 2_000)))).filter(run => run.length > 0);
    const cut = value => {
      let hay = [...value];
      for (const run of inputs) {
        for (let at = 0; at + run.length <= hay.length; at += 1) {
          if (run.every((word, k) => eq(word, hay[at + k]))) { hay = [...hay.slice(0, at), '\u0000', ...hay.slice(at + run.length)]; }
        }
      }
      return hay;
    };
    const read = inputs.length > 0 ? words.map(cut) : words;
    return read.length > 0 && wants.every(want => read.some(value => wordsShownIn(value, want) && together(value, want)));
  }
  if (entry.kind === 'date') {
    const want = typeof entry.want === 'string' ? { min: entry.want, max: entry.want } : entry.want && typeof entry.want === 'object' ? entry.want : null;
    const min = typeof want?.min === 'string' && ISO_DAY.test(want.min) ? want.min : null, max = typeof want?.max === 'string' && ISO_DAY.test(want.max) ? want.max : null;
    if (min === null && max === null) return false;
    const years = [...new Set([min, max].filter(Boolean).map(day => +day.slice(0, 4)))];
    return texts.some(text => daysWritten(text, years).some(day => (min === null || day >= min) && (max === null || day <= max)));
  }
  return false;
}

/** conditionLines({ task, stated, answer, places? }) -> ["<condition>: not checked", ...]. `places`: the hosts and titles of
 * the pages the run visited (the site a stated location may name). */
export function conditionLines({ task, stated, answer, places = [], witnessed = null } = {}) {
  if (!Array.isArray(stated) || stated.length === 0 || typeof task !== 'string' || !task.trim()) return [];
  const all = tokens(task);
  // (ruling (a), refined 13:20Z: a site is named by a visited page's HOST, its registrable label as a whole ("bbc" in
  //  www.bbc.com), or by the site's word LEADING that label ("steampowered" names Steam, refined 13:09Z; elsewhere in the
//  label, never),
  //  or by the part of a page TITLE after its last " | " or " - " (the site's own name: "... | YP"); never by any other
  //  title word.)
  const labels = [], titled = [];
  for (const place of (Array.isArray(places) ? places : []).filter(one => typeof one === 'string')) {
    if (/^[a-z0-9.-]+$/iu.test(place) && place.includes('.')) {
      const parts = place.toLowerCase().split('.').filter(Boolean);
      const second = parts.length >= 3 && parts.at(-1).length === 2 && ['co', 'com', 'org', 'net', 'gov', 'ac', 'edu'].includes(parts.at(-2));
      const label = parts.at(second ? -3 : -2);
      if (label) labels.push(label);
    } else {
      const cut = Math.max(place.lastIndexOf(' | '), place.lastIndexOf(' - '));
      if (cut > 0) titled.push(wordsOf(place.slice(cut + 3)));
    }
  }
  const named = want => { const phrase = wordsOf(want); if (!phrase.length) return false;
    const joined = phrase.join('');
    // (13:09Z and 13:50Z: ALL its words written together are the label or lead it, "steam" leads "steampowered"; or the
    //  label leads them, "bbc" leads "bbcnews". Never one word of several: "lasvegas" is not "lastminute")
    //  (14:05Z: "led by it" only when the label EQUALS the place's whole first word: "bbc" for "BBC News"; never
    //  "hyatt" for "Hyattsville" or "ups" for "Upstate New York")
    return labels.some(label => label === joined || label.startsWith(joined) || (label.length >= 3 && label === phrase[0]))
      || titled.some(words => words.length > 0 && words.length === phrase.length && phrase.every((word, k) => same(word, words[k]))); };
  const sites = stated.filter(entry => entry?.kind === 'location' && typeof entry.want === 'string'
    && (['site', 'website', 'source', 'platform'].includes(`${entry.name ?? ''}`.trim().toLowerCase()) || named(entry.want)));
  // (round 6: a location the agent names by itself, {name:'NBA', want:'NBA'}, is no longer taken for the site: only a visited
  //  host or a title's site part names the site)
  // (a site's words inside a value show nothing)
  const values = plain(answer).filter(Boolean).map(value => {
    let words = tokens(value);
    for (const site of sites) { const phrase = tokens(site.want); let at; while ((at = phraseAt(words, phrase)) >= 0) words = [...words.slice(0, at), ...words.slice(at + phrase.length)]; }
    return words;
  });
  const fields = reportFields(task);
  // (a stated word condition is the field when it lies within one of the field's noun phrases AND holds that phrase's head
  //  noun: "baggage allowance" in "the weight of the baggage allowance", "final scores", "British pronunciation"; "vegan" in
  //  "the cheapest vegan restaurant" or "vegetarian" in "the cheapest vegetarian lasagna recipe" selects the thing, a condition)
  // (13:50Z: only the HEAD NOUN of a stated want is the field; its other words are judged as picks or conditions, as when
  //  stated alone. `fieldRest` gives those other words, or null when the want is no field's.)
  const fieldRest = want => { const phrase = wordsOf(want); if (!phrase.length) return null;
    const field = fields.find(one => phrase.every(word => one.some(other => same(word, other))) && phrase.some(word => same(word, one.at(-1))));
    // (14:05Z: a want that holds the field's head noun IS the field, whole, as in round 3; only a want LED by a pick word
    //  keeps its pick: "most popular movies" -> "most popular". "top" is a pick only before a number or in "top-rated".)
    if (!field) return null;
    const lead = phrase[0];
    const leadsPick = lead !== undefined && PICK_WORD(lead, phrase[1]);
    return leadsPick ? phrase.filter(word => !same(word, field.at(-1))) : []; };
  const ranges = stated.filter(entry => entry?.kind === 'range').map(entry => ({ entry, said: rangeInTask(task, entry) })).filter(one => one.said);
  // (ruling 2, narrowed: a bare number counts only for the one range condition it fits)
  const bareFor = values.filter(words => words.length === 1 && NUMBER.test(words[0])).map(words => Number(words[0]))
    .map(n => ({ n, fits: ranges.filter(({ entry, said }) => inRange(n, entry.want, said.strict)) })).filter(one => one.fits.length === 1);
  const lines = [];
  const add = (line, how = CONDITION_NOT_CHECKED) => { const said = `${line.replace(/\s+/gu, ' ').replace(/:/gu, ' ').trim()}: ${how}`; if (!lines.includes(said)) lines.push(said); };
  const PICK = /\b(?:cheapest|lowest|highest|latest|newest|oldest|most|least|best|top|fewest|biggest|largest|smallest|recent)\b/iu;
  for (const entry of stated.slice(0, 12)) {
    if (!entry || typeof entry !== 'object') continue;
    if (entry.kind === 'range') {
      const range = ranges.find(one => one.entry === entry);
      if (!range) continue;
      const shown = values.some(words => rangeShownIn(words, entry, range.said)) || bareFor.some(one => one.fits[0].entry === entry);
      if (!shown) add(rangeWords(entry, range.said));
    } else if (entry.kind === 'words' || entry.kind === 'location') {
      if (sites.includes(entry)) continue;
      const wants = (Array.isArray(entry.want) ? entry.want : [entry.want]).filter(want => typeof want === 'string' && want.trim());
      if (!wants.length || phraseAt(all, wordsOf(wants[0])) < 0) continue;
      // (a want inside the field: its head noun is the field, its other words judged alone; a pick among them, "latest",
      //  "most popular", is lined like a sort: ruling 3)
      const rest = entry.kind === 'words' ? fieldRest(wants[0]) : null;
      const judged = rest === null ? wants : rest.length ? [rest.join(' ')] : [];
      if (!judged.length) continue;
      // (a pick: a field want's other words led by a pick word, "most popular", "newest"; a want stated alone when all its
      //  words are picks, "latest", "cheapest", as before)
      const pick = want => (rest !== null ? true : wordsOf(want).length > 0 && wordsOf(want).every((word, k, all) => PICK_WORD(word, all[k + 1])));
      if (entry.kind === 'words' && judged.some(pick)) { add(judged.join(', ')); continue; }
      if (!judged.every(want => values.some(words => wordsShownIn(words, want)))) add(judged.join(', '));
    } else if (entry.kind === 'sort') {
      // (a pick in the task, in its own words or the agent's own word for it: always a line)
      const want = typeof entry.want === 'string' ? entry.want.trim() : '';
      if (!want || (phraseAt(all, wordsOf(want)) < 0 && !PICK.test(task))) continue;
      // (VERIFIEDCONDITIONS01431: a sort the run itself witnessed, by its own act on the page's sort or by the page's
      //  address, is said by HOW it was witnessed; still never "met": the answer's own place in the order is not read)
      const how = witnessed instanceof Map && entry.id !== undefined ? witnessed.get(entry.id) : undefined;
      add(want, how === 'act' ? SORT_BY_ACT : how === 'address' ? SORT_BY_ADDRESS : undefined);
    }
  }
  return lines;
}
