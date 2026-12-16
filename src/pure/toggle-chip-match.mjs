// TOGGLECHIP (0.10.4): a filter chip whose one label says both what it filters by and the value ("BBB Rated A+/A",
// "Free Shipping", "Hygiene A & Up"). An asked name and value meet such a chip only when EVERY word of the label is
// accounted for: a word of the asked value, a word of the asked name, a filler, an alternative joined to the value
// ("A" of "A+/A", "A+ & A", "A to C"), or an open-end word ("& Up", "or more", "Min."). Any other word (hide, excl,
// dark, 2-day, members, returns, like new ...) means the chip is about something else: no match. Refine's mapping and
// the describe's conditions line use this one rule. Pure: words in, a verdict out; anything it cannot read is no match.

// Words that name no particular filter and say nothing of their own in a chip's label.
export const CHIP_FILLER = new Set(['rating', 'ratings', 'rated', 'rate', 'type', 'kind', 'filter', 'by', 'only', 'show', 'with', 'the',
  'a', 'an', 'of', 'for', 'and', 'or', 'is', 'are', 'has', 'have', 'in', 'on', 'at', 'to', 'grade', 'level', 'score', 'class', 'status',
  'value', 'option', 'category', 'select', 'choose', 'any', 'all']);
// A chip that says what it leaves out, or that is a sort, is never the asked value's.
const NEGATION = new Set(['not', 'no', 'non', 'without', 'excluding', 'exclude', 'excluded', 'except', 'never', 'hide', 'remove', 'excl',
  'sort', 'order']);
// Open-end words: the chip lets through what lies on one side of its value too ("& Up", "or below", "Min.", "At least").
const OPEN_ABOVE = new Set(['up', 'above', 'higher', 'better', 'over', 'more', 'newer', 'later', 'min', 'minimum', 'least']);
const OPEN_BELOW = new Set(['below', 'under', 'lower', 'less', 'fewer', 'older', 'earlier', 'max', 'maximum', 'most']);
export const CHIP_OPEN_END = new Set([...OPEN_ABOVE, ...OPEN_BELOW]);
// Words that join two values of one chip ("A+ and A", "A to C"); `to`/`through` and a dash make a range.
const JOIN_WORDS = new Set(['or', 'and', 'plus', 'to', 'through', 'thru']);
const RANGE_WORDS = new Set(['to', 'through', 'thru']);
// "&", "+", "and", "plus": a conjunction. The matching rule joins alternatives with it only between grades ("A+ & A");
// between plain words ("Fast & Free Shipping" is fast AND free, narrower) nothing is joined.
const CONJUNCTION_WORDS = new Set(['and', 'plus']);

/**
 * The tokens of a label or a value as this rule reads them: letters and digits, a decimal with its digits, and a
 * sign that is part of a grade ("A+", "B-"; a hyphen inside a word, "Wi-Fi", is no sign). "A+/A" is "A+" and "A";
 * "4 Stars & Up" is "4", "Stars", "Up". `word` is the lower-case form; `at`/`end` index the NFKC text.
 */
export function chipTokens(text) {
  const source = String(text ?? '').normalize('NFKC');
  return [...source.matchAll(/[\p{L}\p{N}]+(?:[.,]\p{N}+)*(?:\+|-(?![\p{L}\p{N}]))?/gu)]
    .map(hit => ({ raw: hit[0], word: hit[0].toLowerCase(), at: hit.index, end: hit.index + hit[0].length }));
}

// A name's word as matching reads it: a plural folded ("stars" is "star"), never a word that ends so by nature.
export const chipFold = word => (word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y`
  : word.length > 3 && word.endsWith('s') && !/(?:ss|us|is|os)$/u.test(word) ? word.slice(0, -1) : word);
const hasDigit = word => /\p{N}/u.test(word);
// A grade written in capitals ("A") is a value; the article "a" is a filler.
const capitalLetter = token => token.raw.length === 1 && token.raw !== token.word;
const grade = token => /[+-]$/u.test(token.raw) || capitalLetter(token);

// The tokens joined to the value tokens at `seeds` as alternatives, and the joining words between them.
function joinedTo(label, tokens, seeds, conjoins = () => true) {
  const joined = new Set(seeds);
  const joiners = new Set();
  let range = false;
  const gap = (a, b) => label.slice(tokens[a].end, tokens[b].at);
  const blank = (a, b) => /^\s*$/u.test(gap(a, b));
  const separator = (a, b) => {
    const between = gap(a, b);
    if (/^\s*[-–—]\s*$/u.test(between)) return 'range';
    if (/^\s*[&+]\s*$/u.test(between)) return 'conjunction';
    return /^\s*[/|,]\s*$/u.test(between) ? 'join' : null;
  };
  const queue = [...seeds];
  while (queue.length > 0) {
    const index = queue.shift();
    for (const step of [1, -1]) {
      const next = index + step;
      if (next < 0 || next >= tokens.length) continue;
      const kind = step === 1 ? separator(index, next) : separator(next, index);
      if (kind && !CHIP_OPEN_END.has(tokens[next].word) && (kind !== 'conjunction' || conjoins(tokens[index], tokens[next]))) {
        if (kind === 'range') range = true;
        if (!joined.has(next)) { joined.add(next); queue.push(next); }
        continue;
      }
      const over = index + 2 * step;
      if (JOIN_WORDS.has(tokens[next].word) && over >= 0 && over < tokens.length
        && (step === 1 ? blank(index, next) && blank(next, over) : blank(over, next) && blank(next, index))
        && !CHIP_OPEN_END.has(tokens[over].word)
        && (!CONJUNCTION_WORDS.has(tokens[next].word) || conjoins(tokens[index], tokens[over]))) {
        joiners.add(next);
        if (RANGE_WORDS.has(tokens[next].word)) range = true;
        if (!joined.has(over)) { joined.add(over); queue.push(over); }
      }
    }
  }
  return { joined, joiners, range };
}

/**
 * Whether a chip's label is the one filter an asked name and value meet. Every token of the value is a whole token
 * of the label (case aside, a grade's sign kept: "A+" is not "A"); the value is not made only of fillers; at least
 * one distinctive word of the name (not a filler) is a token of the label; the value has no number (numeric ranges
 * are another rule's); and every other token of the label is a filler, an alternative joined to the value, or an
 * open-end word on one side. Answers null, or { asked, also, open?, side?, range? }: `also`, the alternatives the chip
 * lets through beside the asked value ("A" for an asked "A+" on "A+/A"); `open`, it also lets through what lies on
 * `side` ('above' | 'below') of the value; `range`, the alternatives are the ends of a range.
 */
// `contains: true` asks only whether the label holds the value and a name word (no accounting, no negation): a rival
// test, so a second chip that merely mentions the pair keeps the first one from being taken.
export function toggleChipMatch({ name, values, label, contains = false } = {}) {
  const asked = (Array.isArray(values) ? values : [values]).filter(value => typeof value === 'string')
    .map(value => value.trim()).filter(Boolean);
  if (asked.length === 0 || typeof name !== 'string' || typeof label !== 'string' || label.length > 200) return null;
  const valueTokens = asked.flatMap(chipTokens);
  if (valueTokens.length === 0 || valueTokens.some(token => hasDigit(token.word))) return null;
  if (valueTokens.every(token => CHIP_FILLER.has(token.word) && !capitalLetter(token))) return null;
  const tokens = chipTokens(label);
  if (!contains && tokens.some(token => NEGATION.has(token.word))) return null;
  const valueWords = new Set(valueTokens.map(token => token.word));
  const valueAt = [...valueWords].map(word => tokens.findIndex(token => token.word === word));
  if (valueAt.some(index => index < 0)) return null;
  const nameWords = new Set(chipTokens(name).map(token => token.word)
    .filter(word => !CHIP_FILLER.has(word) && !valueWords.has(word) && !NEGATION.has(word) && !CHIP_OPEN_END.has(word)).map(chipFold));
  if (nameWords.size === 0) return null;
  const named = index => !valueWords.has(tokens[index].word) && nameWords.has(chipFold(tokens[index].word));
  if (!tokens.some((_, index) => named(index))) return null;
  if (contains) return { asked, also: [] };
  const { joined, joiners, range } = joinedTo(label, tokens, valueAt, (a, b) => grade(a) && grade(b));
  const sides = new Set();
  for (let index = 0; index < tokens.length; index += 1) {
    const { word } = tokens[index];
    if (valueWords.has(word) || named(index) || joiners.has(index)) continue;
    if (joined.has(index)) { if (hasDigit(word) || nameWords.has(chipFold(word))) return null; continue; }
    if (OPEN_ABOVE.has(word)) { sides.add('above'); continue; }
    if (OPEN_BELOW.has(word)) { sides.add('below'); continue; }
    if (CHIP_FILLER.has(word)) continue;
    return null;
  }
  // An open end on both sides: which values the chip lets through cannot be told.
  if (sides.size > 1) return null;
  const also = [];
  for (const index of joined) if (!valueWords.has(tokens[index].word) && !also.includes(tokens[index].raw)) also.push(tokens[index].raw);
  return { asked, also, ...(sides.size === 1 ? { open: true, side: [...sides][0] } : {}), ...(range && also.length > 0 ? { range: true } : {}) };
}

/**
 * What a chip asked by its own label lets through, when its label joins short grade-like values ("BBB Rated A+/A",
 * "Size: S/M", "Hygiene A & Up"): { lets, open?, side?, range? }, else null. Used only to say so; never to map.
 */
export function chipSpread(label) {
  if (typeof label !== 'string' || label.length > 200) return null;
  const tokens = chipTokens(label);
  const gradeLike = token => /^[\p{L}]{1,3}[+-]?$/u.test(token.raw) && !CHIP_FILLER.has(token.word) || capitalLetter(token);
  for (let index = 0; index < tokens.length; index += 1) {
    if (!gradeLike(tokens[index])) continue;
    const { joined, range } = joinedTo(label, tokens, [index]);
    const members = [...joined].sort((a, b) => a - b);
    if (members.length > 1 && members.every(at => gradeLike(tokens[at]))) {
      return { lets: members.map(at => tokens[at].raw), ...(range ? { range: true } : {}) };
    }
  }
  return null;
}

/** The plain words a reply or a line says of a chip that lets more through than asked; '' when it does not. */
export function toggleChipWords(chip) {
  if (!chip || typeof chip.label !== 'string') return '';
  const quote = list => list.map(word => JSON.stringify(`${word}`)).join(', ');
  const asked = Array.isArray(chip.asked) ? chip.asked.filter(word => typeof word === 'string') : [];
  const also = Array.isArray(chip.also) ? chip.also.filter(word => typeof word === 'string') : [];
  if (also.length === 0 && chip.open !== true) return '';
  const parts = [];
  if (also.length > 0) parts.push(chip.range === true ? `what lies between ${quote(asked)} and ${quote(also)}` : quote(also));
  if (chip.open === true) parts.push(`what lies ${chip.side === 'below' ? 'below' : 'above'} ${quote(asked)}`);
  return `it is the page's nearest filter and also lets ${parts.join(' and ')} through, so check the condition on the results`;
}
