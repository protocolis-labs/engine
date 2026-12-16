// Input lenience is separate from evidence: these values only identify text to
// search/frame. Deriving them does not establish the truth of the original prose.
export const VERIFY_ENTRY_LIMIT = 12;
export const VERIFY_ENTRY_CHAR_LIMIT = 2_000;
export const VERIFY_VALUE_LIMIT = 12;
export const VERIFY_FRAME_CHAR_LIMIT = 200;

export function normalizeVerifyAnswer(answer) {
  if (answer === undefined) return { entries: [], warnings: [] };
  const input = typeof answer === 'string' ? [answer] : answer;
  if (!Array.isArray(input) || input.some(value => typeof value !== 'string' || !value.trim())) {
    throw new TypeError('answer takes a string or a list of nonempty strings');
  }
  const warnings = [];
  if (input.length > VERIFY_ENTRY_LIMIT) warnings.push(`answer truncated to ${VERIFY_ENTRY_LIMIT} entries from ${input.length}`);
  const entries = input.slice(0, VERIFY_ENTRY_LIMIT).map((value, index) => {
    if (value.length <= VERIFY_ENTRY_CHAR_LIMIT) return value;
    warnings.push(`answer entry ${index + 1} truncated to ${VERIFY_ENTRY_CHAR_LIMIT} characters from ${value.length}`);
    // Do not leave half of a UTF-16 surrogate pair at the cut.
    return value.slice(0, /[\uD800-\uDBFF]/u.test(value[VERIFY_ENTRY_CHAR_LIMIT - 1]) ? VERIFY_ENTRY_CHAR_LIMIT - 1 : VERIFY_ENTRY_CHAR_LIMIT);
  });
  return { entries, warnings };
}

const key = value => value.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const common = new Set(('a an the of to and or in on at for with from by as is are was were be been being it its this that these those '
  + 'i we you they my our your their have has had do does did can could should would will may might '
  + 'answer result results found shown show shows selected select selection page website requested request '
  + 'matches match matching requirements condition conditions task contains following available located '
  + 'there here also only all both each which who what when where how than then most more less not no yes').split(' '));
const months = '(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)';
const dates = new RegExp(`\\b(?:\\d{4}-\\d{1,2}-\\d{1,2}|\\d{1,2}[/.]\\d{1,2}[/.]\\d{2,4}|${months}\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?(?:,?\\s+\\d{4})?|\\d{1,2}(?:st|nd|rd|th)?\\s+${months}\\.?(?:\\s+\\d{4})?)\\b`, 'giu');
const numbers = /(?<![\p{L}\p{N}])(?:[$€£¥₹]\s*)?[-−+]?\d+(?:[,.]\d+)*(?:\s*(?:%|°[CF]|USD|EUR|GBP|CAD|AUD|JPY|dollars?|euros?|pounds?|million|billion|thousand|km|cm|mm|miles?|mi|kg|grams?|g|lbs?|oz|GB|MB|TB|hours?|hrs?|minutes?|mins?|seconds?|secs?|days?|years?|inches?|feet|ft|meters?|metres?)(?![\p{L}\p{N}]))?/giu;
const names = /\b(?:[\p{Lu}][\p{L}\p{N}'’.-]*)(?:\s+(?:(?:of|the|and|de|van|von)\s+)?[\p{Lu}][\p{L}\p{N}'’.-]*)*/gu;

function distinctiveWords(text) {
  const words = [...new Set(text.match(/[\p{L}][\p{L}\p{N}'’-]*/gu) ?? [])]
    .filter(word => word.length <= VERIFY_FRAME_CHAR_LIMIT);
  const distinctive = words.filter(word => !common.has(key(word))).sort((a, b) => b.length - a.length);
  return (distinctive.length ? distinctive : words).slice(0, 3);
}

function entryValues(entry, warnings, entryIndex) {
  const text = entry.trim();
  const words = text.match(/[\p{L}\p{N}]+/gu) ?? [];
  // Preserve concise literal values, including their original spacing, for V0
  // callers. Prose cues cause extraction even when the sentence is short.
  if (entry.length <= VERIFY_FRAME_CHAR_LIMIT && words.length <= 8
    && !/["“”‘’]|(?:^|\s)'[^']+'|[;:!?\n]/u.test(text)
    && !/\b(?:is|are|was|were|has|have|found|selected|shows?|contains?|because|matches?|costs?)\b/iu.test(text)) return [entry];
  const values = [], spans = [];
  const add = (value, start, length) => {
    value = value.trim();
    if (!value) return;
    if (start !== undefined) spans.push([start, start + length]);
    if (value.length > VERIFY_FRAME_CHAR_LIMIT) {
      warnings.push(`answer entry ${entryIndex + 1} contains a value longer than ${VERIFY_FRAME_CHAR_LIMIT} characters; framing whole numbers or words instead of a prefix`);
      for (const match of value.matchAll(numbers)) {
        if (match[0].length <= VERIFY_FRAME_CHAR_LIMIT) add(match[0]);
      }
      for (const word of distinctiveWords(value)) add(word);
      return;
    }
    if (!values.some(old => key(old) === key(value))) values.push(value);
  };
  for (const match of text.matchAll(/"([^"\n]+)"|“([^”\n]+)”|‘([^’\n]+)’|(?<!\p{L})'([^'\n]+)'(?!\p{L})/gu)) {
    add(match.slice(1).find(Boolean), match.index, match[0].length);
  }
  for (const match of text.matchAll(dates)) add(match[0], match.index, match[0].length);
  for (const match of text.matchAll(numbers)) {
    if (!spans.some(([start, end]) => match.index >= start && match.index < end)) add(match[0], match.index, match[0].length);
  }
  for (const match of text.matchAll(names)) {
    const value = match[0].replace(/[.,]+$/u, '');
    if (!spans.some(([start, end]) => match.index >= start && match.index < end)
      && !value.split(/\s+/u).every(word => common.has(key(word))) && !new RegExp(`^${months}$`, 'iu').test(value)) add(value);
  }
  if (!values.length) {
    // Independent words are frame targets; concatenating nonadjacent words
    // would invent a phrase that the actual page never said.
    for (const word of distinctiveWords(text)) add(word);
    if (!values.length) add(text);
  }
  return values;
}

export function deriveTaskAnswerValues(entries) {
  const warnings = [];
  const candidates = entries.map((entry, index) => entryValues(entry, warnings, index)), values = [], seen = new Set();
  // Round-robin selection gives every retained entry a chance within the cap.
  for (let at = 0; candidates.some(group => at < group.length); at++) {
    for (const group of candidates) {
      const value = group[at];
      if (value === undefined || seen.has(key(value))) continue;
      seen.add(key(value));
      if (values.length < VERIFY_VALUE_LIMIT) values.push(value);
    }
  }
  if (seen.size > values.length) warnings.push(`answer framing limited to ${VERIFY_VALUE_LIMIT} of ${seen.size} derived values`);
  return { values, warnings: [...new Set(warnings)] };
}
