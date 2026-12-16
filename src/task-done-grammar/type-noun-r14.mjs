// Pure type-noun rules for the task contract's population noun and the TYPE
// proof's matches (see task-type-noun.spec.md beside this file): which nouns
// name the search's results instead of a type (generic), the canonical
// singular of any other common noun, and whether a page-stated itemtype or a
// selected option's text is that noun. No I/O, no globals, no clock: every
// input comes in as plain JSON, every answer goes out as plain JSON
// (typeNoun), and the golden vectors in tests/vectors/task-type-noun.vectors.json
// are the contract any implementation must pass (JS today; Rust → WebAssembly later).

// The closed type forms the certificate has always known (TASK-DONE-DESIGN_v2
// §2.3 member_types): each row's first word is the canonical singular.
const TYPE_FORMS = [
  ['article', 'articles'],
  ['event', 'events'],
  ['movie', 'movies'],
  ['webinar', 'webinars', 'webinar events'],
  ['resort', 'resorts'],
  ['hotel', 'hotels'],
  ['health clinic', 'health clinics'],
  ['training', 'trainings'],
];
// DR-121 R1: these population nouns name the search's results, not a type.
// "page(s)" only inside "search results page(s)"; alone it stays a noun.
const GENERIC_NOUNS = [
  'result', 'results', 'item', 'items', 'entry', 'entries', 'hit', 'hits',
  'match', 'matches', 'listing', 'listings', 'record', 'records', 'row', 'rows',
  'thing', 'things', 'link', 'links', 'search results page', 'search results pages',
];
// DR-121 R3: the irregular singulars. "data" stays "data".
const IRREGULAR = new Map([
  ['people', 'person'], ['children', 'child'], ['men', 'man'], ['women', 'woman'],
  ['feet', 'foot'], ['teeth', 'tooth'], ['mice', 'mouse'], ['data', 'data'],
]);
const WORD = /^[\p{L}\p{M}]+(?:['’\-][\p{L}\p{M}]+)*$/u;
const clean = value => (typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '');
const wordsOf = text => text.split(' ').filter(Boolean);
// DR-121 R3: the canonical singular of one lowercased word. A word already
// singular stays: `-ss` words never pluralise by bare `-s` (their plural is
// the `-sses` form the ending rule covers), so "business" stays "business".
const singularOf = word => {
  if (IRREGULAR.has(word)) return IRREGULAR.get(word);
  if (/ies$/u.test(word)) return word.slice(0, -3) + 'y';
  if (/(?:xes|ches|shes|sses)$/u.test(word)) return word.slice(0, -2);
  if (/ss$/u.test(word)) return word;
  if (/s$/u.test(word)) return word.slice(0, -1);
  return word;
};
// A word begins with an uppercase letter (a proper-noun spelling).
const capitalised = word => /^[\p{Lu}\p{Lt}]/u.test(word);
// A single word's comparable singular: a closed form word (movies) takes its
// row's canonical head; any other word takes the mechanical R3 rule.
const wordSingular = word => {
  for (const forms of TYPE_FORMS) if (forms.includes(word)) return forms[0].split(' ').at(-1);
  return singularOf(word);
};

/** The noun phrase's classification and canonical singular. */
function canonical(noun) {
  const text = clean(noun);
  if (!text) return { generic: false, singular: null, words: [] };
  const raw = wordsOf(text);
  if (!raw.length || raw.some(w => !WORD.test(w))) return { generic: false, singular: null, words: [] };
  const words = raw.map(w => w.toLowerCase());
  const phrase = words.join(' ');
  for (const forms of TYPE_FORMS) if (forms.includes(phrase)) return { generic: false, singular: forms[0], words };
  if (GENERIC_NOUNS.includes(phrase)) return { generic: true, singular: null, words };
  // A proper noun is told by its head: a capitalised last word ("Stanfords") is
  // not a type noun; a common head keeps its proper modifiers ("New York hotels").
  if (capitalised(raw.at(-1))) return { generic: false, singular: null, words };
  return { generic: false, singular: [...words.slice(0, -1), singularOf(words.at(-1))].join(' '), words };
}

/** The canonical noun's head-word singular a page fact must equal, or null when the noun names no type. */
const headSingular = noun => {
  const read = canonical(noun);
  return read.generic || read.singular === null ? null : singularOf(read.singular.split(' ').at(-1));
};

/** DR-121 R4: an itemtype's last path segment, lowercased and split on case change. */
function segmentWords(itemtype) {
  if (typeof itemtype !== 'string') return { segment: null, words: [], last: null };
  const segment = itemtype.split(/[/#]/u).filter(Boolean).at(-1) ?? null;
  if (segment === null || segment === '') return { segment: null, words: [], last: null };
  const split = segment.replace(/(?<=[\p{Ll}\p{M}\p{N}])(?=[\p{Lu}\p{Lt}])/gu, ' ').toLowerCase();
  const words = split.split(/[^\p{L}\p{M}'’\-]+/u).filter(Boolean);
  return { segment, words, last: words.at(-1) ?? null };
}

/** One JSON-in/JSON-out entry: op canonical, matchesItemtype, matchesOption or offersNoun. */
export function typeNoun(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { error: 'unknown_op' };
  if (input.op === 'canonical') {
    const { generic, singular, words } = canonical(input.noun);
    return { generic, singular, words };
  }
  if (input.op === 'matchesItemtype') {
    const want = headSingular(input.noun);
    const { segment, last } = segmentWords(input.itemtype);
    return { matches: !!want && !!last && wordSingular(last) === want, segment, last };
  }
  if (input.op === 'matchesOption') {
    const want = headSingular(input.noun);
    const words = wordsOf(clean(input.text).toLowerCase());
    const last = words.at(-1);
    return { matches: !!want && !!last && WORD.test(last) && wordSingular(last) === want };
  }
  // DR-137: whether a choice's options offer the noun at all (each option by
  // the matchesOption rule); `at` lists the matching options' indexes.
  if (input.op === 'offersNoun') {
    const want = headSingular(input.noun);
    const at = [];
    if (want && Array.isArray(input.options)) input.options.forEach((text, index) => {
      if (typeof text !== 'string') return;
      const last = wordsOf(clean(text).toLowerCase()).at(-1);
      if (last && WORD.test(last) && wordSingular(last) === want) at.push(index);
    });
    return { offers: at.length > 0, at };
  }
  return { error: 'unknown_op' };
}
