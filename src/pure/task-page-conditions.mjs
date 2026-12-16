// CONDFIRST (0.10.3 candidate): the page as witness for a task's conditions.
// A phrase of the task that equals exactly one option a filter control on this page offers is a
// named condition; so is a sort the task's wording asks for that the page's sorter offers.
// Pure: JSON in, JSON out. No page read, model, clock or state. Unknown is silent.
import { taskRangeOptions } from './task-range-options.mjs';
import { CHIP_FILLER, CHIP_OPEN_END, chipFold, chipTokens, toggleChipMatch, toggleChipWords } from './toggle-chip-match.mjs';
import { chooseSort, sortQueryWitness, sortSense, sortWanted } from '../browser-page-facets.mjs';

const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/[‘’ʼ]/gu, "'")
  .replace(/[“”]/gu, '"').replace(/\s+/gu, ' ').trim();
const escape = text => text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const wordy = text => new RegExp(`(?<![\\p{L}\\p{N}])${escape(text)}(?![\\p{L}\\p{N}])`, 'u');
// One-word option labels that are ordinary words of a sentence, never a condition by themselves.
const COMMON = new Set(['all', 'any', 'none', 'other', 'others', 'more', 'less', 'new', 'used', 'sale', 'free', 'yes', 'no', 'on', 'off', 'in', 'of',
  'the', 'and', 'or', 'for', 'with', 'show', 'view', 'list', 'find', 'top', 'best', 'home', 'open', 'now', 'today', 'online', 'default',
  'featured', 'relevance', 'recommended', 'popular', 'products', 'product', 'items', 'item', 'results', 'result', 'page', 'site', 'search',
  'price', 'brand', 'color', 'size', 'rating', 'date', 'location', 'category', 'type', 'name', 'time', 'week', 'day', 'month', 'year',
  'one', 'two', 'three', 'first', 'last', 'next', 'me', 'my', 'us', 'it', 'at', 'to', 'by', 'from', 'that', 'this', 'are', 'is', 'has', 'have']);
// A sort the wording asks for, and the words an offered sort option must carry to be it.
const ASC = /low\s*(?:to|-|–|—)\s*high|lowest|ascending|\basc\b|cheapest/u;
const DESC_PHRASE = /high\s*(?:to|-|–|—)\s*low/u;
// `field` and `dir` are the sense in the sort reader's words (src/browser-page-facets.mjs sortSense), so final finish's
// witness reads the same option for the same superlative (`sortOptionNamed` below).
const SORTS = [
  { cue: /\b(cheapest|lowest[- ]priced?|lowest price|least expensive|most affordable|price[:,]? low(?:est)? to high)\b/u, sense: 'price low to high', field: 'price', dir: 'asc',
    option: label => /price/u.test(label) && ASC.test(label) && !DESC_PHRASE.test(label) },
  { cue: /\b(most expensive|highest[- ]priced?|highest price|priciest|price[:,]? high(?:est)? to low)\b/u, sense: 'price high to low', field: 'price', dir: 'desc',
    option: label => /price/u.test(label) && (DESC_PHRASE.test(label) || /highest|descending|\bdesc\b/u.test(label)) && !/low\s*(?:to|-|–|—)\s*high/u.test(label) },
  { cue: /\b(highest[- ]rated|top[- ]rated|best[- ]rated|highest (?:\w+ )?ratings?|best reviewed|highest reviewed)\b/u, sense: 'highest rated', field: 'rating', dir: 'desc',
    option: label => /(rating|rated|review)/u.test(label) && !/low\s*(to|-)\s*high|lowest/u.test(label) },
  { cue: /\b(most popular|best[- ]sell(?:ing|ers?)|most viewed|most played|trending)\b/u, sense: 'most popular', field: 'popularity', dir: 'desc',
    option: label => /(popular|best\s*sell|bestsell|most viewed|most played|trending)/u.test(label) },
  { cue: /\b(nearest|closest)\b/u, sense: 'nearest', field: 'distance', dir: 'asc', option: label => /(distance|nearest|closest)/u.test(label) },
  { cue: /\b(newest|latest|most recent(?:ly)?)\b/u, sense: 'newest', field: 'date', dir: 'desc', option: label => /(newest|latest|most recent|new arrivals|date.*(new|desc)|recent)/u.test(label) },
];
// NEARESTSORT (0.10.4): an option whose own words state the other way is never the superlative's ("Distance: farthest
// first" is not "nearest", "Least popular" not "most popular"), whatever field words it shares.
const SAYS_ASC = /low\s*(?:to|-|–|—|>|→)\s*high|\b(?:lowest|ascending|asc|cheapest|nearest|closest|oldest|least|smallest|shortest|fewest)\b|\ba ?(?:-|–|—|>|→|to) ?z\b|[↑▲⬆]/u;
const SAYS_DESC = /high\s*(?:to|-|–|—|>|→)\s*low|\b(?:highest|descending|desc|newest|latest|most|farthest|furthest|largest|longest|top|best)\b|\bz ?(?:-|–|—|>|→|to) ?a\b|[↓▼⬇]/u;
// SORT-OPTION-DIRECTION (0.10.4): a label whose words say a way (the sort reader's, in the order they come: "Price (Low >
// High)", "Price: Highest to Lowest") is this sense's only where it says this sense's field and way; a label the reader
// reads as another field is never this sense's ("Name (Newest first)" is no date sort). A label that says no way keeps
// the table's words, and is never one whose words name the other way.
const offers = (sort, label) => {
  const sense = sortSense(label);
  if (sense.field !== null && sense.field !== sort.field) return false;
  if (sense.said) return sense.dir === sort.dir;
  return sort.option(label) && !(sort.dir === 'asc' ? SAYS_DESC : SAYS_ASC).test(label);
};
/** Does this sorter label name the superlative of this sense (field and way, in the sort reader's words)? The one
 * table the conditions-first hint matches by; final finish's witness reads it for a label that names a field and no
 * way ("Distance", "Average Rating"). */
export const sortOptionNamed = (field, dir, label) => typeof label === 'string'
  && SORTS.some(sort => sort.field === field && sort.dir === dir && offers(sort, norm(label)));
// R1 (availability): a control the page's read marks disabled (`disabled`, the witness read) or `unavailable` (the default
// read: natively disabled by itself, a disabled select, fieldset or optgroup) is never available: its state is unknown here,
// so no consumer of this reader (the notice's hint, the ready call, final finish's seeds) offers it.
const unavailable = control => control?.disabled === true || control?.unavailable === true;
const optionLabels = group => group?.kind === 'select'
  ? (group.select?.options ?? []).map(option => ({ label: option.label, on: option.selected === true, hidden: option.hidden === true,
    unknown: unavailable(option) || unavailable(group.select) || option.indeterminate === true || option.stateless === true
      || (group.select?.options ?? []).filter(row => row.selected === true).length !== 1 }))
  : (group?.options ?? []).map(option => ({ label: option.label, on: option.checked === true || option.selected === true, hidden: option.hidden === true,
    unknown: option.stateless === true || option.indeterminate === true || unavailable(option) }));
// B1 (worker 1's review): words the task excludes, asks about or offers as an example are not conditions to apply.
const NOT_WANTED = /(?<![\p{L}\p{N}])(not|no|non|except|excluding|exclude|without|other than|instead of|rather than|avoid|never|isn't|aren't|don't|doesn't|whether|if|unless|e\.g\.|such as|for example)(?![\p{L}\p{N}])[^.;!?]{0,32}$/u;
// ... and after them ("X must not be selected"), and a yes/no question about a state ("Is X selected?").
const NOT_AFTER = /^ ?(?:\p{L}+ )?(?:(?:must|should|shall|can|could|will|would|is|are|was|were|do|does|did) ?)?(?:not(?![\p{L}\p{N}])|never(?![\p{L}\p{N}])|n't)|^ (?:is|are|was|were|must|should|does|do) ?n't|^[^.;!?,]{0,24}(?<![\p{L}\p{N}])(?:excluded|unselected|deselected|unchecked)(?![\p{L}\p{N}])/u;
// A question about a control's state ("Is Willow selected?") or whether something is offered ("Is Willow available?").
// The question opens the mention's own clause and its state word comes after the mention; the sentence asks (?).
const QUESTION_OPENS = /^\s*(?:(?:and|then|but)\s+)?(?:is|are|was|were|does|do|did|has|have|can)(?![\p{L}\p{N}])/iu;
const STATE_WORD = /(?<![\p{L}\p{N}])(?:selected|checked|applied|chosen|set)(?![\p{L}\p{N}])/iu;
const OFFER_WORD = /(?<![\p{L}\p{N}])(?:available|offered|listed|shown)(?![\p{L}\p{N}])/iu;
// Sentences and clauses (worker 1's second askedness review). The period of an abbreviation ("e.g.", "i.e.", "etc.",
// "vs.", "cf.", "approx.", "incl.") or of a number ("4.5") does not end a sentence. Inside a sentence, a new clause
// starts at a comma, or at "and"/"then"/"but", followed by a new request verb or a question opener: "Are blue shoes
// selected, and find red shoes?" is two clauses. Where no such mark is found the sentence is one clause, so a reason
// read off it keeps the scope it had.
// Every quote form reads alike (worker 1's recheck, B1): straight and curly, double and single. A straight or curly
// single mark between two letters is an apostrophe ("Women's"), never a quote. An unclosed quote runs to the end.
// The curly marks are mapped one code unit for one, so indexes stay those of the task.
const QUOTED = /"[^"]*(?:"|$)|(?<![\p{L}\p{N}])'(?:[^'\n]|(?<=[\p{L}\p{N}])'(?=[\p{L}\p{N}]))*(?:'(?![\p{L}\p{N}])|$)/gu;
const quotedAt = (task, index) => [...task.replace(/[‘’ʼ]/gu, "'").replace(/[“”«»„]/gu, '"').matchAll(QUOTED)]
  .some(hit => hit.index < index && index < hit.index + hit[0].length);
/** Is the character at `index` of the task inside a quoted phrase (every quote form alike, as above)? (NEARESTSORT:
 * final finish hands no compiled sort whose words are quoted to its witness, src/final-finish-intent.mjs.) */
export const insideQuote = (text, index) => typeof text === 'string' && Number.isSafeInteger(index) && quotedAt(text, index);
// [start, end) of every quoted phrase of the text (indexes are the text's own, as above).
function quoteSpans(task) {
  return [...String(task).replace(/[‘’ʼ]/gu, "'").replace(/[“”«»„]/gu, '"').matchAll(QUOTED)].map(hit => [hit.index, hit.index + hit[0].length]);
}
const ABBREVIATION = /(?<![\p{L}\p{N}])(?:e\.g|i\.e|etc|vs|cf|approx|incl)\.|\d\.(?=\d)|(?<=[\p{L}\p{N}])\.(?=(?:com|org|net|co|io|uk|de|fr|edu|gov|shop|store|ca|au|jp|app)(?![\p{L}\p{N}]))/giu;
const sentenceMarks = text => String(text).replace(ABBREVIATION, hit => hit.replace(/\./gu, '․'));
const NEW_REQUEST = /(?:,\s*(?:(?:and|then|but)\s+)?|\s(?:and|then|but)\s+)(?=(?:(?:also|please|then|now)\s+)?(?:find|show|list|search|get|buy|look|select|choose|pick|sort|filter|open|tell|give|compare|book|check|add|go|return|report|identify|locate|display|view|browse|explain|define|describe|apply|use|order|read|see|click|navigate|visit|is|are|was|were|does|do|did|can|could|will|would|should|what|which|where|who|how|when|why)(?![\p{L}\p{N}]))/giu;
// [from, to) of the sentence and of the clause holding the span [start, end).
function clauseOf(text, start, end) {
  const marks = sentenceMarks(text);
  const sentenceFrom = Math.max(...['.', ';', '!', '?'].map(mark => marks.lastIndexOf(mark, start - 1))) + 1;
  const ends = ['.', ';', '!', '?'].map(mark => marks.indexOf(mark, end)).filter(at => at >= 0);
  const sentenceTo = ends.length ? Math.min(...ends) : marks.length;
  let from = sentenceFrom, to = sentenceTo;
  const quotes = quoteSpans(marks);
  for (const split of marks.slice(sentenceFrom, sentenceTo).matchAll(NEW_REQUEST)) {
    const at = sentenceFrom + split.index;
    // MENTIONUNASKED (C20): a quoted phrase is one unit; "Go and find green shoes" in quotes is no new request.
    if (quotes.some(([a, b]) => a < at && at < b)) continue;
    if (at + split[0].length <= start) from = at + split[0].length;
    else if (at >= end) { to = at; break; }
  }
  return { sentenceFrom, sentenceTo, from, to };
}
// Worker 1's reviews (14-15 Nov 2026, B1): a task may NAME a control's words without asking for them ("Explain what the
// Platform option Orion Two means"). A mention is the SUBJECT of an explanation when the cue stands at the mention
// itself: a cue anywhere in the sentence would silence "What are the food festivals this weekend?" and "What is the
// cheapest drive for X?", which are requests. One vocabulary, shared with final finish's page seeds.
const EXPLAIN_BEFORE = /(?<![\p{L}\p{N}])(?:explain|define|definition of|meaning of|describe what|tell me about|difference between)(?:\s+\S+){0,4}\s*$/iu;
const WHAT_BEFORE = /(?<![\p{L}\p{N}])(?:what (?:is|are|was|were|does|do|did)|what's)(?:\s+(?:the|a|an))?\s*$/iu;
const EXPLAIN_OPENS = /^\s*(?:(?:and|then|but|also|please|now)\s+)*(?:explain|define|describe\s+(?:what|how|why|which)|what\s+is\s+meant\s+by)(?![\p{L}\p{N}])/iu;
const WHAT_MEAN_OPENS = /^\s*(?:(?:and|then|but|also|please|now)\s+)*what\s+(?:does|do|did)(?![\p{L}\p{N}])/iu;
const EXPLAIN_AFTER = /^\s*(?:\S+\s+){0,2}(?:means?|meant|stands? for|refers? to)(?![\p{L}\p{N}])/iu;
// "What is X?" asks about X only where X heads its clause: "What is the Orion Two option for?", "What is Willow?".
// "What are the food & drink festivals this weekend?" asks for festivals; the words only describe them.
const WHAT_SUBJECT_AFTER = /^\s*["']?\s*(?:(?:option|filter|choice|setting|label|tag|value|term|word|brand|category|button|checkbox)s?\s*)?(?:for|about)?\s*$/iu;
// `subject: false` for a word that describes what is asked for rather than naming a thing ("What is the cheapest
// chair?" asks for the cheapest chair), so "what is the" before it is a request, not a question about it.
export function explainedAt(text, index, length, { subject = true } = {}) {
  const { from, to } = clauseOf(String(text ?? ''), index, index + length);
  const before = text.slice(from, index), after = text.slice(index + length, to);
  // A clause that OPENS with an explanation explains every mention in it, to the clause's end (Main, after worker 1's
  // joined review: 'Explain the example "Calvin Klein" shirts in red.'). A new request after the clause boundary is
  // judged on its own; a mid-sentence "explain" keeps the bounded reach below.
  if (EXPLAIN_OPENS.test(before) || (WHAT_MEAN_OPENS.test(before) && /(?<![\p{L}\p{N}])mean(?:s|t)?(?![\p{L}\p{N}])/iu.test(text.slice(from, to)))) return true;
  return EXPLAIN_BEFORE.test(before) || (subject && WHAT_BEFORE.test(before) && WHAT_SUBJECT_AFTER.test(after)) || EXPLAIN_AFTER.test(after);
}
// Every plain mention of the words is explained. Kept for callers that ask only about explanations; whether the task
// asks for the words is `mentionAsked` below, which judges every mention on its own.
export function aboutTheWords(text, words) {
  const task = norm(text), wanted = norm(words);
  if (!wanted) return false;
  const mentions = [...task.matchAll(new RegExp(wordy(wanted).source, 'gu'))];
  return mentions.length > 0 && mentions.every(hit => explainedAt(task, hit.index, wanted.length));
}
// "Search for X": the words after it are what is typed (worker 1's 0.10.4 review). A mention there names a condition
// only beside more words of the search ("search for Willow brand chairs"): the whole search ("search for Willow",
// "search for the cheapest") or a quoted phrase is the query itself. The search ends at the clause or a preposition.
const SEARCH_FOR = /(?<![\p{L}\p{N}])search(?:es|ed|ing)? for\s+([^.;!?,]*)$/u;
const SEARCH_END = /[.;!?,]|\s(?:on|in|at|from|within|using|via|with|near|under|over|for|to)(?![\p{L}\p{N}])/u;
const searchQueryAt = (task, index, length) => {
  const cue = SEARCH_FOR.exec(task.slice(0, index));
  if (!cue) return false;
  if (quotedAt(task, index)) return true;
  const rest = task.slice(index + length);
  const end = SEARCH_END.exec(rest);
  const others = `${cue[1]} ${end ? rest.slice(0, end.index) : rest}`.replace(/["'‘’“”«»„]/gu, ' ')
    .replace(/(?<![\p{L}\p{N}])(?:a|an|the|some|any)(?![\p{L}\p{N}])/gu, ' ').trim();
  return others === '';
};
// The conditions-first hint and final finish's page seeds share this answer to "is this mention asked for?".
// The task compiler keeps its independent 650304880 rules (Main's REMOVE ruling, 15 Nov 2026).
// `mentionUnasked(text, start, end)` takes the task sentence and one mention's UTF-16 span in it and answers the
// reasons that mention is NOT a request, in a fixed order; [] means it is asked for. Pure; case is ignored (the text
// is lowered one code unit for one, so spans stay exact). The reasons:
//   negated      "not Willow", "without", "never", "Willow must not be selected", earlier in the clause or right after
//   optional     "preferably", "maybe", "... optional", "... only if"
//   alternative  the sentence offers alternatives ("Willow or Birch")
//   example      "for example", "such as", "e.g." before it
//   conditional  "whether", "if", "unless" before it
//   state        the sentence asks about a control's state ("Is Willow selected?", "... checked/applied/chosen/set?")
//   offer        the sentence asks whether something is offered ("Is Willow available?", "... offered/listed/shown?");
//                the page-words hint and page seeds stay silent on this reason
//   verdict      the clause is a yes/no question about one named thing the mention describes ("Is this the cheapest
//                laptop?", "Is the Acme X1 the closest store?"): it asks for a verdict on that thing, not for the
//                order or the filter. "Is the cheapest laptop in stock?" and "Which store is closest?" ask for it.
//   query        the mention is the whole of a search ("search for Willow") or inside a quoted phrase of a search
//                (every quote form alike; a single mark between letters is an apostrophe, "Women's")
//   quoted-about the mention is inside a quoted phrase the task talks about (an explain/translate/spell/count cue, or a title)
//   explained    the subject of an explanation (`explainedAt`); `subject: false` for a word that describes what is
//                asked for ("What is the cheapest chair?"), which "what is the" never makes a subject
// A quoted phrase outside a search is no reason by itself: 'Find "Calvin Klein" shirts' asks for the brand
// (tests/condfirst-shadow.test.mjs); a quoted phrase that is explained or an example is caught by those reasons.
// These page-derived consumers honour every reason. This helper does not set compiler strength.
const lower = text => String(text ?? '').replace(/\p{Lu}/gu, letter => { const low = letter.toLowerCase(); return low.length === letter.length ? low : letter; });
const EXAMPLE_BEFORE = /(?<![\p{L}\p{N}])(?:e\.g\.|such as|for example)(?![\p{L}\p{N}])[^.;!?]{0,32}$/u;
const CONDITIONAL_BEFORE = /(?<![\p{L}\p{N}])(?:whether|if|unless)(?![\p{L}\p{N}])[^.;!?]{0,32}$/u;
// NEARESTSORT (0.10.4): "is/are/was/were <a subject of one to six words> the|a|an <mention>" opens the clause.
const VERDICT_BEFORE = /^\s*(?:(?:and|then|but)\s+)?(?:is|are|was|were)\s+(?!there(?![\p{L}\p{N}]))[^\s,;:]+(?:\s+[^\s,;:]+){0,5}?\s+(?:the|a|an)\s+$/u;
// MENTIONUNASKED (C20): a quoted phrase the task TALKS ABOUT, not one it asks the run to look for. The cue stands in
// front of the quote ("Explain the sentence "...", "translate "..." into French", "how do you spell "...", "how many
// words in "..."), or the quote is a title ("the book "The Green Mile""). A quote that is a search ("search for "..."")
// or an option name ("filter by "Free Shipping"") has no such cue and stays asked (or its own `query` reason).
// The cue reaches at most six words and stops at a comma or a gerund ("Summarize the reviews, filtering by "5 stars"" and
// "... filtering by "5 stars"" are requests); a cue is never carried across a new request.
const CUE_WORD = String.raw`(?:\s+(?!(?:string|thing|ring|king|wing|sing)(?![\p{L}\p{N}]))(?![^\s,]{3,}ing(?![\p{L}\p{N}]))[^\s,]+)`;
const ABOUT_QUOTE_BEFORE = new RegExp(String.raw`(?<![\p{L}\p{N}])(?:explain|define|translate|spell|paraphrase|rephrase|summari[sz]e|pronounce|proofread|parse|how (?:do|would|can) (?:you|i|we) spell|how many (?:words|letters|characters|syllables|times)|count(?:\s+the)? (?:words|letters|characters|syllables)|meaning of|what does)(?![\p{L}\p{N}])${CUE_WORD}{0,6}\s*$`, 'u');
// "Say "..." aloud": the words after the quote say what is done with it.
const ABOUT_QUOTE_AFTER = /^\s*(?:aloud|out loud)(?![\p{L}\p{N}])/u;
// A title: a SINGULAR title noun after a/an/the/this/that ("the book "The Green Mile""), or titled/entitled. A plural
// ("books "Under $10"", "the movies "Free Shipping" deals") describes what is searched for, not one title.
const TITLE_BEFORE = /(?<![\p{L}\p{N}])(?:(?:a|an|the|this|that)\s+(?:book|e-?book|audiobook|novel|movie|film|song|album|poem|magazine|episode)|titled|entitled)\s+$/u;
function quotedAbout(task, start, length) {
  const span = quoteSpans(task).find(([a, b]) => a < start && start + length <= b);
  if (!span) return false;
  const { from } = clauseOf(task, span[0], span[1]);
  const before = task.slice(from, span[0]);
  return ABOUT_QUOTE_BEFORE.test(before) || TITLE_BEFORE.test(before) || ABOUT_QUOTE_AFTER.test(task.slice(span[1], Math.min(task.length, span[1] + 40)));
}
// MENTIONUNASKED-C (C20c): conditions the task does NOT want applied, though its words name them. A model decides
// there, so the finish must not push them. One shared answer, no parser: each reason reads the mention's own clause
// (or the sentence, for the ones that stand over it).
//   removed      a removal verb governs the mention ("Remove the green filter", "Uncheck green", "Turn off free shipping",
//                "Ignore the ... filter", "Skip the green ones"); "Reset / Clear / Drop / Hide / Disable" only open a clause
//   excluded     "Filter out green shoes", "any color but green": the condition is a NEGATION, never "apply green"
//   hands-off    "without changing / filtering / sorting ...", "keep the default order", "leave the filters as they are":
//                a sort word under a sort cue and a non-sort word under a filter cue
//   corrected    "green shoes, no wait, blue": a mention before a self-correction mark of its sentence is withdrawn
//   verify       "Verify the green filter is applied": checking a state is not setting it
//   question     "Should I filter by green?", "Do you see a Free Shipping option?": a question about the control
//   hypothetical "Suppose / Imagine / What if / Let's say ...": nothing is done, so nothing is applied
//   elsewhere    "On amazon.com find ...", "On the other site, sort ...": another site than this page
//   reference    "cheaper than the green ones", "a shoe whose name contains the word green": a yardstick or a name, not a request
//   past         "The previous agent sorted by price ...": a report of what was done, not a request
const CLAUSE_LEAD = String.raw`^\s*(?:(?:and|then|but|also|please|now|just|first|next|finally)\s+)*(?:(?:can|could|would|will) you\s+(?:please\s+)?)?`;
const REACH = String.raw`(?:\s+(?!(?:and|then|but|or|keep|show|pick|select|choose|find|list|sort|apply|use|get|open|click|buy|add|filter by)(?![\p{L}\p{N}]))[^\s,;:]+){0,6}\s*$`;
const REMOVE_ANYWHERE = new RegExp(String.raw`(?<![\p{L}\p{N}])(?:remov(?:e|ing)|uncheck(?:ing)?|untick(?:ing)?|un-?select(?:ing)?|deselect(?:ing)?|turn(?:ed|ing)? (?:it |them |this |that )?off|switch(?:ed|ing)? (?:it |them |this |that )?off|toggle(?:d|ing)? (?:it |them |this |that )?off|untoggle|get(?:ting)? rid of|ignor(?:e|ing)|disregard(?:ing)?|skip(?:ping)?(?!\s+to(?![\p{L}\p{N}]))|leav(?:e|ing) out|filter(?:ed|ing)? out|take(?:n)? (?:it |them )?off|undo(?:ing)?)(?![\p{L}\p{N}])${REACH}`, 'u');
const REMOVE_OPENING = new RegExp(String.raw`${CLAUSE_LEAD}(?:reset|clear|hide|disable|lift|cancel|dismiss|exclude|forget|stop (?:using|applying))(?![\p{L}\p{N}])${REACH}`, 'u');
const EXCEPT_BUT = /(?<![\p{L}\p{N}])(?:any|all|every|anything|everything|whatever|whichever|everyone|anyone)(?![\p{L}\p{N}])[^.;!?,]*(?<![\p{L}\p{N}])but(?![\p{L}\p{N}])[^.;!?,]*$/u;
const FILTER_HANDS = String.raw`(?:without|not)\s+(?:re-?)?(?:filter|apply|narrow)ing(?:\s+(?:by|on|with|the|any|a|an|using|down|results|filters?)){0,3}|(?:without|not)\s+(?:re-?)?(?:chang|alter|touch|us|modify)ing\s+(?:the |any |a |its )?(?:filters?|filtering)|without\s+(?:any\s+)?filters?|(?:keep|leave|retain|stay with|stick (?:with|to)|use)(?:\s+[^\s,;:]+){0,3}\s+(?:filters|filtering)(?:\s+(?:as (?:is|they are|it is)|alone|untouched|unchanged))?`;
const SORT_HANDS = String.raw`(?:without|not)\s+(?:re-?)?(?:chang|alter|touch|modify|adjust|us|apply)ing\s+(?:the |any |a |its )?(?:sort(?:ing)?|order(?:ing)?)|without\s+(?:re-?)?sorting|(?:keep|leave|retain|stay with|stick (?:with|to)|use)(?:\s+[^\s,;:]+){0,3}\s+(?:default|current|existing|original|same|present|initial)\s+(?:sort(?:ing)?|order(?:ing)?)|(?:keep|leave)\s+(?:the\s+)?(?:sort(?:ing)?|order(?:ing)?)\s+(?:as (?:is|it is)|alone|untouched|unchanged)`;
const HANDS_FILTER = new RegExp(`(?<![\\p{L}\\p{N}])(?:${FILTER_HANDS})`, 'u');
const HANDS_SORT = new RegExp(`(?<![\\p{L}\\p{N}])(?:${SORT_HANDS})`, 'u');
const SORTISH = /(?<![\p{L}\p{N}])(?:sort(?:ed|ing)?|order(?:ed|ing)?|price|prices|ascending|descending|asc|desc|cheapest|priciest|least expensive|most expensive|lowest|highest|newest|latest|oldest|nearest|closest|farthest|most popular|best[- ]sell\w*|rated|rating|ratings|a ?(?:-|to) ?z|z ?(?:-|to) ?a|low\w* ?(?:to|-) ?high\w*|high\w* ?(?:to|-) ?low\w*|relevan\w+|most recent|new arrivals)(?![\p{L}\p{N}])/u;
const CORRECTION_AFTER = /^[^.;!?]*?(?:[,;:–—-]|\s)\s*(?:no[,.]?\s+wait|wait[,.]?\s+no|no[,.]?\s+actually|i mean(?!\s+(?:show|list|find|get|pick|give|tell|return|display|see|read|report)(?![\p{L}\p{N}]))|scratch that|make that|correction|oops|never ?mind that|on second thought|rather[,.]?\s+(?:find|show|make|sort|filter|list|get|pick|choose))/u;
const VERIFY_BEFORE = /(?<![\p{L}\p{N}])(?:verify|verifying|confirm|confirming|check|checking|ensure|ensuring|make sure|making sure|validate|validating|assert|find out)(?![\p{L}\p{N}])(?:\s+[^\s,;:]+){0,8}\s*$/u;
const VERIFY_AFTER = /^(?:\s+[^\s,;:.?!]+){0,4}?\s+(?:(?:is|are|was|were|has been|have been|got|gets|get|be)\s+)?(?:applied|selected|checked|ticked|active|enabled|chosen|turned on|switched on|in effect|in place)(?![\p{L}\p{N}])/u;
const QUESTION_ABOUT_CONTROL = /^\s*(?:(?:and|then|but|also)\s+)*(?:(?:should|shall|must|ought) (?:i|we)(?![\p{L}\p{N}])|(?:do|does|did|can|could|would|will) (?:you|i|we|the (?:page|site|store|shop|website)|this (?:page|site|store|shop|website)) (?:even |actually |also |still )?(?:see|have|has|offer|offers|show|shows|display|displays|list|lists|provide|provides|find|support|supports)(?![\p{L}\p{N}])[^.;!?]*\b(?:option|options|filter|filters|button|buttons|checkbox|checkboxes|control|controls|setting|settings|sort|sorting|link|choice|choices|menu|dropdown|toggle)\b|(?:is|are) there (?:a|an|any|some)\b[^.;!?]*\b(?:option|filter|button|checkbox|control|setting|sort|sorting|link|choice|menu|dropdown|toggle)\b)/u;
// "Is the list sorted by price low to high?": a question about the view's state, the mention is the state asked about.
const VIEW_STATE_BEFORE = /(?<![\p{L}\p{N}])(?:sorted|ordered|filtered|ranked|arranged|narrowed|limited)\s+(?:by|on|to)\s+(?:the\s+)?$/u;
// The corrected sentence stands before the correction ("Find green shoes. Actually, make that blue.").
const CORRECTION_NEXT = /^[\s.;!?]*(?:actually[,.]?\s+(?=make that|i mean|scratch that|no wait))?(?:no[,.]?\s+wait|wait[,.]?\s+no|i mean(?!\s+(?:show|list|find|get|pick|give|tell|return|display|see|read|report)(?![\p{L}\p{N}]))|scratch that|make that|correction|oops|on second thought)(?![\p{L}\p{N}])/u;
// A comparison's or a name's reference, not the thing asked for ("shoes cheaper than the green ones", "priced like the green
// model", "a shoe whose name contains the word green"); "than $50" is a bound and is no reference.
const REFERENCE_BEFORE = /(?<![\p{L}\p{N}])(?:than|like|similar to|same as|compared (?:to|with)|relative to)\s+(?:the|that|this|those|these)\s+$|(?<![\p{L}\p{N}])(?:name|title|text|description)s?\s+(?:contains?|includes?|has|have|says?|reads?)\s+(?:the\s+)?(?:word|words|term|text|phrase)?\s*$/u;
// A question followed by an act ("Do you see the green filter? Click it.", "Should I choose green? Yes, choose green.") asks for the act.
const ACT_NEXT = /^\s*(?:(?:yes|yeah|yep|sure|ok|okay)[,.!]?\s+|(?:then|now|please)\s+)*(?:select|click|choose|pick|apply|check|use|open|toggle|tick|press|tap|set|turn on|enable|show|find|filter|sort)(?![\p{L}\p{N}])|^\s*(?:yes|yeah|yep)[,.!]/u;
const HYPOTHETICAL = /(?<![\p{L}\p{N}])(?:suppose|supposing|imagine|imagining|pretend|pretending|hypothetically|assume|assuming|what if|what would|what happens (?:if|when)|let'?s say|say that|say you|would it|if you were to|picture)(?![\p{L}\p{N}])[^.;!?]*$/u;
const ELSEWHERE_OPENS = /^\s*(?:(?:and|then|but|also|now|first|next)\s+)*(?:on|at|over at|from|for|in|within)\s+(?:(?:the|an?)\s+)?(?:(?:other|another|different|previous|old|first|second|original|main|competitor'?s?)\s+(?:site|website|page|store|shop|tab|app|portal|domain)|(?:https?:\/\/)?(?:www\.)?[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|org|net|co|io|uk|de|fr|edu|gov|shop|store|ca|au|in|jp|app)(?:\/\S*)?)(?![\p{L}\p{N}])/u;
const BACK_HERE = /(?<![\p{L}\p{N}])(?:here|this (?:page|site|store|website|shop|tab)|on this|now|current(?:ly)? (?:page|site))(?![\p{L}\p{N}])/u;
const PAST_AGENT = /(?<![\p{L}\p{N}])(?:(?:previous|earlier|prior|last|other|another|former|old|first)\s+(?:agent|run|attempt|session|user|assistant|model|bot|person|operator|worker)|(?:someone|somebody|he|she|they|the (?:agent|user|assistant|bot|model|person|operator)))(?![\p{L}\p{N}])[^.;!?]*?(?<![\p{L}\p{N}])(?:already |earlier |previously )?(?:sorted|filtered|applied|selected|chose|picked|clicked|used|set|ticked|checked|searched|opened|ordered|narrowed)(?![\p{L}\p{N}])[^.;!?]*$/u;
function notWantedHere(task, start, end, from, to, before, sentenceFrom, sentenceTo) {
  const reasons = [], words = task.slice(start, end);
  if (REMOVE_ANYWHERE.test(before) || REMOVE_OPENING.test(before)) reasons.push('removed');
  if (EXCEPT_BUT.test(before)) reasons.push('excluded');
  // hands-off cues stand over the sentence, or the one before it ("Keep the default order; find ...")
  const previous = task.slice(0, sentenceFrom).replace(/[\s.;!?]+$/u, '');
  const lastSentence = previous.slice(Math.max(previous.lastIndexOf('.'), previous.lastIndexOf(';'), previous.lastIndexOf('!'), previous.lastIndexOf('?')) + 1);
  const scope = `${lastSentence} ${task.slice(sentenceFrom, sentenceTo + 1)}`;
  if (SORTISH.test(words) ? HANDS_SORT.test(scope) : HANDS_FILTER.test(scope)) reasons.push('hands-off');
  if (CORRECTION_AFTER.test(task.slice(end, sentenceTo)) || CORRECTION_NEXT.test(task.slice(sentenceTo))) reasons.push('corrected');
  if (REFERENCE_BEFORE.test(task.slice(from, start))) reasons.push('reference');
  if (VERIFY_BEFORE.test(before) && VERIFY_AFTER.test(task.slice(end, to))) reasons.push('verify');
  const asking = task.slice(sentenceFrom, sentenceTo + 1).includes('?') && !ACT_NEXT.test(task.slice(sentenceTo + 1));
  if (asking && (QUESTION_ABOUT_CONTROL.test(task.slice(from, to)) || (QUESTION_OPENS.test(task.slice(from, start)) && VIEW_STATE_BEFORE.test(task.slice(from, start))))) reasons.push('question');
  if (HYPOTHETICAL.test(task.slice(sentenceFrom, start))) reasons.push('hypothetical');
  const lead = task.slice(sentenceFrom, start), opened = ELSEWHERE_OPENS.exec(lead);
  if (opened && !BACK_HERE.test(lead.slice(opened[0].length))) reasons.push('elsewhere');
  if (PAST_AGENT.test(`${lead} ${words}`)) reasons.push('past');
  return reasons;
}
export function mentionUnasked(text, start, end, { subject = true } = {}) {
  const task = lower(text);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start || end > task.length) return ['invalid'];
  // Every reason reads the mention's own clause (worker 1's second askedness review).
  const length = end - start, { sentenceFrom, sentenceTo, from, to } = clauseOf(task, start, end);
  const clause = task.slice(from, to), before = task.slice(from, start), after = task.slice(end, Math.min(to, end + 80));
  const asks = task.slice(sentenceFrom, Math.min(task.length, sentenceTo + 1)).includes('?') && QUESTION_OPENS.test(task.slice(from, start));
  const reasons = [];
  if ((NOT_WANTED.test(before) && !EXAMPLE_BEFORE.test(before) && !CONDITIONAL_BEFORE.test(before)) || /\b(?:not|no|excluding|exclude|without|except|avoid|never)\b[^.;!?]*$/u.test(before)
    || NOT_AFTER.test(after)) reasons.push('negated');
  if (/\b(?:preferably|optionally|perhaps|maybe)\b[^.;!?]*$/u.test(before) || /\boptional\b|\bonly if\b/u.test(after)) reasons.push('optional');
  // The mention's own words ("4.5 stars or higher") and a bound's "or higher / or more / ..." offer no alternative.
  const others = `${task.slice(from, start)} ${task.slice(end, to)}`;
  if (/\bor\b(?!\s+(?:higher|more|above|better|greater|over|up|less|lower|below|fewer|under|later|earlier|newer|older)\b)/u.test(others)) reasons.push('alternative');
  if (EXAMPLE_BEFORE.test(before)) reasons.push('example');
  if (CONDITIONAL_BEFORE.test(before)) reasons.push('conditional');
  if (asks && STATE_WORD.test(after)) reasons.push('state');
  if (asks && OFFER_WORD.test(after)) reasons.push('offer');
  if (asks && VERDICT_BEFORE.test(before)) reasons.push('verdict');
  if (searchQueryAt(task, start, length)) reasons.push('query');
  // (a mention already explained keeps its one reason, so no landed vector moves)
  const explained = explainedAt(task, start, length, { subject });
  if (!explained && quotedAbout(task, start, length)) reasons.push('quoted-about');
  if (explained) reasons.push('explained');
  reasons.push(...notWantedHere(task, start, end, from, to, before, sentenceFrom, sentenceTo));
  return reasons;
}
export const mentionAskedAt = (text, start, end, options) => mentionUnasked(text, start, end, options).length === 0;
const isWanted = (task, index, length = 0, options) => mentionAskedAt(task, index, index + length, options);
// Each mention is judged on its own (worker 1's recheck, B2): the words name a condition only where one mention is
// asked for. A later mention never makes up for an earlier one, nor the reverse. The first such mention, or null.
const firstWanted = (task, pattern, options) => {
  for (const hit of task.matchAll(new RegExp(pattern.source, 'gu'))) if (isWanted(task, hit.index, hit[0].length, options)) return hit;
  return null;
};
export const mentionAsked = (text, words, { subject = true } = {}) => {
  const task = norm(text), wanted = norm(words);
  return Boolean(wanted) && firstWanted(task, wordy(wanted), { subject }) !== null;
};
const siteWords = address => { try { return new URL(address).hostname.toLowerCase().split(/[.-]/u).filter(part => part.length > 2 && !['www', 'com', 'org', 'net', 'co', 'gov', 'edu'].includes(part)); } catch { return []; } };

// The order the task's compiled conditions ask (C9): its firm sorts, read by sortWanted as a field and a way. Null where
// none is firm (the word list then reads the task); `none` where firm sorts disagree, name no known field and way, or
// none of them is asked where it stands (mentionAskedAt, as the word list's own mentions are judged).
const SORT_SENSE = { 'price|asc': 'price low to high', 'price|desc': 'price high to low', 'rating|desc': 'highest rated',
  'rating|asc': 'lowest rated', 'popularity|desc': 'most popular', 'distance|asc': 'nearest', 'distance|desc': 'farthest',
  'date|desc': 'newest', 'date|asc': 'oldest', 'name|asc': 'name A to Z', 'name|desc': 'name Z to A' };
function compiledSort(text, conditions) {
  const firm = (Array.isArray(conditions) ? conditions.slice(0, 256) : []).filter(condition => condition?.kind === 'sort' && condition.strength === 'firm');
  if (!firm.length) return null;
  const read = firm.map(condition => ({ condition, ...(typeof condition.want === 'string' ? sortWanted(condition.want) : { field: null, dir: null }) }));
  if (new Set(read.map(one => `${one.field}|${one.dir}`)).size !== 1 || !read[0].field || !read[0].dir) return { none: true };
  const original = String(text ?? '');
  const asked = read.find(({ condition: { span, words } }) => Number.isSafeInteger(span?.start) && Number.isSafeInteger(span?.end)
    && original.slice(span.start, span.end) === words && mentionAskedAt(original, span.start, span.end, { subject: false }));
  if (!asked) return { none: true };
  const { field, dir } = asked;
  return { want: asked.condition.want, field, dir, sense: SORT_SENSE[`${field}|${dir}`] ?? `${field} ${dir === 'asc' ? 'low to high' : 'high to low'}` };
}
// The sorter's one option for that order: the option that says the field and the way; or the field's only option that
// says no way, when the order is the field's own way ("Distance" for the nearest; never "Date" for the oldest).
function compiledOption(options, compiled) {
  const labelled = options.filter(option => typeof option?.label === 'string');
  const choice = chooseSort(labelled.map(option => option.label), compiled.want);
  if (!['exact', 'field'].includes(choice.status) || (choice.directionUnsaid && sortWanted(compiled.field).dir !== compiled.dir)) return [];
  return labelled.filter(option => option.label === choice.option);
}

// `applied`: what this task already applied with refine, as keys from taskPageConditionKey (state the page may no longer show).
// `conditions`: the task's compiled conditions (compileTask, src/task-checklist.mjs; this module cannot import it, the
// compiler imports mentionUnasked from here). Its firm, asked-for range conditions are matched against the page's
// labelled ranges and thresholds by taskRangeOptions (NUMERIC REACH, src/pure/task-range-options.spec.md).
export const taskPageConditionKey = (facet, option) => `${facet === null ? 'sort' : norm(facet)}|${norm(option)}`;
// The suggested command is bounded as a whole, never silently truncated. Refine revalidates it.
const safe = value => typeof value === 'string' && value.length > 0 && value.length <= 80
  && !/[\p{Cc}\p{Cf}]/u.test(value) && !['__proto__', 'constructor', 'prototype'].includes(norm(value));
// A task's range against the page: for each firm range condition the sentence asks for, the options of the one group
// about its quantity (see task-range-options.spec.md). A facet a word-equality match already names is left to it. A
// single-choice group (a select, or options marked `multi: false`) is actionable only with one chosen option.
function rangeMatches(text, conditions, groups, unsupported, named) {
  const out = [];
  const original = String(text ?? '');
  for (const condition of conditions) {
    if (condition?.kind !== 'range' || condition.strength !== 'firm' || typeof condition.words !== 'string') continue;
    if (condition.name === 'duration' && ['mo', 'month'].includes(condition.unit)) continue;
    const { start, end } = condition.span ?? {};
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start || original.slice(start, end) !== condition.words) continue;
    if (!mentionAskedAt(original, start, end)) continue;
    const usable = groups.map(group => ({ group, title: group.title,
      options: optionLabels(group).map(option => ({ label: option.label,
        applied: option.unknown || option.hidden === true || unsupported(group) ? null : option.on === true })) }));
    const answer = taskRangeOptions({ condition, groups: usable.map(({ title, options }) => ({ title, options })) });
    if (!answer.options.length) continue;
    const group = usable.find(one => one.title === answer.group)?.group;
    if (!group || named.has(norm(group.title)) || out.some(match => norm(match.facet) === norm(group.title))) continue;
    if ((group.kind === 'select' || group.multi === false) && answer.options.length !== 1) continue;
    for (const option of answer.options)
      out.push({ kind: 'range', facet: group.title, option: option.label, applied: option.applied,
        partial: answer.partial, narrower: answer.narrower,
        ...((group.kind === 'select' || group.multi === false) ? { singleChoice: true } : {}), words: condition.words });
  }
  return out;
}
// With no option labels yet, an exact quantity name identifies only a closed
// filter to open. Refine discovers its options and validates these words there.
const CLOSED_RANGE_QUANTITIES = new Set(['price', 'salary', 'rating', 'duration', 'distance', 'mileage',
  'publication year', 'size', 'screen size', 'area', 'weight']);
// The first describe may have no facet read. Its structured activation rows
// still name plain page controls; a filter opener in the same region supplies
// the filter context. Never infer controls from rendered lines or result items.
function plainRangeButtons(model, quantity) {
  if (!model || typeof model !== 'object' || !Array.isArray(model.activations) || model.wall || model.frameset === true
    || model.query !== undefined || model.activationsCapped === true || model.activationsMoreInLayers > 0
    || model.activationsMoreInLayersIsFloor === true || model.dialogs?.length
    || Number.isFinite(model.activationsTotal) && model.activationsTotal !== model.activations.length) return [];
  const rows = model.activations;
  const valid = row => row && row.kind === 'activation' && ['button', 'submit', 'clickable'].includes(row.type)
    && row.structuralSubmit === false && ['main', 'page'].includes(row.region)
    && row.listed !== true && row.disabled !== true && row.anchor !== true && !Object.hasOwn(row, 'frame')
    && row.nameFrom === undefined && row.choiceIdentity !== true && row.selectionState !== true && row.activationAncestor !== true
    && row.expanded !== true && !['checked', 'selected', 'pressed'].some(key => Object.hasOwn(row, key))
    && (row.role === undefined || row.role === 'button');
  const controls = rows.filter(row => norm(row?.phrase) === quantity);
  if (controls.length !== 1 || !valid(controls[0])) return [];
  const control = controls[0];
  const openers = rows.filter(row => /^(?:all filters|filters?(?: (?:&|and) sort)?)$/u.test(norm(row?.phrase))
    && row.region === control.region);
  if (openers.length !== 1 || !valid(openers[0])) return [];
  return [{ words: control.phrase }];
}
function closedRangeMatches(text, conditions, facts, named, model) {
  const ranges = conditions.filter(condition => {
    if (condition?.kind !== 'range' || condition.strength !== 'firm' || !CLOSED_RANGE_QUANTITIES.has(condition.name)
      || typeof condition.words !== 'string' || condition.mixedUnits === true) return false;
    if (condition.name === 'duration' && ['mo', 'month'].includes(condition.unit)) return false;
    const { start, end } = condition.span ?? {}, want = condition.want;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start || end > String(text).length
      || String(text).slice(start, end) !== condition.words || !mentionAskedAt(text, start, end)) return false;
    if (!want || typeof want !== 'object' || ![want.min, want.max].some(value => typeof value === 'number' && Number.isFinite(value))
      || [want.min, want.max].some(value => value !== undefined && (typeof value !== 'number' || !Number.isFinite(value)))
      || want.min !== undefined && want.max !== undefined && want.min > want.max) return false;
    return true;
  });
  const groups = Array.isArray(facts.groups) ? facts.groups : [];
  const buttons = Array.isArray(facts.facetButtons) ? facts.facetButtons : [];
  const out = [];
  for (const condition of ranges) {
    const quantity = condition.name;
    if (named.has(quantity) || ranges.filter(one => one.name === quantity).length !== 1) continue;
    // Every same-name control participates in ambiguity, including an open or
    // wrong-kind rival. A value already exposed must use the labelled path.
    const sameGroups = groups.filter(group => group && norm(group.title) === quantity);
    let sameButtons = buttons.filter(button => button && norm(button.words) === quantity);
    if (!sameGroups.length && !sameButtons.length) sameButtons = plainRangeButtons(model, quantity);
    if (sameGroups.length + sameButtons.length !== 1) continue;
    const control = sameGroups[0] ?? sameButtons[0];
    if (control.item === true || control.inDialog === true || control.staged === true || control.beyond === true
      || control.disabled === true || control.unnamed === true || control.optionOnly === true) continue;
    let title;
    if (sameButtons.length) {
      if (control.expanded === true || control.shown === false) continue;
      title = control.words;
    } else {
      if (!['options', 'select'].includes(control.kind) || control.collapsed !== true
        || control.expanderAt === undefined || control.expanderHidden === true || optionLabels(control).length) continue;
      title = control.title;
    }
    out.push({ kind: 'closed-range', facet: title, option: condition.words, words: condition.words, applied: null });
  }
  return out;
}
export function taskPageConditions({ text, facts, address, applied = [], conditions = [], model } = {}) {
  if (facts == null && model && typeof model === 'object') facts = { groups: [] };
  const none = { matches: [], unapplied: [], refine: null };
  const task = norm(text);
  if (!task || task.length > 16_384 || !facts || typeof facts !== 'object' || facts.complete === false
    || facts.inventory?.complete === false || facts.inventory?.scan?.scope === 'modal') return none;
  const site = new Set(siteWords(address));
  const found = [];
  const groups = Array.isArray(facts.groups) ? facts.groups : [];
  const titles = new Map();
  for (const group of groups) if (group?.item !== true && typeof group?.title === 'string')
    titles.set(norm(group.title), (titles.get(norm(group.title)) ?? 0) + 1);
  const unsupported = group => group.shown === false || group.inDialog === true || group.staged === true || group.collapsed === true
    || group.beyond === true || Object.hasOwn(group, 'searchAt') || group.optionScan?.exhaustive === false
    || (titles.get(norm(group.title)) ?? 0) > 1;
  for (const group of Array.isArray(facts.groups) ? facts.groups : []) {
    if (!group || group.item === true || typeof group.title !== 'string' || !['options', 'toggle', 'select'].includes(group.kind)) continue;
    for (const option of optionLabels(group)) {
      const label = norm(option.label);
      if (label.length < 3 || /^\p{N}+$/u.test(label)) continue;
      const single = !/\s/u.test(label);
      if (single && (COMMON.has(label) || label.length < 4)) continue;
      if (site.has(label) || site.has(label.replace(/[^\p{L}\p{N}]/gu, ''))) continue;
      const hit = firstWanted(task, wordy(label));
      if (!hit) continue;
      // Hidden/disabled rivals still participate in ambiguity; they cannot supply an actionable state.
      found.push({ kind: 'option', facet: group.title, option: option.label, label, from: hit.index, to: hit.index + label.length,
        applied: option.unknown || option.hidden === true || unsupported(group) ? null : option.on === true });
    }
  }
  // A longer phrase owns its words: "calvin klein" beats "klein".
  let kept = found.filter(one => !found.some(other => other !== one && other.label.length > one.label.length && other.from <= one.from && other.to >= one.to));
  // The same words offered by two controls name neither, unless the task also says one control's title.
  const byLabel = new Map();
  for (const one of kept) byLabel.set(one.label, [...(byLabel.get(one.label) ?? []), one]);
  kept = [];
  for (const group of byLabel.values()) {
    const facets = [...new Set(group.map(one => norm(one.facet)))];
    if (facets.length === 1) { if (group.length === 1) kept.push(group[0]); continue; }
    const named = facets.filter(title => title.length > 2 && wordy(title).test(task));
    if (named.length === 1) kept.push(group.find(one => norm(one.facet) === named[0]));
  }
  const matches = kept.map(({ kind, facet, option, applied }) => ({ kind, facet, option, applied }));
  if (Array.isArray(conditions) && conditions.length) {
    const rangeGroups = groups.filter(group => group && group.item !== true && typeof group.title === 'string' && ['options', 'toggle', 'select'].includes(group.kind));
    matches.push(...rangeMatches(text, conditions.slice(0, 256), rangeGroups, unsupported, new Set(matches.map(match => norm(match.facet)))));
    matches.push(...closedRangeMatches(text, conditions.slice(0, 256), facts, new Set(matches.map(match => norm(match.facet))), model));
  }
  const sorter = facts.sort;
  // A sorter inside a dialog is not the results page's committed state; it is never suggested, as a filter group
  // in a dialog is not (worker 1's 0.10.4 review). It still counts as the page's sorter, so no unseen sort is said.
  // The task's own order, where it compiled one firm sort (C9): that sort names the option, through chooseSort as
  // final finish reads it, so the two never advise opposite ways; the word list reads the task only where none was.
  // SORT-VERDICT-0104 (R1): the address carrying exactly the asked sort (one field and its way, under keys that name
  // the sort: refine's own witness) only quiets the describe's hint (`carried`). It never says the sort is applied or
  // selected: that state stays unknown, so final finish still seeds it and the shadow says 'unknown'.
  const carried = sense => sortQueryWitness(null, address, sortSense(sense)) ? { carried: true } : {};
  const compiled = compiledSort(text, conditions);
  if (sorter && sorter.inDialog !== true && Array.isArray(sorter.options) && sorter.options.length > 1 && compiled) {
    const offered = compiled.none || unavailable(sorter) ? [] : compiledOption(sorter.options, compiled);
    if (offered.length === 1 && !unavailable(offered[0]) && offered[0].hidden !== true && offered[0].indeterminate !== true) {
      const current = typeof sorter.current === 'string' && sorter.current ? norm(sorter.current) : null;
      matches.push({ kind: 'sort', facet: sorter.label ?? 'Sort', option: offered[0].label, sense: compiled.sense,
        applied: current === null ? null : current === norm(offered[0].label), ...(current === null ? carried(compiled.sense) : {}) });
    }
  } else if (sorter && sorter.inDialog !== true && Array.isArray(sorter.options) && sorter.options.length > 1 && !unavailable(sorter)) {
    const asked = SORTS.filter(sort => firstWanted(task, sort.cue, { subject: false }));
    if (asked.length === 1) {
      const offered = sorter.options.filter(option => typeof option.label === 'string' && offers(asked[0], norm(option.label)));
      // A closed sort menu keeps its options in its popup: hidden there, they are still the page's own (final finish's
      // witness reads them alike). Hidden in any other sorter, an option is not offered.
      if (offered.length === 1 && !unavailable(offered[0]) && (offered[0].hidden !== true || sorter.kind === 'menu') && offered[0].indeterminate !== true) {
        const current = typeof sorter.current === 'string' && sorter.current ? norm(sorter.current) : null;
        // `words`: the task's own words that ask for the order ("nearest"), so final finish reads the page's option
        // and the compiled condition as one intent.
        matches.push({ kind: 'sort', facet: sorter.label ?? 'Sort', option: offered[0].label, sense: asked[0].sense,
          words: firstWanted(task, asked[0].cue, { subject: false })[0],
          applied: current === null ? null : current === norm(offered[0].label), ...(current === null ? carried(asked[0].sense) : {}) });
      }
    }
  }
  // A listing whose sorter the read did not find, where the task asks for the cheapest or the dearest: refine
  // finds the page's sorter itself by these words, and says so when there is none.
  if (!sorter && (Array.isArray(facts.groups) ? facts.groups.filter(group => group && group.item !== true).length : 0) >= 2) {
    const asked = compiled ? (compiled.none ? [] : [compiled]) : SORTS.filter(sort => firstWanted(task, sort.cue, { subject: false }));
    if (asked.length === 1 && asked[0].sense.startsWith('price '))
      matches.push({ kind: 'sort', facet: 'Sort', option: asked[0].sense, sense: asked[0].sense, applied: null, unseen: true, ...carried(asked[0].sense) });
  }
  // (Removed from 0.10.4 by Main's ruling after worker 1's second askedness review: the closed-drawer "named" sub-rule,
  // a filter the page names but whose options it has not shown, with the task's capitalised words beside its title
  // taken as the value, "Find Willow brand products" -> Brand: Willow. It had its one correction round. With a brand
  // filter closed, the hint no longer names the brand; that case belongs to the filter-drawer work, required item 9.)
  // TOGGLECHIP (0.10.4): a lone chip whose label holds both a filter's name and the value ("BBB Rated A+/A"), where
  // the task says a distinctive word of that label and, beside it, a value the label holds ("a BBB rating of A+",
  // "an A+ BBB rating"): the rule refine maps by (toggle-chip-match.mjs), with the same rivals, and the call that
  // switches the chip on. A chip whose state is unknown, words an option match already owns, a facet whose title
  // says the name, two readings or two chips: silent.
  const spokenText = String(text ?? '').normalize('NFKC').replace(/[‘’ʼ]/gu, "'").replace(/[“”]/gu, '"').replace(/\s+/gu, ' ').trim();
  if (spokenText.toLowerCase() === task) {
    const spoken = chipTokens(spokenText);
    const owned = new Set(matches.filter(match => match.kind === 'option').map(match => norm(match.facet)));
    const lone = group => group?.kind === 'toggle' && Array.isArray(group.options) && group.options.length === 1;
    for (const group of groups) {
      if (!lone(group) || group.item === true || typeof group.title !== 'string' || unsupported(group) || owned.has(norm(group.title))) continue;
      const [option] = optionLabels(group);
      if (typeof option?.label !== 'string' || option.unknown || option.hidden) continue;
      const reading = chipReading(spoken, option.label, task);
      if (!reading) continue;
      const rival = groups.some(other => other && other !== group && other.item !== true
        && ([...(Array.isArray(other.options) ? other.options : []), ...(Array.isArray(other.select?.options) ? other.select.options : [])]
          .some(row => typeof row?.label === 'string' && (toggleChipMatch({ name: reading.name, values: [reading.value], label: row.label, contains: true })
            // An option that is the value itself: refine would take that one for the asked pair.
            || chipTokens(row.label).map(token => token.word).join(' ') === chipTokens(reading.value).map(token => token.word).join(' ')))
          || (!lone(other) && typeof other.title === 'string' && chipTokens(other.title).some(token => chipFold(token.word) === chipFold(reading.name.toLowerCase())))));
      if (rival) continue;
      matches.push({ kind: 'chip', facet: group.title, option: option.label, asked: reading.asked, also: reading.also,
        ...(reading.open ? { open: true, side: reading.side } : {}), ...(reading.range ? { range: true } : {}),
        // A wider chip is suggested in the asked form, so that refine's reply carries the same caveat.
        ...(reading.also.length > 0 || reading.open ? { ask: { [reading.name]: reading.asked[0] } } : {}), applied: option.on === true });
    }
  }
  const done = new Set(applied);
  for (const match of matches) if (match.kind === 'chip' && done.has(taskPageConditionKey(match.facet, match.option))) match.applied = true;
  for (const match of matches) if (match.applied === null && done.has(taskPageConditionKey(match.kind === 'sort' ? null : match.facet, match.option))) match.applied = true;
  // A closed numeric control can be opened without a selection state; exposed options still need a known unapplied state.
  const unapplied = matches.filter(match => match.applied === false || match.applied === null && ['sort', 'closed-range'].includes(match.kind));
  // A sort whose state is unknown and whose address carries it exactly only quiets the hint (R1): it stays unapplied (unknown).
  const hinted = unapplied.filter(match => match.carried !== true);
  if (!hinted.length) return { matches, unapplied, refine: null };
  if (hinted.length > 6 || hinted.some(match => !safe(match.facet) || !safe(match.option)))
    return { matches, unapplied, refine: null };
  // A partial range option (looser than the task's range) is said, never put in the call as if it satisfied it.
  const filters = {};
  const rangeFacets = new Set(hinted.filter(match => match.kind === 'range').map(match => match.facet));
  // Include already applied siblings in a multi-choice range: replacing the
  // selection with only its unapplied remainder would silently lose answers.
  const forCall = matches.filter(match => match.kind === 'range' && rangeFacets.has(match.facet)
    || hinted.includes(match));
  if (forCall.some(match => !safe(match.facet) || !safe(match.option))) return { matches, unapplied, refine: null };
  const unknownRanges = new Set(matches.filter(match => match.kind === 'range' && match.applied === null).map(match => match.facet));
  for (const match of forCall.filter(match => match.kind !== 'sort' && match.partial !== true
    && !(match.kind === 'range' && (unknownRanges.has(match.facet) || match.singleChoice === true && match.narrower === true)))) {
    if (match.kind === 'chip') {
      const [key, value] = match.ask ? Object.entries(match.ask)[0] : [match.option, true];
      if (Object.hasOwn(filters, key)) return { matches, unapplied, refine: null };
      filters[key] = value;
      continue;
    }
    filters[match.facet] = Object.hasOwn(filters, match.facet) ? [].concat(filters[match.facet], match.option) : match.option;
  }
  const sort = hinted.find(match => match.kind === 'sort');
  if (!Object.keys(filters).length && !sort) return { matches, unapplied, refine: null };
  const refine = { op: 'refine', ...(Object.keys(filters).length ? { filters } : {}), ...(sort ? { sort: sort.option } : {}) };
  return { matches, unapplied, refine: new TextEncoder().encode(JSON.stringify(refine)).length <= 1_024 ? refine : null };
}

// TOGGLECHIP: the one reading of the task against a chip's label: a distinctive word of the label (not a filler, a
// number, a grade or a single letter) and, beside it, a value the label holds: after it past filler words ("a BBB
// rating of A+", "shipping must be free") or just before it ("an A+ BBB rating"). A single letter is a value only in
// capitals (a grade, never the article); comparative words near it ("at least", "or better") are another condition.
const CHIP_TASK_FILLER = new Set([...CHIP_FILLER, 'should', 'must', 'be', 'been', 'need', 'needs', 'its', 'their', 'that', 'which']);
const CHIP_COMPARE = new Set([...CHIP_OPEN_END, 'least', 'most', 'lower', 'below', 'under', 'less', 'minimum', 'maximum', 'min', 'max', 'or']);
function chipReading(spoken, label, task) {
  const labelTokens = chipTokens(label);
  const labelWords = new Set(labelTokens.map(token => token.word));
  const nameish = new Set(labelTokens.filter(token => token.word.length > 1 && !/[+-]$|\p{N}/u.test(token.word)
    && !CHIP_FILLER.has(token.word) && !CHIP_OPEN_END.has(token.word)).map(token => chipFold(token.word)));
  const article = token => token.raw.length === 1 && token.raw === token.raw.toLowerCase();
  const capital = token => token.raw.length === 1 && token.raw !== token.word;
  const plainGap = (a, b) => !/[.;!?]/u.test(task.slice(a.end, b.at));
  const usable = (token, name) => labelWords.has(token.word) && !/\p{N}/u.test(token.word) && !article(token)
    && chipFold(token.word) !== chipFold(name.word);
  let reading = null;
  for (let p = 0; p < spoken.length; p += 1) {
    if (!nameish.has(chipFold(spoken[p].word))) continue;
    let value = null;
    for (let j = p + 1; j < spoken.length && j <= p + 5 && plainGap(spoken[j - 1], spoken[j]); j += 1) {
      const token = spoken[j];
      if (CHIP_COMPARE.has(token.word)) { value = null; break; }
      const grade = token.raw.length === 1 && token.raw !== token.word;
      if ((CHIP_TASK_FILLER.has(token.word) && !grade) || article(token)) continue;
      value = usable(token, spoken[p]) ? token : null;
      break;
    }
    const before = spoken[p - 1];
    if (!value && before && plainGap(before, spoken[p]) && usable(before, spoken[p]) && (/[+-]$/u.test(before.word) || before.raw.length > 1)
      && !CHIP_TASK_FILLER.has(before.word) && !(p > 1 && CHIP_COMPARE.has(spoken[p - 2].word))) value = before;
    if (!value) continue;
    const match = toggleChipMatch({ name: spoken[p].raw, values: [value.raw], label });
    const from = Math.min(spoken[p].at, value.at);
    if (!match || !isWanted(task, from, Math.max(spoken[p].end, value.end) - from)) continue;
    const asked = labelTokens.find(token => token.word === value.word).raw;
    // A task that names what the chip also lets through ("A+, not A") is asking against it: silent.
    const said = new Set(spoken.filter(token => !(token.raw.length === 1 && !capital(token))).map(token => token.word));
    if (match.also.some(word => said.has(word.toLowerCase()))) return null;
    if (reading && reading.asked[0] !== asked) return null;
    reading ??= { name: spoken[p].raw, value: value.raw, asked: [asked], also: match.also, open: match.open === true,
      ...(match.side ? { side: match.side } : {}), ...(match.range ? { range: true } : {}) };
  }
  return reading;
}

// One engine-written line. It names what the page offers and what one call would apply; it never says the answer is wrong.
// The semantic set a line stands for: said once per task, whatever the order or the address.
const hintedOf = found => (found?.unapplied ?? []).filter(match => match?.carried !== true);
export const taskPageConditionsKey = (found, place) => [...hintedOf(found).map(match => taskPageConditionKey(match.kind === 'sort' ? null : match.facet, match.option)),
  ...(place ? [`place|${norm(place.field)}|${norm(place.value)}`] : [])].sort().join('\n');
// A line with only partial range options (looser than the task's range) has no suggested call.
export function taskPageConditionsLine(found) {
  const hinted = hintedOf(found);
  if (!hinted.length) return null;
  const partialOnly = hinted.every(match => match.kind === 'range' && (match.partial === true || match.singleChoice === true && match.narrower === true));
  if (!found.refine && !(partialOnly && hinted.length <= 6 && hinted.every(match => safe(match.facet) && safe(match.option) && typeof match.words === 'string'))) return null;
  const said = hinted.slice(0, 6).map(match => match.kind === 'sort'
    ? (match.unseen ? `sort ${JSON.stringify(match.option)} (the task asks for it; this page's sorter is not shown)`
      : `sort ${JSON.stringify(match.option)} (${match.sense}${match.applied === null ? '; not shown as applied' : ''})`)
    : match.kind === 'closed-range'
      ? `${match.facet} (the task asks ${JSON.stringify(match.words)}; this page's ${match.facet} filter is closed)`
    : match.kind === 'chip' ? `the chip ${JSON.stringify(match.option)} for ${match.asked.map(word => JSON.stringify(word)).join(', ')}`
      + `${toggleChipWords({ label: match.option, ...match }) ? ` (${toggleChipWords({ label: match.option, ...match })})` : ''}`
    : match.kind === 'range'
      ? `${match.facet} ${JSON.stringify(match.option)} (${match.partial
        ? `looser than the task's ${JSON.stringify(match.words)}: it narrows the list; each result must still be checked`
        : `${match.narrower ? 'narrower: ' : ''}inside the task's ${JSON.stringify(match.words)}`})`
      : `${match.facet} ${JSON.stringify(match.option)}`).join('; ');
  return `the task's words match controls on this page that are not shown as applied: ${said}${found.refine ? ` — suggested call: ${JSON.stringify(found.refine)}` : ''}`;
}
// CONDITIONUP (0.10.4): of what the line names, the filters this page offers for a FIRM range the sentence asks for and
// does not show as applied: match kinds `range` and `closed-range` only, each of which already demands a firm compiled
// range condition asked for where it stands. Never `option` (a task word equal to an option label: "Remove the green
// filter" is no condition to apply), a sort or a chip. One row per facet: a fixed kind token and the facet's title, for
// the drive, whose lower gears do not choose a step past such a page (the agent decides; nothing is applied from this).
// Empty where the line itself is not said: no notice would tell the agent the call. Each row carries the task's own words for
// the condition (`words`, the sentence's, never the page's): the drive hands a CONDITION up once, whichever facet offers it.
export const TASK_CONDITION_PENDING_KINDS = Object.freeze(['range', 'closed-range']);
export function taskPageConditionsPending(found) {
  let line = null;
  try { line = Array.isArray(found?.unapplied) ? taskPageConditionsLine(found) : null; } catch { /* unknown is silent */ }
  if (line === null) return [];
  const rows = [];
  for (const match of hintedOf(found).slice(0, 6)) {
    if (!TASK_CONDITION_PENDING_KINDS.includes(match?.kind) || !safe(match.facet) || !safe(match.words)) continue;
    if (!rows.some(row => norm(row.facet) === norm(match.facet))) rows.push({ kind: match.kind, facet: match.facet, words: match.words });
  }
  return rows;
}

// CLOSEDBOX0104 (17 Nov 2026, main's live recording 03:10Z): `check` that matched no shown box, on a page whose look
// (the facets reader's facts) knows of closed filter containers: a filter panel's opener not expanded ("Filter & Sort"),
// a filter bar's popup button not expanded, a closed facet group with no options read. The box may sit inside one;
// check presses nothing it cannot see, and refine opens such containers and takes a box by its words. Said: no shown
// box has those words, the page's closed filters by their words, and the one ready call refine runs as it stands, as
// describe offers its own ({"<words>": true|false}, a yes/no naming the box itself; {"<group>": "<words>"} where check
// named the group). Nothing is pressed here. A phrase that is itself one of the closed containers' words, an unsafe
// phrase or group, or no closed container: null (the reply is unchanged).
const CLOSED_FILTERS_SAID = 4;
export function checkClosedFilters({ phrase, group = null, checked = true, facts } = {}) {
  if (!safe(phrase) || !norm(phrase) || (group !== null && group !== undefined && !(safe(group) && norm(group)))
    || !facts || typeof facts !== 'object') return null;
  const words = [];
  const add = value => { if (typeof value === 'string' && norm(value) && value.length <= 80 && !words.some(one => norm(one) === norm(value))) words.push(value); };
  for (const opener of Array.isArray(facts.openers) ? facts.openers : []) if (opener && opener.expanded !== true) add(opener.words);
  for (const button of Array.isArray(facts.facetButtons) ? facts.facetButtons : [])
    if (button && button.expanded !== true && button.unnamed !== true && button.optionOnly !== true && button.shown !== false) add(button.words);
  for (const one of Array.isArray(facts.groups) ? facts.groups : [])
    if (one && one.item !== true && one.collapsed === true && one.shown !== false && optionLabels(one).length === 0) add(one.title);
  if (!words.length || words.some(one => norm(one) === norm(phrase))) return null;
  // What the same read already holds decides the call. The words in a group no one reaches yet (a closed panel's, read
  // hidden): only where every such group is a filter of this page (never a form that posts or a dialog's) and, where
  // check named a group, one of them is that group. No such group, and every closed container's choices read: the words
  // are in none of them, nothing is said. Choices not read (a panel drawn only when opened): as above, but popup buttons
  // alone (a help page's questions) are no closed filter.
  const holds = one => optionLabels(one).some(option => norm(option.label) === norm(phrase) || norm(option.label).includes(norm(phrase)));
  const holding = (Array.isArray(facts.groups) ? facts.groups : [])
    .filter(one => one && one.item !== true && (one.shown === false || one.collapsed === true) && holds(one));
  const containers = (Array.isArray(facts.inventory?.containers) ? facts.inventory.containers : []).filter(one => one?.closed === true);
  const unread = (Array.isArray(facts.groups) ? facts.groups : [])
    .some(one => one && one.item !== true && (one.shown === false || one.collapsed === true) && optionLabels(one).length === 0);
  // S2 (whole-delta read, main's ruling 10:58Z): no call for the page's own SORT's words; refine takes a box by its words, and
  // those name none, so the call costs the agent a turn. (The task's own range words on an unread panel keep the call: a
  // named limit, time only; a real box label there must keep it.)
  if (holding.length === 0) {
    const sorted = Array.isArray(facts.sort?.options) ? facts.sort.options.map(one => one?.label).filter(label => typeof label === 'string') : [];
    if (sorted.some(label => norm(label) === norm(phrase))) return null;
  }
  if (holding.length > 0) {
    if (holding.some(one => one.form === 'post' || one.form === 'dialog')) return null;
    if (typeof group === 'string' && norm(group) && !holding.some(one => norm(one.title) === norm(group))) return null;
  } else if (!unread && containers.length > 0 && containers.every(one => typeof one.hiddenWords === 'string' && one.hiddenWords.trim() !== '')) return null;
  else if (!unread && containers.length === 0 && !(Array.isArray(facts.openers) && facts.openers.some(one => one && one.expanded !== true))) return null;
  const named = typeof group === 'string' && norm(group) && checked !== false;
  const readyCall = { op: 'refine', filters: named ? { [group]: phrase } : { [phrase]: checked !== false } };
  const said = words.slice(0, CLOSED_FILTERS_SAID).map(one => JSON.stringify(one)).join(', ')
    + (words.length > CLOSED_FILTERS_SAID ? ` and ${words.length - CLOSED_FILTERS_SAID} more` : '');
  return { closedFilters: `no shown box has the words ${JSON.stringify(phrase)}; this page has closed filters: ${said}; refine opens them and takes the box by its words`,
    readyCall };
}

// A place the task names after "in", "near", "nearest to", against the page's one location field.
// The field holding another place is the observation; nothing is said when it already holds the task's.
const PLACE_FIELD = /\b(location|city|zip|postal|where|near|destination)\b|geo[_ -]?loc/iu;
const PLACE_STOP = new Set(['this', 'next', 'today', 'tomorrow', 'on', 'at', 'and', 'for', 'with', 'that', 'the', 'a', 'an', 'in', 'my', 'me', 'january', 'february',
  'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']);
export function taskPagePlace({ text, fields, address } = {}) {
  const original = String(text ?? '').normalize('NFKC').replace(/\s+/gu, ' ');
  if (!original || !Array.isArray(fields)) return null;
  const wanted = fields.filter(field => field && ['text', 'search'].includes(field.type) && PLACE_FIELD.test(`${field.label ?? ''} ${field.name ?? ''}`));
  if (wanted.length !== 1 || typeof wanted[0].label !== 'string' || !wanted[0].label) return null;
  const site = new Set(siteWords(address));
  const places = [];
  for (const hit of original.matchAll(/(?<![\p{L}\p{N}])(?:in|near|around|nearest to|closest to|close to)\s+((?:\p{Lu}[\p{L}'.-]*)(?:[ ,]+\p{Lu}[\p{L}'.-]*){0,3})/gu)) {
    const words = hit[1].split(/[ ,]+/u);
    const cut = words.findIndex(word => PLACE_STOP.has(word.toLowerCase()));
    const place = (cut === -1 ? words : words.slice(0, cut)).join(' ').replace(/[.,]+$/u, '');
    // A place after "in"/"near" says where; it is never the thing "what is" asks about ("What is in Denver?"), so
    // only the explanation cues at the mention itself silence it ("Explain what in Denver means").
    if (!isWanted(original, hit.index, hit[0].length, { subject: false })) continue;
    if (place.length >= 3 && !site.has(norm(place)) && !COMMON.has(norm(place))) places.push(place);
  }
  const unique = [...new Set(places)];
  if (unique.length !== 1) return null;
  const holds = typeof wanted[0].value === 'string' ? wanted[0].value : '';
  if (norm(holds).includes(norm(unique[0]))) return null;
  return { kind: 'place', field: wanted[0].label, value: unique[0], holds };
}
export function taskPagePlaceLine(found) {
  if (!found) return null;
  return `the task names a place, ${JSON.stringify(found.value)}; this page's field ${JSON.stringify(found.field)} holds ${JSON.stringify(found.holds)} — suggested: ${JSON.stringify({ op: 'fill', label: found.field, value: found.value })}, then send its search`;
}

// The SAME match result supplies diagnostics and candidate intent; never rerun
// an extractor over answers or reinterpret heuristic rows as firm conditions.
// The plain producer cannot establish a complete global rival/virtual-option
// universe. No strict seed or C2 authority is fabricated from that omission.
export function taskPageConditionShadow({ found, place = null, ledger } = {}) {
  const matches = Array.isArray(found?.matches) ? found.matches.slice(0, 64) : [];
  const conditions = Array.isArray(ledger?.conditions) ? ledger.conditions.slice(0, 256) : [];
  const candidates = [];
  for (const match of matches) {
    if (typeof match.option !== 'string' || match.option.length > 80) continue;
    const condition = conditions.find(row => typeof row?.words === 'string'
      && Number.isSafeInteger(row.span?.start) && Number.isSafeInteger(row.span?.end)
      && row.span.start >= 0 && row.span.end > row.span.start
      && typeof ledger?.text === 'string' && ledger.text.slice(row.span.start, row.span.end) === row.words
      && [row.words, typeof row.want === 'string' ? row.want : ''].some(value => norm(value) === norm(match.option)));
    // Absence of a compiler span is a coverage gap, not invented grounding.
    if (!condition) continue;
    try {
      let left = 512;
      const copyJson = (value, depth = 0) => {
        if (--left < 0 || depth > 8) throw new TypeError('bounded candidate');
        if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
        if (typeof value === 'number' && Number.isFinite(value)) return value;
        if (Array.isArray(value)) return value.map(item => copyJson(item, depth + 1));
        if (value && typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value)))
          return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, copyJson(item, depth + 1)]));
        throw new TypeError('unsupported candidate qualifier');
      };
      const copy = copyJson(condition);
      if (JSON.stringify(copy).length > 2048) continue;
      candidates.push({ source: 'page-grounded-shadow', admission: 'candidate-only', condition: copy,
        control: String(match.facet).slice(0, 80), option: match.option,
        selected: match.applied === true ? true : match.applied === false ? false : 'unknown',
        basis: match.unseen === true ? 'unseen-sort' : 'returned-option',
        evidence: 'heuristic', limitation: 'producer-universe-unproven' });
    } catch { /* unsupported qualifiers are not silently dropped */ }
  }
  return { schema: 'apc-page-condition-shadow.v1',
    counts: { strict: 0, suggested: matches.length,
      named: 0, // the closed-drawer named sub-rule is removed (0.10.4); the count stays in the schema
      unseen: matches.filter(row => row.unseen === true).length, place: place ? 1 : 0,
      groundedCandidates: candidates.length }, candidates,
    finish: { status: 'not_observed', reason: 'a1_snapshot_hook_not_joined', wouldReminders: null },
    shapeFact: null };
}
