// Pure finish-gap rules (see finish-gaps.spec.md beside this file): the task
// words that ask a list of a counted size or a feed run to its end, and the
// decision a finish's own evidence supports — a list cut short, a more-control
// still in view. No I/O, no globals, no clock: every input comes in as plain
// JSON, every answer goes out as plain JSON (finishGaps), and the golden
// vectors in tests/vectors/finish-gaps.vectors.json are the contract any
// implementation must pass (JS today; Rust → WebAssembly later). The owner
// refuses a gap ONCE per gap and page state — a repeated refusal measured
// weak models looping (finish calls per run 1.07 → 2.79, 13 Oct 2026) — so
// the decision carries its own refusal memory.

// Number words a task may count a list in; one is not a list.
const NUMBER_WORDS = Object.freeze({
  two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16,
  seventeen: 17, eighteen: 18, nineteen: 19, twenty: 20,
});
const WORD_FOR = Object.freeze(['', '', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten',
  'eleven', 'twelve']);
const numberWord = n => WORD_FOR[n] ?? String(n);
const NUMBER_TOKEN = '\\d+|' + Object.keys(NUMBER_WORDS).join('|');
// A counted list ask is small: a task counting past twenty results is a feed
// ask (until no more), not a number to hold a refusal against.
const counted = value => {
  const n = typeof value === 'string' && /^\d+$/u.test(value) ? Number(value) : NUMBER_WORDS[value?.toLowerCase?.()];
  return Number.isSafeInteger(n) && n >= 2 && n <= 20 ? n : null;
};
// A negator ended within two words before a cue: the cue asks the opposite.
const NEGATED_BEFORE = /\b(?:not|never|no|without|exclude|excluding|hide|avoid)\s+(?:\w+\s+){0,2}$/iu;
const negatedBefore = (text, start) => NEGATED_BEFORE.test(text.slice(0, start));
// A quoted phrase (straight or curly) is an example, not a request.
const QUOTE = /(?:"[^"\n]+"|“[^”\n]+”|‘[^’\n]+’|(?<![\p{L}\p{N}])'[^'\n]+')/gu;
const quoteSpans = text => [...text.matchAll(QUOTE)].map(m => ({ start: m.index, end: m.index + m[0].length }));
const inQuotes = (spans, start) => spans.some(span => start >= span.start && start < span.end);
// The verbs whose object is a list the agent is to give back; choosing verbs
// (select, pick, choose) name one thing and are not counted-list verbs.
const LIST_VERBS = 'list|show|display|give|provide|return|tell|report|name|collect|extract|retrieve|read|find|get';
// Only these little words may stand between the verb and its number ("give me
// three", "list all five"): anything else — a noun ("hotels for"), a
// comparator ("under", "at least") — means the number is not the list's size.
const LIST_FILLERS = 'me|us|the|a|an|all|out|please';
// Words a middle word between the number and its noun may not be: another
// number is a range ("2 to 3 items"), a conjunction a compound.
const NOT_MIDDLE = new Set(['to', 'and', 'or', 'through', 'thru', 'until', 'plus', 'minus', 'of', 'in', 'on', 'at', 'by', 'for', 'with', 'per']);
// A plural noun ends in s (not ss/us/is) and is not a closed word.
const PLURAL_NOUN = /^[a-z]{3,}s$/iu;
const NOT_NOUNS = new Set(['its', 'his', 'this', 'thus', 'yes', 'nos', 'us']);
const pluralNoun = word => PLURAL_NOUN.test(word) && !/(?:ss|us|is)$/iu.test(word) && !NOT_NOUNS.has(word.toLowerCase())
  && !NUMBER_WORDS[word.toLowerCase()];
// The exhaustion vocabulary: the feed's end is asked for. 'no more than' is a
// comparator, never an exhaustion phrase.
const EXHAUST_WORDS = /\b(oldest|earliest|last|every|all|until\s+exhaustion|until\s+exhausted|to\s+exhaustion|no\s+more)\b(?!\s+than\b)/giu;
// 'all five' is the count's phrase; 'last week' a date; 'last three' a bounded
// pick the count phrasings do not own either.
const NEXT_IS_NUMBER = /^\s*(?:the\s+)?(?:\d+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty)\b/iu;
const LAST_NOT_END = /^\s*(?:month|week|year|day|night|hour|minute|second|time)\b/iu;

function listCountCue(text, quotes) {
  const candidates = [];
  // First/top/next N — the counted front of a list, wherever it sits.
  for (const m of text.matchAll(new RegExp(`\\b(first|top|next)[\\s\\u2010-\\u2014-]+(${NUMBER_TOKEN})\\b`, 'giu'))) {
    const want = counted(m[2]);
    if (want === null || inQuotes(quotes, m.index) || negatedBefore(text, m.index)) continue;
    candidates.push({ want, start: m.index, end: m.index + m[0].length });
  }
  // A listing verb ... N <plural noun> — "list five articles", "give me three
  // titles", "show the three result prices" (up to two middle words, none a
  // number or a conjunction).
  const lead = new RegExp(`\\b(?:${LIST_VERBS})\\b(?:(?:\\s+(?:${LIST_FILLERS}))*)\\s*$`, 'iu');
  for (const m of text.matchAll(new RegExp(`\\b(${NUMBER_TOKEN})\\b`, 'giu'))) {
    const want = counted(m[1]);
    if (want === null || inQuotes(quotes, m.index) || negatedBefore(text, m.index)) continue;
    if (!lead.test(text.slice(0, m.index))) continue;
    const tail = /^\s+((?:[A-Za-z]+(?:\s+)){0,2})([A-Za-z]{3,}s)\b/u.exec(text.slice(m.index + m[0].length));
    if (!tail) continue;
    const middles = tail[1].trim().split(/\s+/u).filter(Boolean);
    if (middles.some(word => NUMBER_WORDS[word.toLowerCase()] !== undefined || NOT_MIDDLE.has(word.toLowerCase()) || word.toLowerCase().endsWith('s'))) continue;
    if (!pluralNoun(tail[2])) continue;
    candidates.push({ want, start: m.index, end: m.index + m[0].length + tail[0].length });
  }
  candidates.sort((a, b) => a.start - b.start);
  const first = candidates[0];
  if (!first) return null;
  return { want: first.want, span: { start: first.start, end: first.end }, words: text.slice(first.start, first.end) };
}

function exhaustionCue(text, quotes) {
  let best = null;
  for (const m of text.matchAll(EXHAUST_WORDS)) {
    const start = m.index, end = start + m[0].length;
    const word = m[0].toLowerCase().replace(/\s+/gu, ' ');
    if (inQuotes(quotes, start) || negatedBefore(text, start)) continue;
    if (word === 'all' && NEXT_IS_NUMBER.test(text.slice(end))) continue;
    if (word === 'last' && (NEXT_IS_NUMBER.test(text.slice(end)) || LAST_NOT_END.test(text.slice(end)))) continue;
    if (best === null || start < best.start) best = { span: { start, end }, words: text.slice(start, end) };
  }
  return best;
}

// A visible control that says the feed goes on: a line of the finish's own
// screen read that says only more, or a load/show/view/see-more phrase (with
// up to two words of its own), or older (with up to two), or next alone.
const CONTROL_EXACT = new Set(['more', 'load more', 'show more', 'view more', 'see more', 'next', 'older']);
const CONTROL_PHRASE = /^(?:load|show|view|see)[ \t]+more(?:[ \t]+[a-z]{2,20}){0,2}$|^(?:older)(?:[ \t]+[a-z]{2,20}){0,2}$/iu;
const CONTROL_TAIL = /(?:[ \t]*(?:→|›|»|\.\.\.|…))+$/u;
function controlOf(read) {
  for (const raw of String(read ?? '').split('\n')) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const said = trimmed.replace(CONTROL_TAIL, '').replace(/\s+/gu, ' ').trim().toLowerCase();
    if (CONTROL_EXACT.has(said) || CONTROL_PHRASE.test(said)) return trimmed.replace(CONTROL_TAIL, '').replace(/\s+/gu, ' ').trim();
  }
  return null;
}

// The read without the lines the finish's own frame turn brought into view
// (page.framed): each framed line takes out one read line saying exactly it,
// the last such. A control among them is the list's end the finish framed for
// the screenshot, not one the agent saw: it says nothing of the feed going on.
function unframed(read, framed) {
  if (framed.length === 0) return read;
  const lines = String(read).split('\n');
  for (const line of framed) {
    const said = line.trim();
    for (let at = lines.length - 1; at >= 0; at -= 1) {
      if (lines[at] !== null && lines[at].trim() === said) { lines[at] = null; break; }
    }
  }
  return lines.filter(line => line !== null).join('\n');
}

const plain = value => !!value && typeof value === 'object' && !Array.isArray(value);
const sameStamp = (a, b) => plain(a) && plain(b) && typeof a.url === 'string' && a.url === b.url
  && a.documentGeneration === b.documentGeneration;
// Two page stamps provably differ only when both name a page and the pages
// differ; anything unreadable cannot prove a new page state, so the refusal
// memory still holds (never a loop over an unreadable stamp).
const provablyDifferent = (a, b) => plain(a) && plain(b) && typeof a.url === 'string' && typeof b.url === 'string'
  && (a.url !== b.url || a.documentGeneration !== b.documentGeneration);

function decideCues({ cues, answers, page, refused }) {
  const cue = plain(cues) ? cues : {};
  const listed = plain(answers) && Number.isSafeInteger(answers.listed) && answers.listed >= 0 ? answers.listed : null;
  const want = plain(cue.listCount) && Number.isSafeInteger(cue.listCount.want) && cue.listCount.want >= 2
    && cue.listCount.want <= 20 ? cue.listCount.want : null;
  const read = plain(page) && typeof page.read === 'string' ? page.read : null;
  const stamp = plain(page) && plain(page.stamp) ? page.stamp : null;
  const framed = plain(page) && Array.isArray(page.framed) ? page.framed.filter(line => typeof line === 'string').slice(0, 20) : [];
  const control = read !== null ? controlOf(read) : null;
  const seenControl = read !== null ? controlOf(unframed(read, framed)) : null;
  let gap = null;
  if (want !== null && listed !== null && listed < want) {
    gap = { kind: 'count', listed, want,
      op: control !== null ? `clickPhrase "${control}"` : `list all ${numberWord(want)}` };
  } else if (cue.exhaustion && seenControl !== null) {
    gap = { kind: 'exhaustion', control: seenControl, op: `clickPhrase "${seenControl}"` };
  }
  if (gap === null) return { gap: null, refuse: false, line: '' };
  const repeated = plain(refused) && refused.kind === gap.kind && !provablyDifferent(refused.stamp, stamp);
  if (gap.kind === 'count') {
    return { gap, refuse: !repeated,
      line: repeated ? `finished; ${gap.listed} of ${gap.want} listed`
        : `${gap.listed} of ${gap.want} listed — ${gap.op}` };
  }
  return { gap, refuse: !repeated,
    line: repeated ? `finished; ${gap.control} still shows` : `${gap.control} still shows — ${gap.op}` };
}

/** One entry, plain JSON in and out (finish-gaps.spec.md is the written spec;
 * tests/vectors/finish-gaps.vectors.json the golden contract). */
export function finishGaps(input) {
  if (!plain(input) || typeof input.op !== 'string') return { error: 'bad_input' };
  if (input.op === 'compileCues') {
    if (typeof input.text !== 'string') return { error: 'bad_text' };
    const quotes = quoteSpans(input.text);
    return { listCount: listCountCue(input.text, quotes), exhaustion: exhaustionCue(input.text, quotes) };
  }
  if (input.op === 'decide') return decideCues(input);
  return { error: 'bad_op' };
}
