// GEARROUTE (0.10.4, required item 1): one reading of the task sentence, for the gear the run starts in.
// It counts PIECES: the separate things the result must satisfy or deliver.
//   - a condition the task compiles to, outside quotes (a superlative's sort and its pick are one piece);
//   - a superlative, a comparison with a number, or a stated requirement ("should have ...") that the compiler did
//     not turn into a condition;
//   - each further thing asked for beyond the first ("... and tell me ...", "... and what is ...").
// What is only mentioned is not a piece: words inside quotes or brackets, a negated cue ("not red"), the phrase an
// optional, example or wording marker governs ("if possible ...", "for example ...", "explain how to ..."), and a
// sentence that asks what a word means ("Explain what compare means").
// Two outcomes, one-sided throughout: the sentence may earn more, it never earns "short".
//   two pieces or more -> multi: the task is known to be multi-part; the drive CLI starts it as a declared long one;
//   fewer              -> not known: nothing changes, the run starts as it always did (the lowest gear first), so a
//                         short request is exactly as quick as before. (`held` below stays a fact about the sentence,
//                         one piece or more; no start acts on it: holding one-condition requests out of the lowest
//                         gear was built and taken out again the same day, 15 Nov 2026, on the owner's rule.)
// General wording only, no site names. Where the rule finds less than two pieces, the bundled model
// (src/task-shape-model.mjs) may still say multi-part, once a head trained on our own outcomes ships with the engine,
// and never about a sentence with wording the rule reads as not asked for; with no head file it is absent and says nothing.
import { compileTask } from './task-checklist.mjs';
// (READSCOPE: a set the answer rests on, "in the top 20", is the constraint the counted list was before it.)
const CONSTRAINT_KINDS = new Set(['sort', 'pick', 'range', 'toggle', 'facet', 'date', 'listCount', 'act', 'exhaustion', 'count', 'answer-count', 'scope']);
// "most" and "least" are superlatives before an adjective or a participle ("most played", "least expensive") or
// after "the" ("the most players"); before a noun they only say "nearly all" ("most formatting issues").
const SUPERLATIVE = /\b(?:cheapest|lowest|highest|best|newest|latest|oldest|nearest|closest|largest|smallest|top[- ]rated|top \d+|the (?:most|least)\b|(?:most|least) \p{L}+(?:ed|ar|ive|ous|ful|ent|ant|ble|est)\b)/giu;
const COMPARISON = /\b(?:under|over|below|above|less than|more than|fewer than|at least|at most|no more than|between)\b[^.?!;]{0,24}?\d+(?:\.\d+)?|\$\s?\d+(?:\.\d+)?|\b\d+(?:\.\d+)?\s*(?:stars?|reviews?|dollars|usd|miles|km|weeks?|days?|hours?|minutes?)?\s+or\s+(?:higher|more|less|lower|fewer)\b/giu;
// What the sentence only mentions: a quoted phrase (straight or curly) and an aside in round or square brackets.
const MENTION = /(?:"[^"\n]+"|“[^”\n]+”|‘[^’\n]+’|(?<![\p{L}\p{N}])'[^'\n]+'(?![\p{L}\p{N}])|\([^()\n]+\)|\[[^\[\]\n]+\])/gu;
// A stated requirement on the result, in general wording ("should have a rating of A+", "must support duplex").
const REQUIREMENT = /\b(?:should|must|needs? to|has to|have to)\s+(?:also\s+)?(?!not\b|never\b)\p{L}+/giu;
// The cue is turned round: it asks the opposite.
const NEGATION = String.raw`\b(?:not|never|no|without|exclude|excluding|except|avoid)`;
const NEGATED_BEFORE = new RegExp(String.raw`${NEGATION}\s+(?:[\p{L}\p{N}$]+\s+){0,2}$`, 'iu');
// After one of these words, what is said is optional, an example or about wording: it is not a condition on the
// result ("if possible, show the cheapest", "the documentation example: find ...", "explain how to find the
// cheapest ..."). The marker reaches as far as its own phrase: to the next comma after its first words, or to a
// word that resumes the request ("for example boots, but require black leather": the leather is required).
const NOT_ASKED_MARK = /\b(?:if possible|if available|where possible|preferably|ideally|optionally|maybe|perhaps|for example|for instance|e\.g\.|example|such as|sample|illustrative|hypothetical(?:ly)?|explain(?:s|ing)?|describ(?:e|es|ing) how|how to|meaning of|whether|verify if|check if)(?![\p{L}\p{N}])/giu;
const SCOPE_ENDS = /,|\b(?:but|however|must|should|requires?|required|needs? to|has to|have to)\b/iu;
const inNotAskedScope = before => {
  let last = null;
  for (const m of before.matchAll(NOT_ASKED_MARK)) last = m;
  if (last === null) return false;
  // (punctuation straight after the marker belongs to it: "if possible, ...", "example: ...")
  return !SCOPE_ENDS.test(before.slice(last.index + last[0].length).replace(/^[\s,:;–—-]+/u, ''));
};
// A sentence about a word, not a task on a page.
const DEFINITIONAL = /^\s*(?:please\s+)?(?:explain|define)\b|\bwhat\s+(?:does|do|is meant by)\b[^.?!]*\bmean(?:s|ing)?\b/iu;
// A thing asked for, at the start of a clause. When the sentence names what to report, the verbs that only locate it
// (find, look up, check, show) are the way there, not a second thing asked for.
const STRONG = String.raw`(?:^|[.?!;]\s+)(?:(?:and|then|also|but)\s+)?|\b(?:and|then)\s+(?:also\s+)?`;
const CLAUSE = String.raw`${STRONG}|,\s+(?:(?:and|then|also|but)\s+)?`;
// (after a comma, "which", "who", "when" and "where" open a description, not a question)
const REPORTS = new RegExp(`(?:${CLAUSE})(?:please\\s+)?(?:tell me|report|provide|give me|find out|recommend|compare|summari[sz]e|learn (?:more )?about|list|count|what|how (?:many|much|long|old|far))\\b|(?:${STRONG})(?:which|who|when|where)\\b`, 'giu');
const LOCATES = new RegExp(`(?:${CLAUSE})(?:please\\s+)?(?:find|look up|check|show|get|identify|read)\\b`, 'giu');
const TWO_OUTPUTS = /\bthe\s+[\p{L}\p{N}][^,.;:!?]{0,80}?\s+and\s+the\s+[\p{L}\p{N}]|\bboth\b[^,.;:!?]{1,80}?\band\b/iu;
const sentencesOf = text => { const out = []; let from = 0; for (const m of text.matchAll(/[.?!;]\s+/gu)) { out.push({ start: from, end: m.index + 1 }); from = m.index + m[0].length; } out.push({ start: from, end: text.length }); return out; };
const overlaps = (a, b) => a.start < b.end && b.start < a.end;

// The pieces of one task sentence. `conditions` may be the task's already compiled conditions (the owner's navigate
// reply carries them); without them the sentence is compiled here.
export function taskPieces(text, { conditions } = {}) {
  const none = { pieces: 0, constraints: 0, asks: 0, why: [] };
  if (typeof text !== 'string' || !text.trim() || DEFINITIONAL.test(text)) return none;
  const quotes = [...text.matchAll(MENTION)].map(m => ({ start: m.index, end: m.index + m[0].length }));
  const quoted = span => quotes.some(q => span.start >= q.start && span.end <= q.end);
  let plain = text;
  for (const q of quotes) plain = plain.slice(0, q.start) + ' '.repeat(q.end - q.start) + plain.slice(q.end);
  let compiled = [];
  try {
    compiled = (Array.isArray(conditions) ? conditions : compileTask(text).conditions ?? [])
      .filter(c => c && CONSTRAINT_KINDS.has(c.kind) && Number.isInteger(c.span?.start) && Number.isInteger(c.span?.end) && !quoted(c.span));
  } catch { compiled = []; }
  const sentences = sentencesOf(plain);
  const sentenceOf = at => sentences.find(s => at >= s.start && at < s.end) ?? { start: 0, end: plain.length };
  const asked = span => !NEGATED_BEFORE.test(plain.slice(Math.max(0, span.start - 40), span.start))
    && !inNotAskedScope(plain.slice(sentenceOf(span.start).start, span.start))
    && !/^(?:not|no|never|without|preferably|ideally|optionally|maybe|perhaps)\b/iu.test(plain.slice(span.start, span.end));
  // Compiled conditions, one piece per place in the sentence (a superlative compiles to a sort and a pick on the same
  // words). Firm or unsure to the compiler, a condition counts here only where the sentence asks for it.
  const places = [];
  for (const c of compiled.filter(c => asked(c.span)).sort((a, b) => a.span.start - b.span.start)) {
    if (!places.some(p => overlaps(p, c.span))) places.push({ start: c.span.start, end: c.span.end });
  }
  const why = places.length ? ['condition'] : [];
  // Wording the compiler left alone. A cue on words a counted piece already holds adds nothing.
  const cues = (pattern, name) => {
    let count = 0;
    for (const m of plain.matchAll(pattern)) {
      const span = { start: m.index, end: m.index + m[0].length };
      if (places.some(p => overlaps(p, span)) || !asked(span)) continue;
      places.push(span); count += 1;
    }
    if (count) why.push(name);
  };
  cues(SUPERLATIVE, 'superlative'); cues(COMPARISON, 'comparison'); cues(REQUIREMENT, 'requirement');
  // Things asked for. In a sentence that names what to report, the locating verbs are the way there; a sentence
  // with only locating verbs asks for what it locates. Two outputs under one request ("the hours of the museum and
  // the price for adults", "both ... and ...") are two things asked for; that is counted once per sentence.
  let asks = 0;
  for (const sentence of sentences) {
    const part = plain.slice(sentence.start, sentence.end);
    const reports = [...part.matchAll(REPORTS)].length;
    const verbs = reports > 0 ? reports : [...part.matchAll(LOCATES)].length;
    asks += verbs + (verbs > 0 && TWO_OUTPUTS.test(part) ? 1 : 0);
  }
  if (asks >= 2) why.push('asks');
  const constraints = places.length;
  return { pieces: constraints + Math.max(0, asks - 1), constraints, asks, why };
}

export function taskReadsMultiPart(text, options) {
  const read = taskPieces(text, options);
  return { multi: read.pieces >= 2, held: read.pieces >= 1, why: read.why, pieces: read.pieces };
}

// The bundled model's guard: the sentence carries wording the rule reads as not asked for. A negation cue, an
// optional / example / wording marker, a sentence about a word, or a condition or cue the rule sets aside as only
// mentioned (in quotes or brackets). Every way the rule drops a cue as not asked is one of these, so the model never
// speaks about what the rule already set aside. It adds nothing to the counting.
// (third pass) An extra that is waived rather than asked ("if you feel like it", "is not required", "up to you",
// "neither is needed") is the same class as the optional markers above, in the words people use to waive. Read for the
// guard only: the counting is unchanged.
const NEGATION_CUE = new RegExp(String.raw`${NEGATION}\s+\S`, 'iu');
const WAIVED = new RegExp(String.raw`\bif\s+(?:you\s+(?:feel\s+like\s+it|want(?:\s+to)?|wish|like|['’]d\s+like|would\s+like|prefer|have\s+(?:the\s+)?time)|(?:it|that)(?:['’]s|\s+is)\s+(?:easy|quick|convenient)|convenient|time\s+permits)\b|\btime\s+permitting\b|\boptional\b|\bup\s+to\s+you\b|\bfeel\s+free\b|\b(?:can|may)\s+(?:be\s+)?(?:ignored|skipped)\b|\bneedn['’]t\b|\b(?:don['’]t|doesn['’]t|do\s+not|does\s+not)\s+(?:have|need)\s+to\b|\bno\s+need\b|\bnice\s+to\s+have\b|\b(?:would\s+be|is)\s+(?:nice|a\s+bonus)\b|\bnot\s+part\s+of\s+(?:the|my|this)\s+(?:task|question|request)\b|\b(?:neither|none\s+of\s+(?:it|them|that|these|those))\b[^.;!?]{0,30}?\b(?:required|needed|necessary|matters?)\b|(?:\bnot|n['’]t|\bnever)\s+(?:[\p{L}]+\s+){0,2}?(?:required|needed|necessary|essential|mandatory)\b`, 'iu');
export function taskHasUnaskedWording(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  if (DEFINITIONAL.test(text) || NEGATION_CUE.test(text) || text.search(NOT_ASKED_MARK) >= 0 || WAIVED.test(text)) return true;
  const quotes = [...text.matchAll(MENTION)].map(m => ({ start: m.index, end: m.index + m[0].length }));
  if (!quotes.length) return false;
  const quoted = span => quotes.some(q => span.start >= q.start && span.end <= q.end);
  let compiled = [];
  try { compiled = (compileTask(text).conditions ?? []).filter(c => c && CONSTRAINT_KINDS.has(c.kind) && Number.isInteger(c.span?.start) && Number.isInteger(c.span?.end)); } catch { compiled = []; }
  if (compiled.some(c => quoted(c.span))) return true;
  return [SUPERLATIVE, COMPARISON, REQUIREMENT].some(pattern => [...text.matchAll(pattern)].some(m => quoted({ start: m.index, end: m.index + m[0].length })));
}

// The reading the drive uses: the rule first; the bundled model only where the rule is unsure and the sentence has
// no not-asked wording. One-sided throughout.
// Kept once loaded (an import() of a loaded module still costs about nine microtask turns): still lazy, same module.
let shapeModelModule;
export async function taskReadsMultiPartWithModel(text) {
  const read = taskReadsMultiPart(text);
  if (read.multi) return { ...read, by: 'rule' };
  if (taskHasUnaskedWording(text)) return { ...read, by: 'rule', score: null, unasked: true };
  let model = { present: false, multi: false, score: null };
  try { model = await (shapeModelModule ?? (shapeModelModule = await import('./task-shape-model.mjs'))).taskShapeModel(text); } catch { /* unknown is silent */ }
  return { ...read, multi: model.multi === true, by: model.present ? 'model' : 'rule', score: model.score,
    why: model.multi === true ? [...read.why, 'model'] : read.why };
}
