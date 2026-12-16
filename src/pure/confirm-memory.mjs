// MEM29 (PAIR29 cut 2b, reader 1 of the act record): the exact-control memory of confirmations — the
// rules of one entry, plain JSON in and out (JS today, Rust later). An entry remembers, for one exact
// act on one exact page (the failure log's memory keys: the page's exact address and the act's own
// parameters beside the agent's words), the confirmation an agent named with that act when it settled
// confirmed against a view that proved it did not hold before, and the distribution of what followed.
// A remembered read is additive evidence only (second provisional C5, [C015A]): it may settle an act
// whose own reading lacked evidence, it never turns a verdict against the act, and where it could be
// wrong it is silent. It binds while it has a confirmation, its last settlement that spoke was
// confirmed and its reads have not gone unread three times in a row; it is discarded (C012) when
// misses outnumber confirmations. Nothing here grants anything: a bound predicate is read against the
// live page by cut 1's own machinery, never applied.
import { ACT_CONDITIONS } from './act-record.mjs';
import { keyRunAfter, needlesFrom, needleTokenHit, foldFailureText } from './failure-address.mjs';
import { sealedSpecValid, sameSealedSpec } from './account-lane.mjs'; // ACCOUNT33: an account-lane entry holds digests, never words
export { sealedSpecValid };

export const CONFIRM_MEMORY_SCHEMA = 'apc-confirm-memory.v1';
// One confirmed named settlement binds on the next visit: direct evidence that this predicate confirms
// this act on this page, validated live before use, a miss resting the entry.
export const CONFIRM_MEMORY_MIN_CONFIRMED = 1;
// Three remembered reads in a row that could not be read (no confirmation between) rest the entry, as a
// miss does: a page whose views stay unreadable never makes every act wait.
export const CONFIRM_MEMORY_UNKNOWN_REST = 3;
// A remembered read waits at most this long for its words (a named read keeps its own limit).
export const CONFIRM_MEMORY_LEARNED_TIMEOUT_MS = 5_000;
// The wait a read takes when its spec names none (cut 1's default).
export const CONFIRM_DEFAULT_TIMEOUT_MS = 10_000;
// At most this many entries per site directory (the oldest evicted, retired-key entries first).
export const CONFIRM_MEMORY_SITE_LIMIT = 256;
// An entry file larger than this is damage, never a record: never written, removed on sight.
export const CONFIRM_MEMORY_MAX_BYTES = 4096;
// The retention ceiling: the failure log's key period. An entry whose last settlement is older is swept (as one under
// a retired key is), on the store's start and on the first access to its site.
export const CONFIRM_MEMORY_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;
// The memory's own set of the values typed in this session holds at most this many needles; full, it is lost (silence).
export const CONFIRM_MEMORY_TYPED_LIMIT = 4096;
// The memory's own typed set keeps a key run per consumer, at most this many consumers (the log's bound); more is lost.
export const CONFIRM_MEMORY_CONSUMER_LIMIT = 256;
export const CONFIRM_MEMORY_OUTCOMES = Object.freeze(['confirmed', 'not_observed', 'unknown', 'mismatch']);
export const CONFIRM_MEMORY_LAST = Object.freeze(['confirmed', 'not_observed']);
// The words a remembered predicate may name: shows and gone. A change (any change, or a line carrying words) is no
// predicate of this act's effect on a live page (an unrelated line arriving meets it): never remembered.
export const CONFIRM_MEMORY_CONDITIONS = Object.freeze(ACT_CONDITIONS.filter(key => key !== 'change'));
// (The row's closed detail of what the memory did on an act, `pairing.learned`, is ACT_LEARNED in act-record.mjs.)
const HEX16 = /^[0-9a-f]{16}$/u, HEX4 = /^[0-9a-f]{4}$/u;
// A page origin as the engine acts on it: http or https, a host and an optional port, nothing after (URL.origin's form).
const ORIGIN = /^https?:\/\/(?:\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::[0-9]{1,5})?$/u;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const fold = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const specOf = spec => typeof spec === 'string' ? { shows: spec } : spec;

/** The condition kinds a spec names, in the record's order; [] for anything that is no spec. */
export function confirmSpecConditions(spec) {
  const value = specOf(spec);
  return object(value) ? ACT_CONDITIONS.filter(key => value[key] !== undefined) : [];
}
/** The words a spec names (shows, gone, and change when it names words). */
export function confirmSpecWords(spec) {
  const value = specOf(spec);
  if (!object(value)) return [];
  return [value.shows, value.gone, typeof value.change === 'string' ? value.change : null].filter(word => typeof word === 'string' && word.trim() !== '');
}
/** A spec the memory may hold: shows and/or gone words, an optional time limit, and nothing else (never a change). */
export function confirmSpecRememberable(spec) {
  const value = specOf(spec);
  if (!object(value) || Object.keys(value).some(key => !['shows', 'gone', 'timeoutMs'].includes(key))) return false;
  const conditions = confirmSpecConditions(value);
  return conditions.length > 0 && conditions.every(key => CONFIRM_MEMORY_CONDITIONS.includes(key))
    && confirmSpecWords(value).length === conditions.length
    && (value.timeoutMs === undefined || Number.isSafeInteger(value.timeoutMs) && value.timeoutMs >= 0);
}
/** The spec a remembered read runs with: its words, and its wait bounded by the learned limit. */
export function learnedConfirmSpec(spec) {
  // ACCOUNT33: a sealed read's wait is bounded alike; its digests pass as they are.
  if (sealedSpecValid(spec)) return { sealed: spec.sealed, timeoutMs: Math.max(0, Math.min(spec.timeoutMs ?? CONFIRM_DEFAULT_TIMEOUT_MS, CONFIRM_MEMORY_LEARNED_TIMEOUT_MS)) };
  if (!confirmSpecRememberable(spec)) return null;
  const value = specOf(spec);
  const wait = Number.isSafeInteger(value.timeoutMs) ? value.timeoutMs : CONFIRM_DEFAULT_TIMEOUT_MS;
  return { ...(value.shows !== undefined ? { shows: value.shows } : {}), ...(value.gone !== undefined ? { gone: value.gone } : {}),
    timeoutMs: Math.max(0, Math.min(wait, CONFIRM_MEMORY_LEARNED_TIMEOUT_MS)) };
}
/** The same predicate: the same conditions, the same folded words; its time limit is not the predicate. */
export function sameConfirmSpec(a, b) {
  const left = specOf(a), right = specOf(b);
  if (!object(left) || !object(right)) return false;
  if (sealedSpecValid(left) || sealedSpecValid(right)) return sameSealedSpec(left, right); // ACCOUNT33
  const conditions = confirmSpecConditions(left);
  if (conditions.join(',') !== confirmSpecConditions(right).join(',')) return false;
  for (const key of ['shows', 'gone']) if (conditions.includes(key) && fold(left[key]) !== fold(right[key])) return false;
  if (conditions.includes('change')) {
    if ((left.change === true) !== (right.change === true)) return false;
    if (left.change !== true && fold(left.change) !== fold(right.change)) return false;
    if ((left.around ?? null) !== (right.around ?? null)) return false;
  }
  return true;
}
/** A predicate whose words carry the act's typed value is bound to the value, not the control: never remembered. */
export function confirmSpecEchoesValue(spec, value) {
  if (typeof value !== 'string') return false;
  const typed = fold(value);
  if (typed.length < 3) return false;
  return confirmSpecWords(spec).some(word => fold(word).includes(typed));
}
/** A page origin the memory may keep (the form URL.origin gives an http or https page). */
export function confirmMemoryOrigin(value) {
  return typeof value === 'string' && value.length <= 256 && ORIGIN.test(value);
}
/** A fresh entry: the first confirmed settlement of a named read of this act on this page. */
export function confirmMemoryEntry({ pre, control, keyId, origin, spec, at }) {
  return { schema: CONFIRM_MEMORY_SCHEMA, k: keyId, origin, pre, control, spec: specOf(spec),
    confirmed: 1, notObserved: 0, mismatches: 0, unknown: 0, unknownRun: 0, last: 'confirmed', firstAt: at, lastAt: at };
}
/**
 * One more outcome folded into an entry: confirmed and not observed speak (they move `last` and end a run of
 * unread reads), unknown counts and lengthens that run, mismatch counts only. Null when the distribution is below
 * the threshold: the entry is discarded.
 */
export function foldConfirmMemory(entry, { outcome, at }) {
  if (!confirmMemoryValid(entry) || !CONFIRM_MEMORY_OUTCOMES.includes(outcome)) return null;
  const next = { ...entry, lastAt: Math.max(entry.lastAt, Number.isSafeInteger(at) ? at : entry.lastAt) };
  if (outcome === 'confirmed') { next.confirmed += 1; next.last = 'confirmed'; next.unknownRun = 0; }
  else if (outcome === 'not_observed') { next.notObserved += 1; next.last = 'not_observed'; next.unknownRun = 0; }
  else if (outcome === 'unknown') { next.unknown += 1; next.unknownRun += 1; }
  else next.mismatches += 1;
  return confirmMemoryDiscarded(next) ? null : next;
}
/** C012: discarded when misses (not observed, the live control no longer keying to the entry) outnumber confirmations. */
export function confirmMemoryDiscarded(entry) {
  return !confirmMemoryValid(entry) || entry.notObserved + entry.mismatches > entry.confirmed;
}
/**
 * Binds: enough confirmed settlements, the last settlement that spoke was confirmed, and fewer than three reads in a
 * row went unread. A resting entry (a miss, or three unread reads) binds again only when a named read of the same
 * predicate holds on this act again.
 */
export function confirmMemoryBindable(entry, { minConfirmed = CONFIRM_MEMORY_MIN_CONFIRMED } = {}) {
  return confirmMemoryValid(entry) && !confirmMemoryDiscarded(entry) && entry.confirmed >= minConfirmed && entry.last === 'confirmed'
    && entry.unknownRun < CONFIRM_MEMORY_UNKNOWN_REST;
}
/** Past the retention ceiling: the entry's last settlement is older than the key period (`now` and `lastAt` in ms). */
export function confirmMemoryExpired(entry, now) {
  return !confirmMemoryValid(entry) || !Number.isSafeInteger(now) || now - entry.lastAt > CONFIRM_MEMORY_RETENTION_MS;
}
// Unicode decimal digits occur in consecutive ten-character sets; adjacent sets (such as the
// mathematical digits) may form a longer run. Locate the start of the run and reduce modulo ten.
export function confirmFoldDigits(value) {
  return value.replace(/\p{Nd}/gu, digit => {
    const cp = digit.codePointAt(0);
    if (cp >= 0x30 && cp <= 0x39) return digit;
    let first = cp;
    while (first > 0 && /\p{Nd}/u.test(String.fromCodePoint(first - 1))) first--;
    return String((cp - first) % 10);
  });
}
// MEM29 (fix round 16): Unicode default case folding (CaseFolding.txt, statuses C and F), never lower-casing alone:
// JavaScript's toLowerCase is a case MAPPING — it keeps final sigma and writes Σ as ς or σ by context, keeps ß, ᾳ and
// the Cyrillic and Cherokee variants. After NFKC and toLowerCase, these are the only code points whose full case fold
// still differs (checked against Python's casefold over every code point, `tests/fixtures/mem29-casefold.json`).
const CASE_FOLD_AFTER_LOWER = Object.freeze({ 'ς': 'σ', 'ß': 'ss', '\u0345': 'ι', 'ᲀ': 'в', 'ᲁ': 'д', 'ᲂ': 'о', 'ᲃ': 'с',
  'ᲄ': 'т', 'ᲅ': 'т', 'ᲆ': 'ъ', 'ᲇ': 'ѣ', 'ᲈ': 'ꙋ' });
const caseFoldOne = char => {
  const cp = char.codePointAt(0);
  // Cherokee folds to its capital letters (U+13A0–13F5), the letters toLowerCase writes small.
  if (cp >= 0xab70 && cp <= 0xabbf) return String.fromCodePoint(cp - 0xab70 + 0x13a0);
  if (cp >= 0x13f8 && cp <= 0x13fd) return String.fromCodePoint(cp - 8);
  // A Greek letter with iota subscript (ᾳ, ᾀ, ῃ, ῳ …) folds to the letter followed by ι.
  if (cp >= 0x1f80 && cp <= 0x1fff) { const parts = char.normalize('NFD'); return parts.includes('\u0345') ? parts.replace(/\u0345/gu, 'ι') : char; }
  return CASE_FOLD_AFTER_LOWER[char] ?? char;
};
export function confirmCaseFold(value) {
  return `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[ςß\u0345\u13f8-\u13fd\u1c80-\u1c88\u1f80-\u1fff\uab70-\uabbf]/gu, caseFoldOne).normalize('NFKC');
}
/**
 * MEM29 (fix round 16): the memory's ONE canonical spelling of page text and typed values (the decided privacy boundary):
 * NFKC; format characters (`\p{Cf}`: zero-width, soft hyphen, bidi marks, the Arabic number signs) and tatweel (U+0640)
 * removed; Unicode default case folding; every decimal digit (`\p{Nd}`, any script) as its ASCII digit by value; the
 * separators and punctuation inside a digit run removed. Combining marks are KEPT: a four-letter name written with vowel
 * signs (सीता, சீதா) stays four characters. Memory-only: the failure log's own fold and matching are unchanged.
 */
export function confirmCanonical(value) {
  const folded = confirmCaseFold(`${value ?? ''}`.normalize('NFKC').replace(/[\p{Cf}\u0640]/gu, ''));
  return confirmFoldDigits(folded).replace(/(?<=[0-9])[^\p{L}\p{M}\p{N}]+(?=[0-9])/gu, '');
}
// The canonical spelling a needle is compared in, separators removed (marks kept: they are part of the letters).
const canonicalJoined = value => value.replace(/[^\p{L}\p{M}\p{N}]/gu, '');
/**
 * MEM29 (fix round 16): the containment index of one typed set, two bounded pools of canonical spellings — `folded`, the
 * canonical spelling of each needle the failure log's own fold extracts (marks stripped: a value re-accented or upper-cased
 * without its tonos is still met), and `canonical`, the needles extracted from the canonical spelling of the raw value
 * (marks kept) — and `all`, their union, the set the check reads. Each pool counts a typed word once (a digit spelled in
 * any script is one canonical needle); either full, the set is lost.
 */
export function confirmContainedPools() {
  return { folded: new Set(), canonical: new Set(), all: new Set() };
}
/**
 * Note one typed source (a command shape, as `needlesFrom` takes it; `keyRun` its consumer's prior key run) in the pools.
 * False when a pool is full or an extraction was incomplete: the caller latches its set lost. The 64-unit needle cap never
 * leaves half a surrogate pair: a trailing unpaired high surrogate is dropped, so a cut value still contains-matches on
 * its intact prefix.
 */
export function confirmContainedNote(pools, source, { keyRun = '', limit = CONFIRM_MEMORY_TYPED_LIMIT } = {}) {
  for (const [pool, fold] of [[pools.folded, null], [pools.canonical, confirmCanonical]]) {
    if (pool.size >= limit) return false;
    const words = needlesFrom(source, null, keyRun, { maxTokens: limit - pool.size, joinWords: true, ...(fold ? { fold } : {}) });
    for (const word of words) {
      const whole = word.replace(/[\uD800-\uDBFF]$/u, ''), spelling = fold ? whole : confirmCanonical(whole);
      pool.add(spelling); pools.all.add(spelling);
      if (pool.size >= limit) return false;
    }
    if (words.truncated) return false;
  }
  return true;
}
/**
 * Memory-only containment: retain the log's token/prefix rule, and also refuse a typed needle of at least four
 * characters anywhere in the evidence, both in the canonical spelling (fix round 16) and across separators. Bound
 * extraction before folding the complete text; an incomplete extraction is dirty. `contained` is the set's pools
 * (`confirmContainedPools`). This does not change the failure log's own needle matcher.
 */
export function confirmTypedContains(words, needles, prefixes, { limit = CONFIRM_MEMORY_TYPED_LIMIT, contained = null } = {}) {
  const pool = contained?.all instanceof Set ? contained.all : new Set([...(contained ?? needles)].map(confirmCanonical));
  for (const text of Array.isArray(words) ? words : [words]) {
    if (typeof text !== 'string') continue;
    const parts = needlesFrom({ op: 'search', text }, null, '', { maxTokens: limit });
    if (parts.truncated || parts.some(word => needleTokenHit(word, needles, prefixes))) return true;
    // The page text in the same canonical spellings as the needles: of the log's fold and of the raw text, each with and
    // without its separators (both sides alike). ASCII text has one: the log's fold of it only lower-cases.
    const forms = /^[\x00-\x7f]*$/u.test(text) ? [confirmCanonical(text)] : [confirmCanonical(foldFailureText(text)), confirmCanonical(text)];
    const spellings = [...new Set(forms.flatMap(form => [form, canonicalJoined(form)]))];
    for (const needle of pool) {
      if (needle.length < 4) continue;
      for (let k = 0; k < spellings.length; k++) if (spellings[k].includes(needle)) return true;
    }
  }
  return false;
}
/**
 * The memory's own set of the values typed in this session (fix round 3; per-consumer key runs in fix round 4): fed by
 * the act arms at the dispatch of every act — a fill's or a submit's value, a press of one printable character extending
 * its CONSUMER's key run exactly as the failure log keeps it (`keyRunAfter`: a read between presses keeps the run, any
 * other act of that consumer ends it; at most 256 consumers, the oldest run dropped and the set lost beyond) — and asked
 * at learn, at recall and again before a bound read is applied and settled, whether a predicate's words carry one (the
 * log's own folding and token match: three characters or more, prefixes of four or more; containment also catches
 * needles of four or more within longer tokens and across separators, in the memory's canonical spelling — fix round
 * 16: `confirmCanonical`, its pools counting each typed word once). `lose()` latches it: from
 * then on every predicate counts as typed (a reply the log shed, a capture that threw, the set full).
 */
export function createConfirmTypedSet({ limit = CONFIRM_MEMORY_TYPED_LIMIT, consumers = CONFIRM_MEMORY_CONSUMER_LIMIT } = {}) {
  const needles = new Set(), prefixes = new Set(), contained = confirmContainedPools(), runs = new Map();
  let lost = false;
  const add = source => {
    if (lost || needles.size >= limit) { lost = true; return; }
    const words = needlesFrom(source, null, '', { maxTokens: limit - needles.size });
    for (const word of words) { needles.add(word); for (let n = 4; n <= word.length; n++) prefixes.add(word.slice(0, n)); }
    if (words.truncated || needles.size >= limit) lost = true;
    if (!lost && !confirmContainedNote(contained, source, { limit })) lost = true;
  };
  return Object.freeze({
    /**
     * What an act typed: its values (strings), the addresses it navigated to (`urls`: their path and query words, as the
     * log takes a typed address, never the host) and, for a press, its key — one printable character extends the
     * consumer's key run, any other act of that consumer ends it (a read keeps it). `consumer` names the run: the
     * envelope's consumer id, else the session identity (fix round 5: the acts of no client consumer share the session's
     * run, as the failure log keeps them under its session identity).
     */
    note({ op = null, values = [], urls = [], key = null, consumer = null } = {}) {
      const typed = (Array.isArray(values) ? values : [values]).filter(value => typeof value === 'string' && value !== '');
      for (const value of typed) add({ op: 'search', text: value });
      for (const url of (Array.isArray(urls) ? urls : [urls]).filter(value => typeof value === 'string' && value !== '')) add({ op: 'navigate', url });
      const who = typeof consumer === 'string' ? consumer : '';
      const run = keyRunAfter(runs.get(who) ?? '', { op, key }, op);
      runs.delete(who);
      if (run !== null) { runs.set(who, run); if (op === 'press') add({ op: 'search', text: run }); }
      if (runs.size > consumers) { runs.delete(runs.keys().next().value); lost = true; }
    },
    /** Whether words carry a typed value (true whenever the set cannot tell). */
    hit(words) {
      if (lost) return true;
      for (const text of Array.isArray(words) ? words : [words]) {
        if (typeof text !== 'string') continue;
        const parts = needlesFrom({ op: 'search', text }, null, '', { maxTokens: limit });
        if (parts.truncated || parts.some(word => needleTokenHit(word, needles, prefixes))) return true;
      }
      return false;
    },
    /** Memory's stricter evidence/predicate check; the original token matcher remains independently available. */
    contains(words) { return lost || confirmTypedContains(words, needles, prefixes, { limit, contained }); },
    /** The key run a consumer has going (for the tests). */
    runOf(consumer = null) { return runs.get(typeof consumer === 'string' ? consumer : '') ?? ''; },
    lose() { lost = true; },
    get lost() { return lost; },
    get size() { return needles.size; },
  });
}
/**
 * The entry's shape (the spec's admissibility is the command validator's too, checked by the store). Beside the entry a
 * file may carry the store's `digest` and (fix round 5) its `gen`, the monotonic generation of the state it holds: a count,
 * the store's to compare, never part of the rules.
 */
export function confirmMemoryValid(entry) {
  if (!object(entry) || entry.schema !== CONFIRM_MEMORY_SCHEMA) return false;
  const keys = ['schema', 'k', 'origin', 'pre', 'control', 'spec', 'confirmed', 'notObserved', 'mismatches', 'unknown', 'unknownRun', 'last', 'firstAt', 'lastAt'];
  if (Object.keys(entry).some(key => !keys.includes(key) && key !== 'digest' && key !== 'gen') || keys.some(key => !Object.hasOwn(entry, key))) return false;
  if (Object.hasOwn(entry, 'gen') && !count(entry.gen)) return false;
  if (!HEX4.test(entry.k) || !HEX16.test(entry.pre) || !HEX16.test(entry.control) || entry.pre === entry.control) return false;
  if (!confirmMemoryOrigin(entry.origin)) return false;
  if (!object(entry.spec) || !(confirmSpecRememberable(entry.spec) || sealedSpecValid(entry.spec))) return false;
  if (!['confirmed', 'notObserved', 'mismatches', 'unknown', 'unknownRun'].every(key => count(entry[key])) || entry.unknownRun > entry.unknown) return false;
  if (!CONFIRM_MEMORY_LAST.includes(entry.last) || !count(entry.firstAt) || !count(entry.lastAt) || entry.lastAt < entry.firstAt) return false;
  return true;
}
