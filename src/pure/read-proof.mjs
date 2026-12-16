// Pure rule for where a `read` leaves the page (see read-proof.spec.md beside this file): on a task's page, the line of
// the text that proves an open condition the page's top does not already show, so the screen holds what the reply
// holds. A screenshot judge sees the screen, never the reply: a detail page whose proof ("Webinar · 22 October")
// sits below a hero block was read whole and left showing the hero. And whether that placement is made at all (cap):
// never on a partial (slow) look, never toward words no person could reach, never a far jump on a huge document. No
// DOM, no globals, no clock: the caller reads the page and scrolls, this decides. Plain JSON in and out (readProof). The golden vectors in
// tests/vectors/read-proof.vectors.json are the contract any implementation must pass (JS today; Rust later).

const MIN_LETTERS = 4;
const TOP_LINES = 3;
// A proof is a line that names a thing (a heading, a label, a title), never a
// sentence of prose that happens to hold the word.
const LABEL_WORDS = 14;
const LABEL_CHARACTERS = 120;

const lower = value => value.normalize('NFKC').toLowerCase();
// READPROOF (0.10.4): the site's own name is the first label of the page's site as the engine reads a site everywhere
// else: the caller gives `site` from siteOfAddress (src/pure/task-scope.mjs: the registrable site, private suffixes
// counted, a local host keeps its name), and task-contract.mjs reads a brand that is the site the same way. A
// sub-domain, a public suffix and a word of the path are never the site's name. A want is compared with everything but
// its letters and digits left out (a name given in two words for a site that writes it in one).
const bare = value => lower(value).replace(/[^\p{L}\p{N}]/gu, '');
const siteNameOf = site => (typeof site === 'string' ? bare(site.split('.')[0]) : '');
// Do a want's words, some of them in a row, spell the site's name ("the company Localhost", "Localhost Pro Card")?
function namesSite(want, name) {
  const words = lower(want).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  for (let from = 0; from < words.length; from += 1) {
    let run = '';
    for (let to = from; to < words.length && run.length < name.length; to += 1) {
      run += words[to];
      if (run === name) return true;
    }
  }
  return false;
}
const escape = value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const letters = value => (value.match(/\p{L}/gu) ?? []).length;

// A word as the page may say it: singular or plural, any case ("webinars" → Webinar, webinars; "movies" → movie).
function wordForm(word) {
  const w = lower(word);
  if (w.length > 4 && w.endsWith('ies')) return `${escape(w.slice(0, -3))}(?:y|ie|ies)`;
  if (/(?:ss|sh|ch|x|z)es$/u.test(w)) return `${escape(w.slice(0, -2))}(?:es)?`;
  if (w.length > 3 && w.endsWith('s') && !w.endsWith('ss')) return `${escape(w.slice(0, -1))}s?`;
  return `${escape(w)}(?:s|es)?`;
}

// The want's words in order, anything but letters and digits between them; whole words (checked by hand, not
// by look-around, so any regex engine can run it).
function patternOf(want) {
  const words = lower(want).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  if (words.length === 0) return null;
  const body = words.map((word, at) => (at === words.length - 1 ? wordForm(word) : escape(word))).join('[^\\p{L}\\p{N}]+');
  return new RegExp(body, 'giu');
}
const wordChar = /[\p{L}\p{N}]/u;
// The want's first whole occurrence in a part (its words as the part says them), or null.
function wholeMatch(pattern, part) {
  const text = part.normalize('NFKC');
  pattern.lastIndex = 0;
  for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) {
    const before = match.index > 0 ? text[match.index - 1] : '';
    const after = text[match.index + match[0].length] ?? '';
    if (!wordChar.test(before) && !wordChar.test(after)) return match[0];
    // Step past the whole character: under /u a lastIndex inside a surrogate pair snaps back to the pair's start, so +1
    // on a pair re-finds the same match forever (29 Nov 2026, X13 review F2; the Rust port advances the same way).
    pattern.lastIndex = match.index + ((text.codePointAt(match.index) ?? 0) > 0xFFFF ? 2 : 1);
  }
  return null;
}

// A line's plain parts: what lies between tabs and bracketed marks (a cell, a masked value, an icon's mark).
const partsOf = line => line.split(/\t|\[[^\]]*\]/u).map(part => part.trim()).filter(part => part.length >= 3);
const labelLike = part => part.length <= LABEL_CHARACTERS
  && part.split(/\s+/u).filter(word => /[\p{L}\p{N}]/u.test(word)).length <= LABEL_WORDS;

function proof({ text, conditions, site }) {
  if (typeof text !== 'string' || !Array.isArray(conditions)
    || !(site === undefined || site === null || typeof site === 'string')) return { error: 'bad_input' };
  // The site's name is the PLACE the task is done only where the task asks for something else and none of its other
  // words pieces names the site; then the address proves it. A task that asks about the thing named like the site (it
  // is the task's only piece, or another piece names it: "the company X", "X's card") keeps the placement as before.
  const name = siteNameOf(site);
  const others = name === '' ? [] : conditions.filter(one => one?.kind === 'words' && typeof one.want === 'string' && bare(one.want) !== name);
  const placeOnly = others.length > 0 && !others.some(one => namesSite(one.want, name));
  const lines = text.split('\n').map(line => line.trim()).filter(line => line && !line.startsWith('[frame '));
  let best = null;
  for (const condition of conditions) {
    // Open or set (set: not proven on this page) — never held (proven here already).
    if (condition?.kind !== 'words' || !['open', 'set'].includes(condition.status) || typeof condition.want !== 'string') continue;
    if (letters(condition.want) < MIN_LETTERS) continue;
    // The site's own name is proven by the address, never by a line: it stands on every page of the site (a footer, a
    // card's title, a store card's name), and the view that went to one left the page's own answer (17 Nov 2026).
    if (placeOnly && bare(condition.want) === name) continue;
    const pattern = patternOf(condition.want);
    if (pattern === null) continue;
    for (let at = 0; at < lines.length; at += 1) {
      const parts = partsOf(lines[at]).filter(one => wholeMatch(pattern, one) !== null);
      if (parts.length === 0) continue;
      // Proven in the page's top lines: already on the screen, nothing to move for it.
      if (at < TOP_LINES) break;
      // Prose holding the word is not its proof: the next line that names it may be.
      const part = parts.find(labelLike);
      if (part === undefined) continue;
      if (best === null || at < best.at) {
        best = { at, line: part, words: wholeMatch(pattern, part), id: typeof condition.id === 'string' ? condition.id : null };
      }
      break;
    }
  }
  return best === null ? { line: null } : { line: best.line, words: best.words, id: best.id };
}

// The placement's bounds (17 Oct 2026, flash and Grok, wiki-sun-to-ganymede-radius): on Wikipedia's Solar System
// article (14,393 elements, 61 views tall, 157,000 characters) the read's placement looked for its words across the
// whole document with no bound, again after each turn, and read the page's whole text up to ten times to say what it
// revealed; on a loaded worker that work outlived the read in the page, and the agent's next scroll waited 11.6 s
// behind it. A placement is a courtesy to the screen, never worth an op's time: the page's own look stops at
// MEASURE_MS (and reads no page text). The placement itself stays what it was on every page a person reads whole
// (a detail page, a results list: the proof below the hero is placed however far down); only on a huge document
// (over ELEMENTS elements or DOCUMENT_VIEWS views tall) is a jump of more than AWAY_VIEWS views beyond the view
// declined: that is a jump blind into a reference list or a page's tail, which left the judge's screen on a citation.
const MEASURE_MS = 250;
const ELEMENTS = 12_000;
const DOCUMENT_VIEWS = 40;
const AWAY_VIEWS = 4;
const finite = value => typeof value === 'number' && Number.isFinite(value);

// Whether the read moves the page to its proof, from the page's own first look (the caller's scroll primitive looks
// once and asks before it moves anything): `inView` (the words already in view: nothing to move), `top` and `bottom`
// (the first place a person could reach, against the view's top; null when none), `view` (the view's height),
// `elements` and `height` (the document's), `ms` (the look's own time) and `cut` (it stopped at its time bound).
// `final` says the document's placement is spent (a later read does not look again): a far jump declined on a huge
// document, or a huge document's look that ran out of time (its size, not a passing load). A slow look on an
// ordinary document (still loading, a busy machine) and words not found leave it to a later read.
function cap({ measure }) {
  if (measure === null || typeof measure !== 'object' || Array.isArray(measure)) return { error: 'bad_input' };
  const { inView, top = null, bottom = null, view, elements, height, ms, cut } = measure;
  if (typeof inView !== 'boolean' || typeof cut !== 'boolean' || !finite(view) || view <= 0 || !finite(elements)
    || elements < 0 || !finite(height) || height < 0 || !finite(ms) || ms < 0
    || (top === null) !== (bottom === null) || !(top === null || (finite(top) && finite(bottom)))) return { error: 'bad_input' };
  const huge = elements > ELEMENTS || height > DOCUMENT_VIEWS * view;
  if (inView) return { place: true };
  if (cut || ms > MEASURE_MS) return huge ? { place: false, why: 'slow', final: true } : { place: false, why: 'slow' };
  if (top === null) return { place: false, why: 'unplaced' };
  const away = top >= view ? top - view : bottom <= 0 ? -bottom : 0;
  if (huge && away > AWAY_VIEWS * view) return { place: false, why: 'far', final: true };
  return { place: true };
}

// The entry: { op: 'proof', text, conditions: [{ id, kind, want, status }], site? } in, { line, words, id } or
// { line: null } out; { op: 'bounds' } in, the placement's bounds out (for the page's look to stop at); { op: 'cap', measure } in,
// { place: true } or { place: false, why, final? } out. An unknown op answers { error: 'unknown_op' }.
export function readProof(input) {
  switch (input?.op) {
    case 'proof': return proof(input);
    case 'bounds': return { measureMs: MEASURE_MS, elements: ELEMENTS, documentViews: DOCUMENT_VIEWS, awayViews: AWAY_VIEWS };
    case 'cap': return cap(input);
    default: return { error: 'unknown_op' };
  }
}
