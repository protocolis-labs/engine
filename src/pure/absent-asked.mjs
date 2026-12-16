// NOTSHOWN01422 F2 (gap A3, m2wl-78): an asked word's absence, counted. The agent searched one task word on page after page
// of a site that never shows it and ran out of turns with no answer; each empty find was read and forgotten. This counter
// keeps, per word the TASK ITSELF names and per SITE (the host, "www." folded, as the note says "this site"), the distinct
// documents (addresses) where a find of the word read the WHOLE page and came back empty: `complete: true`, no shut part
// that may hold it (`hidden`, `hiddenTruncated`), and no `frame` or `within` limiting it to a part of the page (verify V2).
// At ABSENT_PAGES such documents of one site it gives ONE note for that word, naming the word and those pages: words for
// the agent only, never a stop, an answer or a verdict. A find that found the word (found, matches or hits), whatever its
// `ok` or `shown` say (show:true whose scroll was refused, V3), marks the word found: it is never noted again, and a note
// already given out but not yet delivered is withdrawn (`stands`, V1). A refine reply counts nothing: notOffered says a
// filter option or control is not offered, never that the word is absent from the page text (V5).
// Pure: no page read, no clock, no I/O; the loop gives it each command, its reply and the document it ran on.
export const ABSENT_PAGES = 3;

// NOTSHOWN01422 F1 (gap A3): the last turns are named once, so a run whose pages do not show an asked thing finishes with what
// they do show instead of ending at the budget with nothing. LAST_TURNS of 48, the same share of another budget (at least 2);
// no line on a budget of LAST_TURNS_MIN_BUDGET or fewer turns, and never on a turn the engine made. Words only: no stop, no
// answer, no check changed. Generic words (no task's words), naming the finish form that keeps a not-shown statement: the
// page's values in `text`, the agent's own sentence in `answer`.
export const LAST_TURNS = 4, LAST_TURNS_MIN_BUDGET = 3;
export const lastTurnsAt = turns => Math.max(2, Math.round(turns * LAST_TURNS / 48));
export const lastTurnsLine = left => `${left} turns are left. If what you have read does not show something the task asks for, finish now `
  + 'with what the pages do show and say in your own words which part this site does not show (values from the page in text, '
  + 'your sentence in answer). Do not invent a value.';

const MAX_WORD = 80, MAX_WORDS = 32, MAX_DOCS = 16;
const fold = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
const letter = /[\p{L}\p{N}]/u;

/** Whether `word` is the task's own words, whole (no letter or digit joined on either side), case and spacing aside. */
export function taskNames(task, word) {
  const text = fold(task), want = fold(word);
  if (!want || want.length > MAX_WORD || !text) return false;
  for (let at = text.indexOf(want); at >= 0; at = text.indexOf(want, at + 1)) {
    const before = at > 0 ? text[at - 1] : '', after = text[at + want.length] ?? '';
    const edgeIn = letter.test(want[0]), edgeOut = letter.test(want.at(-1));
    if ((!edgeIn || !letter.test(before)) && (!edgeOut || !letter.test(after))) return true;
  }
  return false;
}

const documentOf = value => {
  if (typeof value !== 'string' || !value) return null;
  try { const url = new URL(value); url.hash = ''; return url.href; } catch { return value.slice(0, 2000); }
};
// The site a document belongs to: its host with a leading "www." folded (one.example and www.one.example are one site).
const siteOf = href => { try { return new URL(href).hostname.toLowerCase().replace(/^www\./u, ''); } catch { return ''; } };
const placeOf = href => { try { const url = new URL(href); return url.pathname && url.pathname !== '/' ? `${url.pathname}${url.search}` : url.host; } catch { return href; } };
const quoted = word => JSON.stringify(word);
// A find's own keys that keep it a whole-page read (frame and within limit it to a part).
const WHOLE_FIND = new Set(['op', 'text', 'around', 'show', 'identityId']);

export function absentNote(word, documents) {
  return `${quoted(word)} has not appeared on ${documents.length} pages of this site you read in full (${documents.map(placeOf).join(', ')}). `
    + 'If this site does not show it, finish with what the pages do show and say in your own words that this site does not show it '
    + '(values from the page in text, your sentence in answer); if another page could show it, go there.';
}

export function createAbsentAsked({ task, pages = ABSENT_PAGES } = {}) {
  const words = new Map();   // folded word → { word, sites: Map(site → Set of documents), found, said }
  const notes = new Map();   // a note given out → its word's entry (for `stands`)
  const entry = word => {
    const key = fold(word);
    if (!words.has(key)) { if (words.size >= MAX_WORDS) return null; words.set(key, { word: `${word}`.trim(), sites: new Map(), found: false, said: false }); }
    return words.get(key);
  };
  const absent = (word, document) => {
    if (!taskNames(task, word)) return null;
    const one = entry(word);
    if (!one || one.found || one.said) return null;
    const site = siteOf(document);
    if (!one.sites.has(site)) { if (one.sites.size >= MAX_DOCS) return null; one.sites.set(site, new Set()); }
    const documents = one.sites.get(site);
    if (documents.size < MAX_DOCS) documents.add(document);
    if (documents.size < pages) return null;
    one.said = true;
    const note = absentNote(one.word, [...documents]);
    notes.set(note, one);
    return note;
  };
  const found = word => { if (!taskNames(task, word)) return; const one = entry(word); if (one) one.found = true; };
  const hitIn = reply => reply.found === true || (Number.isFinite(reply.matches) && reply.matches > 0) || (Array.isArray(reply.hits) && reply.hits.length > 0);
  return {
    see({ document, command, reply } = {}) {
      const at = documentOf(document);
      if (!at || command === null || typeof command !== 'object' || reply === null || typeof reply !== 'object') return [];
      if (command.op !== 'find' || typeof command.text !== 'string') return [];
      if (hitIn(reply)) { found(command.text); return []; }
      const shut = (Array.isArray(reply.hidden) && reply.hidden.length > 0) || reply.hiddenTruncated === true;
      const whole = Object.keys(command).every(key => WHOLE_FIND.has(key));
      if (reply.ok !== true || reply.found !== false || reply.complete !== true || shut || !whole) return [];
      const note = absent(command.text, at);
      return note ? [note] : [];
    },
    /** Whether a note given out still holds (its word has not been found since): false withdraws an undelivered note. */
    stands(note) { const one = notes.get(note); return one !== undefined && !one.found; },
  };
}
