// C4.3 (finish evidence, 15 Nov 2026): the task's qualifier, said once at the finish as ONE MORE FINDING of the task's
// one push (src/pure/finish-push.mjs, check 'qualifier'). Pure: no DOM, no I/O, no clock; plain values in and out.
// See finish-qualifier.spec.md beside this file.

// A CLOSED list of qualifier nouns (main's ruling, 15 Nov 2026): a task word just before one of them is the qualifier.
// Named in the shape ledger as a known limit: a qualifier said any other way ("the Economy fares", "under Travel") is
// not found. Where this list finds a qualifier, a STATED one ({"kind":"words",...}) takes precedence (WITNESSJOINS F8:
// src/pure/finish-stated.mjs statedQualifierCue, read by the owner's qualifier check); a stated word alone creates no check.
export const QUALIFIER_NOUNS = Object.freeze(['class', 'section', 'tab', 'category', 'cabin', 'fare', 'tier', 'plan',
  'edition', 'version', 'department']);
const NOT_A_WORD = new Set(['the', 'a', 'an', 'this', 'that', 'these', 'those', 'which', 'what', 'whose', 'any', 'each',
  'every', 'same', 'other', 'another', 'its', 'their', 'his', 'her', 'your', 'my', 'our', 'of', 'in', 'on', 'at', 'to',
  'for', 'from', 'by', 'with', 'and', 'or', 'first', 'last', 'next', 'top', 'one', 'new', 'all']);
const tokens = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().split(/[^\p{L}\p{N}-]+/u).filter(Boolean);

/** The task's qualifier: { word, noun } for the first qualifier noun with a word of its own (letters, at least 3,
 * not an article, pronoun, preposition or ordinal) just before it; else null. */
export function qualifierCue(text) {
  if (typeof text !== 'string') return null;
  const words = tokens(text);
  for (let at = 1; at < words.length; at += 1) {
    // (The noun as said, or its plural: classes, sections, fares.)
    const base = QUALIFIER_NOUNS.find(one => words[at] === one || words[at] === `${one}s` || words[at] === `${one}es`) ?? null;
    if (base === null) continue;
    const word = words[at - 1];
    if (NOT_A_WORD.has(word) || !/^\p{L}[\p{L}-]{2,}$/u.test(word)) continue;
    return { word, noun: base };
  }
  return null;
}

/** Whether `text` says the word whole (no letter or digit on either side), in any case. */
export function qualifierSaid(word, text) {
  if (typeof word !== 'string' || !word || typeof text !== 'string') return false;
  const hay = text.normalize('NFKC').toLowerCase(), needle = word.normalize('NFKC').toLowerCase();
  for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, at + 1)) {
    const end = at + needle.length;
    if ((at === 0 || !/[\p{L}\p{N}]/u.test(hay[at - 1])) && (end === hay.length || !/[\p{L}\p{N}]/u.test(hay[end]))) return true;
  }
  return false;
}

const KIND_SAID = Object.freeze({ heading: 'a heading', tab: 'a tab', header: 'a table header', caption: 'a table caption',
  nav: 'the navigation\'s current item' });
/** The push's line: the word, its noun, where the page shows it and a ready find of it. */
export function qualifierLine({ cue, place } = {}) {
  if (!cue || typeof cue.word !== 'string' || !place || typeof place.text !== 'string' || !place.text.trim()) return null;
  const text = place.text.replace(/\s+/gu, ' ').trim().slice(0, 80);
  // (WITNESSJOINS F8: a qualifier the agent stated is said as the agent's, never as the task's words, and alone.)
  const said = cue.stated === true ? `You stated ${JSON.stringify(cue.word)}`
    : `The task names ${JSON.stringify(cue.word)}${typeof cue.noun === 'string' && cue.noun ? ` (${cue.noun})` : ''}`;
  return `${said}; the page shows it at ${JSON.stringify(text)} (${KIND_SAID[place.kind] ?? 'a heading'}), `
    + `not in the answer or on screen: find ${JSON.stringify({ text })}, then answer from there, or say why it does not apply.`;
}
