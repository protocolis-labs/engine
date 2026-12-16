// HIDDENMARKS01431 (6 Dec 2026). WHAT A PERSON CAN CLICK: the one statement of it, and the lists it is made of.
//
// The owner, on a real miss (a row of a list that handled clicks itself and was in no rung of clickPhrase):
// "we need durable, thorough, methodical, generic solutions that don't cause whack-a-mole effects."
//
// An element is a CLICK TARGET for words when it is the NEAREST holder of those words that handles a click itself:
//   1. a control the page declares: a native control or a widget role. The control scans list these (describe's
//      activations, fields and links; clickPhrase's candidates) and rank them as they always did;
//   2. an element the BROWSER activates by itself that no control scan lists (the summary of a <details>): its own evidence;
//   3. an element with a click listener REGISTERED on itself, read from the browser's own listener inspection by the
//      host (never hooked or read in the page's world): CLICK_LISTENER_TYPES;
//   4. an element a person SEES as clickable: a pointer cursor with content (the pointer rung, as before).
// A visually hidden label (clipped to a pixel for screen readers, or one of VISUALLY_HIDDEN_CLASS_NAMES) names the holder
// it sits in, as the shown words do. A holder that is switched off (disabled, aria-disabled, in a disabled fieldset,
// taking no pointer events) owns nothing. An element with none of 1 to 4 is never offered as clickable.
//
// WHERE IT IS DECIDED. Kinds 2 and 3 enter through ONE lane, the named-click lane (src/browser-page-named-click.mjs): an
// element with an aria name (as before), a custom element or the holder of a visually hidden label named by its own
// words, and a <details>' summary are its candidates; describe lists the evidenced ones among its activations (after the
// aria-named, in the places they leave; a summary only for a look that asks for words, so describe's listing of a
// <details> is as it was), and clickPhrase's last rung (activateNamedClickByPhrase, src/browser-page-surface-actions.mjs)
// presses one (an aria-named row that says the words exactly goes first, as before), with everything
// that rung always checked: a hit test at the press, the name read again, no handler below the hit, the commit
// vocabulary refused, a bounded press. Shown words that no control says are pressed as text, as before
// (the forced press: "nothing vouched for a control"). Kinds 1 and 4 keep the places they had; the census of 6 Dec 2026
// counted 81 places and about 18 variants of them. They are frozen: tests/click-target-guard.test.mjs counts, file by
// file, every use of the three kinds of evidence (listener inspection, a pointer-cursor test, a handler attribute)
// against the reviewed table tests/helpers/click-target-sites.mjs. A new decision changes a count and fails there, until
// it is looked at and listed.
//
// HOW WORDS SAY AN OWN-WORDS ROW (ownWordsSay below). Its name is everything it says: the shown words and its hidden
// labels. Words given say it when they are the whole name or a whole hidden label, word for word; or the LEADING words of
// a hidden label, two at least and half of the label at least ("Select 631 486" of "Select 631 486 0192"). Never words
// from its middle or end. The caller (the named-click rung) adds, since the verify of 6 Dec:
//   every row of the look counts: where an aria-named row's name holds the words too, they say no one row (nothing is
//   pressed, nothing is named);
//   leading words are no name when the page SHOWS those words elsewhere (a hidden label is never shown);
//   one commit fence: a row whose own words hold a commit word the phrase did not say is never pressed by its own words,
//   by a whole hidden label no more than by its leading words.
// The shown words alone are the text press's, as before.
//
// A page function is handed to the page as its own source and can import nothing: the in-page copy of the class list in
// src/browser-page-named-click.mjs is checked against this one by the same guard.
import { comparedText } from './compared-text.mjs';
export const CLICK_LISTENER_TYPES = Object.freeze(['click', 'mousedown', 'pointerdown', 'pointerup', 'touchend']);
export const VISUALLY_HIDDEN_CLASS_NAMES = Object.freeze(['cdk-visually-hidden', 'sr-only', 'sr-text', 'screen-reader-text', 'screen-reader-only',
  'screenreader-only', 'visually-hidden', 'visuallyhidden', 'u-visually-hidden', 'hidden-visually', 'a11y-hidden', 'assistive-text', 'offscreen',
  'element-invisible']);
/** The class test as the page functions write it (source text of the regular expression, case ignored). */
export const VISUALLY_HIDDEN_CLASS_SOURCE = `^(?:${VISUALLY_HIDDEN_CLASS_NAMES.join('|')})$`;

const wordsOf = text => comparedText(text).toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
const startsWith = (held, asked) => asked.length <= held.length && asked.every((word, index) => word === held[index]);
/**
 * Whether words given say a row that is named by its own words.
 *   { op: 'say', wanted, name, parts }  -> 'whole' | 'leading' | null   (parts: the row's hidden labels)
 *   { op: 'stand', wanted, name }       -> true | false   the words stand together in the name (two at least, or all of
 *                                          it): the look's first sieve and the identity check at the press, never a match
 */
export function ownWordsSay({ op, wanted, name, parts = [] } = {}) {
  const asked = wordsOf(wanted), held = wordsOf(name);
  if (asked.length === 0 || held.length === 0) return op === 'stand' ? false : null;
  const whole = words => words.length === asked.length && startsWith(words, asked);
  if (op === 'stand') {
    if (whole(held)) return true;
    if (asked.length < 2) return false;
    for (let at = 0; at + asked.length <= held.length; at += 1) if (asked.every((word, index) => word === held[at + index])) return true;
    return false;
  }
  if (op !== 'say') return null;
  const labels = (Array.isArray(parts) ? parts : []).map(wordsOf).filter(words => words.length > 0);
  if (whole(held) || labels.some(whole)) return 'whole';
  if (asked.length >= 2 && labels.some(words => asked.length * 2 >= words.length && startsWith(words, asked))) return 'leading';
  return null;
}
// (The press rung is cut out of its module by older harnesses, without its imports: it finds this by name, as it finds the
// one name form.)
globalThis[Symbol.for('apc.hiddenmarks01431.own-words')] = ownWordsSay;
