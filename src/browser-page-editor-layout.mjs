// EDITORLAYOUT1612: a draft of several lines in a rich-text editor holds only when its lines do.
//
// The words comparison (editorTextMatches) proves the words and nothing else: an editor that joined five paragraphs into
// one block holds the same words, and a fill answered filled:true over it. Here the layout is read as a person sees it, from
// the text the editor renders (innerText): the draft's lines, in order, each compared whole (case kept, every run of
// whitespace one space, a soft wrap no break because innerText has none), and the draft's blank lines, each of which must
// still separate the same two lines. How many newlines an editor renders for a paragraph or a blank line is its own
// representation (a <p> boundary renders as a blank line in innerText, a <div><br></div> as one or two newlines), so
// counts of newlines are never compared, and a single line break may come back as a paragraph boundary (editors that make
// every line a paragraph). That leniency is innerText's, not evidence of an exact count of blank lines.
//
// The editor is read once it has been quiet (an editor may join the lines a moment after it took them), in the same page
// task that found it quiet, and again at the verdict: both reads, on the same connected editable element, must hold. An
// editor that never went quiet, left the document, stopped being editable or could not be read is unconfirmed, never
// filled. Nothing here writes to the page. A draft of one line keeps the words verdict exactly as before.
//
// Seen on an account page (Firefox): its text insertion turns each line break into a <br>, and an editor whose schema has no
// hard break (a ProseMirror composer) joins the lines with spaces. That is now said (layout_changed), never filled:true.
import { editorTextMatches } from './browser-page-open-roots.mjs';

const LINE_BREAK = /\r\n?|[\n\u2028\u2029]/u;
// Zero-width characters some editors keep in an empty paragraph (a ZWSP, U+FEFF): a line of only these is a blank line.
// (The words comparison is editorTextMatches unchanged: it counts them.)
const INVISIBLE = /[\u200B\u2060\uFEFF]/gu;

// The visible lines of a text, in order, and for each line after the first whether a blank line stands before it.
export function editorLines(text) {
  const lines = [], blankBefore = [];
  let blank = false;
  for (const part of `${text ?? ''}`.normalize('NFKC').split(LINE_BREAK)) {
    const line = part.replace(INVISIBLE, '').replace(/\s+/gu, ' ').trim();
    if (line === '') { if (lines.length > 0) blank = true; continue; }
    if (lines.length > 0) blankBefore.push(blank);
    lines.push(line);
    blank = false;
  }
  return { lines, blankBefore };
}

const counted = flags => flags.filter(Boolean).length;

// A draft of several lines (two or more non-blank lines): the only drafts whose layout is checked.
export function isEditorDraft(requested) {
  return editorLines(requested).lines.length > 1;
}

// What a text shows against a draft of several lines: words (editorTextMatches, unchanged), structure (the same lines in the
// same order, and a blank line wherever the draft has one), and the counts. Null for a draft of one line.
export function editorLayout(actual, requested) {
  const asked = editorLines(requested);
  if (asked.lines.length < 2) return null;
  const shown = editorLines(actual);
  const sameLines = shown.lines.length === asked.lines.length && shown.lines.every((line, index) => line === asked.lines[index]);
  const blanksKept = asked.blankBefore.every((blank, index) => !blank || shown.blankBefore[index] === true);
  return Object.freeze({
    words: editorTextMatches(actual, requested),
    structure: sameLines && blanksKept,
    lines: Object.freeze({ requested: asked.lines.length, observed: shown.lines.length }),
    // Places where a blank line separates two lines (how many blank lines stand there is not compared).
    blankGaps: Object.freeze({ requested: counted(asked.blankBefore), observed: counted(shown.blankBefore) }),
  });
}

// In the page, any world (serialized: nothing from this module's scope). Waits until the editor has gone `quietMs` without a
// change to its content (capped at `maxMs`), then, in the same task, reads it: { state: 'quiet' | 'busy' | 'gone' |
// 'unobserved', connected, editable, text }. Timers only: a tab in the background runs no animation frames. Without an
// observer (none could be made) nothing is known to be quiet.
export function editorSettled(node, { quietMs = 400, maxMs = 2_000 } = {}) {
  const look = state => ({ state, connected: node.isConnected === true, editable: node.isContentEditable === true,
    text: node.isConnected === true && typeof node.innerText === 'string' ? node.innerText : null });
  let observer;
  const started = Date.now();
  let last = started;
  try {
    observer = new MutationObserver(() => { last = Date.now(); });
    observer.observe(node, { childList: true, characterData: true, subtree: true });
  } catch { return Promise.resolve(look('unobserved')); }
  return new Promise(resolve => {
    const tick = () => {
      const now = Date.now();
      const state = !node.isConnected ? 'gone' : now - last >= quietMs ? 'quiet' : now - started >= maxMs ? 'busy' : null;
      if (state === null) { setTimeout(tick, 25); return; }
      try { observer.disconnect(); } catch { /* gone with its page */ }
      resolve(look(state));
    };
    setTimeout(tick, Math.min(25, quietMs));
  });
}

// In the page, any world (serialized): the editor as it stands at the verdict.
export function editorNow(node) {
  return { state: 'now', connected: node.isConnected === true, editable: node.isContentEditable === true,
    text: node.isConnected === true && typeof node.innerText === 'string' ? node.innerText : null };
}

// An editor that rewrites a draft on a timer (a debounced formatter) does so within this quiet time, or is still busy.
const SETTLE = Object.freeze({ quietMs: 400, maxMs: 2_000 });

// Node side, once the fill's writes are done, for a draft of several lines in a rich-text editor: the editor read once it
// is quiet. Never writes. A look that fails or runs out of time is null (unconfirmed).
export async function settleEditorLayout(target, { remaining, within }) {
  const budget = Math.min(SETTLE.maxMs, remaining() - 500);
  if (budget < SETTLE.quietMs) return Object.freeze({ state: 'no_time' });
  const seen = await within(Promise.resolve().then(() => target.evaluate(editorSettled, { quietMs: SETTLE.quietMs, maxMs: budget })),
    budget + 500, null).catch(() => null);
  return seen && typeof seen === 'object' ? Object.freeze({ ...seen }) : Object.freeze({ state: 'unread' });
}

// The look at the verdict, on the same element; null when it fails.
export async function editorAtVerdict(target, { remaining, within }) {
  const seen = await within(Promise.resolve().then(() => target.evaluate(editorNow)), Math.max(1, Math.min(1_000, remaining())), null)
    .catch(() => null);
  return seen && typeof seen === 'object' ? seen : null;
}

const usable = look => look?.connected === true && look.editable === true && typeof look.text === 'string';

// The verdict for a draft of several lines, from the settled look and the look at the verdict: holds only when both were
// made on the connected, editable element, the first after the editor went quiet, and both show the draft's words and
// lines. The reply says counts and verdicts, never the draft's text.
export function editorDraftVerdict(requested, settled, final) {
  const unconfirmed = state => ({ holds: false, wordsHeld: usable(final) && editorTextMatches(final.text, requested), said: {
    ...(usable(final) ? { layout: Object.freeze({ ...editorLayout(final.text, requested), settled: state }) }
      : { layout: Object.freeze({ settled: state }) }),
    unconfirmed: true, reason: 'layout_unconfirmed',
    next: 'The editor could not be read once it was still (it kept changing, left the page or could not be read), so its '
      + 'lines are unconfirmed (whether anything was sent was not checked). describe the editor before posting; do not post or fill it again blind.',
  } });
  const why = look => (!look || typeof look !== 'object' ? 'unread' : look.state && !['quiet', 'now'].includes(look.state) ? `${look.state}`
    : look.connected !== true ? 'gone'
    : look.editable !== true ? 'not_editable' : 'unread');
  if (settled?.state !== 'quiet' || !usable(settled)) return unconfirmed(why(settled));
  if (!usable(final)) return unconfirmed(why(final));
  const first = editorLayout(settled.text, requested), last = editorLayout(final.text, requested);
  const holds = first.words && first.structure && last.words && last.structure;
  const layout = Object.freeze({ ...last });
  if (holds) return { holds, wordsHeld: true, said: { layout } };
  if (last.words && !last.structure) {
    return { holds, wordsHeld: true, said: { layout, reason: 'layout_changed',
      next: `The editor holds every word but not the draft's lines: ${last.lines.requested} lines asked, `
        + `${last.lines.observed} shown${last.blankGaps.requested > 0 ? `; ${last.blankGaps.requested} places with a blank line asked, ${last.blankGaps.observed} shown` : ''}. `
        + 'Whether anything was sent was not checked. Do not post it as it stands; filling the same value again is no fix. describe the editor, then decide.' } };
  }
  if (last.words && last.structure) {
    // It held at the verdict but not once it was still: a moment's match is not the editor's settled draft.
    return { holds, wordsHeld: true, said: { layout: Object.freeze({ ...last, settled: 'changed' }), unconfirmed: true,
      reason: 'layout_unconfirmed', next: 'The editor showed other lines once it was still than at the end of the fill, so its '
        + 'lines are unconfirmed (whether anything was sent was not checked). describe the editor before posting; do not post or fill it again blind.' } };
  }
  return { holds, wordsHeld: false, said: { layout } };
}
