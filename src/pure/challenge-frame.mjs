// H7 THE PERSON'S WINDOW, rule 2 (the routing seat, 19 Nov 2026): a challenge widget hosted in a FRAME counts as a
// challenge on the account lane, `by: "challenge_frame"`. The hand-off's recognition (src/apc-identity-handoff.mjs) read
// the page's title, the first 2,000 characters of its text and describe's verification notes; a captcha widget in
// another origin's frame on a long page was never seen (hunt finds H5 and H7).
//
// One generic shape, no site names, read from what the account lane already answers, nothing new asked of the page:
// - the page's text carries each readable frame's own text under "[frame <its name>]" (framesText, src/browser-page-
//   surface-actions.mjs; the name is the frame element's title, else its name, else its document's title or path);
// - describe's model carries, on each control from a frame, the frame's origin (`frame`) and its name (`frameName`).
// A frame is a challenge widget when its own words carry the wall vocabulary's challenge wording, OR when it names a
// captcha (its origin, its path or its name: the verification-note rule's container word; or the vocabulary's title
// wording in its name) AND gives the person something to DO (the routing seat's decision 3, 19 Nov 21:3xZ): a checkbox,
// a verify, continue or done control, a grid of squares (four controls or more), or words asking the person to verify
// or to pick the pictures of a puzzle. A provider's notice alone ("protected by", privacy and terms links) is not one:
// a page carrying it would otherwise always be "ask the person". The wall wording is the vocabulary's
// (src/browser-kernel-wall-vocabulary.mjs) and is not repeated here. Pure: it reads two replies and answers.
import { classifyWallText, isWallTitle } from '../browser-kernel-wall-vocabulary.mjs';

const CAPTCHA = /captcha/iu;
const FRAME_HEAD = /^\[frame (.+)\]$/u;
const TEXT_CHARS = 2_000;
const GRID = 4;
// Something for the person to do. A control: a checkbox, or one whose words start as a verify, continue or done step.
const STEP_CONTROL = /^\s*(?:verify|continue|submit|done|next|skip|confirm|check|i am (?:a )?(?:human|person)|i'?m not a robot)\b/iu;
// Words: asking the person to verify, or a puzzle's instruction to pick pictures, squares or pieces.
const ASK_WORDS = [
  /\b(?:verify|confirm|prove)\b[^.\n]{0,40}\b(?:human|person|robot|yourself)\b/iu,
  /\bi am (?:a )?(?:human|person)\b|\bnot a robot\b/iu,
  /\b(?:select|click|tap|choose|pick|drag|slide|rotate)\b[^.\n]{0,60}\b(?:images?|pictures?|photos?|squares?|tiles?|pieces?|slider|puzzle)\b/iu,
];
const sayable = value => typeof value === 'string' && value.trim().length > 0;

/** Whether a frame gives the person something to do: its controls ({type, role, words}) or its own words. */
export function frameAsks({ words = '', controls = [] } = {}) {
  const rows = Array.isArray(controls) ? controls : [];
  if (rows.some(row => row?.type === 'checkbox' || `${row?.role ?? ''}`.split(/\s+/u).includes('checkbox'))) return true;
  if (rows.some(row => sayable(row?.words) && STEP_CONTROL.test(row.words))) return true;
  if (rows.length >= GRID) return true;
  return sayable(words) && ASK_WORDS.some(pattern => pattern.test(words.slice(0, TEXT_CHARS)));
}

/**
 * One frame, as the lane names it: {label, origin, words, controls}. Answers the signal that makes it a challenge
 * widget ('wording', 'source' or 'name'), or null.
 */
export function challengeFrameSignal(frame) {
  if (!frame || typeof frame !== 'object') return null;
  const { label, origin, words } = frame;
  if (sayable(words) && classifyWallText(words.slice(0, TEXT_CHARS), { requireNoForm: false, maxChars: Infinity, scanChars: TEXT_CHARS })
    .kind === 'challenge') return 'wording';
  if (!frameAsks(frame)) return null;
  if (sayable(origin) && CAPTCHA.test(origin)) return 'source';
  if (sayable(label) && (CAPTCHA.test(label) || isWallTitle(label))) return label.trim().startsWith('/') ? 'source' : 'name';
  return null;
}

/** The frames a page text read carries: each "[frame <name>]" block, with the lines under it. */
export function framesInText(read) {
  if (typeof read !== 'string' || !read.includes('[frame ')) return [];
  const frames = [];
  let current = null;
  for (const line of read.split('\n')) {
    const head = FRAME_HEAD.exec(line);
    if (head) { current = { label: head[1], lines: [] }; frames.push(current); }
    else if (current) current.lines.push(line);
  }
  return frames.map(({ label, lines }) => ({ label, words: lines.join('\n') }));
}

/** The frames describe's model names on the controls a person acts on (fields and activations), with those controls. */
export function framesInModel(model) {
  const seen = new Map();
  for (const key of ['fields', 'activations']) {
    const rows = Array.isArray(model?.[key]) ? model[key] : [];
    for (const row of rows) {
      const origin = typeof row?.frame === 'string' ? row.frame : '';
      const label = typeof row?.frameName === 'string' ? row.frameName : '';
      if (!origin && !label) continue;
      const frame = seen.get(`${origin}\n${label}`) ?? { label, origin, controls: [] };
      frame.controls.push({ type: row?.type ?? null, role: row?.role ?? null,
        words: [row?.label, row?.phrase, row?.name].find(sayable) ?? '' });
      seen.set(`${origin}\n${label}`, frame);
    }
  }
  return [...seen.values()];
}

// A CROSS-ORIGIN frame (the W5 real run, 20 Nov 2026): its own document is in neither read above on the account lane; its
// ELEMENT is, in the page's own document. The element counts when it names a captcha (its source, title, label or name,
// or the vocabulary's title wording) AND its own title, label or name asks the person to act (a checkbox, a check, a
// challenge, a puzzle, to verify or confirm, human or robot): the same "something to DO" rule (decision 3), read from the
// only words such a frame gives. A badge named for a captcha with nothing to do is not one; nor is a frame not shown.
const ELEMENT_ASK = /\b(?:checkbox|challenge|puzzle|check|verify|verification|confirm|human|robot)\b/iu;
export function frameElementSignal(row) {
  if (!row || typeof row !== 'object' || row.shown !== true) return null;
  const names = [row.title, row.label, row.name].filter(sayable);
  const identity = sayable(row.source) && CAPTCHA.test(row.source) ? 'source'
    : names.some(value => CAPTCHA.test(value) || isWallTitle(value)) ? 'name' : null;
  return identity !== null && names.some(value => ELEMENT_ASK.test(value)) ? identity : null;
}

/**
 * In the page's own document (serialized into it; self-contained): each frame element's title, aria-label and name, its
 * source's host and path (never its query or fragment), and whether a person sees it (at least 20 x 20, visible, not
 * pushed off the page). It reads attributes and boxes only: no frame is entered, nothing is written. At most 32.
 */
export function frameElementsInDocument() {
  const rows = [];
  for (const node of document.querySelectorAll('iframe, frame')) {
    if (rows.length >= 32) break;
    const rect = node.getBoundingClientRect();
    const shown = rect.width >= 20 && rect.height >= 20 && node.getClientRects().length > 0
      && (typeof node.checkVisibility !== 'function' || node.checkVisibility({ visibilityProperty: true, opacityProperty: true }))
      && rect.right + (globalThis.scrollX ?? 0) > 0 && rect.bottom + (globalThis.scrollY ?? 0) > 0;
    let source = '';
    try {
      const address = new URL(node.getAttribute('src') ?? '', location.href);
      source = address.protocol === 'https:' || address.protocol === 'http:' ? `${address.host}${address.pathname}` : '';
    } catch { source = ''; }
    rows.push({ title: node.getAttribute('title') ?? '', label: node.getAttribute('aria-label') ?? '', name: node.getAttribute('name') ?? '',
      source, shown });
  }
  return rows;
}

/**
 * Whether a page's text read and its describe show a challenge widget in a frame: {by: 'challenge_frame', signal} or
 * null. A frame named alike in both reads is judged once, with its words and its controls together. `elements`: the
 * page's frame elements (frameElementsInDocument), for a frame whose own document neither read reaches.
 */
export function challengeFrameSeen({ read = null, model = null, elements = [] } = {}) {
  for (const row of Array.isArray(elements) ? elements : []) {
    const signal = frameElementSignal(row);
    if (signal !== null) return { by: 'challenge_frame', signal };
  }
  const frames = new Map();
  for (const frame of framesInText(read)) frames.set(frame.label, { ...frame, origin: '', controls: [] });
  for (const frame of framesInModel(model)) {
    const same = frame.label ? frames.get(frame.label) : undefined;
    if (same) frames.set(frame.label, { ...same, origin: frame.origin, controls: frame.controls });
    else frames.set(`${frame.origin}\n${frame.label}`, { ...frame, words: '' });
  }
  for (const frame of frames.values()) {
    const signal = challengeFrameSignal(frame);
    if (signal !== null) return { by: 'challenge_frame', signal };
  }
  return null;
}
