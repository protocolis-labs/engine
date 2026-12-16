// Pure rule for the child frames a look may read (see frame-admission.spec.md beside this file). The caller maps
// the parent documents once, in the isolated world; this rule only decides from their plain facts. No DOM, driver,
// I/O or clock. The golden vectors in tests/vectors/frame-admission.vectors.json are the contract for JS today and
// a later Rust → WebAssembly implementation.

const PURPOSES = ['describe', 'find', 'read', 'finish', 'activate', 'resolve'];
const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const coordinate = value => Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER;
const flag = value => value === undefined || typeof value === 'boolean';
const addressed = url => /^https?:\/\//iu.test(url) || url === 'about:srcdoc';
// EDGEFRAMES F3 (EF4, 2 Dec 2026): a frame the page writes itself is a document like any other. A blank frame whose element
// names no address (no src, no srcdoc: its document is the one written into it, a rich-text editor's, a dialog's) and a
// blob: frame (only its creator's scripts mint the URL) are read; their origin is what their own document reports (R10),
// never their URL's. A blank frame whose element names an address is still bringing it (inFlight, as before).
// (A blank frame whose element names an address but whose document is already written, as an ancestor's rewrite leaves it, is
// told apart by the caller from its document, never its URL: `written: true`.)
const written = (frame, owner) => /^blob:/iu.test(frame.url)
  || (frame.url === 'about:blank' && ((owner.src !== true && owner.srcdoc !== true) || frame.written === true));

function validFrame(frame) {
  if (!plainObject(frame) || typeof frame.key !== 'string' || typeof frame.url !== 'string'
    || !flag(frame.detached) || !flag(frame.silent) || !flag(frame.written) || !(frame.controls === null || flag(frame.controls))) return false;
  const owner = frame.owner;
  if (owner === null) return true;
  if (!plainObject(owner) || !['srcdoc', 'src', 'sandbox', 'hidden', 'errorPage', 'offPage'].every(key => flag(owner[key]))) return false;
  if (owner.shown !== null && typeof owner.shown !== 'boolean') return false;
  return owner.box === null || (plainObject(owner.box)
    && ['x', 'y', 'width', 'height'].every(key => coordinate(owner.box[key])));
}

// A missing owner/measurement is incomplete coverage, never evidence that a frame has no visible contents.
function reason(frame) {
  if (frame.detached === true) return 'detached';
  if (frame.silent === true) return 'silent';
  const owner = frame.owner;
  // FRAMESFAILED01015 (the routing seat, 7 Dec 2026): a frame that holds an error page is said on the reply (framesFailed),
  // so it is `errorPage` only where a person would see it: shown and not tiny (40 by 20 at least). A hidden one is hidden
  // and a tiny one tiny, as any other frame (the reorder: hidden before the error page).
  const failed = owner?.errorPage === true || /^(?:chrome-error:\/\/|chrome:\/\/error(?:\/|$))/iu.test(frame.url);
  if (failed && (owner?.hidden === true || owner?.shown === false || owner?.offPage === true)) return 'hidden';
  if (failed) return owner?.box && (owner.box.width < 40 || owner.box.height < 20) ? 'tiny' : 'errorPage';
  if (owner?.hidden === true || owner?.shown === false) return 'hidden';
  // EDGEFRAMES F7 (lower "off-screen frame"): a frame wholly outside the page (left:-5000px, a honeypot's or a tracker's)
  // is not shown: no scroll reaches it, and no person sees what it holds.
  if (owner?.offPage === true) return 'hidden';
  // STRIPECARD01431 (item 4): a ONE-LINE INPUT FRAME is not tiny. Stripe's card frame is one line of text, 520 by 17
  // (measured; its split frames 506 by 17), and describe showed nothing of it: an agent saw no card form at all. Under 40
  // wide or under 20 high stays tiny (pixels, trackers, badges) unless the frame is 100 wide or more AND 12 high or more
  // (and holds a form control: D1 below).
  if (owner?.box && (owner.box.width < 40 || owner.box.height < 12 || (owner.box.height < 20 && owner.box.width < 100))) return 'tiny';
  // STRIPECARD01431 D1 (the routing seat, 6 Dec 2026): a one-line frame is read only when its own document holds a FORM
  // CONTROL (`controls: true`, told by the caller from the frame's document: an input, a select, a textarea, an editable
  // element, a textbox or a combobox). A one-line strip of words (an ad line, a cookie bar) is tiny, as before item 4, and
  // takes none of a look's frame slots: six strips above a real form no longer push the form out. `controls: null`: the
  // caller asked and does not know yet (the document is loading or did not answer in time): in flight, counted unread,
  // no slot. No word from the caller (it cannot ask): tiny, as before item 4.
  if (owner?.box && owner.box.height < 20) {
    if (frame.controls === null) return 'inFlight';
    if (frame.controls !== true) return 'tiny';
  }
  if (!owner || owner.shown !== true || owner.box === null) return 'inFlight';
  if (addressed(frame.url) || (frame.url === '' && owner.srcdoc === true) || written(frame, owner)) return null;
  return 'inFlight';
}

// The one entry: a document-ordered frame map in, the reading order and excluded frames out. Caps count child
// frames; the main document is outside this map and does not spend either cap.
export function admitFrames(input) {
  if (!plainObject(input) || !PURPOSES.includes(input.purpose) || !plainObject(input.main)
    || typeof input.main.origin !== 'string' || !plainObject(input.caps)
    || !count(input.caps.scopes) || !count(input.caps.list) || !Array.isArray(input.frames)
    || !input.frames.every(validFrame)) return { error: 'bad_input' };
  if (new Set(input.frames.map(frame => frame.key)).size !== input.frames.length) return { error: 'bad_input' };
  const cap = input.purpose === 'describe' || input.purpose === 'activate' ? input.caps.scopes : input.caps.list;
  const decisions = input.frames.map(frame => ({ frame, why: reason(frame) }));
  const eligible = decisions.filter(entry => entry.why === null);
  const ordered = [...eligible.filter(entry => addressed(entry.frame.url)), ...eligible.filter(entry => !addressed(entry.frame.url))];
  const read = [];
  for (const entry of ordered) {
    if (read.length < cap) read.push(entry.frame.key);
    else entry.why = 'capped';
  }
  const skipped = decisions.filter(entry => entry.why !== null).map(entry => ({ key: entry.frame.key, why: entry.why }));
  const unread = skipped.filter(entry => entry.why === 'inFlight' || entry.why === 'silent' || entry.why === 'capped').length;
  return { read, skipped, unread };
}
