// IMAGE27 (27 Oct 2026, design round 2): one picture of a page by its words,
// for both lanes (the Chrome kernel's runtime and the account kernel's
// Firefox page): the image describe lists (`images:`, by its alt text or
// aria-label), clipped to its own box, as PNG bytes written to a path the
// caller names — or, with `original: true`, the image's own file as the page
// loaded it. Design: Project Support/delivery-2026-10-02/image27-2026-10-27/DESIGN-IMAGE27.md.
//
// The page is read in the caller's own world (`readPage`: the runtime's
// isolated world; the account page's evaluate, which Camoufox runs in its own
// isolated world): one scene — the images a person could point at with their
// boxes, the view, every protected field's box, every box of content no read
// can inspect (a frame, a closed shadow root) — then the chosen image alone,
// PINNED: the scene keeps its elements in a hold on the read's own global
// (`imagePinnedRead`), or the caller pins it with a driver handle and reads on
// that (`imageElementRead`); either way a later read is of that element
// object, never a lookup by name. No driver locator or handle query touches
// the page: those mark their targets, and a page can watch for that.
//
// An image not wholly in view is brought into it as the scroll op moves the
// page: the pointer rests in its scroller's visible rect, the wheel turns
// there (a human input); then the pinned image is read again and settled.
// The capture is bracketed — read, capture, read — and kept only when both
// reads agree on the image's box, the scroll position, every protected
// field's box and every uninspected box; every guard is judged on that
// agreed state. Nothing else about the page changes.
//
// Taken over a protocol session where the browser offers one (Chromium:
// Page.getLayoutMetrics places the box, Page.captureScreenshot clips to it,
// within the view — no world made in any frame, no domain enabled), else by
// the driver's clipped screenshot (Firefox).
//
// An original is the file the page SHOWS, whole, from the document's own
// copy: a data: source decoded in place, else the response retained for
// exactly its shown source (`responseFor`), its body read on demand — never a
// fetch. Only a JPEG, PNG, WebP or GIF by its own first bytes, under 2 MiB, of
// the element's own aspect, painted whole within its content box, with
// nothing on the element or its composed ancestry hiding a part (clip-path,
// mask, filter, backdrop-filter, blend, clip, transparency, content-visibility,
// a transform that reshapes, an overflow that cuts by the containing-block
// rule), nothing laid over it (any other element meeting its box), and no
// enclosing form, dialog or section holding a protected field; anything else
// answers the rendered clip with `original: false` and `why` — the conversion
// path for a kind the chat cannot show (AVIF, HEIC, JPEG XL are named).
//
// A path the caller gave is checked as a download's is (src/apc-download-write.mjs);
// the engine's own default path must sit in the session's configured state
// root itself. Every file is created exclusively, mode 0600; an original's
// path carries its kind's extension. With `bytes: true` (the cloud's inline
// mode) nothing is written: the bytes come back, under the cap.
// `fail(kind, message)` is the caller's: `input` (a path or argument it
// refuses), `failed` (no picture before the deadline, a page that could not
// be read).
import { closeSync, constants, existsSync, openSync, realpathSync, writeSync } from 'node:fs';
import { inflateSync } from 'node:zlib';
import { dirname, extname, isAbsolute } from 'node:path';
import { assertAgentDownloadPath } from './apc-download-write.mjs';
import { pathRefused } from './apc-protected-paths.mjs';
import { secretDisplayContractSource } from './browser-kernel-surface-model.mjs';
import { openShadowQuery } from './browser-page-open-roots.mjs';
import { pageSurfaces } from './browser-page-surfaces.mjs';
import { typedCheckInPage } from './browser-page-typed-check.mjs';

export const IMAGE_SELECTOR = 'img[alt], [role~="img"][aria-label]';
export const IMAGE_MAX_BYTES = 2 * 1024 * 1024;
// The words as a person reads them (src/pure/name-match.mjs): an image says a
// word when one of its words starts with it.
const read = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const says = (have, word) => {
  for (let at = have.indexOf(word); at >= 0; at = have.indexOf(word, at + 1)) {
    if (at === 0 || !/[\p{L}\p{N}]/u.test(have[at - 1])) return true;
  }
  return false;
};
const VERIFICATION_PICTURE = 'verification picture';
// The candidates the words name: every word one of its words starts with; a surface numbered by its kind ("canvas 2",
// describe's name for a surface with none of its own) only by that name exactly (POSITION, 0.10.5 row 5). image and
// the positional act (src/browser-page-position.mjs) read names with this one filter.
export function imagesNamed(candidates, words, { byCheckName = false } = {}) {
  const asked = [...new Set(read(typeof words === 'string' ? words : '').split(' ').filter(Boolean))];
  return candidates.filter(candidate => {
    if (byCheckName) return candidate.verificationPicture === true;
    if (candidate.numbered === true) return read(candidate.phrase) === read(words);
    return asked.length > 0 && asked.every(word => says(read(candidate.phrase), word));
  });
}
export const imageNameRead = value => read(value);
// Names as describe shows them: clipped, so a refusal costs little.
const short = phrase => (phrase.length > 60 ? `${phrase.slice(0, 59)}…` : phrase);
const names = pool => {
  const listed = pool.flatMap(candidate => candidate.verificationPicture && read(candidate.phrase) !== VERIFICATION_PICTURE
    ? [short(candidate.phrase), VERIFICATION_PICTURE] : [short(candidate.phrase)]);
  return Object.freeze(listed.slice(0, 12));
};
const area = ({ box }) => box.width * box.height;
const largest = pool => pool.reduce((best, candidate) => (area(candidate) > area(best) ? candidate : best));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// A promise raced against the deadline: past it, LATE; an error, null.
const LATE = Symbol('late');
const by = (promise, deadlineAtMs) => {
  let timer = null;
  return Promise.race([Promise.resolve(promise).catch(() => null),
    new Promise(resolve => { timer = setTimeout(() => resolve(LATE), Math.max(1, deadlineAtMs - Date.now())); })])
    .finally(() => clearTimeout(timer));
};
const isBox = raw => raw !== null && typeof raw === 'object' && ['x', 'y', 'width', 'height'].every(key => Number.isFinite(raw[key]));
const boxOf = raw => (isBox(raw) ? { x: raw.x, y: raw.y, width: raw.width, height: raw.height } : null);
const sameBox = (a, b) => a !== null && b !== null && ['x', 'y', 'width', 'height'].every(key => Math.abs(a[key] - b[key]) < 0.5);
const sameBoxes = (a, b) => a.length === b.length && a.every((box, at) => sameBox(box, b[at]));
const meets = (a, b) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;

// A new file, exclusively (EEXIST refuses), never through a link, mode 0600.
export function writeNewFile(target, bytes) {
  const fd = openSync(target, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { writeSync(fd, bytes); } finally { closeSync(fd); }
}
// The path a picture is written to: absolute, new, in a directory that exists.
// A caller's path also as a download's (never into the engine tree, never
// through a linked file or parent). The engine's own default path — the one
// the owner makes for a pathless call — must sit in the session's configured
// state root itself, both resolved through any link: that root the guard
// admits, for those files alone; any other default is refused.
export function checkPicturePath(path, { given = true, stateRoot = null } = {}) {
  if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0')) return 'image needs an absolute file path';
  if (existsSync(path)) return 'image will not write over an existing file';
  if (!existsSync(dirname(path))) return 'image needs a directory that exists';
  if (given) {
    try { assertAgentDownloadPath(path); } catch (error) { return `image ${error.message.replace(/^download /u, '')}`; }
    return null;
  }
  const refused = "image's default path is not in the session's state";
  if (typeof stateRoot !== 'string' || !isAbsolute(stateRoot)) return refused;
  if (pathRefused(path)) return 'image cannot use that path';
  try { return realpathSync(dirname(path)) === realpathSync(stateRoot) ? null : refused; } catch { return refused; }
}

// --- the in-page reads (plain functions, no closure: the callers serialize them) ---------------
// One core, shared by the three reads below through `new Function`, so each is
// a standalone function whose source carries everything it needs.
const FACTS_SOURCE = String.raw`
  const tidy = value => ('' + (value == null ? '' : value)).normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const rectOf = node => { const rect = node.getBoundingClientRect(); return { x: rect.left, y: rect.top, width: rect.width, height: rect.height }; };
  const styleOf = node => node.ownerDocument.defaultView.getComputedStyle(node);
  const none = value => value === undefined || value === null || value === '' || value === 'none' || value === 'auto';
  // The rendered ancestor: the slot an element is assigned to, else its parent, else its shadow root's host.
  const above = node => node.assignedSlot || node.parentElement || (node.parentNode && node.parentNode.host) || null;
  // A tag as its kind, whatever the document's case (an XHTML document keeps tags lowercase).
  const tagOf = node => ('' + ((node && (node.localName || node.tagName)) || '')).toUpperCase();
  const chainOf = node => { const chain = new Set(); for (let at = node; at; at = above(at)) chain.add(at); return chain; };
  const view = () => ({ width: document.documentElement.clientWidth, height: document.documentElement.clientHeight });
  const scrollNow = () => ({ x: window.scrollX, y: window.scrollY });
  // A protected control is what the engine's own secret display contract says it is (one predicate decides
  // "sensitive": a password by type, a one-time code, a card or bank field by autocomplete, name, id or label, a
  // key in the box, anything marked data-secret/-sensitive/-private), or an element under such a mark.
  const __secret = (__APC_SECRET_DISPLAY_CONTRACT__)(null);
  const ownMark = node => node.nodeType === 1 && (node.hasAttribute('data-secret') || node.hasAttribute('data-sensitive') || node.hasAttribute('data-private'));
  // Marked: the element or a composed ancestor carries a mark (memoized up the chain: a whole walk stays linear).
  const markMemo = new Map();
  const marked = node => {
    const path = []; let at = node; let found = false;
    while (at) { if (markMemo.has(at)) { found = markMemo.get(at); break; } path.push(at); if (ownMark(at)) { found = true; break; } at = above(at); }
    for (const visited of path) markMemo.set(visited, found);
    return found;
  };
  const protectedControl = node => { try { return __secret.protectedField(node) !== null || marked(node); } catch { return true; } };
  // The engine's control set: what a person types or picks a value into.
  const CONTROLS = 'input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role~="textbox"], [role~="combobox"], [role~="searchbox"], [role~="spinbutton"]';
  const rounded = s => ['borderTopLeftRadius', 'borderTopRightRadius', 'borderBottomLeftRadius', 'borderBottomRightRadius'].some(key => (parseFloat(s[key]) || 0) > 0);
  // A pseudo-element has no measurable box, so it is judged by whether it can paint at all: text or a url() as its
  // content, a background, a border, an outline or a shadow; 'loose' when it is positioned absolute or fixed.
  const transparent = c => !c || c === 'transparent' || /^rgba\(\s*\d+,\s*\d+,\s*\d+,\s*0\)$/u.test(c);
  const pseudoPaint = node => {
    let paints = false, loose = false;
    for (const which of ['::before', '::after']) {
      const ps = node.ownerDocument.defaultView.getComputedStyle(node, which);
      const content = ps.content;
      if (!content || content === 'none' || content === 'normal' || ps.display === 'none') continue;
      // Text, a url(), attr() or a counter paints; an empty string does not, nor Firefox's -moz-alt-content (an image's alt, shown only when it is broken).
      const empty = content === '""' || content === "''" || /^-moz-/u.test(content) || (!/^["']/u.test(content) && !/^(?:url|attr|counter|counters)\(/u.test(content));
      const painted = !empty || !transparent(ps.backgroundColor) || (ps.backgroundImage && ps.backgroundImage !== 'none')
        || ((parseFloat(ps.borderTopWidth) || 0) + (parseFloat(ps.borderRightWidth) || 0) + (parseFloat(ps.borderBottomWidth) || 0) + (parseFloat(ps.borderLeftWidth) || 0) > 0)
        || (ps.boxShadow && ps.boxShadow !== 'none') || (ps.outlineStyle && ps.outlineStyle !== 'none' && (parseFloat(ps.outlineWidth) || 0) > 0);
      if (!painted) continue;
      paints = true;
      if (ps.position === 'absolute' || ps.position === 'fixed') loose = true;
    }
    return { paints, loose };
  };
  const frameLike = node => { const tag = tagOf(node); return tag === 'IFRAME' || tag === 'FRAME' || tag === 'OBJECT' || tag === 'EMBED' || (tag.includes('-') && !node.shadowRoot); };
  // Every element of the document and its open shadow roots, in order, up to a bound.
  const everyElement = (bound) => {
    const out = []; let cut = false;
    const walk = root => {
      for (const node of root.querySelectorAll('*')) {
        if (out.length >= bound) { cut = true; return; }
        out.push(node);
        if (node.shadowRoot) { walk(node.shadowRoot); if (cut) return; }
      }
    };
    walk(document);
    return { elements: out, cut };
  };
  // Marked content placed by what paints: a node paints only through its layout object, so an element with no box
  // (display: contents) is placed by the rendered rects of what it holds — its text, its elements, its open shadow
  // roots, and the nodes its slots are assigned (rendered where the slot is). At most 256 rects, then their union.
  // INTEG29 fix 4: every element it holds is placed by its own boxes and every text run by its own rects — a Range
  // lists element boxes only for its top-level children (and Gecko's only top-level nodes at all), so a nested
  // picture or line laid out of flow (absolute, a float, under display:contents wrappers) is placed by itself.
  const markedPaint = m => {
    const boxes = []; let unplaced = false;
    const add = r => { if (r && r.width > 0 && r.height > 0) boxes.push({ x: r.left, y: r.top, width: r.width, height: r.height }); };
    const ranged = target => { try { const range = document.createRange(); range.selectNodeContents(target); for (const r of range.getClientRects()) add(r); } catch (error) { unplaced = true; } };
    const visited = new Set();
    const visit = root => {
      if (visited.has(root)) return;
      visited.add(root);
      ranged(root);
      // Include the root: the outermost mark can itself be a slot or a shadow host.
      for (const el of [root, ...root.querySelectorAll('*')]) {
        if (el.nodeType !== 1) continue;
        for (const r of el.getClientRects()) add(r);
        for (const child of el.childNodes) if (child.nodeType === 3) ranged(child);
        if (el.shadowRoot) visit(el.shadowRoot);
        if (tagOf(el) === 'SLOT' && typeof el.assignedNodes === 'function') for (const assigned of el.assignedNodes({ flatten: true })) { if (assigned.nodeType === 1) { for (const r of assigned.getClientRects()) add(r); visit(assigned); } else ranged(assigned); }
      }
    };
    visit(m);
    if (boxes.length > 256) {
      const x = Math.min(...boxes.map(b => b.x)), y = Math.min(...boxes.map(b => b.y));
      const right = Math.max(...boxes.map(b => b.x + b.width)), bottom = Math.max(...boxes.map(b => b.y + b.height));
      return { boxes: [{ x, y, width: right - x, height: bottom - y }], unplaced };
    }
    return { boxes, unplaced };
  };
  // A pseudo-element that says something (text, attr(), a counter, a url()): no read in the page can place what it
  // paints (1); one shown through display:contents has no box of its own, so no inspection can place it either (2).
  const pseudoSays = node => {
    let says = 0;
    for (const which of ['::before', '::after']) {
      const ps = node.ownerDocument.defaultView.getComputedStyle(node, which);
      const content = ps.content;
      if (!content || content === 'none' || content === 'normal' || ps.display === 'none' || content === '""' || content === "''" || /^-moz-/u.test(content)) continue;
      if (/^["']/u.test(content) || /^(?:url|attr|counter|counters)\(/u.test(content)) says = Math.max(says, ps.display === 'contents' ? 2 : 1);
    }
    return says;
  };
  const rendersPseudo = node => {
    // A contents owner has no box for checkVisibility, but a hidden composed ancestor still suppresses its paint.
    for (let at = node; at; at = above(at)) {
      const style = styleOf(at);
      if (style.display === 'none' || style.contentVisibility === 'hidden') return false;
    }
    return typeof node.checkVisibility !== 'function' || node.checkVisibility() || styleOf(node).display === 'contents';
  };
  // The page's guard facts: protected fields' boxes (2,000 controls at most) and marked content where it paints
  // (4,000 boxes at most; a mark no Range could place: unplaced; a rendered marked pseudo-element that says something,
  // which no read in the page can place: pseudo), the boxes of
  // content no read can inspect (frames; custom elements without an open shadow root, other than the chosen image's
  // own composed ancestors when the caller names them), the scroll position.
  const guardFacts = (exclude) => {
    const fields = { boxes: [], seen: 0, cut: false, unplaced: false, pseudo: false };
    const uninspected = { boxes: [], cut: false };
    const all = everyElement(20000);
    uninspected.cut = all.cut;
    let markedBoxes = 0;
    for (const node of all.elements) {
      if (node.matches(CONTROLS)) {
        if (fields.seen >= 2000) { fields.cut = true; }
        else { fields.seen += 1; if (protectedControl(node)) { const box = rectOf(node); if (box.width > 0 && box.height > 0) fields.boxes.push(box); } }
      }
      if (marked(node)) {
        const up = above(node);
        if (ownMark(node) && !(up && marked(up))) {
          const paint = markedPaint(node);
          if (paint.unplaced) fields.unplaced = true;
          for (const box of paint.boxes) { if (markedBoxes >= 4000) { fields.cut = true; break; } markedBoxes += 1; fields.boxes.push(box); }
        }
        // INTEG29 fix 4: only an owner the page renders (a display:none panel, a closed modal, paints no pseudo-element);
        // said apart from a mark no Range could place, as Chrome places these by its own inspection (closedRootFields).
        const says = pseudoSays(node);
        if (says > 0 && rendersPseudo(node)) { fields.pseudo = true; if (says === 2) fields.unplaced = true; }
      }
      const tag = tagOf(node);
      if (tag === 'IFRAME' || tag === 'FRAME' || tag === 'OBJECT' || tag === 'EMBED' || (tag.includes('-') && !node.shadowRoot)) {
        if (!(tag.includes('-') && exclude && exclude.has(node))) {
          const box = rectOf(node); if (box.width > 0 && box.height > 0) uninspected.boxes.push(Object.assign(box, { host: tag.includes('-') }));
        }
      }
    }
    return { fields, uninspected, scroll: scrollNow(), view: view() };
  };
  const shown = node => {
    const style = styleOf(node);
    if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') return false;
    const box = rectOf(node); return box.width >= 1 && box.height >= 1;
  };
  const hiddenFromPeople = node => { for (let at = node; at; at = above(at)) if (at.nodeType === 1 && at.getAttribute('aria-hidden') === 'true') return true; return false; };
  // A transform that scales, rotates or skews: anything but a translation.
  const reshapes = value => {
    const match = /^matrix(3d)?\((.*)\)$/u.exec(value || '');
    if (!match) return !none(value);
    const m = match[2].split(',').map(Number); const near = (a, b) => Math.abs(a - b) < 1e-6;
    if (match[1] === '3d' && m.length === 16) return !(near(m[0], 1) && near(m[1], 0) && near(m[2], 0) && near(m[3], 0) && near(m[4], 0) && near(m[5], 1) && near(m[6], 0) && near(m[7], 0) && near(m[8], 0) && near(m[9], 0) && near(m[10], 1) && near(m[11], 0) && near(m[15], 1));
    if (!match[1] && m.length === 6) return !(near(m[0], 1) && near(m[1], 0) && near(m[2], 0) && near(m[3], 1));
    return true;
  };
  // The rect the file is painted into, from its natural size, the content box, object-fit and object-position.
  const paintedRect = (natural, content, fit, position) => {
    const [nw, nh] = natural;
    let w = content.width, h = content.height;
    if (fit === 'contain' || fit === 'scale-down' || fit === 'cover') {
      const scale = fit === 'cover' ? Math.max(content.width / nw, content.height / nh) : Math.min(content.width / nw, content.height / nh);
      w = nw * (fit === 'scale-down' ? Math.min(1, scale) : scale); h = nh * (fit === 'scale-down' ? Math.min(1, scale) : scale);
    } else if (fit === 'none') { w = nw; h = nh; }
    // object-position: one or two values (keywords, percentages, lengths), or an edge with an offset for each axis
    // ('right 10px bottom 10px'); an offset from the far edge counts back from it.
    // A computed value may hold calc(P% ± Lpx) (an offset from the right or bottom edge): read as percent plus length.
    const calcs = ('' + (position || '')).match(/calc\([^()]*\)/gu) || [];
    const parsed = calcs.map(part => { const m = /^calc\(\s*(-?[\d.]+)%\s*([+-])\s*(-?[\d.]+)px\s*\)$/u.exec(part); return m ? { percent: parseFloat(m[1]), px: (m[2] === '-' ? -1 : 1) * parseFloat(m[3]) } : null; });
    if (parsed.some(part => part === null)) return null;
    let position2 = '' + (position || '50% 50%');
    const shaped = [];
    for (let at = 0; at < calcs.length; at += 1) { position2 = position2.replace(calcs[at], '__calc' + at + '__'); shaped.push(parsed[at]); }
    const parts = position2.trim().split(/\s+/u);
    const lengthOf = (value, free) => { const m = /^__calc(\d+)__$/u.exec(value); if (m) { const c = shaped[Number(m[1])]; return free * c.percent / 100 + c.px; } return null; };
    const length = (value, free) => { const calc = lengthOf(value, free); if (calc !== null) return calc; return /%$/u.test(value) ? free * parseFloat(value) / 100 : Number.isFinite(parseFloat(value)) ? parseFloat(value) : free / 2; };
    const keyword = { left: '0%', top: '0%', center: '50%', right: '100%', bottom: '100%' };
    let px = '50%', py = '50%', fromRight = false, fromBottom = false;
    if (parts.length >= 3) {
      for (let at = 0; at < parts.length; at += 1) {
        const word = parts[at], offset = parts[at + 1] !== undefined && !(parts[at + 1] in keyword) ? parts[at + 1] : null;
        if (word === 'left' || word === 'right') { px = offset ?? '0%'; fromRight = word === 'right'; if (offset !== null) at += 1; }
        else if (word === 'top' || word === 'bottom') { py = offset ?? '0%'; fromBottom = word === 'bottom'; if (offset !== null) at += 1; }
        else if (word === 'center') { /* the other axis stays centred */ }
      }
    } else {
      px = parts[0]; py = parts[1] === undefined ? '50%' : parts[1];
      if (/^(top|bottom)$/u.test(px) || /^(left|right)$/u.test(py)) { const t = px; px = py; py = t; }
      px = keyword[px] || px; py = keyword[py] || py;
    }
    const ox = fromRight ? content.width - w - length(px, content.width - w) : length(px, content.width - w);
    const oy = fromBottom ? content.height - h - length(py, content.height - h) : length(py, content.height - h);
    return { x: content.x + ox, y: content.y + oy, width: w, height: h };
  };
  // What the clipping ancestors leave of the view for an element, by the containing-block rule (presentationOf's
  // walk, boxes only).
  const clipOf = node => {
    const style = styleOf(node); const box = rectOf(node);
    let escapes = style.position === 'fixed' ? 'all' : style.position === 'absolute' ? 'static' : 'none';
    const v0 = view(); const r = { left: 0, top: 0, right: v0.width, bottom: v0.height };
    for (let ancestor = above(node); ancestor; ancestor = above(ancestor)) {
      if (ancestor.nodeType !== 1) continue;
      const up = styleOf(ancestor);
      const viewportScroller = ancestor === document.documentElement || ancestor === document.body;
      const clips = !viewportScroller && (up.overflow !== 'visible' || up.overflowX !== 'visible' || up.overflowY !== 'visible' || /\b(?:paint|strict|content)\b/u.test('' + up.contain));
      const transformish = !none(up.transform) || !none(up.filter) || !none(up.backdropFilter) || !none(up.webkitBackdropFilter) || !none(up.perspective)
        || (up.willChange && /transform|perspective|filter/u.test(up.willChange)) || /\b(?:paint|layout|strict|content)\b/u.test('' + up.contain)
        || (up.contentVisibility && up.contentVisibility !== 'visible') || (up.containerType && up.containerType !== 'normal');
      const escapesThis = escapes === 'all' ? !transformish : escapes === 'static' ? !(up.position !== 'static' || transformish) : false;
      if (clips && !escapesThis) {
        const frame = rectOf(ancestor);
        r.left = Math.max(r.left, frame.x + (parseFloat(up.borderLeftWidth) || 0)); r.top = Math.max(r.top, frame.y + (parseFloat(up.borderTopWidth) || 0));
        r.right = Math.min(r.right, frame.x + frame.width - (parseFloat(up.borderRightWidth) || 0)); r.bottom = Math.min(r.bottom, frame.y + frame.height - (parseFloat(up.borderBottomWidth) || 0));
      }
      if (!escapesThis) escapes = 'none';
      if (up.position === 'fixed') escapes = 'all'; else if (up.position === 'absolute' && escapes !== 'all') escapes = 'static';
    }
    void box;
    return { x: r.left, y: r.top, width: Math.max(0, r.right - r.left), height: Math.max(0, r.bottom - r.top) };
  };
  // How the page presents an element: what hides a part of it, its painted rect, its shown source and own size,
  // whether anything lies over it, whether an enclosing container holds a protected control, its scroller.
  const presentationOf = (node, bound) => {
    const hidden = []; const style = styleOf(node); const box = rectOf(node);
    const flags = (s, prefix) => {
      if (!none(s.clipPath)) hidden.push(prefix + 'clip-path');
      if (!none(s.maskImage) || !none(s.webkitMaskImage) || (!none(s.mask) && s.mask !== 'none')) hidden.push(prefix + 'mask');
      if (!none(s.filter)) hidden.push(prefix + 'filter');
      if (!none(s.backdropFilter) || !none(s.webkitBackdropFilter)) hidden.push(prefix + 'backdrop-filter');
      if (s.mixBlendMode && s.mixBlendMode !== 'normal') hidden.push(prefix + 'blend');
      if (!none(s.clip) && s.position !== 'static') hidden.push(prefix + 'clip');
      if (reshapes(s.transform)) hidden.push(prefix + 'transform');
      if (Number(s.opacity) < 1 || (s.visibility && s.visibility !== 'visible')) hidden.push(prefix + 'transparency');
      if (s.contentVisibility && s.contentVisibility !== 'visible' && s.contentVisibility !== '') hidden.push(prefix + 'content-visibility');
    };
    flags(style, '');
    if (rounded(style)) hidden.push('border-radius');
    const img = tagOf(node) === 'IMG';
    const natural = img ? [node.naturalWidth, node.naturalHeight] : null;
    // Shown opacity: the product over the image and its composed ancestors (display: contents paints nothing of its own).
    let opacity = 1, fading = false;
    for (let at = node; at; at = above(at)) {
      if (at.nodeType !== 1) continue;
      const so = at === node ? style : styleOf(at);
      if (so.display === 'contents') continue;
      const o = parseFloat(so.opacity);
      if (Number.isFinite(o)) opacity *= o;
      // A transition can hold the same value during its delay or between rendered frames. It is not settled yet.
      if (typeof at.getAnimations === 'function') for (const animation of at.getAnimations()) {
        if ((animation.pending || animation.playState === 'running')
          && animation.effect?.getKeyframes().some(frame => Object.hasOwn(frame, 'opacity'))) fading = true;
      }
    }
    const content = { x: box.x + node.clientLeft + (parseFloat(style.paddingLeft) || 0), y: box.y + node.clientTop + (parseFloat(style.paddingTop) || 0),
      width: node.clientWidth - (parseFloat(style.paddingLeft) || 0) - (parseFloat(style.paddingRight) || 0),
      height: node.clientHeight - (parseFloat(style.paddingTop) || 0) - (parseFloat(style.paddingBottom) || 0) };
    if (!(content.width > 0 && content.height > 0)) { content.x = box.x; content.y = box.y; content.width = box.width; content.height = box.height; }
    let painted = null;
    if (natural && natural[0] > 0 && natural[1] > 0) {
      painted = paintedRect(natural, content, style.objectFit || 'fill', style.objectPosition);
      if (painted === null) hidden.push('object-position');
      else if (painted.x < content.x - 0.5 || painted.y < content.y - 0.5 || painted.x + painted.width > content.x + content.width + 0.5 || painted.y + painted.height > content.y + content.height + 0.5) hidden.push('object-fit');
    }
    // Ancestors on the composed chain, with the containing-block rule for overflow: a fixed box escapes every
    // ancestor's overflow below the viewport; an absolute box escapes ancestors that are neither positioned nor a
    // containing block by transform, filter or perspective.
    // A fixed box escapes every ancestor up to its containing block (the viewport, unless an ancestor has a
    // transform, filter, perspective or will-change of those); an absolute box escapes ancestors that are neither
    // positioned nor such a containing block. The clip rect is what the ancestors it does not escape leave of the view.
    let escapes = style.position === 'fixed' ? 'all' : style.position === 'absolute' ? 'static' : 'none';
    let scroller = null;
    const v0 = view();
    const clipRect = { left: 0, top: 0, right: v0.width, bottom: v0.height };
    for (let ancestor = above(node); ancestor; ancestor = above(ancestor)) {
      if (ancestor.nodeType !== 1) continue;
      const up = styleOf(ancestor);
      flags(up, 'ancestor-');
      const viewportScroller = ancestor === document.documentElement || ancestor === document.body;
      const clips = !viewportScroller && (up.overflow !== 'visible' || up.overflowX !== 'visible' || up.overflowY !== 'visible' || /\b(?:paint|strict|content)\b/u.test('' + up.contain));
      const transformish = !none(up.transform) || !none(up.filter) || !none(up.backdropFilter) || !none(up.webkitBackdropFilter) || !none(up.perspective)
        || (up.willChange && /transform|perspective|filter/u.test(up.willChange)) || /\b(?:paint|layout|strict|content)\b/u.test('' + up.contain)
        || (up.contentVisibility && up.contentVisibility !== 'visible') || (up.containerType && up.containerType !== 'normal');
      const escapesThis = escapes === 'all' ? !transformish : escapes === 'static' ? !(up.position !== 'static' || transformish) : false;
      if (clips && !escapesThis) {
        const frame = rectOf(ancestor);
        const pad = { left: frame.x + (parseFloat(up.borderLeftWidth) || 0), top: frame.y + (parseFloat(up.borderTopWidth) || 0),
          right: frame.x + frame.width - (parseFloat(up.borderRightWidth) || 0), bottom: frame.y + frame.height - (parseFloat(up.borderBottomWidth) || 0) };
        if (box.x < pad.left - 0.5 || box.y < pad.top - 0.5 || box.x + box.width > pad.right + 0.5 || box.y + box.height > pad.bottom + 0.5) hidden.push('overflow');
        if (rounded(up)) hidden.push('ancestor-border-radius');
        clipRect.left = Math.max(clipRect.left, pad.left); clipRect.top = Math.max(clipRect.top, pad.top);
        clipRect.right = Math.min(clipRect.right, pad.right); clipRect.bottom = Math.min(clipRect.bottom, pad.bottom);
        if (scroller === null && /auto|scroll/u.test(up.overflowY + ' ' + up.overflowX) && (ancestor.scrollHeight > ancestor.clientHeight + 1 || ancestor.scrollWidth > ancestor.clientWidth + 1)) {
          scroller = { x: Math.max(0, pad.left), y: Math.max(0, pad.top), width: Math.min(v0.width, pad.right) - Math.max(0, pad.left), height: Math.min(v0.height, pad.bottom) - Math.max(0, pad.top) };
        }
      }
      if (!escapesThis) escapes = 'none';
      if (up.position === 'fixed') escapes = 'all';
      else if (up.position === 'absolute' && escapes !== 'all') escapes = 'static';
    }
    const clip = { x: clipRect.left, y: clipRect.top, width: Math.max(0, clipRect.right - clipRect.left), height: Math.max(0, clipRect.bottom - clipRect.top) };
    // Something laid over it: any element of the document whose box meets the image's and that is neither the
    // image, nor on its composed ancestry, nor its descendant — judged by geometry, never by hit-testing.
    const chain = chainOf(node);
    let covered = false; let coveredCut = false;
    if (bound > 0) {
      const all = everyElement(bound); coveredCut = all.cut;
      for (const other of all.elements) {
        if (other === node) continue;
        const r = rectOf(other);
        const meetsBox = r.width > 0 && r.height > 0 && r.x < box.x + box.width - 0.5 && box.x < r.x + r.width - 0.5 && r.y < box.y + box.height - 0.5 && box.y < r.y + r.height - 0.5;
        // A painting pseudo-element that can lie anywhere (loose), or belongs to an ancestor, or to an element whose
        // box meets the image's, may cover it.
        const pp = pseudoPaint(other);
        if (pp.paints && (pp.loose || chain.has(other) || meetsBox)) { hidden.push('pseudo-element'); break; }
        if (chain.has(other) || node.contains(other)) continue;
        const s = styleOf(other); if (s.display === 'none' || s.visibility === 'hidden' || s.display === 'contents') continue;
        if (meetsBox) { covered = true; break; }
      }
    }
    // A grid of hits over the box (every 16 px, 400 at most, open roots descended): a protected control, a frame or a
    // custom host without an open root refuses the picture; any other element not of the image's own tree refuses
    // the original.
    const hits = { field: false, uninspected: false, host: false, overlaid: false };
    const vNow = view();
    const stepX = Math.max(16, box.width / 20), stepY = Math.max(16, box.height / 20);
    for (let y = box.y + 1; y < box.y + box.height && y <= vNow.height; y += stepY) {
      for (let x = box.x + 1; x < box.x + box.width && x <= vNow.width; x += stepX) {
        if (x < 0 || y < 0) continue;
        let hit = document.elementFromPoint(x, y);
        for (let depth = 0; hit && hit.shadowRoot && depth < 32; depth += 1) { const deeper = hit.shadowRoot.elementFromPoint(x, y); if (!deeper || deeper === hit) break; hit = deeper; }
        if (!hit || hit === node || node.contains(hit) || chain.has(hit)) continue;
        if (protectedControl(hit)) hits.field = true;
        else if (frameLike(hit)) { if (tagOf(hit).includes('-')) hits.host = true; else hits.uninspected = true; }
        else hits.overlaid = true;
      }
    }
    // Guarded: an enclosing form, dialog, fieldset, section or article at any depth of the composed ancestry
    // holding a protected control — a form's own elements plus those attached by form=; the others' controls.
    let guarded = false; let guardSeen = 0;
    for (let at = above(node); at && !guarded; at = above(at)) {
      if (at.nodeType !== 1) continue;
      const tag = tagOf(at), role = at.getAttribute('role') || '';
      if (!(tag === 'FORM' || tag === 'DIALOG' || tag === 'FIELDSET' || tag === 'SECTION' || tag === 'ARTICLE' || role === 'dialog' || role === 'form' || role === 'alertdialog')) continue;
      const controls = [];
      if (tag === 'FORM') { for (const control of at.elements) controls.push(control); if (at.id) for (const control of document.querySelectorAll('[form="' + at.id.replace(/"/gu, '') + '"]')) controls.push(control); }
      else { const walkControls = root => { for (const c of root.querySelectorAll(CONTROLS)) controls.push(c); for (const h of root.querySelectorAll('*')) if (h.shadowRoot) walkControls(h.shadowRoot); }; walkControls(at); }
      guardSeen += controls.length;
      if (guardSeen > 2000) { guarded = true; break; }
      guarded = controls.some(protectedControl);
    }
    // Another picture over it, judged without pointer hit-testing (an image with pointer-events: none is not hit; a
    // transparent link over a stack is hit instead): every element that paints a picture of its own — a loaded img,
    // a video, a canvas, an outermost svg, a url() background — shown at opacity 0.5 or more, meeting at least 1% of
    // the box, not the image's own tree. One is cleared only when the image is proven to paint above it: at the
    // centre of their meeting and its four quarter points, elementsFromPoint lists the image before it at three of
    // the five. The share of the box the uncleared ones hold together is what the guard judges.
    const covers = { share: 0, cut: false, name: null };
    {
      const boxArea = box.width * box.height;
      const found = [];
      const every = everyElement(20000); if (every.cut) covers.cut = true;
      for (const other of every.elements) {
        if (other === node || chain.has(other) || node.contains(other)) continue;
        const r = rectOf(other);
        const ix = Math.max(box.x, r.x), iy = Math.max(box.y, r.y), ir = Math.min(box.x + box.width, r.x + r.width), ib = Math.min(box.y + box.height, r.y + r.height);
        if (!(ir - ix > 0.5 && ib - iy > 0.5) || (ir - ix) * (ib - iy) < boxArea * 0.01) continue;
        const t = tagOf(other); const so = styleOf(other);
        const pictures = (t === 'IMG' && other.complete && other.naturalWidth > 0) || t === 'VIDEO' || t === 'CANVAS' || (t === 'SVG' && !other.ownerSVGElement) || /url\(/u.test('' + so.backgroundImage);
        if (!pictures || so.display === 'none' || so.visibility === 'hidden' || so.visibility === 'collapse') continue;
        // What its clipping ancestors leave of it, not its whole box (a picture cropped by an overflow paints no more).
        const cut = clipOf(other);
        const cx = Math.max(ix, cut.x), cy = Math.max(iy, cut.y), cr = Math.min(ir, cut.x + cut.width), cb = Math.min(ib, cut.y + cut.height);
        if (!(cr - cx > 0.5 && cb - cy > 0.5) || (cr - cx) * (cb - cy) < boxArea * 0.01) continue;
        let shownAt = 1;
        for (let at = other; at; at = above(at)) { if (at.nodeType !== 1) continue; const sa = styleOf(at); if (sa.display === 'contents') continue; const o = parseFloat(sa.opacity); if (Number.isFinite(o)) shownAt *= o; }
        if (shownAt < 0.5) continue;
        if (found.length >= 16) { covers.cut = true; break; }
        found.push({ other, rect: { x: cx, y: cy, width: cr - cx, height: cb - cy } });
      }
      const root = node.getRootNode();
      const listAt = (x, y) => (typeof root.elementsFromPoint === 'function' ? root.elementsFromPoint(x, y) : document.elementsFromPoint(x, y));
      const vCover = view();
      const unproven = [];
      for (const { other, rect } of found) {
        const points = [[0.5, 0.5], [0.25, 0.25], [0.75, 0.25], [0.25, 0.75], [0.75, 0.75]].map(([fx, fy]) => [rect.x + rect.width * fx, rect.y + rect.height * fy]);
        let cleared = 0;
        for (const [x, y] of points) {
          if (x < 0 || y < 0 || x > vCover.width || y > vCover.height) continue;
          const list = listAt(x, y);
          const imageAt = list.findIndex(e => e === node || node.contains(e));
          const coverAt = list.findIndex(e => e === other || other.contains(e));
          if (imageAt >= 0 && coverAt >= 0 && imageAt < coverAt) cleared += 1;
        }
        if (cleared < 3) unproven.push({ other, rect });
      }
      if (unproven.length > 0 && boxArea > 0) {
        let inside = 0;
        for (let gy = 0; gy < 20; gy += 1) for (let gx = 0; gx < 20; gx += 1) {
          const x = box.x + (gx + 0.5) * box.width / 20, y = box.y + (gy + 0.5) * box.height / 20;
          if (unproven.some(({ rect }) => x >= rect.x && x <= rect.x + rect.width && y >= rect.y && y <= rect.y + rect.height)) inside += 1;
        }
        covers.share = Math.round(inside / 4) / 100;
        const lead = unproven.reduce((a, b) => (b.rect.width * b.rect.height > a.rect.width * a.rect.height ? b : a));
        const words = tidy(lead.other.getAttribute('alt') || lead.other.getAttribute('aria-label') || '');
        covers.name = (words || tagOf(lead.other).toLowerCase()).slice(0, 60);
      }
    }
    // The shown source; a data: source too long to read here is answered by its length alone.
    let source = img ? (node.currentSrc || null) : null; let dataLength = null;
    if (source !== null && source.length > 3000000 && /^data:/iu.test(source)) { dataLength = source.length; source = source.slice(0, 64); }
    return { box, phrase: tidy(node.getAttribute('alt') != null ? node.getAttribute('alt') : node.getAttribute('aria-label')),
      hidden: Array.from(new Set(hidden)), covered, coveredCut, guarded, natural, content, painted, scroller, clip, hits,
      img, marked: marked(node), complete: img ? node.complete === true : true, opacity: Math.round(opacity * 1000) / 1000, fading, covers, source, dataLength };
  };
`;
const HOLD = '__apcImageHold';
// An img's decode, asked once per element and source and kept on the read's own store (the hold under the op's token;
// the account lane's holder): {done, ok}; null until asked. decode() dispatches no event and starts no load.
const DECODE_SOURCE = String.raw`
  const decodeOf = (store, key, node, start) => {
    if (!store || typeof node.decode !== 'function') return null;
    const states = store.decodes || (store.decodes = new Map());
    let state = states.get(key);
    const fresh = state && state.node === node && state.src === node.currentSrc;
    if (!fresh && start) {
      const made = { node, src: node.currentSrc, done: false, ok: null }; state = made; states.set(key, made);
      try { node.decode().then(() => { made.done = true; made.ok = true; }, () => { made.done = true; made.ok = false; }); } catch (error) { made.done = true; made.ok = false; }
    }
    return state && state.node === node && state.src === node.currentSrc ? { done: state.done, ok: state.ok } : null;
  };
`;
const FACTS = FACTS_SOURCE.replace('__APC_SECRET_DISPLAY_CONTRACT__', () => `(${secretDisplayContractSource})`);
// F3 (the image-name review): a picture of a retired or answered check is never a candidate, by any name, in any scan
// (the named pictures, the surfaces, the check's own): the runtime names the retired keys (`exclude`), the page's own
// check ledger their pictures as they were retired.
const RETIRED_PICTURES = `
  let retiredPictures = [];
  if (Array.isArray(argument?.exclude) && argument.exclude.length > 0) {
    try { retiredPictures = (${typedCheckInPage})(document.documentElement, { result: 'retiredPictures', exclude: argument.exclude }) || []; } catch { retiredPictures = []; }
  }
  const retiredPicture = node => retiredPictures.includes(node);
`;
const SURFACE_CANDIDATES = `
  // POSITION (0.10.5 row 5): the surfaces describe lists (a canvas, an outermost svg, an application region with no named
  // control inside: src/browser-page-surfaces.mjs) are candidates too, after the pictures, each by its name; a surface
  // that is already a picture (an svg with role img) keeps its picture's place. They are additive: a page whose surfaces
  // cannot be read gives its pictures as before.
  let surfaced = [];
  try { surfaced = (${pageSurfaces})((${openShadowQuery})(document).all); } catch (error) { surfaced = []; }
  for (const { node: element, name: words, numbered } of surfaced) {
    if (candidates.length >= limit) break;
    if (held.includes(element) || retiredPicture(element)) continue;
    candidates.push({ key: held.length, ordinal: -1, phrase: words, box: rectOf(element), clip: clipOf(element), surface: true, numbered });
    held.push(element);
  }
`;
// TYPEDCHECK0105 (0.10.5.1, F3): a typed image check's picture (src/browser-page-typed-check.mjs: a picture beside a box
// its words name a check) is a candidate too, after the surfaces, by its check's name, "verification picture": such a
// picture often has no words of its own (no alt), so it was never listed. Held by itself as a surface is (its name is
// the check's, not words the pinned read gives again), so it is taken by its name only, never as the largest picture. A
// picture already listed (a named badge or canvas surface) keeps its place and also takes the check's name.
const TYPED_CANDIDATES = `
  const selectTyped = options => (${typedCheckInPage})(document.documentElement, { result: 'pictures', exclude: argument?.exclude, ...options });
  let typed = null;
  if (!argument?.skipTyped && !argument?.typedChoices) {
    try { typed = selectTyped({ checkKey: argument?.checkKey }); } catch { /* picture unavailable */ }
  }
  const typedChoices = argument?.typedChoices ?? typed?.choices ?? [];
  const typedPicture = typed?.picture && !retiredPicture(typed.picture) ? typed.picture : null;
  if (typedPicture) {
    let key = held.indexOf(typedPicture);
    if (key < 0 && candidates.length < limit) {
      key = held.length;
      candidates.push({ key, ordinal: -1, phrase: '${VERIFICATION_PICTURE}', box: rectOf(typedPicture), clip: clipOf(typedPicture), surface: true, numbered: false });
      held.push(typedPicture);
    }
    if (key >= 0) {
      candidates[key].verificationPicture = true;
      const checkKey = argument?.checkKey ?? typed.checkKey;
      if (checkKey) held.stillTyped = node => selectTyped({ checkKey })?.picture === node;
    }
  }
`;
// The scene: the candidates (kept in the read's own hold under the op's token, so a later read is of the element),
// the view and the guard facts. `{token, limit, looks}`; without looks, null.
export const imageSceneRead = new Function('argument', `${FACTS}
  if (argument && argument.looks === false) return null;
${RETIRED_PICTURES}
  const limit = argument && Number.isSafeInteger(argument.limit) && argument.limit > 0 ? Math.min(argument.limit, 64) : 64;
  const token = argument && typeof argument.token === 'string' ? argument.token : null;
  const held = [];
  const candidates = [];
  let looked = 0;
  const walk = root => {
    for (const node of root.querySelectorAll('*')) {
      if (candidates.length >= limit || looked >= 200) return;
      if (node.matches('img[alt], [role~="img"][aria-label]')) {
        looked += 1;
        const phrase = tidy(node.getAttribute('alt') != null ? node.getAttribute('alt') : node.getAttribute('aria-label'));
        if (phrase && shown(node) && !hiddenFromPeople(node) && !retiredPicture(node)) { candidates.push({ key: held.length, ordinal: looked - 1, phrase, box: rectOf(node), clip: clipOf(node) }); held.push(node); }
      }
      if (node.shadowRoot) walk(node.shadowRoot);
    }
  };
  walk(document);
${SURFACE_CANDIDATES}
${TYPED_CANDIDATES}
  if (token !== null) { const hold = globalThis['${HOLD}'] || (globalThis['${HOLD}'] = new Map()); hold.set(token, held); if (hold.size > 8) hold.delete(hold.keys().next().value); }
  return Object.assign({ candidates, typedChoices, typedError: argument?.typedError, typedRegion: !!typedPicture || argument?.typedHeld === true }, guardFacts());
`);
// The pinned image, found in the read's hold by the op's token and the candidate's key: its presentation and the
// page's guard facts, as they are now. null when it is gone (no hold, not connected, another document).
export const imagePinnedRead = new Function('argument', `${FACTS}${DECODE_SOURCE}
  if (argument && argument.looks === false) return null;
  const hold = globalThis['${HOLD}'];
  const held = hold && argument && typeof argument.token === 'string' ? hold.get(argument.token) : null;
  const node = held && Number.isSafeInteger(argument.key) ? held[argument.key] : null;
  if (!node || !node.isConnected || node.ownerDocument !== document) return null;
  if (argument.byCheckName && held.stillTyped && !held.stillTyped(node)) return null;
  const element = presentationOf(node, argument.covered === true ? 20000 : 0);
  if (element.img) element.decoded = decodeOf(held, argument.key, node, argument.decode === true);
  return Object.assign({ element }, guardFacts(chainOf(node)));
`);
// The same, on an element the caller pinned with a driver handle (the account lane): called on that element.
export const imageElementRead = new Function('node', 'argument', `${FACTS}
  if (!node || node.nodeType !== 1 || !node.isConnected || node.ownerDocument !== document) return null;
  return Object.assign({ element: presentationOf(node, argument && argument.covered === true ? 20000 : 0) }, guardFacts(chainOf(node)));
`);
// The scene and its elements in ONE evaluation, for a caller that pins with a driver handle (the account lane):
// `page.evaluateHandle(imageSceneHold, {limit})` returns a handle to `{scene, held}`; the scene is read off it and
// every later read of the chosen image is `handle.evaluate(imageHeldRead, {key})` — the element that evaluation
// reported, never a second lookup.
export const imageSceneHold = new Function('argument', `${FACTS}
${RETIRED_PICTURES}
  const limit = argument && Number.isSafeInteger(argument.limit) && argument.limit > 0 ? Math.min(argument.limit, 64) : 64;
  const held = []; const candidates = []; let looked = 0;
  const walk = root => {
    for (const node of root.querySelectorAll('*')) {
      if (candidates.length >= limit || looked >= 200) return;
      if (node.matches('img[alt], [role~="img"][aria-label]')) {
        looked += 1;
        const phrase = tidy(node.getAttribute('alt') != null ? node.getAttribute('alt') : node.getAttribute('aria-label'));
        if (phrase && shown(node) && !hiddenFromPeople(node) && !retiredPicture(node)) { candidates.push({ key: held.length, ordinal: looked - 1, phrase, box: rectOf(node), clip: clipOf(node) }); held.push(node); }
      }
      if (node.shadowRoot) walk(node.shadowRoot);
    }
  };
  walk(document);
${SURFACE_CANDIDATES}
${TYPED_CANDIDATES}
  return { scene: Object.assign({ candidates, typedChoices, typedError: argument?.typedError, typedRegion: !!typedPicture || argument?.typedHeld === true }, guardFacts()), held };
`);
export const imageHeldRead = new Function('holder', 'argument', `${FACTS}${DECODE_SOURCE}
  const node = holder && Array.isArray(holder.held) && argument && Number.isSafeInteger(argument.key) ? holder.held[argument.key] : null;
  if (!node || node.nodeType !== 1 || !node.isConnected || node.ownerDocument !== document) return null;
  if (argument.byCheckName && holder.held.stillTyped && !holder.held.stillTyped(node)) return null;
  const element = presentationOf(node, argument.covered === true ? 20000 : 0);
  if (element.img) element.decoded = decodeOf(holder, argument.key, node, argument.decode === true);
  return Object.assign({ element }, guardFacts(chainOf(node)));
`);
// The hold's token released when the op ends.
export const imageHoldRelease = new Function('argument', `
  const hold = globalThis['${HOLD}']; if (hold && argument && typeof argument.token === 'string') hold.delete(argument.token); return true;
`);
// The file rendered at the shown size, in the read's own world: a Blob of the bytes the engine holds, a bitmap, a
// detached canvas (nothing attached to the document), answered as PNG. The isolated read awaits no promise, so the
// runtime starts the render into the hold and takes it on a later read; the account lane awaits it on its handle.
const RENDER_SOURCE = String.raw`
  const render = { done: false, dataUrl: null, error: null };
  try {
    const bin = atob(argument.base64); const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    const blob = new Blob([bytes], { type: argument.contentType });
    render.promise = createImageBitmap(blob).then(bitmap => {
      const canvas = document.createElement('canvas'); canvas.width = argument.width; canvas.height = argument.height;
      const ctx = canvas.getContext('2d'); ctx.imageSmoothingEnabled = true; ctx.imageSmoothingQuality = 'high';
      ctx.drawImage(bitmap, 0, 0, argument.width, argument.height);
      render.dataUrl = canvas.toDataURL('image/png'); render.done = true; bitmap.close();
      return render.dataUrl;
    }).catch(error => { render.error = '' + error; render.done = true; return null; });
  } catch (error) { render.error = '' + error; render.done = true; render.promise = Promise.resolve(null); }
`;
export const imageFileRenderStart = new Function('argument', `
  if (argument && argument.looks === false) return false;
  const hold = globalThis['${HOLD}']; const held = hold && argument && typeof argument.token === 'string' ? hold.get(argument.token) : null;
  if (!held) return false;
  ${RENDER_SOURCE}
  held.render = render;
  return true;
`);
export const imageFileRenderTake = new Function('argument', `
  if (argument && argument.looks === false) return null;
  const hold = globalThis['${HOLD}']; const held = hold && argument && typeof argument.token === 'string' ? hold.get(argument.token) : null;
  const render = held && held.render;
  if (!render) return null;
  return { done: render.done, dataUrl: render.done ? render.dataUrl : null, error: render.error };
`);
export const imageFileRenderAwait = new Function('held', 'argument', `
  ${RENDER_SOURCE}
  return render.promise.then(dataUrl => ({ done: true, dataUrl, error: render.error }));
`);
// For a caller that pins by handle: the candidate's element by its ordinal among the selector's matches.
export const imageElementByOrdinal = new Function('argument', `
  let looked = 0;
  const walk = root => {
    for (const node of root.querySelectorAll('*')) {
      if (node.matches('img[alt], [role~="img"][aria-label]')) { if (looked === argument.ordinal) return node; looked += 1; }
      if (node.shadowRoot) { const found = walk(node.shadowRoot); if (found) return found; }
    }
    return null;
  };
  return walk(document);
`);

// A short-lived protocol session on the page, where the browser offers one
// (Chromium); null where it does not (Firefox) or none opens in time. Its
// sends are raced against the deadline; its detach is never waited on.
// NOT_OFFERED: the browser has no such protocol (Firefox: the driver refuses a CDP session as Chromium-only); null:
// the browser offers one and none opened — a failure the caller refuses on.
const NOT_OFFERED = Symbol('not offered');
async function protocolSession(page, deadlineAtMs) {
  const context = typeof page.context === 'function' ? page.context() : null;
  if (typeof context?.newCDPSession !== 'function') return NOT_OFFERED;
  let failure = null;
  const opening = Promise.resolve().then(() => context.newCDPSession(page)).catch(error => { failure = error; return null; });
  const session = await by(opening, deadlineAtMs);
  if (session === LATE) { opening.then(late => late?.detach?.()).catch(() => {}); return null; }
  if (!session) return /chromium/iu.test(`${failure?.message ?? ''}`) ? NOT_OFFERED : null;
  return {
    send: (method, params = {}) => by(Promise.resolve().then(() => session.send(method, params)), deadlineAtMs),
    // The same, with the browser's refusal kept as `{refused}` (a node with no box, say) instead of null.
    probe: (method, params = {}) => by(Promise.resolve().then(() => session.send(method, params)).catch(error => ({ refused: `${error?.message ?? error}` })), deadlineAtMs),
    detach: () => { Promise.resolve().then(() => session.detach?.()).catch(() => {}); },
  };
}

const visualOf = metrics => (metrics && metrics !== LATE ? metrics.cssVisualViewport ?? metrics.visualViewport ?? null : null);

// POSITION (0.10.5 row 5): boxes of the view as the browser composites them (CSS pixels), for the positional act's
// picture before and after its input: taken as image takes a picture — over the protocol where the browser offers one,
// else the driver's clipped screenshot (Firefox). {take(clip) -> PNG bytes or null, close()}; null when the browser
// offers a protocol and none opened in time.
export async function openBoxCapture({ page, protocolPage = page, deadlineAtMs }) {
  const opened = await protocolSession(protocolPage, deadlineAtMs);
  if (opened === null) return null;
  const session = opened === NOT_OFFERED ? null : opened;
  return {
    take: async clip => {
      if (Date.now() >= deadlineAtMs) return null;
      if (session !== null) {
        const metrics = await session.send('Page.getLayoutMetrics');
        if (metrics === LATE || metrics === null) return null;
        const picture = await boxPicture(session, metrics, clip);
        return picture === LATE ? null : picture;
      }
      if (typeof page?.screenshot !== 'function') return null;
      const shot = await by(Promise.resolve().then(() => page.screenshot({ type: 'png', clip, caret: 'initial', animations: 'allow', scale: 'css',
        timeout: Math.max(1, deadlineAtMs - Date.now()) })), deadlineAtMs);
      return shot === LATE || !shot ? null : Buffer.from(shot);
    },
    close: () => session?.detach(),
  };
}

// One box of the view as the browser draws it (CSS pixels), over the session
// that read the layout metrics: the metrics place the box on the page, one
// capture clipped to it, within the view. null when the browser gives none.
async function boxPicture(session, metrics, clip) {
  const viewport = visualOf(metrics);
  if (!viewport) return null;
  const zoom = Number.isFinite(viewport.scale) && viewport.scale > 0 ? viewport.scale : 1;
  const deviceScale = metrics.contentSize?.width > 0 && metrics.cssContentSize?.width > 0
    ? metrics.contentSize.width / metrics.cssContentSize.width : 1;
  const shot = await session.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false,
    clip: { x: (viewport.pageX ?? 0) + clip.x, y: (viewport.pageY ?? 0) + clip.y, width: clip.width, height: clip.height, scale: zoom / (deviceScale || 1) } });
  if (shot === LATE) return LATE;
  return typeof shot?.data === 'string' && shot.data.length > 0 ? Buffer.from(shot.data, 'base64') : null;
}

// A TIFF header's orientation tag (0x0112), in its own byte order; null when none.
function exifOrientation(tiff) {
  if (tiff.length < 14) return null;
  const little = tiff.toString('latin1', 0, 2) === 'II';
  if (!little && tiff.toString('latin1', 0, 2) !== 'MM') return null;
  const u16 = at => (little ? tiff.readUInt16LE(at) : tiff.readUInt16BE(at)), u32 = at => (little ? tiff.readUInt32LE(at) : tiff.readUInt32BE(at));
  const ifd = u32(4);
  if (ifd + 2 > tiff.length) return null;
  const entries = Math.min(u16(ifd), 64);
  for (let n = 0; n < entries; n += 1) {
    const at = ifd + 2 + n * 12;
    if (at + 12 > tiff.length) return null;
    if (u16(at) === 0x0112) { const value = u16(at + 8); return value >= 1 && value <= 8 ? value : null; }
  }
  return null;
}

// A file's own kind and size, from its first bytes (never the type it was
// served as): JPEG, PNG, WebP or GIF, the kinds shipped; a kind the chat
// cannot show (AVIF, HEIC, JPEG XL) named; null for any other (an SVG, say,
// is a document, never shipped as a picture).
export function sniffImage(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 12) return null;
  const u16 = at => bytes.readUInt16LE(at), u24 = at => bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16);
  if (bytes.toString('latin1', 0, 8) === '\x89PNG\r\n\x1a\n' && bytes.length >= 24 && bytes.toString('latin1', 12, 16) === 'IHDR') {
    // An animated PNG (acTL before the first IDAT) shows a reader without APNG its default image, which may be
    // no frame of what the page shows: named, never shipped as a plain PNG.
    for (let at = 8; at + 8 <= bytes.length;) {
      const length = bytes.readUInt32BE(at), type = bytes.toString('latin1', at + 4, at + 8);
      if (type === 'acTL') return { named: 'an animated PNG' };
      if (type === 'IDAT' || type === 'IEND') break;
      at += 12 + length;
    }
    return { contentType: 'image/png', extension: '.png', width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
  }
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    // The EXIF orientation (APP1): 5 to 8 show the stored picture turned a
    // quarter, so its shown width and height are the stored ones swapped.
    let orientation = 1;
    for (let at = 2; at + 9 < bytes.length;) {
      if (bytes[at] !== 0xff) { at += 1; continue; }
      const marker = bytes[at + 1];
      if (marker === 0xff) { at += 1; continue; }
      if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) { at += 2; continue; }
      if (marker === 0xd9 || marker === 0xda) break;
      const length = bytes.readUInt16BE(at + 2);
      if (marker === 0xe1 && bytes.toString('latin1', at + 4, at + 10) === 'Exif\0\0') orientation = exifOrientation(bytes.subarray(at + 10, at + 2 + length)) ?? orientation;
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        const stored = { width: bytes.readUInt16BE(at + 7), height: bytes.readUInt16BE(at + 5) };
        const turned = orientation >= 5 && orientation <= 8;
        return { contentType: 'image/jpeg', extension: '.jpg', width: turned ? stored.height : stored.width, height: turned ? stored.width : stored.height, ...(turned ? { orientation } : {}) };
      }
      at += 2 + length;
    }
    return { contentType: 'image/jpeg', extension: '.jpg', width: 0, height: 0 };
  }
  if (bytes.toString('latin1', 0, 6) === 'GIF87a' || bytes.toString('latin1', 0, 6) === 'GIF89a') {
    return { contentType: 'image/gif', extension: '.gif', width: u16(6), height: u16(8) };
  }
  if (bytes.toString('latin1', 0, 4) === 'RIFF' && bytes.toString('latin1', 8, 12) === 'WEBP' && bytes.length >= 30) {
    const chunk = bytes.toString('latin1', 12, 16);
    if (chunk === 'VP8X') return { contentType: 'image/webp', extension: '.webp', width: u24(24) + 1, height: u24(27) + 1 };
    if (chunk === 'VP8L') { const bits = bytes.readUInt32LE(21); return { contentType: 'image/webp', extension: '.webp', width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 }; }
    if (chunk === 'VP8 ') return { contentType: 'image/webp', extension: '.webp', width: u16(26) & 0x3fff, height: u16(28) & 0x3fff };
    return { contentType: 'image/webp', extension: '.webp', width: 0, height: 0 };
  }
  if (bytes.length >= 12 && bytes.toString('latin1', 4, 8) === 'ftyp') {
    const brand = bytes.toString('latin1', 8, 12);
    if (/^avi[fs]$/u.test(brand)) return { named: 'an AVIF' };
    if (/^(?:hei[cx]|hev[cx]|mif1|msf1)$/u.test(brand)) return { named: 'a HEIC' };
  }
  if ((bytes[0] === 0xff && bytes[1] === 0x0a) || bytes.toString('latin1', 0, 12) === '\0\0\0\x0cJXL \r\n\x87\n') return { named: 'a JPEG XL' };
  return null;
}

// What a read answered, trusted no further than its shape. null when it is
// not what was asked for.
const guardFactsOf = raw => {
  if (!raw || typeof raw !== 'object' || !raw.fields || typeof raw.fields !== 'object' || !Array.isArray(raw.fields.boxes)
    || !raw.uninspected || !Array.isArray(raw.uninspected.boxes) || !raw.scroll || !Number.isFinite(raw.scroll.x) || !Number.isFinite(raw.scroll.y)
    || !raw.view || !(raw.view.width > 0 && raw.view.height > 0)) return null;
  return { view: { width: raw.view.width, height: raw.view.height }, scroll: { x: raw.scroll.x, y: raw.scroll.y },
    fields: { boxes: raw.fields.boxes.map(boxOf).filter(box => box !== null), cut: raw.fields.cut !== false || !raw.fields.boxes.every(isBox), unplaced: raw.fields.unplaced !== false, pseudo: raw.fields.pseudo !== false },
    uninspected: { boxes: raw.uninspected.boxes.map(box => (isBox(box) ? { ...boxOf(box), host: box.host === true } : null)).filter(box => box !== null), cut: raw.uninspected.cut !== false || !raw.uninspected.boxes.every(isBox) } };
};
const sceneOf = raw => {
  if (raw === null || raw === LATE || typeof raw !== 'object' || !Array.isArray(raw.candidates)) return null;
  const facts = guardFactsOf(raw);
  if (facts === null) return null;
  const candidates = [];
  for (const candidate of raw.candidates.slice(0, 64)) {
    if (!candidate || typeof candidate.phrase !== 'string' || !candidate.phrase || !Number.isSafeInteger(candidate.key) || !Number.isSafeInteger(candidate.ordinal)) continue;
    const box = boxOf(candidate.box);
    if (box === null || !(box.width >= 1 && box.height >= 1)) continue;
    candidates.push({ key: candidate.key, ordinal: candidate.ordinal, phrase: candidate.phrase, box, clip: boxOf(candidate.clip),
      ...(candidate.verificationPicture === true ? { verificationPicture: true } : {}),
      ...(candidate.surface === true ? { surface: true, numbered: candidate.numbered === true } : {}) });
  }
  const choices = Array.isArray(raw.typedChoices) ? raw.typedChoices.filter(choice => typeof choice?.ref === 'string') : [];
  return { ...facts, candidates, choices, typedError: typeof raw.typedError === 'string' ? raw.typedError : null, typedRegion: raw.typedRegion === true };
};
const pinnedOf = raw => {
  if (raw === null || raw === LATE || typeof raw !== 'object' || !raw.element || typeof raw.element !== 'object') return null;
  const facts = guardFactsOf(raw);
  const element = raw.element;
  const box = boxOf(element.box);
  if (facts === null || box === null || !(box.width >= 1 && box.height >= 1) || typeof element.phrase !== 'string') return null;
  return { ...facts, element: { box, phrase: element.phrase,
    hidden: Array.isArray(element.hidden) ? element.hidden.filter(item => typeof item === 'string').slice(0, 24) : ['unread'],
    covered: element.covered !== false, coveredCut: element.coveredCut !== false, guarded: element.guarded !== false,
    natural: Array.isArray(element.natural) && element.natural.length === 2 && element.natural.every(Number.isFinite) ? [element.natural[0], element.natural[1]] : null,
    content: boxOf(element.content) ?? box, painted: boxOf(element.painted), scroller: boxOf(element.scroller), clip: boxOf(element.clip),
    hits: { field: element.hits?.field !== false, uninspected: element.hits?.uninspected !== false, host: element.hits?.host !== false, overlaid: element.hits?.overlaid !== false },
    source: typeof element.source === 'string' && element.source ? element.source : null,
    img: element.img === true, marked: element.marked !== false, complete: element.complete !== false,
    decoded: element.decoded && typeof element.decoded === 'object' ? { done: element.decoded.done === true, ok: element.decoded.ok === true } : null,
    opacity: Number.isFinite(element.opacity) ? element.opacity : 0,
    fading: element.fading !== false,
    covers: { share: Number.isFinite(element.covers?.share) ? element.covers.share : 1, cut: element.covers?.cut !== false, name: typeof element.covers?.name === 'string' ? element.covers.name : null },
    dataLength: Number.isSafeInteger(element.dataLength) ? element.dataLength : null } };
};
// Two states agree when the image's box, the scroll position, every protected
// field's box and every uninspected box are the same.
const agree = (a, b) => sameBox(a.element.box, b.element.box) && Math.abs(a.scroll.x - b.scroll.x) < 0.5 && Math.abs(a.scroll.y - b.scroll.y) < 0.5
  && a.fields.cut === b.fields.cut && sameBoxes(a.fields.boxes, b.fields.boxes) && a.uninspected.cut === b.uninspected.cut && sameBoxes(a.uninspected.boxes, b.uninspected.boxes)
  && a.element.source === b.element.source && JSON.stringify(a.element.natural) === JSON.stringify(b.element.natural) && a.element.hidden.join(',') === b.element.hidden.join(',')
  && a.element.guarded === b.element.guarded && a.element.covered === b.element.covered && JSON.stringify(a.element.hits) === JSON.stringify(b.element.hits)
  && a.fields.unplaced === b.fields.unplaced && a.fields.pseudo === b.fields.pseudo && a.element.marked === b.element.marked
  && a.element.complete === b.element.complete && a.element.fading === b.element.fading && Math.abs(a.element.opacity - b.element.opacity) < 0.01
  && a.element.covers.share === b.element.covers.share && a.element.covers.cut === b.element.covers.cut && a.element.dataLength === b.element.dataLength;

// Chrome: what the isolated read cannot see, by trusted inspection on the op's own session. DOM.getDocument
// pierces every root (it enables the DOM domain for the inspection; DOM.disable ends it before anything else is
// asked, so the agent is never on across a capture), and inside CLOSED roots places: every frame; every text-entry
// control whatever its names (an attribute list cannot answer the engine's label rules, so a closed root's text entry
// is protected by kind); and every marked node — the mark carried down children, shadow roots and the nodes a marked
// slot is assigned (light nodes the isolated read cannot see marked through a closed slot), elements and text alike,
// placed by their content quads. An ordinary node the browser cannot place paints nothing itself; its children are
// walked separately. In a closed root/slot, a marked ::before/::after that renders cuts: its generated text can overflow
// its own box or its origin's, and the protocol exposes no text node to bound that paint. If its quads cannot compute,
// probe the origin and up to eight composed ancestors; skip only when that whole chain cannot compute quads either.
// Open-tree pseudo placement stays with the in-page safeguard. Any other failure cuts the inspection.
// {boxes, frames, cut}; null when the document could not be read; LATE past the deadline.
async function closedRootFields(session) {
  try {
    return await inspectClosedRoots(session);
  } finally {
    await session.probe('DOM.disable');
  }
}
async function inspectClosedRoots(session) {
  const got = await session.send('DOM.getDocument', { depth: -1, pierce: true });
  if (got === LATE) return LATE;
  if (!got?.root) return null;
  const attr = (node, name) => { const list = Array.isArray(node.attributes) ? node.attributes : []; for (let at = 0; at + 1 < list.length; at += 2) if (`${list[at]}`.toLowerCase() === name) return `${list[at + 1]}`; return null; };
  const ownMark = node => node.nodeType === 1 && (attr(node, 'data-secret') !== null || attr(node, 'data-sensitive') !== null || attr(node, 'data-private') !== null);
  const NOT_TEXT = new Set(['hidden', 'checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'range', 'color', 'file']);
  const textEntry = node => {
    if (node.nodeType !== 1) return false;
    const tag = `${node.localName ?? node.nodeName ?? ''}`.toUpperCase();
    if (tag === 'INPUT') return !NOT_TEXT.has(`${attr(node, 'type') ?? 'text'}`.trim().toLowerCase());
    if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
    const editable = attr(node, 'contenteditable');
    if (editable !== null && editable.trim().toLowerCase() !== 'false') return true;
    return /\b(?:textbox|combobox|searchbox|spinbutton)\b/u.test(`${attr(node, 'role') ?? ''}`.toLowerCase());
  };
  const FRAME = new Set(['IFRAME', 'FRAME', 'OBJECT', 'EMBED', 'FENCEDFRAME']);
  // First pass: the light nodes a marked slot inside a closed root is assigned; and (INTEG29 fix 4) those a marked
  // slot in an open root is assigned, for their pseudo-elements alone (the isolated read places the nodes themselves).
  const markedBySlot = new Set(), pseudoBySlot = new Set(), assignedSlots = new Map();
  let seen = 0;
  const findSlots = (node, closed, markedAbove) => {
    if (!node || seen > 50_000) return;
    seen += 1;
    const isMarked = markedAbove || ownMark(node);
    if (Array.isArray(node.distributedNodes)) for (const assigned of node.distributedNodes) if (Number.isSafeInteger(assigned?.backendNodeId)) {
      assignedSlots.set(assigned.backendNodeId, node.nodeId);
      if (isMarked) (closed ? markedBySlot : pseudoBySlot).add(assigned.backendNodeId);
    }
    for (const child of node.children ?? []) findSlots(child, closed, isMarked);
    for (const root of node.shadowRoots ?? []) findSlots(root, closed || `${root.shadowRootType ?? ''}`.toLowerCase() === 'closed', isMarked);
  };
  findSlots(got.root, false, false);
  const controls = [], frames = [], markedNodes = [], pseudoOrigins = new Map(), closedPseudos = new Set(), parents = new Map();
  seen = 0;
  // `slottedAbove`: a light node a marked open slot is assigned, or under one — marked by its composed ancestry, which
  // the light tree this walk follows does not show: its pseudo-elements are placed here, and inside a closed root
  // (which the isolated read cannot see) the nodes too.
  const walk = (node, closed, markedAbove, slottedAbove, closedSlotAbove, parentId = null) => {
    if (!node || seen > 50_000) return;
    seen += 1;
    const bySlot = Number.isSafeInteger(node.backendNodeId) && markedBySlot.has(node.backendNodeId);
    const closedSlot = closedSlotAbove || bySlot;
    const slotted = slottedAbove || (Number.isSafeInteger(node.backendNodeId) && pseudoBySlot.has(node.backendNodeId));
    const isMarked = markedAbove || ownMark(node) || bySlot || (closed && slotted);
    const pseudoMarked = isMarked || slotted;
    if (node.nodeType === 1) parents.set(node.nodeId, assignedSlots.get(node.backendNodeId) ?? parentId);
    if (closed || closedSlot) {
      const tag = `${node.localName ?? node.nodeName ?? ''}`.toUpperCase();
      if (closed && node.nodeType === 1 && FRAME.has(tag)) frames.push(node.nodeId);
      else if (closed && textEntry(node)) controls.push(node.nodeId);
      else if (isMarked && (node.nodeType === 1 || (node.nodeType === 3 && `${node.nodeValue ?? ''}`.trim() !== ''))) markedNodes.push(node.nodeId);
    }
    // Generated text is not a DOM child this walk can place. Keep the origin to check whether a boxless pseudo renders.
    if (pseudoMarked) for (const pseudo of node.pseudoElements ?? []) if (/^(?:before|after)$/u.test(`${pseudo.pseudoType ?? ''}`)) {
      markedNodes.push(pseudo.nodeId);
      pseudoOrigins.set(pseudo.nodeId, node.nodeId);
      if (closed || closedSlot) closedPseudos.add(pseudo.nodeId);
    }
    const nextParent = node.nodeType === 1 ? node.nodeId : parentId;
    for (const child of node.children ?? []) walk(child, closed, isMarked, slotted, closedSlot, nextParent);
    for (const root of node.shadowRoots ?? []) walk(root, closed || `${root.shadowRootType ?? ''}`.toLowerCase() === 'closed', isMarked, slotted, closedSlot, nextParent);
  };
  walk(got.root, false, false, false, false);
  const quadBox = quad => {
    if (!Array.isArray(quad) || quad.length !== 8) return null;
    const xs = [quad[0], quad[2], quad[4], quad[6]], ys = [quad[1], quad[3], quad[5], quad[7]];
    return { x: Math.min(...xs), y: Math.min(...ys), width: Math.max(...xs) - Math.min(...xs), height: Math.max(...ys) - Math.min(...ys) };
  };
  let placed = 0;
  const place = async (ids, method) => {
    const boxes = [];
    for (const nodeId of ids) {
      for (let at = nodeId, hops = 0; ;) {
        if (placed >= 200) return null;
        placed += 1;
        const model = await session.probe(method, { nodeId: at });
        if (model === LATE) return LATE;
        if (model === null) return null;
        if (typeof model.refused === 'string') {
          if (!/could not compute (?:box model|content quads)/iu.test(model.refused)) return null;
          if (!pseudoOrigins.has(nodeId)) break; // Ordinary marked elements/text keep their no-layout behaviour.
          const next = at === nodeId ? pseudoOrigins.get(nodeId) : parents.get(at);
          if (next == null) break; // Every element of the chain has no layout (for example, display:none).
          // Probe the origin and at most eight ancestors, following slots and crossing roots to their hosts.
          // An unfinished chain (or a cycle) is not evidence that no text paints; keep both bounds fail-closed.
          if (hops >= 9) return null;
          at = next;
          hops += 1;
          continue;
        }
        // Computable quads prove rendering, not a bound on generated text (even with the pseudo's own box).
        if (closedPseudos.has(nodeId)) return null;
        const quads = method === 'DOM.getBoxModel' ? [model?.model?.border] : (Array.isArray(model?.quads) ? model.quads : []);
        for (const quad of quads) {
          const box = quadBox(quad);
          if (box === null) return null;
          if (box.width > 0 && box.height > 0) boxes.push(box);
        }
        break;
      }
    }
    return boxes;
  };
  const tooMany = controls.length + frames.length + markedNodes.length > 200;
  const boxes = tooMany ? null : await place(controls, 'DOM.getBoxModel');
  if (boxes === LATE) return LATE;
  const markedBoxes = boxes === null ? null : await place(markedNodes, 'DOM.getContentQuads');
  if (markedBoxes === LATE) return LATE;
  const placedFrames = markedBoxes === null ? null : await place(frames, 'DOM.getBoxModel');
  if (placedFrames === LATE) return LATE;
  return { boxes: [...(boxes ?? []), ...(markedBoxes ?? [])], frames: placedFrames ?? [],
    cut: boxes === null || markedBoxes === null || placedFrames === null || seen > 50_000 || tooMany };
}

// An 8-bit PNG (RGB or RGBA, no interlace) decoded here — the browser's own
// captures and canvases are such — to {width, height, bpp, data}; null for any
// other.
export function decodePng(buffer, deadlineAtMs = Infinity) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 33 || buffer.toString('latin1', 0, 8) !== '\x89PNG\r\n\x1a\n') return null;
  let at = 8, width = 0, height = 0, depth = 0, color = 0, interlace = 0;
  const idat = [];
  while (at + 8 <= buffer.length) {
    const length = buffer.readUInt32BE(at), type = buffer.toString('latin1', at + 4, at + 8);
    const data = buffer.subarray(at + 8, at + 8 + length);
    if (type === 'IHDR') { width = data.readUInt32BE(0); height = data.readUInt32BE(4); depth = data[8]; color = data[9]; interlace = data[12]; }
    else if (type === 'IDAT') idat.push(data);
    else if (type === 'IEND') break;
    at += 12 + length;
  }
  if (depth !== 8 || (color !== 2 && color !== 6) || interlace !== 0 || !(width > 0 && height > 0) || width * height > 16_000_000) return null;
  const bpp = color === 6 ? 4 : 3, stride = width * bpp;
  let raw;
  try { raw = inflateSync(Buffer.concat(idat), { maxOutputLength: (stride + 1) * height }); } catch { return null; }
  if (raw.length < (stride + 1) * height) return null;
  const out = Buffer.alloc(stride * height);
  for (let row = 0; row < height; row += 1) {
    if ((row & 63) === 0 && Date.now() >= deadlineAtMs) return LATE;
    const filter = raw[row * (stride + 1)];
    const src = row * (stride + 1) + 1, dst = row * stride, prev = dst - stride;
    for (let i = 0; i < stride; i += 1) {
      const x = raw[src + i];
      const a = i >= bpp ? out[dst + i - bpp] : 0, b = row > 0 ? out[prev + i] : 0, c = row > 0 && i >= bpp ? out[prev + i - bpp] : 0;
      let value;
      if (filter === 0) value = x;
      else if (filter === 1) value = x + a;
      else if (filter === 2) value = x + b;
      else if (filter === 3) value = x + ((a + b) >> 1);
      else if (filter === 4) { const pa = Math.abs(b - c), pb = Math.abs(a - c), pc = Math.abs(a + b - 2 * c); value = x + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c); }
      else return null;
      out[dst + i] = value & 0xff;
    }
  }
  return { width, height, bpp, data: out };
}
// Whether the clip's pixels (its content region) agree with the file's pixels
// rendered at that size: a pixel differs when every neighbour within one
// pixel of the file's differs from it by more than 40 in some channel; the
// file's transparent pixels are not compared. {compared, differing, run}:
// the longest line of differing pixels along a row or a column.
export function pixelsAgree(clip, file, region, { exact = false, deadlineAtMs = Infinity } = {}) {
  const { x: ox, y: oy, width: w, height: h } = region;
  if (file.width !== w || file.height !== h || ox < 0 || oy < 0 || ox + w > clip.width || oy + h > clip.height) return null;
  // Shown at its own size, the page and the canvas decode the same pixels (measured: a channel differs by 1 at
  // most), so every pixel must agree with ITS OWN counterpart within 2 (no reach: an erased detail beside a like
  // pixel is seen). Shown scaled, the two resample apart by up to ~32 (measured on noise) with a sub-pixel phase of
  // their own, so a pixel agrees when a pixel within one pixel of it in the other image is within 40 in every
  // channel, checked in both directions — and, since that reach would let a detail be deleted beside a like pixel,
  // every 3×3 block's mean absolute difference must stay within 26 per channel (measured noise: 22 at most; one
  // pixel changed by 255 moves a block's mean by 28). A translucent file pixel is compared within the range its
  // transparency leaves to the page (bound + 255 − alpha); a fully transparent one is not compared.
  // Too small for a block (under 3 px either way), a scaled image is compared pixel for pixel with no reach.
  const tiny = w < 3 || h < 3;
  const bound = exact ? 2 : 40, reach = exact || tiny ? 0 : 1, blockBound = 26;
  const alphaOf = (fx, fy) => (file.bpp === 4 ? file.data[(fy * w + fx) * 4 + 3] : 255);
  const within = (c, f, extra) => Math.abs(clip.data[c] - file.data[f]) <= bound + extra && Math.abs(clip.data[c + 1] - file.data[f + 1]) <= bound + extra && Math.abs(clip.data[c + 2] - file.data[f + 2]) <= bound + extra;
  let compared = 0, opaque = 0, differing = 0, run = 0;
  const columns = new Int32Array(w);
  const diffs = exact || tiny ? null : new Float32Array(w * h * 3);
  for (let y = 0; y < h; y += 1) {
    if ((y & 31) === 0 && Date.now() >= deadlineAtMs) return LATE;
    let rowRun = 0;
    for (let x = 0; x < w; x += 1) {
      const alpha = alphaOf(x, y);
      if (alpha === 0) { rowRun = 0; columns[x] = 0; continue; }
      compared += 1;
      if (alpha >= 250) opaque += 1;
      const c = ((oy + y) * clip.width + (ox + x)) * clip.bpp, f = (y * w + x) * file.bpp;
      const slack = 255 - alpha;
      if (diffs !== null) for (let k = 0; k < 3; k += 1) diffs[(y * w + x) * 3 + k] = Math.max(0, Math.abs(clip.data[c + k] - file.data[f + k]) - slack);
      // The captured pixel against the file's neighbourhood, and the file's pixel against the capture's.
      let captured = false, kept = false;
      for (let dy = -reach; dy <= reach && !(captured && kept); dy += 1) for (let dx = -reach; dx <= reach && !(captured && kept); dx += 1) {
        const nx = x + dx, ny = y + dy;
        if (nx < 0 || ny < 0 || nx >= w || ny >= h) continue;
        const na = alphaOf(nx, ny);
        if (!captured && na > 0 && within(c, (ny * w + nx) * file.bpp, 255 - na)) captured = true;
        if (!kept && within(((oy + ny) * clip.width + (ox + nx)) * clip.bpp, f, slack)) kept = true;
      }
      if (captured && kept) { rowRun = 0; columns[x] = 0; continue; }
      differing += 1; rowRun += 1; columns[x] += 1; run = Math.max(run, rowRun, columns[x]);
    }
  }
  // Every 3×3 block's mean absolute difference, per channel, within the bound.
  let blockMax = 0;
  if (diffs !== null && differing === 0) {
    for (let y = 1; y < h - 1; y += 1) for (let x = 1; x < w - 1; x += 1) for (let k = 0; k < 3; k += 1) {
      if (x === 1 && k === 0 && (y & 31) === 0 && Date.now() >= deadlineAtMs) return LATE;
      let sum = 0;
      for (let dy = -1; dy <= 1; dy += 1) for (let dx = -1; dx <= 1; dx += 1) sum += diffs[((y + dy) * w + (x + dx)) * 3 + k];
      blockMax = Math.max(blockMax, sum / 9);
    }
    if (blockMax > blockBound) { differing += 1; run = Math.max(run, 1); }
  }
  return { compared, opaque, differing, run, blockMax: Math.round(blockMax * 10) / 10 };
}

// The document's own copy of the shown source, never a fetch: a data: source
// decoded in place; else the response retained for exactly that source, its
// body read on demand. {bytes}, or {why} when there is none.
// A data: payload as the browser reads it, counted before anything is built: the escapes decoded byte for byte on
// the fly; a base64 body by the forgiving rules (whitespace dropped, only the alphabet, padding at the end alone), its
// decoded size floor(alphabet × 6 / 8); refused over the cap by that exact count; decoded in one linear pass into a
// preallocated buffer, the clock checked every 64 KiB.
function dataPayload(head, payload, deadlineAtMs) {
  const hex = code => (code >= 48 && code <= 57 ? code - 48 : code >= 65 && code <= 70 ? code - 55 : code >= 97 && code <= 102 ? code - 87 : -1);
  const base64 = /;base64$/iu.test(head);
  const length = payload.length;
  // The decoded bytes, one at a time (an escape, else the character's own UTF-8 bytes).
  const bytesOf = function* () {
    for (let at = 0; at < length; at += 1) {
      if ((at & 0xffff) === 0 && Date.now() >= deadlineAtMs) { yield LATE; return; }
      const code = payload.charCodeAt(at);
      if (code === 37 && at + 2 < length && hex(payload.charCodeAt(at + 1)) >= 0 && hex(payload.charCodeAt(at + 2)) >= 0) { yield hex(payload.charCodeAt(at + 1)) * 16 + hex(payload.charCodeAt(at + 2)); at += 2; }
      else if (code < 0x80) yield code;
      else { for (const byte of Buffer.from(String.fromCodePoint(payload.codePointAt(at)), 'utf8')) yield byte; if (payload.codePointAt(at) > 0xffff) at += 1; }
    }
  };
  if (!base64) {
    let count = 0;
    for (const byte of bytesOf()) { if (byte === LATE) return { late: true }; void byte; count += 1; }
    if (count > IMAGE_MAX_BYTES) return { why: `its file is over 2 MiB (${count} bytes)` };
    const out = Buffer.allocUnsafe(count); let at = 0;
    for (const byte of bytesOf()) { if (byte === LATE) return { late: true }; out[at] = byte; at += 1; }
    return { bytes: out };
  }
  const ALPHABET = byte => (byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) || (byte >= 48 && byte <= 57) || byte === 43 || byte === 47;
  const SPACE = byte => byte === 9 || byte === 10 || byte === 12 || byte === 13 || byte === 32;
  let alphabet = 0, padding = 0, bad = false;
  for (const byte of bytesOf()) {
    if (byte === LATE) return { late: true };
    if (SPACE(byte)) continue;
    if (byte === 61) { padding += 1; continue; }
    if (!ALPHABET(byte) || padding > 0) { bad = true; break; }
    alphabet += 1;
  }
  if (bad || padding > 2 || (padding > 0 && (alphabet + padding) % 4 !== 0) || alphabet % 4 === 1) return { why: 'its data: source could not be read' };
  const count = Math.floor(alphabet * 6 / 8);
  if (count > IMAGE_MAX_BYTES) return { why: `its file is over 2 MiB (${count} bytes)` };
  const text = Buffer.allocUnsafe(alphabet); let at = 0;
  for (const byte of bytesOf()) { if (byte === LATE) return { late: true }; if (ALPHABET(byte)) { text[at] = byte; at += 1; } }
  return { bytes: Buffer.from(text.toString('latin1'), 'base64') };
}
// The store's key for a source: its URL without a fragment (the driver keeps responses by the request's URL, which
// never carries one).
const storeKey = source => source.replace(/#.*$/su, '');

// The document's own copy of the shown source, never a fetch: a data: source
// decoded in place; else the response retained for exactly that source, its
// body read on demand. {bytes}, or {why} when there is none.
export async function originalBytes({ source, responseFor, deadlineAtMs = Infinity }) {
  if (!source) return { why: 'it has no file of its own' };
  if (/^data:/iu.test(source)) {
    const hashAt = source.indexOf('#');
    const body = hashAt >= 0 ? source.slice(0, hashAt) : source;
    const comma = body.indexOf(',');
    if (comma < 0) return { why: 'its data: source holds nothing' };
    try { return dataPayload(body.slice(5, comma), body.slice(comma + 1), deadlineAtMs); } catch { return { why: 'its data: source could not be read' }; }
  }
  if (typeof responseFor !== 'function') return { why: 'this page keeps no copy the browser can give' };
  let held = null;
  try { held = responseFor(storeKey(source)) ?? null; } catch { held = null; }
  if (held === null) return { why: 'the browser no longer holds its file' };
  if (held.ambiguous === true) return { why: 'the page loaded that file more than once' };
  if (held.overflow === true) return { why: 'the page loaded more files than are kept' };
  const response = held.response ?? held;
  const body = await by(Promise.resolve().then(() => response.body()), deadlineAtMs);
  if (body === LATE) return { late: true };
  if (!Buffer.isBuffer(body) || body.length === 0) return { why: 'the browser no longer holds its file' };
  return { bytes: body, response };
}

// The file against the page: the clip captured of the element's box, and the file rendered at the content box's
// size in the page's own world, decoded here and compared over the content region. true when they agree; a reason
// when they do not or the comparison could not run; LATE past the deadline.
async function sameAsShown({ first, file, clipTaken, deadlineAtMs, renderFile }) {
  const { natural, painted, content } = first.element;
  const clipAt = clipTaken.at;
  if (natural === null || !(natural[0] > 0 && natural[1] > 0)) return 'its size could not be read';
  if (Date.now() >= deadlineAtMs) return LATE;
  const clip = decodePng(clipTaken.bytes, deadlineAtMs);
  if (clip === LATE) return LATE;
  if (clip === null) return 'the page\'s picture of it could not be read';
  // The rect the file is painted into (letterboxed under contain, the content box under fill), within the clip.
  const shown = painted ?? content;
  const region = { x: Math.round(shown.x) - clipAt.x, y: Math.round(shown.y) - clipAt.y, width: Math.round(shown.width), height: Math.round(shown.height) };
  if (!(region.width > 0 && region.height > 0) || region.width * region.height > 4_000_000) return 'its shown size could not be read';
  // Exact where the page paints the file pixel for pixel: its own size (the page snaps an image to whole pixels;
  // the one-pixel neighbour rule absorbs where that snap lands).
  const exact = region.width === file.kind.width && region.height === file.kind.height;
  if (typeof renderFile !== 'function') return 'its file could not be rendered';
  const rendered = await by(Promise.resolve().then(() => renderFile({ base64: file.bytes.toString('base64'), contentType: file.kind.contentType, width: region.width, height: region.height })), deadlineAtMs);
  if (rendered === LATE) return LATE;
  const dataUrl = typeof rendered === 'string' ? rendered : rendered?.dataUrl;
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/png;base64,')) return 'its file could not be rendered';
  if (Date.now() >= deadlineAtMs) return LATE;
  const fileAsShown = decodePng(Buffer.from(dataUrl.slice('data:image/png;base64,'.length), 'base64'), deadlineAtMs);
  if (fileAsShown === LATE) return LATE;
  if (fileAsShown === null) return 'its file could not be rendered';
  // Compared where the page painted it, tried a pixel around only where that stays within the guarded rect (an
  // image with padding or a border has room; a bare one is compared where it is): no pixel outside that rect ever
  // stands in for one of the image's.
  if (Date.now() >= deadlineAtMs) return LATE;
  let best = null;
  for (let dy = -1; dy <= 1 && !(best && best.differing === 0); dy += 1) for (let dx = -1; dx <= 1; dx += 1) {
    const at = { ...region, x: region.x + dx, y: region.y + dy };
    if (at.x < 0 || at.y < 0 || at.x + at.width > clip.width || at.y + at.height > clip.height) continue;
    const result = pixelsAgree(clip, fileAsShown, at, { exact, deadlineAtMs });
    if (result === LATE) return LATE;
    if (result === null) continue;
    if (best === null || result.differing < best.differing) best = result;
    if (best.differing === 0) break;
  }
  if (best === null) return 'its shown size could not be read';
  if (best.differing > 0) return 'the page shows it differently from its file';
  // What shows there must be the file's own: at least half the painted rect its opaque pixels (a spacer under a
  // CSS sprite, a watermark over a photo, show the page, not the file).
  if (best.opaque * 2 < region.width * region.height) return 'its file is mostly transparent: what shows there is the page, not its file';
  return true;
}

// `openScene({checkKey, byCheckName})`: the caller's one read of the page in its own world — `{ raw, readPinned(key, argument),
// renderFile({base64, contentType, width, height}), release() }`: the scene as imageSceneRead/imageSceneHold answer
// it, a read of the chosen element by its key (the runtime's imagePinnedRead through the hold; the account lane's
// imageHeldRead on the handle), the file rendered at a size in that world (a data: PNG, or null), and the release of
// what was held. `responseFor(url)`: null, {response}, {ambiguous: true} or {overflow: true}.
// EDGEFRAMES F2 (R15): the covers a runtime read for the image op about to run on a page (its own protocol page), taken
// once by captureImage. (A runtime sets them before the call, so the call's own registered arguments stay as they were.)
export const PENDING_IMAGE_COVERS = new WeakMap();

export async function captureImage({ page, protocolPage = page, words = '', pick = null, path = null, pathGiven = true, stateRoot = null, bytes: wantBytes = false,
  deadlineAtMs, fail, openScene, original = false, extensionByType = false, responseFor = null, covers: given = null }) {
  let covers = given;
  if (covers === null && protocolPage && typeof protocolPage === 'object' && PENDING_IMAGE_COVERS.has(protocolPage)) {
    covers = PENDING_IMAGE_COVERS.get(protocolPage);
    PENDING_IMAGE_COVERS.delete(protocolPage);
  }
  if (!wantBytes) {
    const refused = checkPicturePath(path, { given: pathGiven, stateRoot });
    if (refused !== null) fail('input', refused);
    // A clip is a PNG: a given path says so before anything is asked of the page. An original's path carries its
    // kind; when the original is refused, its clip takes the path with .png in place of that kind.
    if (original !== true && pathGiven && !extensionByType && extname(path).toLowerCase() !== '.png') fail('input', 'image writes a PNG: name the path with .png');
    // An original's path names one of the kinds shipped, said before anything is asked of the page.
    if (original === true && pathGiven && !extensionByType && !['.png', '.jpg', '.jpeg', '.gif', '.webp'].includes(extname(path).toLowerCase())) fail('input', 'image original writes a JPEG, PNG, WebP or GIF: name the path with .jpg, .png, .webp or .gif');
  }
  const DEADLINE_SAID = 'the browser gave no picture of the image before the deadline';
  let wheeled = false, scrolledSeen = false;
  const late = () => { if (wheeled || scrolledSeen) throw Object.assign(new Error(DEADLINE_SAID), { afterWheel: true }); fail('failed', DEADLINE_SAID); };
  const asked = [...new Set(read(typeof words === 'string' ? words : '').split(' ').filter(Boolean))];
  const chosenPick = Number.isSafeInteger(pick) && pick >= 0 ? pick : null;
  // The scene, read in the caller's own world: a read that fails, answers
  // late, or answers no scene takes nothing.
  const checkRef = /^verification picture ([a-f0-9]{32})$/u.exec(read(words))?.[1];
  const asksCheck = read(words) === VERIFICATION_PICTURE || !!checkRef;
  const opening = typeof openScene === 'function' ? Promise.resolve().then(() => openScene({ checkKey: checkRef, byCheckName: asksCheck })) : Promise.resolve(null);
  const opened = await by(opening, deadlineAtMs);
  if (opened === LATE) { opening.then(late0 => late0?.release?.()).catch(() => {}); late(); }
  const scene = opened && typeof opened === 'object' ? sceneOf(opened.raw) : null;
  if (scene === null || typeof opened.readPinned !== 'function') { try { await opened?.release?.(); } catch { /* released or gone */ } fail('failed', 'the page could not be read for its images'); }
  const release = () => Promise.resolve().then(() => opened.release?.()).catch(() => {});
  // Wholly in view: within the view, and within what its clipping ancestors leave of it (a picture an ancestor cuts
  // is not shown whole: said, not taken).
  const inView = (box, view, clip = null) => box.x >= -1 && box.y >= -1 && box.x + box.width <= view.width + 1 && box.y + box.height <= view.height + 1
    && (clip === null || (box.x >= clip.x - 1 && box.y >= clip.y - 1 && box.x + box.width <= clip.x + clip.width + 1 && box.y + box.height <= clip.y + clip.height + 1));
  const { candidates } = scene;
  // F3 (23 Nov 2026, the fold's probe): the check's name means the typed check's picture only where the page has a
  // typed-check region (its picture found, its choices, or why it cannot be taken here); a ref always names a check.
  // With none, "verification picture" is any image's name like every other: an ordinary image whose own words say it
  // is taken by them, as describe lists it. With a region, the check's picture wins over an ordinary one of that name.
  const byCheckName = !!checkRef || (asksCheck && (scene.typedRegion || !!scene.typedError || scene.choices.length > 0));
  // An already named image keeps its own name for the pinned read. The full check
  // name also selects it, without creating a second image or changing the default pick.
  const choiceNames = scene.choices.map(choice => `${VERIFICATION_PICTURE} ${choice.ref}`);
  if (byCheckName && (scene.typedError || choiceNames.length)) {
    await release();
    const listed = scene.choices.map(choice => choice.label ? `${choice.label} (${choice.ref})` : choice.ref);
    return { picked: false, error: scene.typedError ?? `Choose a verification picture by ref: ${listed.join(', ')}`,
      available: choiceNames, choices: scene.choices };
  }
  // (No words: the largest PICTURE in view, as before; a surface is taken by its name.)
  const named = asked.length === 0 ? candidates.filter(candidate => candidate.surface !== true && inView(candidate.box, scene.view, candidate.clip))
    : imagesNamed(candidates, words, { byCheckName });
  let chosen = null;
  if (named.length === 0) chosen = null;
  else if (chosenPick !== null) chosen = named[chosenPick] ?? null;
  else if (asked.length === 0) chosen = largest(named);
  else {
    // The whole phrase said beats its words said apart, one in view beats
    // one out of it; the largest of those.
    const whole = named.filter(candidate => read(candidate.phrase).includes(read(words)) || (byCheckName && candidate.verificationPicture));
    const pool = whole.length > 0 ? whole : named;
    const shown = pool.filter(candidate => inView(candidate.box, scene.view, candidate.clip));
    chosen = largest(shown.length > 0 ? shown : pool);
  }
  if (chosen === null) {
    await release();
    const error = candidates.length === 0 ? 'no image with words is on the page'
      : asked.length === 0 ? 'no image is wholly in view'
      : chosenPick !== null ? `pick ${chosenPick} is past the ${named.length} image${named.length === 1 ? '' : 's'} the words name`
      : `no image says "${words}"`;
    return { picked: false, error, available: [...names(named.length > 0 ? named : candidates), ...choiceNames] };
  }
  const position = named.indexOf(chosen);
  const others = named.filter(candidate => candidate !== chosen);
  // The pinned element still says its words; a surface (POSITION, 0.10.5 row 5) is held by itself, its name being
  // describe's (an accessible name the pinned read does not compose, or "<kind> <n>"), so its words are not read again.
  const samePhrase = element => chosen.surface === true || element.phrase === chosen.phrase;
  const name = byCheckName && chosen.verificationPicture ? VERIFICATION_PICTURE : short(chosen.phrase);
  const common = () => ({ image: name, pick: position, of: candidates.length, ...(others.length > 0 ? { others: names(others) } : {}) });
  const refusal = (error, extra = {}) => ({ picked: false, image: name, ...extra, error, available: names(named) });
  // The pinned image: read on the element itself from here on.
  const state = async ({ covered = false, decode = false } = {}) => pinnedOf(await by(Promise.resolve().then(() => opened.readPinned(chosen.key, { covered, ...(byCheckName ? { byCheckName: true } : {}), ...(decode ? { decode: true } : {}) })), deadlineAtMs));
  try {
  try {
  let now = await state();
  if (now === null) return refusal(`"${name}": the page changed while it was read`);
  if (!samePhrase(now.element) || !sameBox(now.element.box, chosen.box)) return refusal(`"${name}": the page changed while it was read`);
  // Brought into view where it is not wholly in it, as the scroll op moves
  // the page: the pointer rests in the image's scroller, the wheel turns
  // there; then read again on the element, settled.
  let scrolled = false;
  // EDGEFRAMES F2 (ATTACK-EDGE-FRAMES-BUILD ruling 4): where a value the broker filled is held or shown on this page, image
  // does not move the page itself: the covers were read for the view as it is, and a place below the fold has none yet.
  if (covers && !inView(now.element.box, now.view, now.element.clip)) {
    return refusal(`"${name}" is not wholly in view, and this page holds or shows a value the broker filled: scroll to it first`,
      { inView: false, code: 'image_scroll_first', next: `Scroll to it first (scroll {"to":${JSON.stringify(name)}}), then take image again: while the page holds or shows a value the broker filled, image takes a picture only of what is already in view.` });
  }
  if (!inView(now.element.box, now.view, now.element.clip)) {
    const mouse = page?.mouse ?? protocolPage?.mouse ?? null;
    if (!mouse) return refusal(`"${name}" is not wholly in view: scroll to it first`, { inView: false });
    const before = now.element.box, scrollBefore = now.scroll;
    // X3 (1.0.26): one wheel event moves a page at most about its view's height, however much is asked of it (Firefox:
    // 769 px of 2 032 at a height of 819), so the turns go on while each moves the image nearer and the deadline
    // allows, and stop at the first that moves it no nearer (the document's end, or a cut no wheel uncovers). Two
    // fixed turns reached a picture 1 600 px down only from a view higher than about 870 px (20 of 20 runs on each
    // release: above it always, below it never). Sixty-four turns bound a page that keeps its image receding. A page
    // just navigated to can swallow a whole first wheel, so one turn that moves nothing is tried again; the second
    // in a row that moves the image no nearer ends the turns.
    const outside = (b, v) => Math.max(0, -b.y, b.y + b.height - v.height, -b.x, b.x + b.width - v.width);
    let nearest = outside(before, now.view), still = 0;
    for (let turn = 0; turn < 64 && !inView(now.element.box, now.view, now.element.clip) && Date.now() + 400 < deadlineAtMs; turn += 1) {
      const { box } = now.element, { view } = now;
      const rect = now.element.scroller ?? { x: 0, y: 0, width: view.width, height: view.height };
      if (!(rect.width > 8 && rect.height > 8)) return refusal(`"${name}" is inside a panel that is not in view: scroll to it first`, { inView: false, ...(scrolledSeen ? { scrolled: true } : {}) });
      // The pointer on the image where any part of it is in view (its own scroller then takes the wheel), else at
      // the point of the scroller's visible rect nearest the image.
      const seen = { x: Math.max(box.x, rect.x), y: Math.max(box.y, rect.y), right: Math.min(box.x + box.width, rect.x + rect.width), bottom: Math.min(box.y + box.height, rect.y + rect.height) };
      // (Well inside the rect: a scrollbar lives at its edge, and a wheel over one turns nothing.)
      const edge = Math.max(4, Math.min(24, rect.width / 4, rect.height / 4));
      const aim = seen.right - seen.x > 4 && seen.bottom - seen.y > 4 ? { x: (seen.x + seen.right) / 2, y: (seen.y + seen.bottom) / 2 }
        : { x: Math.min(rect.x + rect.width - edge, Math.max(rect.x + edge, box.x + box.width / 2)), y: Math.min(rect.y + rect.height - edge, Math.max(rect.y + edge, box.y + box.height / 2)) };
      const dy = box.height > rect.height - 16 ? box.y - rect.y - 8 : box.y + box.height / 2 - (rect.y + rect.height / 2);
      const dx = box.width > rect.width - 16 ? box.x - rect.x - 8 : box.x + box.width / 2 - (rect.x + rect.width / 2);
      const sideways = !(box.x >= rect.x - 1 && box.x + box.width <= rect.x + rect.width + 1);
      const wheelX = sideways && Math.abs(dx) >= 2 ? Math.round(dx) : 0, wheelY = Math.abs(dy) >= 2 ? Math.round(dy) : 0;
      const turnAt = Date.now();
      // Nothing left to turn (an image taller than the view already at its top; a cut no wheel uncovers): no input.
      if (wheelX === 0 && wheelY === 0) break;
      wheeled = true;
      const moving = Promise.resolve().then(async () => {
        await mouse.move(aim.x, aim.y, { steps: 2 });
        await mouse.wheel(wheelX, wheelY);
      });
      if ((await by(moving, deadlineAtMs)) === LATE) late();
      // The wheel's move may be smooth (a browser's own animation): wait for the box to move at all (up to 600 ms),
      // then for it to rest (two reads 120 ms apart agree).
      let settled = null;
      for (const until = Math.min(deadlineAtMs - 200, Date.now() + 600); ;) {
        await sleep(80);
        const again = await state();
        if (again === null || !samePhrase(again.element)) return refusal(`"${name}": the page changed while it was brought into view`, { scrolled: true });
        if (Math.abs(again.scroll.x - scrollBefore.x) >= 0.5 || Math.abs(again.scroll.y - scrollBefore.y) >= 0.5 || !sameBox(again.element.box, before)) scrolledSeen = true;
        settled = again;
        if (!sameBox(again.element.box, box) || Date.now() >= until) break;
      }
      let rested = false;
      for (let settle = 0; settle < 3 && Date.now() + 120 < deadlineAtMs; settle += 1) {
        await sleep(120);
        const again = await state();
        if (again === null || !samePhrase(again.element)) return refusal(`"${name}": the page changed while it was brought into view`, { scrolled: true });
        rested = sameBox(settled.element.box, again.element.box);
        settled = again;
        if (rested) break;
      }
      if (!rested) return refusal(`"${name}": the page kept moving while it was brought into view`, { scrolled: true });
      now = settled;
      const reached = outside(now.element.box, now.view);
      if (reached < nearest) { nearest = reached; still = 0; } else if (++still >= 2) break;
    }
    scrolled = scrolledSeen || !sameBox(before, now.element.box) || Math.abs(now.scroll.x - scrollBefore.x) >= 0.5 || Math.abs(now.scroll.y - scrollBefore.y) >= 0.5;
    if (!inView(now.element.box, now.view, now.element.clip)) { return refusal(`"${name}" does not fit in the view`, { inView: false, ...(scrolled ? { scrolled: true } : {}) }); }
  }
  const said = scrolled ? { scrolled: true } : {};
  // Ready: an img is pictured only once the page has its whole file and has decoded it — a pending, progressive or
  // broken image never is. Waited for on the element, up to 3 s within the op's bound.
  if (now.element.img) {
    const readyBy = Math.min(Date.now() + 3000, deadlineAtMs - 1500);
    for (;;) {
      const { complete, decoded } = now.element;
      if (complete && decoded !== null && decoded.done) {
        if (decoded.ok) break;
        return refusal(`"${name}": the page could not load its file, so it is not taken`, said);
      }
      if (Date.now() >= readyBy) return refusal(`"${name}" has not finished loading, so it is not taken`, said);
      if (!(complete && decoded === null)) await sleep(80);
      const again = await state({ decode: complete && decoded === null });
      if (again === null || !samePhrase(again.element)) return refusal(`"${name}": the page changed while it was read`, said);
      now = again;
    }
  }
  // INTEG29 fix 4: shown below full opacity — a fade the page runs as it shows the picture (a lazy loader's "loaded"
  // class) is waited out on the element, up to 3 s within the op's bound, until two reads 80 ms apart agree and no
  // opacity animation is running or pending; a picture that stays faint is then judged by the guards as ever.
  if (now.element.opacity < 1 || now.element.fading) {
    const fadeBy = Math.min(Date.now() + 3000, deadlineAtMs - 1500);
    for (let previous = now.element.opacity; Date.now() < fadeBy;) {
      await sleep(80);
      const again = await state();
      if (again === null || !samePhrase(again.element)) return refusal(`"${name}": the page changed while it was read`, said);
      now = again;
      if (!again.element.fading && Math.abs(again.element.opacity - previous) < 0.01) break;
      previous = again.element.opacity;
    }
  }
  const deliver = (buffer, kind, extra, clipFallback = false) => {
    if (Date.now() >= deadlineAtMs) late();
    if (wantBytes) return { picked: true, bytes: buffer, contentType: kind.contentType, width: kind.width, height: kind.height, ...extra, ...said, ...common() };
    let target = path;
    const given = extname(path).toLowerCase();
    const fits = kind.extension === '.jpg' ? ['.jpg', '.jpeg'].includes(given) : given === kind.extension;
    // After a wheel turned, a failure here is a refusal that says the page scrolled.
    const refuse = message => { if (scrolled) throw Object.assign(new Error(message), { afterWheel: true, said: message }); fail('input', message); };
    if (extensionByType || (!fits && clipFallback)) target = path.slice(0, path.length - extname(path).length) + kind.extension;
    else if (!fits) refuse(`image original writes ${kind.contentType}: name the path with ${kind.extension}`);
    if (target !== path && existsSync(target)) refuse('image will not write over an existing file');
    try { writeNewFile(target, buffer); } catch (error) { refuse(error.code === 'EEXIST' ? 'image will not write over an existing file' : `image could not write the file (${error.code ?? 'error'})`); }
    return { picked: true, path: target, width: kind.width, height: kind.height, ...extra, ...said, ...common() };
  };
  // The capture: the image's box on whole pixels — its corner where the page snaps an image to the pixel grid
  // (rounded), its size whole; nothing of a neighbour's row. What the guards judge is this rect.
  const captureRect = box => ({ x: Math.max(0, Math.round(box.x)), y: Math.max(0, Math.round(box.y)), width: Math.ceil(box.width), height: Math.ceil(box.height) });
  // Every guard on an agreed state: the picture (file or clip) is taken
  // between two reads that must agree; then judged.
  let session = null;
  const guards = (agreed, deep) => {
    const rect = captureRect(agreed.element.box);
    // EDGEFRAMES F2 (R15): where a box the broker filled holds its value on this page, a data: or blob: picture of the
    // document that holds it (the page may draw the value there) is not taken, file or clip; nor is a clip that meets a
    // place holding or showing the value (browser-kernel-shot-cover.mjs).
    if (covers) {
      if (covers.holds && /^(?:data|blob):/iu.test(`${agreed.element.source ?? ''}`)) return refusal(`"${name}" is a data: or blob: picture on a page that holds a value the broker filled (the page may draw that value there), so it is not taken`, { ...said, code: 'image_value_drawn' });
      if (covers.rects.some(box => meets(rect, box))) return refusal(`"${name}" meets a place on the page that holds or shows a value the broker filled, so it is not taken`, { ...said, code: 'image_value_shown' });
    }
    if (agreed.fields.cut || agreed.uninspected.cut || deep.cut) return refusal(`"${name}": the page has more fields or elements than can be checked, so it is not taken`, said);
    if (agreed.fields.boxes.some(field => meets(rect, field)) || deep.boxes.some(field => meets(rect, field))) return refusal(`"${name}" meets a protected field, so it is not taken`, said);
    // INTEG29 fix 4: the image itself marked, or under a mark on its composed chain — the clip and the original alike.
    if (agreed.element.marked) return refusal(`"${name}" is marked private on the page, so it is not taken`, said);
    // A custom host without an open root is uninspected where no trusted inspection ran (the account lane); where
    // it ran, its closed roots' controls were placed by it, and only frames stay uninspected.
    if (agreed.uninspected.boxes.some(box => (session === null || !box.host) && meets(rect, box)) || (deep.frames ?? []).some(box => meets(rect, box))) return refusal(`"${name}" meets content that cannot be checked (a frame or a closed shadow root), so it is not taken`, said);
    if (agreed.element.hits.field) return refusal(`"${name}": a protected field lies over it, so it is not taken`, said);
    if (agreed.element.hits.uninspected || (session === null && agreed.element.hits.host)) return refusal(`"${name}": something that cannot be checked lies over it (a frame or a closed shadow root), so it is not taken`, said);
    // A marked pseudo-element that says something: placed on Chrome by the inspection (deep), so refused page-wide only
    // where none ran (the account lane: stated, fail closed).
    if (agreed.fields.unplaced || (agreed.fields.pseudo && session === null)) return refusal(`"${name}": marked content on the page cannot be placed, so it is not taken`, said);
    if (agreed.element.img && !(agreed.element.complete && agreed.element.decoded?.ok === true)) return refusal(`"${name}": the page changed while the picture was taken`, said);
    if (agreed.element.fading) return refusal(`"${name}": the page changed while the picture was taken`, said);
    if (agreed.element.opacity < 0.5) return refusal(`"${name}" is not shown (it is transparent on the page), so it is not taken`, said);
    if (agreed.element.covers.cut) return refusal(`"${name}": too many pictures lie over it to check, so it is not taken`, said);
    if (agreed.element.covers.share > 0.5) return refusal(`"${name}": another picture may lie over it${agreed.element.covers.name ? ` ("${agreed.element.covers.name}")` : ''}, so it is not taken`, said);
    return null;
  };
  const opened0 = await protocolSession(protocolPage, deadlineAtMs);
  session = opened0 === NOT_OFFERED ? null : opened0;
  try {
    // Chrome: the protected controls of closed shadow roots too, by trusted inspection, at each sample; a browser
    // that offers the protocol but gave no session, or a read that fails, refuses (the account lane offers none:
    // its stated limit).
    if (opened0 === null) return refusal(`"${name}": the page's fields could not be read, so it is not taken`, said);
    const inspect = async () => {
      const deep = session === null ? { boxes: [], frames: [], cut: false } : await closedRootFields(session);
      if (deep === LATE) late();
      return deep;
    };
    const sameDeep = (a, b) => a.cut === b.cut && sameBoxes(a.boxes, b.boxes) && sameBoxes(a.frames ?? [], b.frames ?? []);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const deep = await inspect();
      if (deep === null) return refusal(`"${name}": the page's fields could not be read, so it is not taken`, said);
      // The state before: with the overlap walk for an original.
      const first = await state({ covered: original === true });
      if (first === null || !samePhrase(first.element)) return refusal(`"${name}": the page changed while the picture was taken`, said);
      if (!inView(first.element.box, first.view, first.element.clip)) return refusal(`"${name}" does not fit in the view`, { inView: false, ...said });
      const early = guards(first, deep);
      if (early !== null) return early;
      // The file itself, where it is asked for and the rules admit it; else
      // the rendered clip, said with why.
      let why = null;
      let file = null;
      if (original === true) {
        const { element } = first;
        if (element.guarded) why = 'it shares a form, dialog or section with a protected field';
        else if (element.hidden.length > 0) why = `the page shows only part of it (${element.hidden.join(', ')})`;
        else if (element.coveredCut) why = 'the page has more elements than can be checked';
        else if (element.covered || element.hits.overlaid || element.hits.host) why = 'something lies over it';
        else if (element.dataLength !== null) why = 'its data: source is too long to read here';
        else if (element.natural === null || !(element.natural[0] > 0 && element.natural[1] > 0)) why = 'it has no file of its own';
        else {
          const got = await originalBytes({ source: element.source, responseFor, deadlineAtMs });
          if (got.late) late();
          if (got.why) why = got.why;
          else if (got.bytes.length > IMAGE_MAX_BYTES) why = `its file is over 2 MiB (${got.bytes.length} bytes)`;
          else {
            const kind = sniffImage(got.bytes);
            const aspect = element.natural[0] / element.natural[1];
            if (kind === null) why = 'its file is not a JPEG, PNG, WebP or GIF';
            else if (kind.named) why = `its file is ${kind.named}, a kind the chat cannot show (a JPEG, PNG, WebP or GIF is shipped)`;
            else if (!(kind.width > 0 && kind.height > 0)) why = 'its size could not be read from its file';
            else if (kind.width * kind.height > 16_000_000) why = 'its file is larger than can be compared';
            else if (Math.abs(kind.width / kind.height - aspect) / aspect > 0.01) why = 'its file is not the picture the page shows';
            else file = { bytes: got.bytes, kind, response: got.response ?? null };
          }
        }
      }
      const takeClip = async state0 => {
        const clip = captureRect(state0.element.box);
        let picture = null;
        if (session !== null) {
          const metrics = await session.send('Page.getLayoutMetrics');
          if (metrics === LATE) return LATE;
          picture = await boxPicture(session, metrics, clip);
          if (picture === LATE) return LATE;
        }
        if (picture === null) {
          const shot = await by(page.screenshot({ type: 'png', clip, caret: 'initial', animations: 'allow', scale: 'css',
            timeout: Math.max(1, deadlineAtMs - Date.now()) }), deadlineAtMs);
          if (shot === LATE || !shot) return LATE;
          picture = shot;
        }
        return { bytes: picture, kind: { contentType: 'image/png', extension: '.png', width: clip.width, height: clip.height }, clip: true, at: clip };
      };
      // The clip is always taken: the answer, or the fallback, and for an original the proof the file is compared
      // against — the guarded rect itself, nothing beside it. For an original a second capture of the same rect must
      // equal the first byte for byte: the frame is static (no scroll animation, no transition under it), so the
      // pixels compared are the pixels shown.
      const clipTaken = await takeClip(first);
      if (clipTaken === LATE) late();
      if (file !== null) {
        await sleep(100);
        const again = await takeClip(first);
        if (again === LATE) late();
        if (!again.bytes.equals(clipTaken.bytes)) { why = 'the page was moving under it'; file = null; }
      }
      if (file === null) file = clipTaken;
      // The state after: the same, or the page was moving — the closed roots inspected again too.
      const second = await state({ covered: original === true });
      const deepAfter = await inspect();
      if (second !== null && samePhrase(second.element) && agree(first, second) && deepAfter !== null && sameDeep(deep, deepAfter)) {
        const lateGuard = guards(second, deepAfter);
        if (lateGuard !== null) return lateGuard;
        if (Date.now() >= deadlineAtMs) late();
        if (!file.clip) {
          // The proof that the file is what the page shows: its pixels, rendered at the shown size in the page's
          // own world, against the clip captured between the same two reads.
          const shown = await sameAsShown({ first, file, clipTaken, deadlineAtMs, renderFile: opened.renderFile });
          if (shown === LATE) late();
          if (shown !== true) { why = typeof shown === 'string' ? shown : 'the page shows it differently from its file'; file = clipTaken; }
          // The store's word, asked again at delivery: the same response still held, the URL still loaded once.
          else if (!/^data:/iu.test(first.element.source ?? '')) {
            let held = null;
            try { held = typeof responseFor === 'function' ? responseFor(storeKey(first.element.source)) ?? null : null; } catch { held = null; }
            if (held === null) { why = 'the browser no longer holds its file'; file = clipTaken; }
            else if (held.ambiguous === true) { why = 'the page loaded that file more than once'; file = clipTaken; }
            else if (held.overflow === true) { why = 'the page loaded more files than are kept'; file = clipTaken; }
            else if ((held.response ?? held) !== file.response) { why = 'the page loaded that file again'; file = clipTaken; }
          }
        }
        if (file.clip && file.bytes.length > IMAGE_MAX_BYTES) return refusal(`"${name}": its picture is over 2 MiB (${file.bytes.length} bytes)`, said);
        const extra = file.clip ? (original === true && why !== null ? { original: false, why } : {}) : { original: true, contentType: file.kind.contentType };
        return deliver(file.bytes, file.kind, extra, file.clip === true && original === true);
      }
      if (attempt === 0 && Date.now() + 400 < deadlineAtMs) { await sleep(200); continue; }
      return refusal(`"${name}": the page changed while the picture was taken`, said);
    }
    return refusal(`"${name}": the page changed while the picture was taken`, said);
  } finally {
    session?.detach();
  }
  } catch (error) {
    // A deadline after the wheel turned: the page saw its scroll, and the answer says so.
    if (error?.afterWheel === true) return refusal(typeof error.said === 'string' ? error.said : `"${name}": ${DEADLINE_SAID}`, { scrolled: true });
    throw error;
  }
  } finally {
    await release();
  }
}
