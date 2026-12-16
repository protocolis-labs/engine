// EDGEFRAMES F2 (the routing seat, 2 Dec 2026; ATTACK-EDGE-FRAMES.md R11-R16): a picture of the page never shows a value
// the broker filled. While a value the broker filled this session is held anywhere on the page, every element that holds
// or shows it (its box, the page's own copies in text, values and attributes, in every frame) is covered in the picture
// after capture, and so are the canvases, SVG text and data:/blob: pictures of each document that holds it (a page draws
// copies there that no text search finds). Covers are uniform: the same pixels whatever the value. The page is never
// changed: everything is read in APC's isolated world of each document, nothing is styled or written there.
//
// Geometry (R14): rects in CSS px, read in each document, mapped through each frame's content box in its parent; a frame
// under a transform that is more than a move (a scale, a rotation) is covered whole. Rects are read before and after the
// capture: a cover that moved, or a covered element (or an ancestor, or a frame that holds it) with a running animation,
// refuses the picture with a closed code. A frame that cannot be read in time is covered whole.
//
// ATTACK-EDGE-FRAMES-BUILD rulings 1, 2 and 6 (2 Dec 2026): while the session holds values the broker filled, the page's
// copies of them (text, values, attributes; R12) are covered whether or not the filled box is still there (a box swapped
// for a span, a re-render, the next page); only what a document holding a live box draws (canvases, SVG text, data:/blob:
// pictures; R13) stays tied to that box. A profile number is also found in the reply scrub's wider spelling (up to three
// separators between digits). Copies inside closed shadow roots and the pseudo-elements of an element whose attribute holds
// a value are found by the protocol (DOM.describeNode pierce; a caller's `extra`), never by code in the page's world. With
// nothing found on the page, nothing is covered and the picture is as before.
//
// Residual (R16, said in help): a page that sends the value to another document by postMessage and draws it there (a
// canvas, an image) is not found; that is the destination's own deliberate act, and it holds the value anyway.
import { deflateSync } from 'node:zlib';
import { decodePng } from './browser-page-image.mjs';

export const COVER_CODES = Object.freeze({
  moving: 'screenshot_value_moving',
  unchecked: 'screenshot_value_unchecked',
  png: 'screenshot_cover_png_only',
  failed: 'screenshot_cover_failed',
  unknown: 'screenshot_value_unknown',
});
export const COVER_SAID = Object.freeze({
  moving: 'a place on the page that holds or shows a value the broker filled moved while the picture was taken, so no picture was returned',
  unchecked: 'the page is larger than can be checked for a value the broker filled, so no picture was taken',
  png: 'a picture with covered boxes is a PNG, so no picture was taken',
  failed: 'the picture could not be covered where it shows a value the broker filled, so it was not returned',
  unknown: 'the page holds a value the broker filled that APC cannot name again, so no picture was taken',
});
export const COVER_NEXT = Object.freeze({
  moving: 'A place on the page that holds or shows a value the broker filled moved or changed while the picture was taken (an animation, a page still settling, a zoom), so no picture is returned. Take it again once the page is still, or use describe or read for the page\'s words.',
  unchecked: 'The page is larger than can be checked for a value the broker filled (over 50,000 elements, more than 24 frames, or closed shadow roots too large to read), so no picture is taken: screenshot and image take no smaller part of such a page. Use describe or read for the page\'s words, or take the picture on a page that holds less.',
  png: 'A picture with covered boxes is written as a PNG: name the path with .png.',
  failed: 'The picture could not be covered where it shows a value the broker filled, so it is not returned. Use describe or read for the page\'s words.',
  unknown: 'This page holds a value the broker filled that APC cannot name again (the broker was locked since), so no picture is taken. Unlock the broker (brokerUnlock) and take the screenshot again, or use describe or read.',
});
const ELEMENT_BOUND = 50_000;
const FRAME_BOUND = 24;
const FRAME_READ_MS = 2_000;

// In APC's isolated world of one document: what holds or shows one of the values, and what to cover with it. Value-free
// answer: kinds and rects only. Self-contained (it is sent to the browser as source).
export const coverFactsInDocument = ({ values, runs = [], bound }) => {
  const view = [innerWidth, innerHeight];
  const escape = character => character.replace(/[.*+?^${}()|[\]\\/]/gu, '\\$&');
  // Re-attack R2-2: text and values are read normalised (NFKC: full-width digits; no invisible or zero-width characters;
  // every whitespace run, newlines too, one space). A value is its characters other than separators, case folded, with a
  // run of separators of any length (spaces, dashes, dots, slashes) allowed at each gap, never inside a longer word or
  // number. The same spelling as coverMatcher below.
  const normal = text => `${text}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ');
  const separator = /[\s\-\u2010-\u2015\u2212.\u00b7\u2022/\\]/u;
  const gap = '[\\s\\-\\u2010-\\u2015\\u2212.\\u00b7\\u2022/\\\\]*';
  const patterns = [];
  for (const value of (Array.isArray(values) ? values : []).filter(value => typeof value === 'string' && value.trim() !== '').slice(0, 64)) {
    const characters = [...normal(value).trim()].filter(character => !separator.test(character)).slice(0, 512);
    if (characters.length) patterns.push(new RegExp(`(?<![\\p{L}\\p{N}])${characters.map(escape).join(gap)}(?![\\p{L}\\p{N}])`, 'iu'));
  }
  // (Ruling 6a: a profile number's digit run as owner.mjs profileRunScrub masks it: up to three characters that are neither
  // a letter nor a digit between any two digits, touching no other digit.)
  for (const run of (Array.isArray(runs) ? runs : []).filter(value => typeof value === 'string' && /^\p{N}{2,512}$/u.test(value)).slice(0, 64)) {
    patterns.push(new RegExp(`(?<!\\p{N})${[...run].join('[^\\p{L}\\p{N}]{0,3}')}(?!\\p{N})`, 'u'));
  }
  const says = text => {
    if (patterns.length === 0 || typeof text !== 'string' || text === '') return false;
    const read = normal(text);
    return patterns.some(pattern => pattern.test(read));
  };
  // The boxes the broker wrote in this document (marked in APC's world at the write: apc-broker-browser-port.mjs).
  const filled = globalThis[Symbol.for('apc.edgeframes.brokerFilled')];
  const all = [];
  const roots = [document];
  let cut = false;
  for (let index = 0; index < roots.length && !cut; index += 1) {
    const walker = document.createTreeWalker(roots[index], NodeFilter.SHOW_ELEMENT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (all.length >= bound) { cut = true; break; }
      all.push(node);
      // (Re-check R3-1: past 512 open shadow roots the scan is not whole: said as cut, so the picture is unchecked.)
      if (node.shadowRoot) { if (roots.length < 512) roots.push(node.shadowRoot); else cut = true; }
    }
  }
  const rectsOf = target => [...target.getClientRects()].filter(rect => rect.width > 0 && rect.height > 0)
    .map(rect => [rect.left, rect.top, rect.width, rect.height]);
  const contentRects = element => { const range = document.createRange(); range.selectNodeContents(element); return rectsOf(range); };
  const items = new Map();
  const add = (element, kind, extra = []) => {
    if (items.has(element)) return;
    const rects = [...rectsOf(element), ...extra];
    if (rects.length) items.set(element, { kind, rects });
  };
  const skipped = new Set(['script', 'style', 'template', 'noscript', 'head', 'title', 'meta', 'link']);
  // R11: a box the broker filled that still holds a value (whatever the page made of it) is covered; it makes this
  // document one that holds a live value (R13).
  let live = 0;
  if (filled instanceof WeakSet) {
    for (const element of all) {
      if (!filled.has(element)) continue;
      const tag = element.localName;
      const held = tag === 'input' || tag === 'textarea' || tag === 'select' ? `${element.value ?? ''}` : element.isContentEditable ? `${element.textContent ?? ''}` : '';
      if (held === '') continue;
      live += 1;
      add(element, 'filled', tag === 'textarea' || element.isContentEditable ? contentRects(element) : []); // N5: an editable's text is not clipped to its box
    }
  }
  // R12: the page's own copies of a value the broker filled, in any element of any document.
  for (const element of all) {
    const tag = element.localName;
    if (skipped.has(tag) || items.has(element)) continue;
    if ((tag === 'input' || tag === 'textarea' || tag === 'select') && says(`${element.value ?? ''}`)) {
      add(element, 'value', tag === 'textarea' ? contentRects(element) : []);
      continue;
    }
    if (element.isContentEditable && !element.parentElement?.isContentEditable && says(element.innerText)) {
      add(element, 'value', contentRects(element));
      continue;
    }
    for (const attribute of element.attributes) {
      if (says(attribute.value)) { add(element, 'attribute'); break; }
    }
    // Text: a text node that says it, or a small element whose words, read together, say it (digits in spans of four).
    for (const child of element.childNodes) {
      if (child.nodeType === 3 && says(child.data)) { add(element, 'text', contentRects(element)); break; }
    }
    if (!items.has(element) && element.childElementCount > 0 && element.childElementCount <= 32) {
      const words = element.textContent;
      if (words.length <= 2048 && says(words) && ![...element.children].some(child => items.has(child))) add(element, 'text', contentRects(element));
    }
  }
  const holds = live > 0;
  if (holds) {
    // R13: what a document holding the value draws (canvases, SVG text, data: and blob: pictures) is covered whole.
    const drawn = value => /^(?:data|blob):/iu.test(`${value ?? ''}`.trim());
    for (const element of all) {
      const tag = element.localName;
      if (tag === 'canvas') add(element, 'canvas');
      else if ((tag === 'text' || tag === 'textPath') && element instanceof SVGElement) add(element, 'svg'); // (no namespace literal: no-site-literals)
      else if ((tag === 'img' && (drawn(element.currentSrc) || drawn(element.getAttribute('src'))))
        || (tag === 'image' && element instanceof SVGElement && drawn(element.getAttribute('href') ?? element.getAttribute('xlink:href')))
        || ((tag === 'video' || tag === 'source' || tag === 'object' || tag === 'embed') && drawn(element.currentSrc ?? element.getAttribute('src') ?? element.getAttribute('data')))
        || (tag === 'input' && `${element.type}`.toLowerCase() === 'image' && drawn(element.getAttribute('src')))) add(element, 'image');
    }
  }
  // R14: a covered element, or an ancestor of it, with a running (or pending) animation or transition.
  const animated = new Map();
  const animates = element => {
    for (let at = element, depth = 0; at && depth < 64; at = at.parentElement ?? at.getRootNode?.()?.host ?? null, depth += 1) {
      if (animated.has(at)) { if (animated.get(at)) return true; continue; }
      let running = false;
      try { running = at.getAnimations().some(animation => animation.playState === 'running' || animation.pending); } catch { running = false; }
      animated.set(at, running);
      if (running) return true;
    }
    return false;
  };
  const out = [];
  for (const [element, { kind, rects }] of items) out.push({ kind, rects, moving: animates(element) });
  return { items: out, holds, live, cut, view };
};

// ATTACK-EDGE-FRAMES-BUILD ruling 6a (and row AB6c): the digit runs a picture covers in the wider spelling (up to three
// separators between digits). The reply scrub's runs (a profile number's), and every value that is a number as typedSecretValues
// judges one (eight digits or more, three quarters of its letters and digits): a page may group an account or card number
// with " - " between groups. Covering more is the safe side for a picture.
export function coverRuns(values = [], runs = []) {
  const out = new Set((Array.isArray(runs) ? runs : []).filter(run => typeof run === 'string' && /^\p{N}+$/u.test(run)));
  for (const value of Array.isArray(values) ? values : []) {
    if (typeof value !== 'string') continue;
    const run = value.replace(/\D/gu, '');
    if (run.length >= 8 && run.length * 4 >= value.replace(/[\s\p{P}\p{S}]/gu, '').length * 3) out.add(run);
  }
  return [...out].slice(0, 64);
}

// The same spelling as coverFactsInDocument, for text read by the protocol (browser-kernel-closed-reads.mjs
// coverCopiesByProtocolOf): says(text) is true where a value (or a profile number's run) is said.
export function coverMatcher({ values = [], runs = [] } = {}) {
  const escape = character => character.replace(/[.*+?^${}()|[\]\\/]/gu, '\\$&');
  const normal = text => `${text}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ');
  const separator = /[\s\-\u2010-\u2015\u2212.\u00b7\u2022/\\]/u;
  const gap = '[\\s\\-\\u2010-\\u2015\\u2212.\\u00b7\\u2022/\\\\]*';
  const patterns = [];
  for (const value of (Array.isArray(values) ? values : []).filter(value => typeof value === 'string' && value.trim() !== '').slice(0, 64)) {
    const characters = [...normal(value).trim()].filter(character => !separator.test(character)).slice(0, 512);
    if (characters.length) patterns.push(new RegExp(`(?<![\\p{L}\\p{N}])${characters.map(escape).join(gap)}(?![\\p{L}\\p{N}])`, 'iu'));
  }
  for (const run of (Array.isArray(runs) ? runs : []).filter(value => typeof value === 'string' && /^\p{N}{2,512}$/u.test(value)).slice(0, 64)) {
    patterns.push(new RegExp(`(?<!\\p{N})${[...run].join('[^\\p{L}\\p{N}]{0,3}')}(?!\\p{N})`, 'u'));
  }
  return text => {
    if (patterns.length === 0 || typeof text !== 'string' || text === '') return false;
    const read = normal(text);
    return patterns.some(pattern => pattern.test(read));
  };
}

// In the parent's isolated world, on the frame's own element: where the frame's document is drawn (its content box), the
// element's own box, whether it (or an ancestor) is under more than a move, and whether it animates.
export const frameBoxInParent = element => {
  const rect = element.getBoundingClientRect();
  const style = getComputedStyle(element);
  const number = value => Number.parseFloat(value) || 0;
  const left = rect.left + element.clientLeft + number(style.paddingLeft), top = rect.top + element.clientTop + number(style.paddingTop);
  const width = Math.max(0, element.clientWidth - number(style.paddingLeft) - number(style.paddingRight));
  const height = Math.max(0, element.clientHeight - number(style.paddingTop) - number(style.paddingBottom));
  let transformed = false, moving = false;
  for (let at = element, depth = 0; at && depth < 64; at = at.parentElement ?? at.getRootNode?.()?.host ?? null, depth += 1) {
    const own = getComputedStyle(at);
    const matrix = own.transform;
    if (matrix && matrix !== 'none') {
      const parts = (/^matrix\(([^)]*)\)$/u.exec(matrix)?.[1] ?? '').split(',').map(Number);
      if (parts.length !== 6 || parts[0] !== 1 || parts[1] !== 0 || parts[2] !== 0 || parts[3] !== 1) transformed = true;
    }
    if ((own.scale && own.scale !== 'none') || (own.rotate && own.rotate !== 'none') || (own.zoom && own.zoom !== '1' && own.zoom !== 'normal')) transformed = true;
    try { if (at.getAnimations().some(animation => animation.playState === 'running' || animation.pending)) moving = true; } catch { /* none */ }
  }
  return { content: [left, top, width, height], box: [rect.left, rect.top, rect.width, rect.height], transformed, moving };
};

const bounded = (work, ms) => {
  let timer;
  const late = new Promise(resolve => { timer = setTimeout(() => resolve({ late: true }), Math.max(1, ms)); timer.unref?.(); });
  return Promise.race([Promise.resolve().then(work).then(value => ({ value }), () => ({ failed: true })), late])
    .finally(() => clearTimeout(timer));
};
const intersect = (a, b) => {
  const x = Math.max(a[0], b[0]), y = Math.max(a[1], b[1]);
  const right = Math.min(a[0] + a[2], b[0] + b[2]), bottom = Math.min(a[1] + a[3], b[1] + b[3]);
  return right > x && bottom > y ? [x, y, right - x, bottom - y] : null;
};

// The covers of the page as it is now, in the top document's CSS px: {covers:[{rect, kind}], counts, moving, cut, view,
// signature}. `page` is APC's isolated page (its frames evaluate in APC's world).
export async function planCovers({ page, values, runs = [], untilMs, extra = null }) {
  const main = page.mainFrame();
  const frames = page.frames();
  const remaining = () => Math.max(1, untilMs - Date.now());
  const children = frames.filter(frame => frame !== main && !frame.isDetached?.());
  let cut = children.length > FRAME_BOUND;
  const read = [main, ...children.slice(0, FRAME_BOUND)];
  const facts = new Map(await Promise.all(read.map(async frame => [frame,
    await bounded(() => frame.evaluate(coverFactsInDocument, { values, runs, bound: ELEMENT_BOUND }), frame === main ? remaining() : Math.min(FRAME_READ_MS, remaining()))])));
  // (Ruling 6b/6c: what the protocol finds in each read document: copies in closed shadow roots, and the pseudo-elements of
  // an element whose attribute holds a value; in that document's own CSS px. A document it cannot read in time adds
  // nothing, and is said as `cut` where anything else was found.)
  const protocol = typeof extra === 'function' ? new Map(await Promise.all(read.filter(frame => facts.get(frame)?.value).map(async frame => [frame,
    await bounded(() => extra(frame, Date.now() + (frame === main ? Math.min(FRAME_READ_MS * 2, remaining()) : Math.min(FRAME_READ_MS, remaining()))),
      frame === main ? Math.min(FRAME_READ_MS * 2, remaining()) : Math.min(FRAME_READ_MS, remaining()))]))) : new Map();
  let protocolCut = false;
  for (const [frame, result] of protocol) {
    const items = Array.isArray(result?.value) ? result.value : null;
    if (items === null) { protocolCut = true; continue; }
    if (items.length) facts.get(frame).value.items.push(...items.map(item => ({ kind: item.kind, rects: item.rects, moving: false })));
  }
  const mainFacts = facts.get(main);
  if (!mainFacts?.value) return { failed: true };
  const boxes = new Map(await Promise.all(read.filter(frame => frame !== main).map(async frame => [frame,
    await bounded(async () => {
      const owner = await frame.frameElement();
      try { return await owner.evaluate(frameBoxInParent); } finally { owner.dispose?.().catch?.(() => {}); }
    }, Math.min(FRAME_READ_MS, remaining()))])));
  const view = mainFacts.value.view;
  const covers = [];
  const counts = {};
  let moving = false;
  const count = kind => { counts[kind] = (counts[kind] ?? 0) + 1; };
  // Where each frame's document is drawn in the top view: its content box through its parents, clipped by each; null
  // where it cannot be placed (its owner unread) or under more than a move (then `whole` names the box to cover).
  const placed = new Map([[main, { offset: [0, 0], clip: [0, 0, view[0], view[1]] }]]);
  const place = frame => {
    if (placed.has(frame)) return placed.get(frame);
    placed.set(frame, null);
    const parent = frame.parentFrame?.();
    const above = parent ? place(parent) : null;
    const box = boxes.get(frame)?.value;
    let at = null;
    if (above && !above.whole && box) {
      const content = [above.offset[0] + box.content[0], above.offset[1] + box.content[1], box.content[2], box.content[3]];
      const outer = [above.offset[0] + box.box[0], above.offset[1] + box.box[1], box.box[2], box.box[3]];
      at = { offset: [content[0], content[1]], clip: intersect(content, above.clip) ?? [0, 0, 0, 0], outer: intersect(outer, above.clip),
        transformed: box.transformed, moving: box.moving || above.moving, whole: box.transformed ? (intersect(outer, above.clip) ?? null) : null };
    } else if (above?.whole) at = { whole: above.whole, inherited: true };
    else at = { unplaced: true };
    placed.set(frame, at);
    return at;
  };
  const wholeFrames = new Set();
  const coverWhole = (rect, key) => {
    if (!rect || wholeFrames.has(key)) return;
    wholeFrames.add(key);
    covers.push({ rect, kind: 'frame' });
    count('frame');
  };
  for (const frame of read) {
    const at = place(frame);
    const result = facts.get(frame);
    if (frame !== main && (!result?.value)) {
      // A frame that did not answer in time: its document may hold the value; covered whole where it can be placed.
      if (at?.whole) coverWhole(at.whole, at.whole.join(','));
      else if (at?.outer) coverWhole(at.outer, at.outer.join(','));
      else cut = true;
      continue;
    }
    const value = result.value;
    if (value.cut) cut = true;
    if (!value.items.length) continue;
    if (!at || at.unplaced) { cut = true; continue; }
    if (at.whole) { coverWhole(at.whole, at.whole.join(',')); if (at.moving) moving = true; continue; }
    if (at.moving) moving = true;
    for (const item of value.items) {
      if (item.moving) moving = true;
      let any = false;
      for (const rect of item.rects) {
        const mapped = intersect([rect[0] + at.offset[0], rect[1] + at.offset[1], rect[2], rect[3]], at.clip);
        if (mapped) { covers.push({ rect: mapped, kind: item.kind }); any = true; }
      }
      if (any) count(item.kind);
    }
  }
  const live = [...facts.values()].reduce((sum, result) => sum + (result?.value?.live ?? 0), 0);
  // Ruling 2: what the page holds or shows anywhere (in view or not): a live box, or a copy, in any document read.
  const found = [...facts.values()].reduce((sum, result) => sum + (result?.value?.items?.length ?? 0), 0);
  const mainHolds = mainFacts.value.holds === true;
  // Re-attack R2-1: a scan that stopped short (a bound, a protocol read that did not finish) is unchecked, whatever it found.
  if (protocolCut) cut = true;
  // (The view is in the signature: a zoom between two plans changes it.)
  const signature = JSON.stringify([view, ...covers.map(({ rect, kind }) => [kind, ...rect.map(number => Math.round(number * 2) / 2)])]);
  const covered = Object.values(counts).reduce((sum, value) => sum + value, 0);
  // Nothing found anywhere, nothing covered whole, and every document read whole: the picture is taken as ever (`none`).
  return { covers, counts, covered, live, found, none: !cut && found === 0 && covered === 0, mainHolds, moving, cut, view, signature };
}

// The picture with each cover painted: one grey, a CSS pixel beyond each rect, on whole device pixels. null when the
// picture is not a PNG this decoder reads.
const COVER = [128, 128, 128];
export function paintCovers(buffer, covers, view) {
  const png = decodePng(buffer);
  if (!png || typeof png !== 'object' || !png.data) return null;
  const scale = view?.[0] > 0 ? png.width / view[0] : 1;
  for (const { rect } of covers) {
    const x0 = Math.max(0, Math.floor((rect[0] - 1) * scale)), y0 = Math.max(0, Math.floor((rect[1] - 1) * scale));
    const x1 = Math.min(png.width, Math.ceil((rect[0] + rect[2] + 1) * scale)), y1 = Math.min(png.height, Math.ceil((rect[1] + rect[3] + 1) * scale));
    for (let y = y0; y < y1; y += 1) {
      for (let x = x0; x < x1; x += 1) {
        const at = (y * png.width + x) * png.bpp;
        png.data[at] = COVER[0]; png.data[at + 1] = COVER[1]; png.data[at + 2] = COVER[2];
        if (png.bpp === 4) png.data[at + 3] = 255;
      }
    }
  }
  return encodePng(png);
}

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n += 1) { let c = n; for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; table[n] = c; }
  return table;
})();
const crc32 = bytes => { let c = -1; for (let i = 0; i < bytes.length; i += 1) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8); return (c ^ -1) >>> 0; };
const chunk = (type, data) => {
  const head = Buffer.alloc(8); head.writeUInt32BE(data.length, 0); head.write(type, 4, 'latin1');
  const tail = Buffer.alloc(4); tail.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, tail]);
};
export function encodePng({ width, height, bpp, data }) {
  const stride = width * bpp;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let row = 0; row < height; row += 1) data.copy(raw, row * (stride + 1) + 1, row * stride, (row + 1) * stride);
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0); header.writeUInt32BE(height, 4); header[8] = 8; header[9] = bpp === 4 ? 6 : 2; header[10] = 0; header[11] = 0; header[12] = 0;
  return Buffer.concat([Buffer.from('\x89PNG\r\n\x1a\n', 'latin1'), chunk('IHDR', header), chunk('IDAT', deflateSync(raw, { level: 6 })), chunk('IEND', Buffer.alloc(0))]);
}
