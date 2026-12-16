// POSITION (0.10.5 row 5): acting at a position inside a surface — friction finding H1: agents on canvas apps (drawing,
// diagram, photo editors) could act only through eval. The rule (one shape: A SURFACE WITH NO NAMED CONTROLS INSIDE IT):
//
// - clickPhrase `at: [x, y]` presses one point, drag `path: [[x, y], …]` (2 to 64 points, no `to`) draws one stroke,
//   inside the element the phrase names: a surface describe lists (src/browser-page-surfaces.mjs) or a picture image
//   takes — the same candidates image reads (browser-page-image: imageSceneHold), named as image names them
//   (imagesNamed). The points are whole CSS pixels from the top-left of that element's box, the pixels of image's
//   picture of it. `of: [w, h]`, the size the agent saw, refuses the act when the box is another size now.
// - Every point is checked in one read just before any input: on the box, in the view, and landing on the element
//   itself — a point on a control that has a name is refused with that name (a position never presses a named
//   control, so no guard that works by name is passed by pointing); a point on anything else laid over it is refused.
//   A refusal sends nothing.
// - Trusted input only, through the view's own pointer device (each call passes the operation's input fence): a move to
//   the first point, the press, one move per screen frame to each next point with the press held, the release at the
//   last point; the timing is the engine's. A gesture once pressed is always released.
// - The reply says what can be known and no more: `delivered` (the input was sent to points checked on the element),
//   `changed` (the element's box as the browser composites it, before and after, on the element's own pixels: the
//   parts another element lies over, a control or a toolbar laid on a canvas, are left out) and `where` (the box of the
//   change, in the same pixels). It never says the change is the one wanted. Delivered with no visible change: `ok: false`,
//   `code: "no_change"`.
// - Not in this version: wheel, held keys, more than one pointer, frames, timing from the agent (the front door refuses
//   each by name beside a position). No provision of any kind for a site's security check: this act behaves there as
//   every other pointer act does.
import { decodePng, imageNameRead, imageSceneHold, imagesNamed, openBoxCapture } from './browser-page-image.mjs';
import { positionOf } from './pure/position-input.mjs';

// One screen frame (60 Hz): the engine's pace between pointer moves, so a page that reads one move per frame sees each.
export const POSITION_FRAME_MS = 17;
// The picture after the input: two frames for the page to paint, then once more a moment later if nothing showed yet.
const PAINT_MS = 34;
const LATE_PAINT_MS = 120;
// A channel that differs by more than this counts as changed (antialias shimmer stays under it).
const CHANNEL_DIFFERS = 24;

const frozen = value => Object.freeze(value);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const LATE = Symbol('late');
const by = (promise, deadlineAtMs) => {
  let timer = null;
  return Promise.race([Promise.resolve(promise).catch(() => null),
    new Promise(resolve => { timer = setTimeout(() => resolve(LATE), Math.max(1, deadlineAtMs - Date.now())); })])
    .finally(() => clearTimeout(timer));
};
const stopped = input => input?.signal?.aborted === true;
const pointWords = point => `[${point[0]}, ${point[1]}]`;
const names = pool => frozen(pool.slice(0, 12).map(candidate => (candidate.phrase.length > 60 ? `${candidate.phrase.slice(0, 59)}…` : candidate.phrase)));

// The held scene's candidates (the scene image reads, with its elements kept on the handle).
function positionSceneOf(holder) {
  const scene = holder && holder.scene;
  if (!scene || !Array.isArray(scene.candidates)) return null;
  return scene.candidates.map(candidate => ({ key: candidate.key, phrase: candidate.phrase, numbered: candidate.numbered === true,
    surface: candidate.surface === true }));
}

// Every point, read on the held element just before any input: where its box is now (on whole pixels, as image
// pictures it), the view, and what each point lands on — the element itself (`own`), a control with a name
// (`control`, its words), anything else laid over it (`cover`, its words), off the box (`outside`) or off the view.
function positionPointsRead(holder, argument) {
  const node = holder && Array.isArray(holder.held) ? holder.held[argument.key] : null;
  if (!node || node.nodeType !== 1 || !node.isConnected) return null;
  const tidy = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const CONTROL = 'a[href], area[href], button, input, select, textarea, label, summary, [contenteditable]:not([contenteditable="false"]), '
    + '[role~="button"], [role~="link"], [role~="menuitem"], [role~="menuitemcheckbox"], [role~="menuitemradio"], [role~="tab"], [role~="option"], '
    + '[role~="checkbox"], [role~="radio"], [role~="switch"], [role~="slider"], [role~="spinbutton"], [role~="textbox"], [role~="combobox"], [role~="searchbox"]';
  const up = at => at.assignedSlot || at.parentElement || (at.parentNode && at.parentNode.host) || null;
  // The one hit test of this read (every point's, and the overlay check's): the topmost element at a view point, into
  // open shadow roots.
  const hitOwnerAt = (x, y) => {
    let hit = document.elementFromPoint(x, y);
    for (let depth = 0; hit && hit.shadowRoot && depth < 32; depth += 1) {
      const deeper = hit.shadowRoot.elementFromPoint(x, y);
      if (!deeper || deeper === hit) break;
      hit = deeper;
    }
    return hit;
  };
  const byIds = element => {
    const root = typeof element.getRootNode === 'function' ? element.getRootNode() : null;
    return tidy(`${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)
      .map(id => ((root && typeof root.getElementById === 'function' ? root.getElementById(id) : null) ?? document.getElementById(id))?.textContent ?? '').join(' '));
  };
  const wordsOf = element => {
    const inner = typeof element.querySelector === 'function' ? element.querySelector('img[alt]:not([alt=""])') : null;
    return (tidy(element.getAttribute('aria-label')) || byIds(element) || tidy(element.getAttribute('title')) || tidy(element.getAttribute('alt'))
      || tidy(element.textContent) || (inner ? tidy(inner.getAttribute('alt')) : '')).slice(0, 60);
  };
  const heldName = element => {
    const at = holder.held.indexOf(element);
    const candidate = at >= 0 && holder.scene && Array.isArray(holder.scene.candidates) ? holder.scene.candidates.find(item => item.key === at) : null;
    return candidate ? candidate.phrase : null;
  };
  const rect = node.getBoundingClientRect();
  const box = { x: Math.round(rect.left), y: Math.round(rect.top), width: Math.ceil(rect.width), height: Math.ceil(rect.height) };
  const root = document.documentElement;
  const view = { width: (root && root.clientWidth) || innerWidth, height: (root && root.clientHeight) || innerHeight };
  const points = [];
  for (let at = 0; at < argument.points.length; at += 1) {
    const [x, y] = argument.points[at];
    if (x >= box.width || y >= box.height) { points.push({ at, kind: 'outside' }); continue; }
    // Pixel (x, y) of the picture is the point (x, y) from the box's own corner (on whole pixels its picture's).
    const vx = rect.left + x, vy = rect.top + y;
    if (vx < 0 || vy < 0 || vx >= view.width || vy >= view.height) { points.push({ at, kind: 'off_view' }); continue; }
    const hit = hitOwnerAt(vx, vy);
    if (!hit) { points.push({ at, kind: 'cover', name: null }); continue; }
    let control = null;
    for (let element = hit; element; element = up(element)) {
      if (element.nodeType === 1 && typeof element.matches === 'function' && element.matches(CONTROL) && wordsOf(element)) { control = element; break; }
    }
    if (control) { points.push({ at, kind: 'control', name: wordsOf(control) }); continue; }
    let own = false;
    for (let element = hit; element; element = up(element)) if (element === node) { own = true; break; }
    if (own) { points.push({ at, kind: 'own' }); continue; }
    let cover = hit;
    let named = heldName(cover);
    for (let element = up(hit), depth = 0; !named && element && depth < 8; element = up(element), depth += 1) { named = heldName(element); if (named) cover = element; }
    points.push({ at, kind: 'cover', name: named ?? (wordsOf(hit) || null), ...(named ? { surface: true } : {}) });
  }
  // What lies over the element inside its box: every other element (not the element, not inside it, not one it is
  // inside) whose box meets it and which the hit test finds at the middle of that meeting, i.e. painted above it (a
  // control or a toolbar laid over a canvas). Those parts of the picture are another element's; `changed` and `where`
  // are read on the element's own pixels. In the box's pixels; at most 256.
  const over = [];
  const outer = new Set();
  for (let element = up(node); element; element = up(element)) outer.add(element);
  const inside = element => { for (let at = element; at; at = up(at)) if (at === node) return true; return false; };
  let looked = 0;
  const visit = root => {
    for (const element of root.querySelectorAll('*')) {
      if (looked >= 20000 || over.length >= 256) return;
      looked += 1;
      if (element !== node && !outer.has(element) && !inside(element)) {
        const r = element.getBoundingClientRect();
        const left = Math.max(r.left, rect.left, 0), top = Math.max(r.top, rect.top, 0);
        const right = Math.min(r.right, rect.right, view.width), bottom = Math.min(r.bottom, rect.bottom, view.height);
        if (right - left >= 1 && bottom - top >= 1) {
          const hit = hitOwnerAt((left + right) / 2, (top + bottom) / 2);
          let mine = false;
          for (let at = hit; at; at = up(at)) if (at === element) { mine = true; break; }
          if (mine) over.push({ x: Math.floor(left - box.x), y: Math.floor(top - box.y), width: Math.ceil(right - left) + 1, height: Math.ceil(bottom - top) + 1 });
        }
      }
      if (element.shadowRoot) visit(element.shadowRoot);
    }
  };
  visit(document);
  return { box, corner: { x: rect.left, y: rect.top }, view, points, over };
}

// The held element itself (to bring it into view, as drag brings its source).
function positionHeldElement(holder, argument) {
  return holder && Array.isArray(holder.held) ? holder.held[argument.key] ?? null : null;
}

// What changed between two pictures of one clip: {changed, where} with where in the clip's pixels; null unreadable.
// `skip`: rects of the clip (its pixels) that are another element's, left out of both.
export function positionChange(before, after, skip = []) {
  const a = before ? decodePng(before) : null, b = after ? decodePng(after) : null;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || !a.data || !b.data) return null;
  if (a.width !== b.width || a.height !== b.height) return { changed: true, where: { x: 0, y: 0, width: Math.max(a.width, b.width), height: Math.max(a.height, b.height) } };
  let left = Infinity, top = Infinity, right = -1, bottom = -1;
  for (let y = 0; y < a.height; y += 1) {
    for (let x = 0; x < a.width; x += 1) {
      if (skip.length > 0 && skip.some(r => x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height)) continue;
      const i = (y * a.width + x) * a.bpp, j = (y * b.width + x) * b.bpp;
      let differs = Math.abs(a.data[i] - b.data[j]) > CHANNEL_DIFFERS || Math.abs(a.data[i + 1] - b.data[j + 1]) > CHANNEL_DIFFERS
        || Math.abs(a.data[i + 2] - b.data[j + 2]) > CHANNEL_DIFFERS;
      if (!differs && a.bpp === 4 && b.bpp === 4) differs = Math.abs(a.data[i + 3] - b.data[j + 3]) > CHANNEL_DIFFERS;
      if (!differs) continue;
      if (x < left) left = x;
      if (x > right) right = x;
      if (y < top) top = y;
      if (y > bottom) bottom = y;
    }
  }
  return right < 0 ? { changed: false } : { changed: true, where: { x: left, y: top, width: right - left + 1, height: bottom - top + 1 } };
}

/**
 * clickPhrase `at` or drag `path` (input.op says which) inside the element `phrase` names. `page` is the view whose
 * reads run in the engine's own world and whose pointer is trusted; `protocolPage` takes the pictures (Chromium's
 * protocol), else the view's clipped screenshot. Optional: `of`, `pick` (0 is the first of several named alike),
 * `deadlineAtMs`, `signal`.
 */
export async function actAtPosition(page, input = {}) {
  const op = input.op === 'drag' ? 'drag' : 'clickPhrase';
  const deadlineAtMs = Number.isFinite(input.deadlineAtMs) ? input.deadlineAtMs : Date.now() + 15_000;
  const refuse = (refused, next, extra = {}) => frozen({ acted: false, ok: false, refused, ...extra, next });
  const position = positionOf({ ...input, op });
  if (position.error) return refuse('position_invalid', position.error);
  const phrase = typeof input.phrase === 'string' ? input.phrase.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '';
  if (!phrase || phrase.length > 128) return refuse('position_invalid', 'a position needs the phrase that names its surface (at most 128 characters)');
  const { points, of } = position;
  let holder = null;
  let camera = null;
  try {
    holder = await by(page.evaluateHandle(imageSceneHold, { limit: 64 }), deadlineAtMs);
    if (holder === LATE || !holder) return refuse('page_unread', 'the page could not be read for its surfaces before the deadline: nothing was sent');
    const candidates = await by(holder.evaluate(positionSceneOf), deadlineAtMs);
    if (candidates === LATE || !Array.isArray(candidates)) return refuse('page_unread', 'the page could not be read for its surfaces before the deadline: nothing was sent');
    // The element the phrase names, as image names it; its own whole name before a name that holds its words.
    const named = imagesNamed(candidates, phrase);
    const exact = named.filter(candidate => imageNameRead(candidate.phrase) === imageNameRead(phrase));
    const pool = exact.length > 0 ? exact : named;
    if (pool.length === 0) {
      return refuse('surface_not_found', `nothing describe lists under surfaces or images is named "${phrase}": a position points inside one of those; a control is pressed by its name (clickPhrase without at)`,
        { available: names(candidates) });
    }
    const pick = Number.isSafeInteger(input.pick) && input.pick >= 0 ? input.pick : null;
    if (pick !== null && pick >= pool.length) {
      return refuse('surface_pick', `pick ${pick} is past the ${pool.length} surface${pool.length === 1 ? '' : 's'} named "${phrase}" (0 is the first)`, { candidates: names(pool) });
    }
    if (pick === null && pool.length > 1) {
      return refuse('surface_ambiguous', `${pool.length} surfaces are named "${phrase}": add pick (0 is the first, in the page's order)`, { candidates: names(pool) });
    }
    const chosen = pool[pick ?? 0];
    const surface = chosen.phrase;
    const readPoints = () => by(holder.evaluate(positionPointsRead, { key: chosen.key, points }), deadlineAtMs);
    let read = await readPoints();
    if (read === LATE || !read) return refuse('surface_gone', `"${surface}" left the page while it was read: nothing was sent; describe again`, { surface });
    const sizeOf = now => [now.box.width, now.box.height];
    if (of !== null && (Math.abs(read.box.width - of[0]) > 1 || Math.abs(read.box.height - of[1]) > 1)) {
      return refuse('surface_resized', `"${surface}" is ${read.box.width}×${read.box.height} now, not the ${of[0]}×${of[1]} given in of: its size changed since you looked; `
        + 'nothing was sent. Look at it again (image) and give the points for the size it has now', { surface, size: sizeOf(read), of });
    }
    const outside = read.points.find(point => point.kind === 'outside');
    if (outside) {
      return refuse('position_outside', `point ${pointWords(points[outside.at])} is outside "${surface}", which is ${read.box.width}×${read.box.height} `
        + `(x from 0 to ${read.box.width - 1}, y from 0 to ${read.box.height - 1}): nothing was sent`, { surface, size: sizeOf(read), point: points[outside.at] });
    }
    let scrolled = false;
    if (read.points.some(point => point.kind === 'off_view')) {
      // Brought into view by the page's own scroll, as drag brings what it picks up; then every point is read again.
      const element = await by(holder.evaluateHandle(positionHeldElement, { key: chosen.key }), deadlineAtMs);
      const handle = element && element !== LATE && typeof element.asElement === 'function' ? element.asElement() : null;
      if (handle && typeof handle.scrollIntoViewIfNeeded === 'function') {
        await by(handle.scrollIntoViewIfNeeded({ timeout: Math.max(1, Math.min(2_000, deadlineAtMs - Date.now())) }), deadlineAtMs);
        scrolled = true;
      }
      await Promise.resolve().then(() => element?.dispose?.()).catch(() => {});
      read = await readPoints();
      if (read === LATE || !read) return refuse('surface_gone', `"${surface}" left the page while it was read: nothing was sent; describe again`, { surface, ...(scrolled ? { scrolled } : {}) });
    }
    const said = { surface, size: sizeOf(read), ...(scrolled ? { scrolled: true } : {}) };
    const offView = read.points.find(point => point.kind === 'off_view');
    if (offView) {
      return refuse('position_off_view', `point ${pointWords(points[offView.at])} of "${surface}" is not in the view, even with it brought into view: nothing was sent; `
        + 'give points in the part the view shows', { ...said, point: points[offView.at] });
    }
    const control = read.points.find(point => point.kind === 'control');
    if (control) {
      return refuse('named_control_at', `point ${pointWords(points[control.at])} lands on the control "${control.name}": a position never presses a control that has a name; `
        + `press it by its name (clickPhrase "${control.name}"). Nothing was sent`, { ...said, control: control.name, point: points[control.at] });
    }
    const cover = read.points.find(point => point.kind === 'cover');
    if (cover) {
      return refuse('covered_at', `point ${pointWords(points[cover.at])} of "${surface}" is under ${cover.name ? `"${cover.name}"` : 'another layer'}, which would take the input: `
        + `nothing was sent${cover.surface ? `; to point there, name "${cover.name}"` : ''}`, { ...said, coveredBy: cover.name ?? null, point: points[cover.at] });
    }
    // The picture before: what the browser composites in the element's box (within the view).
    const clip = { x: Math.max(0, read.box.x), y: Math.max(0, read.box.y) };
    clip.width = Math.max(1, Math.min(read.box.x + read.box.width, read.view.width) - clip.x);
    clip.height = Math.max(1, Math.min(read.box.y + read.box.height, read.view.height) - clip.y);
    // The parts of the box another element lies over, in the clip's pixels: not the element's change.
    const skip = (Array.isArray(read.over) ? read.over : []).map(r => ({ x: r.x + read.box.x - clip.x, y: r.y + read.box.y - clip.y, width: r.width, height: r.height }));
    camera = await by(openBoxCapture({ page, protocolPage: input.protocolPage ?? page, deadlineAtMs }), deadlineAtMs);
    if (camera === LATE) camera = null;
    const before = camera ? await by(camera.take(clip), deadlineAtMs) : null;
    if (stopped(input) || Date.now() >= deadlineAtMs) return refuse('op_ended', 'the operation ended before the input: nothing was sent', said);
    // The input: trusted, one move a frame, the press held from the first point to the last.
    const at = point => ({ x: read.corner.x + point[0], y: read.corner.y + point[1] });
    let pressed = false;
    let moves = 0;
    try {
      const first = at(points[0]);
      await page.mouse.move(first.x, first.y);
      moves += 1;
      await sleep(POSITION_FRAME_MS);
      if (stopped(input)) return refuse('op_ended', 'the operation ended before the press: the pointer moved, nothing was pressed', said);
      await page.mouse.down();
      pressed = true;
      for (const point of points.slice(1)) {
        await sleep(POSITION_FRAME_MS);
        const next = at(point);
        await page.mouse.move(next.x, next.y);
        moves += 1;
      }
      await sleep(POSITION_FRAME_MS);
      await page.mouse.up();
      pressed = false;
    } catch (error) {
      // A press is never left held: released where the pointer is (the operation's fence may refuse that too).
      if (pressed) await Promise.resolve().then(() => page.mouse.up()).catch(() => {});
      return frozen({ acted: pressed || moves > 0, delivered: false, ok: false, refused: 'input_unfinished', ...said,
        next: `the input stopped after ${moves} of ${points.length} point${points.length === 1 ? '' : 's'}${error?.code ? ` (${error.code})` : ''}: look at the surface (image) before sending it again` });
    }
    // The picture after, compared: changed, and where (in the element's own pixels).
    let change = null;
    if (before && before !== LATE) {
      await sleep(PAINT_MS);
      let after = await by(camera.take(clip), deadlineAtMs);
      change = after && after !== LATE ? positionChange(before, after, skip) : null;
      if (change && change.changed === false && Date.now() + LATE_PAINT_MS < deadlineAtMs) {
        await sleep(LATE_PAINT_MS);
        after = await by(camera.take(clip), deadlineAtMs);
        change = after && after !== LATE ? positionChange(before, after, skip) : null;
      }
    }
    const sent = { points: points.length };
    if (change === null) {
      return frozen({ acted: true, delivered: true, changed: null, ok: false, code: 'change_unread', ...said, ...sent,
        next: 'no picture of it could be compared: look at it with image before sending it again' });
    }
    if (change.changed === false) {
      return frozen({ acted: true, delivered: true, changed: false, ok: false, code: 'no_change', ...said, ...sent,
        next: 'its picture is the same as before the input: look at it with image before sending it again' });
    }
    const where = { x: change.where.x + clip.x - read.box.x, y: change.where.y + clip.y - read.box.y,
      width: change.where.width, height: change.where.height };
    return frozen({ acted: true, delivered: true, changed: true, ok: true, where: frozen(where), ...said, ...sent });
  } finally {
    camera?.close?.();
    await Promise.resolve().then(() => (holder && holder !== LATE ? holder.dispose?.() : null)).catch(() => {});
  }
}
