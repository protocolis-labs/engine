import { pageFunctionOfText } from './page-function-text.mjs';
import { imageMapReader } from './browser-page-image-map.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { admittedPointerClick, IsolatedDom, pointerCaptureIsLocal } from './browser-kernel-isolated-dom.mjs';

// Geometry is read in the isolated world; only the host sends trusted input.
function imageMapGeometrySource(area, options = {}) {
  if (area?.tagName !== 'AREA') return null;
  if (!area.isConnected) return { state: 'changed' };
  const reader = __APC_IMAGE_MAP__;
  const images = reader.imagesOf(area);
  const image = images[options.imageIndex ?? 0];
  if (!image || !reader.shown(area)) return { state: 'hidden', images: images.length };
  if (area.getAttribute('aria-disabled') === 'true') return { state: 'disabled' };
  const view = image.ownerDocument.defaultView;
  const box = image.getBoundingClientRect();
  const style = view.getComputedStyle(image);
  const px = key => Number.parseFloat(style[key]) || 0;
  const width = image.offsetWidth, height = image.offsetHeight;
  if (!(width > 0 && height > 0 && box.width > 0 && box.height > 0)) return { state: 'hidden' };
  // Native map coordinates are CSS pixels, independent of the resource's
  // natural dimensions and CSS resizing. Compose affine transforms, then
  // recover the effective zoom from the rendered border box. No page writes.
  let matrix = new view.DOMMatrix();
  for (let node = image, depth = 0; node && depth < 128; node = node.parentElement ?? node.getRootNode?.()?.host, depth += 1) {
    const transform = view.getComputedStyle(node).transform;
    if (transform && transform !== 'none') {
      const next = new view.DOMMatrix(transform);
      if (!next.is2D) return { state: 'geometry' };
      matrix = next.multiply(matrix);
    }
  }
  let { a, b, c, d } = matrix;
  const projectedWidth = Math.abs(a * width) + Math.abs(c * height);
  const projectedHeight = Math.abs(b * width) + Math.abs(d * height);
  if (!(projectedWidth > 0 && projectedHeight > 0)) return { state: 'geometry' };
  const zoomX = box.width / projectedWidth, zoomY = box.height / projectedHeight;
  a *= zoomX; c *= zoomX; b *= zoomY; d *= zoomY;
  const determinant = a * d - b * c;
  if (Math.abs(determinant) < 1e-8) return { state: 'geometry' };
  const borderX = box.x - Math.min(0, a * width, c * height, a * width + c * height);
  const borderY = box.y - Math.min(0, b * width, d * height, b * width + d * height);
  const left = px('borderLeftWidth') + px('paddingLeft');
  const top = px('borderTopWidth') + px('paddingTop');
  const contentWidth = width - left - px('borderRightWidth') - px('paddingRight');
  const contentHeight = height - top - px('borderBottomWidth') - px('paddingBottom');
  const position = (x, y) => ({ x: borderX + a * (x + left) + c * (y + top), y: borderY + b * (x + left) + d * (y + top) });
  const local = point => ({ x: (d * (point.x - borderX) - c * (point.y - borderY)) / determinant - left,
    y: (-b * (point.x - borderX) + a * (point.y - borderY)) / determinant - top });
  const contains = point => { const p = local(point); return p.x > 0 && p.y > 0 && p.x < contentWidth && p.y < contentHeight; };
  const root = image.getRootNode();
  const hitAt = point => (root.elementFromPoint ? root : image.ownerDocument).elementFromPoint(point.x, point.y);
  const shape = `${area.getAttribute('shape') || 'rect'}`.toLowerCase();
  const raw = `${area.getAttribute('coords') ?? ''}`;
  let secret;
  const coveredBy = hit => {
    if (!hit) return undefined;
    secret ??= __APC_SECRET_DISPLAY_CONTRACT__;
    const text = hit.getAttribute('aria-label') || hit.getAttribute('title') || secret.redactBounded(hit, { rendered: true, bound: { visits: 512, until: Date.now() + 20, chars: 4096 } });
    const name = secret.redactBounded(hit, { text, context: true, bound: { visits: 512, until: Date.now() + 20, chars: 4096 } }).replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu, '').replace(/\s+/gu, ' ').trim().slice(0, 120);
    return { tag: `${hit.tagName ?? 'element'}`.toLowerCase(), ...(name ? { name } : {}) };
  };
  if (options.check) {
    const check = options.check;
    // Page handlers may decorate a link's href while the pointer is down.
    // The retained area and its region, not that mutable address, bind input.
    if (check.shape !== shape || check.coords !== raw || !contains(check.point)) return { state: 'changed' };
    const hit = hitAt(check.point);
    if (hit !== area) return { state: 'covered', coveredBy: coveredBy(hit) };
    const scan = {};
    const captured = __APC_CAPTURE_LOCAL__(area, area, scan);
    return { state: scan.unfinished ? 'capture_scan_unfinished' : captured ? 'admitted' : 'captured' };
  }
  const candidates = [];
  const add = (x, y) => {
    if (candidates.length >= 192 || !(x > 0 && y > 0 && x < contentWidth && y < contentHeight)) return;
    candidates.push(position(x, y));
  };
  // HTML's float-list parser skips delimiter runs and leading garbage, then
  // parses each token's numeric prefix (invalid numbers become zero). In
  // particular semicolons, unit suffixes and trailing delimiters are valid
  // browser input. Keep work bounded; each final point still needs a native hit.
  const pieces = raw.split(/[\t\n\f\r ,;]+/u).filter(Boolean);
  // Up to 2,048 vertices (plus the ignored odd coordinate). Scanline work
  // below is bounded independently of how many distinct vertex levels exist.
  if (shape !== 'default' && (!pieces.length || pieces.length > 4_097)) return { state: 'geometry' };
  const values = pieces.map(piece => {
    const value = Number.parseFloat(piece.replace(/^[^0-9.\-]+/u, ''));
    return Number.isFinite(value) ? value : 0;
  });
  if (shape === 'default') {
    for (const fy of [0.5, 0.1, 0.9, 0.25, 0.75]) for (const fx of [0.5, 0.1, 0.9, 0.25, 0.75]) add(contentWidth * fx, contentHeight * fy);
  } else if (!['circle', 'circ', 'poly', 'polygon'].includes(shape)) {
    // The HTML invalid-value default is a rectangle, including unknown words.
    if (values.length < 4) return { state: 'geometry' };
    const x1 = Math.min(values[0], values[2]), x2 = Math.max(values[0], values[2]);
    const y1 = Math.min(values[1], values[3]), y2 = Math.max(values[1], values[3]);
    if (!(x2 > x1 && y2 > y1)) return { state: 'geometry' };
    for (const fy of [0.5, 0.25, 0.75, 0.1, 0.9]) for (const fx of [0.5, 0.25, 0.75, 0.1, 0.9]) {
      add(x1 + (x2 - x1) * fx, y1 + (y2 - y1) * fy);
    }
  } else if (shape === 'circle' || shape === 'circ') {
    if (values.length < 3 || !(values[2] > 0)) return { state: 'geometry' };
    add(values[0], values[1]);
    for (const radius of [0.35, 0.7, 0.95]) for (let step = 0; step < 16; step += 1) {
      const angle = step * Math.PI / 8;
      add(values[0] + Math.cos(angle) * values[2] * radius, values[1] + Math.sin(angle) * values[2] * radius);
    }
  } else if (shape === 'poly' || shape === 'polygon') {
    if (values.length < 6) return { state: 'geometry' };
    let vertices = [];
    for (let at = 0; at + 1 < values.length; at += 2) vertices.push({ x: values[at], y: values[at + 1] });
    // Reserve a fixed share of the edge budget for normalization. Its input
    // vertex count must not change the scan bands or the sampling allowance.
    // Preprocessing + scanlines visit at most 131,072 + 262,144 edges.
    let preparation = 0;
    const visit = () => preparation < 131_072 && (++preparation > 0);
    const same = (p, q) => p.x === q.x && p.y === q.y;
    const redundant = (p, q, r) => (q.x - p.x) * (r.y - p.y) === (q.y - p.y) * (r.x - p.x)
      && q.x >= Math.min(p.x, r.x) && q.x <= Math.max(p.x, r.x)
      && q.y >= Math.min(p.y, r.y) && q.y <= Math.max(p.y, r.y);
    const reduce = points => {
      const kept = [];
      for (const point of points) {
        if (!visit()) return null;
        if (kept.length && same(kept[kept.length - 1], point)) continue;
        while (kept.length > 1) {
          if (!visit()) return null;
          if (!redundant(kept[kept.length - 2], kept[kept.length - 1], point)) break;
          kept.pop();
        }
        kept.push(point);
      }
      if (kept.length > 1 && same(kept[0], kept[kept.length - 1])) kept.pop();
      let first = 0;
      // Also reduce the cyclic seam without quadratic array shifts. A
      // collinear reversal is retained: only a point between its peers goes.
      while (kept.length - first > 2) {
        if (!visit()) return null;
        if (redundant(kept[kept.length - 1], kept[first], kept[first + 1])) { first += 1; continue; }
        if (!visit()) return null;
        if (redundant(kept[kept.length - 2], kept[kept.length - 1], kept[first])) kept.pop();
        else break;
      }
      return kept.slice(first);
    };
    vertices = reduce(vertices);
    // Clip the ordered path, preserving concave regions and their boundary
    // bridges. Off-image vertices must never contribute sample levels.
    for (const [axis, bound, direction] of [['x', 0, 1], ['x', contentWidth, -1], ['y', 0, 1], ['y', contentHeight, -1]]) {
      if (!vertices || vertices.length < 3) return { state: 'geometry' };
      const clipped = [], other = axis === 'x' ? 'y' : 'x';
      let previous = vertices[vertices.length - 1];
      for (const point of vertices) {
        if (!visit()) return { state: 'geometry' };
        const inside = direction * (point[axis] - bound) >= 0;
        if (inside !== (direction * (previous[axis] - bound) >= 0)) {
          const part = (bound - previous[axis]) / (point[axis] - previous[axis]);
          clipped.push({ [axis]: bound, [other]: previous[other] + part * (point[other] - previous[other]) });
        }
        if (inside) clipped.push(point);
        previous = point;
      }
      vertices = reduce(clipped);
    }
    if (!vertices || vertices.length < 3) return { state: 'geometry' };
    const levels = [...new Set(vertices.map(point => point.y))].sort((a, b) => a - b);
    const bands = levels.length - 1, samples = Math.min(bands, 64, Math.floor(262_144 / (3 * vertices.length)));
    for (let sample = 0; sample < samples && candidates.length < 192; sample += 1) {
      // Start in the middle, away from subpixel tips of finely tessellated
      // polygons, then cover the remaining bands outward in both directions.
      const band = Math.floor(samples / 2) + (sample % 2 ? -(sample + 1) / 2 : sample / 2);
      const level = 1 + Math.floor(band * bands / samples);
      for (const part of [0.5, 0.1, 0.9]) {
        const y = levels[level - 1] + (levels[level] - levels[level - 1]) * part;
        const edges = [];
        for (let at = 0; at < vertices.length; at += 1) {
          const p = vertices[at], q = vertices[(at + 1) % vertices.length];
          if ((p.y > y) === (q.y > y)) continue;
          edges.push(p.x + (y - p.y) * (q.x - p.x) / (q.y - p.y));
        }
        edges.sort((p, q) => p - q);
        for (let at = 1; at < edges.length && candidates.length < 192; at += 2) {
          const left = Math.max(0, edges[at - 1]), right = Math.min(contentWidth, edges[at]);
          if (!(right > left)) continue;
          for (const part of [0.5, 0.1, 0.9]) add(left + (right - left) * part, y);
        }
      }
    }
  } else return { state: 'geometry' };
  const evidence = (state, point) => ({ state, point, shape, coords: raw, images: images.length,
    fraction: { x: (point.x - box.x) / box.width, y: (point.y - box.y) / box.height } });
  const clips = [];
  for (let node = image.parentElement, depth = 0; node && depth < 128; node = node.parentElement ?? node.getRootNode?.()?.host, depth += 1) {
    if (node === image.ownerDocument.scrollingElement) continue;
    const style = view.getComputedStyle(node), rect = node.getBoundingClientRect();
    const x = /^(?:auto|scroll|hidden)$/u.test(style.overflowX) && node.scrollWidth > node.clientWidth;
    const y = /^(?:auto|scroll|hidden)$/u.test(style.overflowY) && node.scrollHeight > node.clientHeight;
    if (x || y) clips.push({ x, y, left: rect.left + node.clientLeft, top: rect.top + node.clientTop,
      right: rect.left + node.clientLeft + node.clientWidth, bottom: rect.top + node.clientTop + node.clientHeight });
  }
  let cover = null, scroll = null;
  for (const point of candidates) {
    // Native hits are authoritative: overflow ancestors can propagate to the
    // viewport or be escaped by positioned images without clipping this point.
    const hit = hitAt(point);
    if (hit === area) return evidence('point', point);
    if (!(point.x > 0 && point.y > 0 && point.x < view.innerWidth && point.y < view.innerHeight)
      || clips.some(clip => clip.x && (point.x <= clip.left || point.x >= clip.right)
        || clip.y && (point.y <= clip.top || point.y >= clip.bottom))) { scroll ??= point; continue; }
    if (hit && hit !== image) cover ??= coveredBy(hit);
  }
  if (scroll) return evidence('scroll', scroll);
  return cover ? { state: 'covered', coveredBy: cover, images: images.length } : { state: 'geometry', images: images.length };
}

export const imageMapGeometry = composeSecretPageFunction(pageFunctionOfText(`${imageMapGeometrySource.toString()
  .replace('__APC_CAPTURE_LOCAL__', () => `(${pointerCaptureIsLocal})`)}`));
const imageOfArea = new Function(`return (area, index) => (${imageMapReader})().imagesOf(area)[index] ?? null;`)();

// Re-map the fixed PAGE point into the frame on every admission, including
// after pointermove/down handlers move a parent. Fractions from an old frame
// placement cannot prove that the point still hits the selected hotspot.
async function framePointAt(scope, point, stopped) {
  let frame = typeof scope.mainFrame === 'function' ? scope.mainFrame() : scope;
  let ownPoint = point;
  for (let depth = 0; frame?.parentFrame?.(); depth += 1) {
    if (depth >= 8 || stopped()) return null;
    const holder = await frame.frameElement();
    try {
      const box = await holder.boundingBox();
      if (!box || !(box.width > 0 && box.height > 0)) return null;
      const part = { x: (point.x - box.x) / box.width, y: (point.y - box.y) / box.height };
      const hit = await holder.evaluate((node, fraction) => {
        const rect = node.getBoundingClientRect(), root = node.getRootNode();
        const view = node.ownerDocument.defaultView, style = view.getComputedStyle(node);
        // A bounding-box fraction is an inverse only for positive axis-aligned
        // transforms. Check the entire holder ancestry, including shadow hosts.
        let ancestor = node;
        for (let depth = 0; ancestor && depth < 128; depth += 1) {
          const ancestorStyle = view.getComputedStyle(ancestor);
          if (ancestorStyle.rotate && ancestorStyle.rotate !== 'none'
            || ancestorStyle.perspective && ancestorStyle.perspective !== 'none'
            || ancestorStyle.offsetPath && ancestorStyle.offsetPath !== 'none'
            || ancestorStyle.scale && ancestorStyle.scale !== 'none'
              && ancestorStyle.scale.split(/\s+/u).some(value => Number.parseFloat(value) <= 0)) return null;
          const transformText = ancestorStyle.transform;
          const transform = new view.DOMMatrix(transformText === 'none' ? undefined : transformText);
          if (!transform.is2D || transform.b || transform.c || transform.a <= 0 || transform.d <= 0) return null;
          ancestor = ancestor.parentElement ?? ancestor.getRootNode?.()?.host;
        }
        if (ancestor) return null;
        const x = rect.x + fraction.x * rect.width, y = rect.y + fraction.y * rect.height;
        if ((root.elementFromPoint ? root : node.ownerDocument).elementFromPoint(x, y) !== node) return null;
        return { x: fraction.x * node.offsetWidth - node.clientLeft - (parseFloat(style.paddingLeft) || 0),
          y: fraction.y * node.offsetHeight - node.clientTop - (parseFloat(style.paddingTop) || 0) };
      }, part);
      if (!hit) return null;
      if (depth === 0) ownPoint = hit;
    } finally { await holder.dispose().catch(() => {}); }
    frame = frame.parentFrame();
  }
  return ownPoint;
}

function scrollImagePoint(image, fraction) {
  const view = image.ownerDocument.defaultView;
  const point = () => { const r = image.getBoundingClientRect(); return { x: r.x + r.width * fraction.x, y: r.y + r.height * fraction.y }; };
  for (let node = image.parentElement, depth = 0; node && depth < 128; node = node.parentElement ?? node.getRootNode?.()?.host, depth += 1) {
    if (node === image.ownerDocument.scrollingElement || !(node.scrollWidth > node.clientWidth || node.scrollHeight > node.clientHeight)) continue;
    const r = node.getBoundingClientRect(), p = point();
    if (p.x <= r.left || p.x >= r.right || p.y <= r.y || p.y >= r.bottom) {
      node.scrollBy({ left: p.x - (r.left + r.width / 2), top: p.y - (r.y + r.height / 2), behavior: 'instant' });
    }
  }
  const p = point();
  view.scrollBy({ left: p.x - view.innerWidth / 2, top: p.y - view.innerHeight / 2, behavior: 'instant' });
}

export async function activateImageMapArea(target, scope, { deadlineAtMs = Date.now() + 1_500, signal } = {}) {
  deadlineAtMs = Math.min(deadlineAtMs, Date.now() + 1_500);
  const stopped = () => signal?.aborted === true || Date.now() >= deadlineAtMs;
  const remaining = () => Math.max(1, deadlineAtMs - Date.now());
  // Bound remote reads as well as the candidate loops. A late read cannot
  // deliver input; every input phase independently checks this deadline.
  const read = async promise => {
    let timer;
    try { return await Promise.race([promise, new Promise(resolve => { timer = setTimeout(() => resolve(null), remaining()); })]); }
    finally { clearTimeout(timer); }
  };
  const isArea = await read(target.evaluate(node => node.tagName === 'AREA'));
  if (isArea === false) return null;
  if (isArea !== true) return { activated: false, forced: false, reason: 'action_expired' };
  const refusal = facts => ({ activated: false, forced: false,
    reason: stopped() ? 'action_expired' : facts?.state === 'capture_scan_unfinished' ? 'capture_scan_unfinished'
      : facts?.state === 'covered' || facts?.state === 'captured' ? 'control_covered'
      : facts?.state === 'disabled' ? 'control_disabled' : facts?.state === 'hidden' ? 'control_hidden' : 'image_map_not_clickable',
    ...(facts?.coveredBy ? { coveredBy: facts.coveredBy } : {}) });
  // Match ordinary pointer actions: retain the target's pre-input region and
  // document for the effect check before finding/admitting a click point.
  await read(target.noteAct?.());
  let last = { state: 'hidden' };
  for (let imageIndex = 0; imageIndex < 16 && !stopped(); imageIndex += 1) {
    const handle = await read(target.evaluateHandle(imageOfArea, imageIndex));
    const image = handle?.asElement();
    if (!image) { await handle?.dispose().catch(() => {}); break; }
    try {
      await image.scrollIntoViewIfNeeded({ timeout: Math.min(300, remaining()) }).catch(() => {});
      let facts = await read(target.evaluate(imageMapGeometry, { imageIndex }));
      if (facts?.state === 'scroll' && !stopped()) {
        await read(image.evaluate(scrollImagePoint, facts.fraction));
        facts = await read(target.evaluate(imageMapGeometry, { imageIndex }));
      }
      last = facts ?? last;
      if (facts?.state !== 'point' || stopped()) continue;
      const box = await read(image.boundingBox({ timeout: remaining() }));
      if (!box) continue;
      const point = { x: box.x + facts.fraction.x * box.width, y: box.y + facts.fraction.y * box.height };
      const page = typeof scope.page === 'function' ? scope.page() : scope;
      const admit = async () => {
        if (stopped()) return false;
        const framePoint = await read(framePointAt(scope, point, stopped));
        if (!framePoint || stopped()) { last = { state: 'covered', coveredBy: { tag: 'iframe' } }; return false; }
        last = await read(target.evaluate(imageMapGeometry, { imageIndex, check: { point: framePoint, shape: facts.shape, coords: facts.coords } }));
        return !stopped() && last?.state === 'admitted';
      };
      if (!await admit()) {
        // Like the ordinary link path, an unfinished pre-input capture scan
        // keeps the base click. No press has begun, and geometry, frame hit
        // and retained identity were checked above; do not re-scan or replay.
        if (last?.state !== 'capture_scan_unfinished' || stopped()) continue;
        // OFFFILL1112 (ruling 120): in a commit-phrase press on the account lane the guard decides directly before this click too.
        const held = globalThis[Symbol.for('apc.commitnear34.guard')]?.commitDriverRefusal?.(target) ?? null;
        const unnamed = held === null ? null : await held;
        if (unnamed !== null) return { ...unnamed, imageMap: true };
        await page.mouse.click(point.x, point.y);
        return { activated: true, forced: false, via: 'pointer', imageMap: true };
      }
      const driver = IsolatedDom.driverOf(page);
      const session = await driver.context()?.newCDPSession?.(driver).catch(() => null);
      if (!session) return { activated: false, forced: false, reason: 'image_map_trusted_input_unavailable' };
      let pressBegan = false;
      try {
        if (stopped()) return refusal(last);
        await admittedPointerClick(page.mouse, point, admit, params => {
          if (params.type === 'mousePressed') pressBegan = true;
          return session.send('Input.dispatchMouseEvent', params);
        });
        return { activated: true, forced: false, via: 'pointer', imageMap: true };
      } catch {
        return { ...refusal(last), ...(pressBegan ? { unconfirmed: true } : {}) };
      } finally { await session.detach().catch(() => {}); }
    } finally { await image.dispose().catch(() => {}); }
  }
  return refusal(last);
}
