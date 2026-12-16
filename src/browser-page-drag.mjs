// Drag-only readers. Serialized into the caller's isolated world; no page
// object is patched, and raw identity/text baselines stay in the held handle.
import { supportedDragPoint } from './browser-drag-hit-point.mjs';
import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction, gatherSurfaceFacts } from './browser-kernel-surface-model.mjs';

// Shared by source discovery and the evidence reader, serialized in isolation.
export function dragIsNoticeItem(element, scopes = null) {
  const selector = '[role~="alert"], [aria-live]:not([aria-live="off"]), [role~="status"], [role~="log"], [data-toast], [class*="toast" i], [class*="snackbar" i]';
  let notice = false;
  for (let at = element; at; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host) {
    // D17: scoped dialog/popover content is ordinary; preserve D5 end-pool ties.
    if (at.matches('dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"], [popover]')) return scopes === null;
    if (at.matches(selector) && !scopes?.has?.(at)) notice = true;
  }
  return notice;
}

export function dragPaintsArea(node, evidence = true) {
  const box = node.getBoundingClientRect();
  if (box.width <= 0 || box.height <= 0) return false;
  const style = getComputedStyle(node);
  if (style.display === 'none' || style.visibility === 'hidden'
    || evidence && (style.visibility === 'collapse' || style.contentVisibility === 'hidden')) return false;
  const parent = at => at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host;
  // D17: ancestor clipping is only for detached-source identity (D15b).
  // End discovery retains its own-area preference without ancestor clipping.
  if (box.width < 2 || box.height < 2) return false;
  if (evidence && node.checkVisibility && !node.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
  // D15f: overflow follows containing blocks, including when the subject
  // is a normal-flow item inside an escaping fixed/absolute layer.
  // CSS visibility/opacity still applies through every DOM ancestor.
  const fixedBlock = css => ['transform', 'perspective', 'filter', 'backdropFilter'].some(name => css[name] && css[name] !== 'none')
    || /(?:^|\s)(?:layout|paint|strict|content)(?:\s|$)/u.test(css.contain ?? '')
    || (css.willChange ?? '').split(',').some(value => ['transform', 'perspective', 'filter', 'backdrop-filter', 'contain'].includes(value.trim()));
  const topLayer = at => {
    // Selector support can differ between document implementations.
    try { return at.matches(':modal') || at.matches(':popover-open'); } catch { return false; }
  };
  let aboveTopLayer = topLayer(node);
  let positioned = ['absolute', 'fixed'].includes(style.position) ? style.position : null;
  let left = box.left, right = box.right, top = box.top, bottom = box.bottom;
  for (let at = evidence ? parent(node) : null; at; at = parent(at)) {
    const ancestor = getComputedStyle(at);
    if (ancestor.display === 'none' || ancestor.contentVisibility === 'hidden'
      || ancestor.opacity !== undefined && ancestor.opacity !== '' && Number(ancestor.opacity) === 0) return false;
    // A top-layer root escapes all outer containing blocks. Its own
    // overflow and any panels inside it still clip its descendants (D16c).
    const layerRoot = topLayer(at);
    if (aboveTopLayer) continue;
    aboveTopLayer = layerRoot;
    if (positioned) {
      if (!fixedBlock(ancestor) && (positioned === 'fixed' || !ancestor.position || ancestor.position === 'static')) continue;
      positioned = null;
    }
    const clips = value => /^(?:hidden|clip|auto|scroll)$/u.test(value ?? '');
    const clipX = clips(ancestor.overflowX || ancestor.overflow), clipY = clips(ancestor.overflowY || ancestor.overflow);
    if (clipX || clipY) {
      const rect = at.getBoundingClientRect();
      const border = name => parseFloat(ancestor[name]) || 0;
      const scaleX = at.offsetWidth > 0 ? rect.width / at.offsetWidth : 1;
      const scaleY = at.offsetHeight > 0 ? rect.height / at.offsetHeight : 1;
      if (clipX) { left = Math.max(left, rect.left + border('borderLeftWidth') * scaleX); right = Math.min(right, rect.right - border('borderRightWidth') * scaleX); }
      if (clipY) { top = Math.max(top, rect.top + border('borderTopWidth') * scaleY); bottom = Math.min(bottom, rect.bottom - border('borderBottomWidth') * scaleY); }
      if (left >= right || top >= bottom) return false;
    }
    if (['absolute', 'fixed'].includes(ancestor.position)) positioned = ancestor.position;
  }
  const length = (value, size, fallback = 0) => value === 'auto' ? fallback
    : value?.endsWith('%') ? parseFloat(value) * size / 100 : parseFloat(value);
  const clip = /^rect\(([^)]+)\)$/u.exec(style.clip ?? '');
  if (clip && ['absolute', 'fixed'].includes(style.position)) {
    const values = clip[1].trim().split(/[,\s]+/u);
    if (values.length === 4) {
      const [top, right, bottom, left] = values.map((value, at) => length(value, at % 2 ? box.width : box.height,
        at === 1 ? box.width : at === 2 ? box.height : 0));
      if (Math.min(box.width, right) <= Math.max(0, left) || Math.min(box.height, bottom) <= Math.max(0, top)) return false;
    }
  }
  const path = style.clipPath ?? '';
  const inset = /^inset\(([^)]+)\)/u.exec(path);
  if (inset) {
    const values = inset[1].split(/\s+round\s+/u)[0].trim().split(/\s+/u);
    const sides = [values[0], values[1] ?? values[0], values[2] ?? values[0], values[3] ?? values[1] ?? values[0]];
    if (length(sides[0], box.height) + length(sides[2], box.height) >= box.height
      || length(sides[1], box.width) + length(sides[3], box.width) >= box.width) return false;
  }
  const round = /^(circle|ellipse)\(([^)]+)\)/u.exec(path);
  if (round) {
    const [radii, centre = '50% 50%'] = round[2].split(/\s+at\s+/u);
    const coords = centre.trim().split(/\s+/u);
    const coordinate = (value, size) => value === 'center' ? size / 2 : ['left', 'top'].includes(value) ? 0
      : ['right', 'bottom'].includes(value) ? size : length(value, size);
    const cx = coordinate(coords[0], box.width), cy = coordinate(coords[1] ?? '50%', box.height);
    const rs = radii.trim().split(/\s+/u);
    const radius = (value, size, at) => value === 'closest-side' ? Math.min(Math.abs(at), Math.abs(size - at))
      : value === 'farthest-side' ? Math.max(Math.abs(at), Math.abs(size - at)) : length(value, size);
    const rx = radius(rs[0], round[1] === 'circle' ? Math.hypot(box.width, box.height) / Math.SQRT2 : box.width, cx);
    const ry = round[1] === 'circle' ? rx : radius(rs[1] ?? rs[0], box.height, cy);
    if (Number.isFinite(rx) && Number.isFinite(ry) && Number.isFinite(cx) && Number.isFinite(cy)) {
      if (rx <= 0 || ry <= 0) return false;
      const dx = Math.max(0, -cx, cx - box.width) / rx, dy = Math.max(0, -cy, cy - box.height) / ry;
      if (dx * dx + dy * dy >= 1) return false;
    }
  }
  const polygon = /^polygon\((.+)\)/u.exec(path);
  if (polygon) {
    let points = polygon[1].replace(/^(?:evenodd|nonzero),\s*/u, '').split(',').map(pair => {
      const [x, y] = pair.trim().split(/\s+/u); return [length(x, box.width), length(y, box.height)];
    });
    if (points.length >= 3 && points.every(point => point.every(Number.isFinite))) {
      // Clip the polygon to the border box before measuring its area.
      for (const [axis, edge, sign] of [[0, 0, 1], [0, box.width, -1], [1, 0, 1], [1, box.height, -1]]) {
        const clipped = [];
        for (let at = 0; at < points.length; at += 1) {
          const a = points[at], b = points[(at + 1) % points.length];
          const insideA = (a[axis] - edge) * sign >= 0, insideB = (b[axis] - edge) * sign >= 0;
          if (insideA) clipped.push(a);
          if (insideA !== insideB) {
            const ratio = (edge - a[axis]) / (b[axis] - a[axis]);
            clipped.push([a[0] + ratio * (b[0] - a[0]), a[1] + ratio * (b[1] - a[1])]);
          }
        }
        points = clipped;
      }
      // Signed areas cancel for a painted self-intersecting polygon.
      // Only an empty or collinear clipped shape proves no painted area.
      const anchor = points[0], second = points.find(point => anchor && (point[0] !== anchor[0] || point[1] !== anchor[1]));
      if (!second || !points.some(point => Math.abs((second[0] - anchor[0]) * (point[1] - anchor[1])
        - (second[1] - anchor[1]) * (point[0] - anchor[0])) > 0.001)) return false;
    }
  }
  return true;
}

function dragEvidenceSource(node, input) {
  // D16a: movement belongs to the selected source, including a retained
  // title that moves independently of its explicit draggable owner. Only
  // text ownership is promoted (D15f); never replace the movement baseline.
  const textOwner = source => {
    for (let at = source, depth = 0; at && at !== document.body && depth < 5; at = at.parentElement, depth += 1) {
      const box = at.getBoundingClientRect();
      if (at.getAttribute('draggable') === 'true' && box.width > 0 && box.height > 0) return at;
    }
    return source;
  };
  let ownedSource = textOwner(node);
  let destination = input?.destination ?? input;
  const withheld = input?.withheld === true;
  const paints = __APC_DRAG_PAINTS__;
  const noticeItem = __APC_DRAG_NOTICE_ITEM__;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const clean = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const words = element => clean(text(element)).toLowerCase();
  const position = element => {
    const box = element.getBoundingClientRect();
    let x = box.left + box.width / 2 + scrollX, y = box.top + box.height / 2 + scrollY;
    for (let at = element.parentElement; at && at !== document.body && at !== document.documentElement; at = at.parentElement) {
      x += at.scrollLeft; y += at.scrollTop;
    }
    return { x, y, width: box.width, height: box.height };
  };
  const container = (source, target) => {
    let at = source;
    while (at && !at.contains(target)) at = at.parentElement;
    return at ?? document.body ?? document.documentElement;
  };
  let common = container(node, destination);
  const fullText = element => `${element?.innerText ?? ''}`.slice(0, 131_072);
  // Preserve ownership at press even if a source child is later portalled out.
  // Current descendants also belong to the retained/D15b re-resolved source.
  const pressed = new Set();
  const ownershipParent = part => part.assignedSlot ?? part.parentNode ?? part.host ?? part.getRootNode?.()?.host;
  const remember = root => {
    if (pressed.has(root)) return;
    pressed.add(root);
    for (const child of root.childNodes ?? []) remember(child);
    if (root.shadowRoot) remember(root.shadowRoot);
  };
  remember(ownedSource);
  const owns = root => {
    for (let at = root; at; at = ownershipParent(at)) if (at === ownedSource || pressed.has(at)) return true;
    return false;
  };
  let ownedContainers;
  const refreshOwnership = () => {
    ownedContainers = new Set();
    for (const root of [ownedSource, ...[...pressed].filter(part => !pressed.has(ownershipParent(part)))]) {
      for (let at = root; at && !ownedContainers.has(at); at = ownershipParent(at)) ownedContainers.add(at);
    }
  };
  refreshOwnership();
  const text = element => sourceFreeText(element, false);
  const lines = value => value.split('\n').map(clean).filter(Boolean);
  const subtract = (all, part) => {
    const counts = new Map();
    for (const line of part) counts.set(line, (counts.get(line) ?? 0) + 1);
    return all.filter(line => { const count = counts.get(line) ?? 0;
      if (count) counts.set(line, count - 1); return count === 0; });
  };
  const added = (before, after) => subtract(after, before);
  // D17e: layers count repeated lines. Keep this separate from the notice
  // reader's set comparison, and preserve original bytes for display.
  const layerLines = value => `${value ?? ''}`.split(/\r?\n|\s+[·•|]\s+/u).map(line => line.trim()).filter(Boolean);
  const freshLayerText = (value, previous) => {
    const counts = new Map();
    for (const line of previous.flatMap(layerLines)) {
      const key = clean(line); counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return layerLines(value).filter(line => {
      const key = clean(line), count = counts.get(key) ?? 0;
      if (count) counts.set(key, count - 1);
      return count === 0;
    }).join('\n');
  };
  const changedLayer = (value, before) => Boolean(freshLayerText(value, [before]) || freshLayerText(before, [value]));
  let bound;
  const resetBound = () => { bound = { visits: 2_000, chars: 16_384, until: Date.now() + 40 }; };
  const safeText = element => withheld ? '[masked]' : secret.redactBounded(element, { rendered: true, context: true, bound });
  const noticeSelector = '[role~="alert"], [aria-live]:not([aria-live="off"]), [role~="status"], [role~="log"], [data-toast], [class*="toast" i], [class*="snackbar" i]';
  // Freeze the original scope before release: landing in a newly appeared
  // status must never turn that notice into an item container.
  const scopes = new Set();
  const retainScopes = source => {
    for (const root of [source, common]) for (let at = root; at; at = at.parentElement)
      if (at.matches(noticeSelector)) scopes.add(at);
  };
  retainScopes(node);
  const isNoticeItem = element => noticeItem(element, scopes);
  const isNoticeRoot = element => element.matches(noticeSelector) && isNoticeItem(element);
  // D4': one rendered-layout serialization for every raw comparison and
  // title read. Inline markup contributes no line boundary; notice subtrees
  // contribute nothing, including when an empty notice mounts or disappears.
  const serialize = (root, stop = null, seen = null, omitted = null, masked = false, keepNotices = false) => {
    if (omitted && owns(root)) return '';
    if (masked && (bound.exhausted || --bound.visits < 0 || Date.now() >= bound.until)) {
      bound.exhausted = true; return '[masked]';
    }
    if (root.nodeType === 3) {
      const raw = root.textContent ?? '';
      const value = masked ? withheld ? '[masked]' : secret.redactBounded(root.parentElement,
        { text: raw, attribute: false, rendered: true, context: true, bound }) : raw;
      const space = getComputedStyle(root.parentElement).whiteSpace;
      return /^(?:pre|pre-wrap|break-spaces)$/u.test(space) ? value
        : space === 'pre-line' ? value.replace(/[ \t\f]+/gu, ' ') : value.replace(/[ \t\r\n\f]+/gu, ' ');
    }
    if (root.nodeType !== 1 || !keepNotices && isNoticeRoot(root)
      || ['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(root.tagName)) return '';
    const style = getComputedStyle(root);
    if (style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility)) return '';
    if (root.tagName === 'BR') return '\n';
    const value = root === stop ? marker : masked && !ownedContainers.has(root) ? safeText(root)
      : [...root.childNodes].map(child => serialize(child, stop, seen, omitted, masked, keepNotices)).join('').slice(0, 131_072);
    seen?.(root, value);
    if (!value) return '';
    const parentDisplay = root.parentElement ? getComputedStyle(root.parentElement).display : '';
    const boundary = style.display !== 'contents' && (/^(?:inline-)?(?:flex|grid)$/u.test(parentDisplay)
      || !/^(?:inline(?:-block|-flex|-grid|-table)?|contents)$/u.test(style.display));
    return boundary ? `\n${value}\n` : value;
  };
  const sourceFreeText = (root, masked, budget = null) => {
    if (!root || owns(root)) return '';
    const previousBound = bound;
    if (budget) bound = budget;
    try {
      if (!ownedContainers.has(root)) return masked ? safeText(root) : fullText(root);
      const value = serialize(root, null, null, node, masked, true);
      // Each fragment first retains its own privacy ancestry. Redact the
      // combined text against the intact root's value set too (D3); never
      // excise nodes from the DOM or split a private wrapper before masking.
      return masked ? withheld ? '[masked]' : secret.redactBounded(root,
        { text: value, attribute: false, rendered: true, context: true, bound }) : value;
    } finally { bound = previousBound; }
  };
  const scopedText = (root, masked) => {
    if (owns(root)) return '';
    if (root.nodeType === 1 && isNoticeRoot(root)) return '';
    if (masked) {
      const safe = sourceFreeText(root, true);
      if (!root.querySelector(noticeSelector)) return safe;
      // Redact intact DOM values before excluding notice display. Removing
      // text inside a private wrapper first would split its protected value.
      const notices = [...root.querySelectorAll(noticeSelector)]
        .filter(notice => isNoticeRoot(notice) && !isNoticeItem(notice.parentElement));
      const omitted = notices.flatMap(notice => lines(sourceFreeText(notice, true)));
      return bound.exhausted ? '[masked]' : subtract(lines(safe), omitted).join('\n');
    }
    // D15d: only text outside the retained/re-resolved source can vote.
    // Identity/title reads keep the full serialization; display still uses
    // the shared redactor on intact DOM values, never on excised fragments.
    return serialize(root, null, null, node);
  };
  // Notices have their own before/final-text policy. Their removal or an
  // unchanged line must not vote again through the scoped text comparison.
  // Read maximal subtrees outside the actual destination, not a text
  // subtraction: an identical clock line elsewhere must not steal its line.
  // A private marker keeps the destination's place in the common order.
  let marker = '\u0000';
  while (text(common).includes(marker)) marker += '\u0000';
  const outside = (root, masked) => {
    if (owns(root)) return '';
    if (!masked) return serialize(root, destination, null, node);
    if (root === destination) return marker;
    if (masked && (bound.exhausted || --bound.visits < 0 || Date.now() >= bound.until)) {
      bound.exhausted = true; return '[masked]';
    }
    if (root.nodeType === 3) return masked ? (withheld ? '[masked]' : secret.redactBounded(root.parentElement,
      { text: root.textContent ?? '', attribute: false, context: true, bound })) : root.textContent ?? '';
    if (root.nodeType !== 1) return '';
    const style = getComputedStyle(root);
    if (style.display === 'none' || style.visibility === 'hidden') return '';
    if (!root.contains(destination)) return scopedText(root, masked);
    if (masked && (withheld
      || secret.explicit(root) || secret.classify(root)?.wholeValue)) return '[masked]';
    const parts = [];
    for (const child of root.childNodes) {
      parts.push(outside(child, masked));
      if (masked && bound.exhausted) return '[masked]';
    }
    return parts.join('\n').slice(0, 131_072);
  };
  // D17f′: the destination's branch — the child of the common container holding the destination (a heading's canvas).
  const branchOf = () => {
    let at = destination;
    while (at?.parentElement && at.parentElement !== common) at = at.parentElement;
    return at?.parentElement === common ? at : destination;
  };
  const snapshot = () => {
    resetBound();
    return { common: scopedText(common, false), outside: lines(outside(common, false)), destination: lines(scopedText(destination, false)),
      branch: lines(scopedText(branchOf(), false)),
      safeOutside: lines(outside(common, true)), safeDestination: lines(scopedText(destination, true)),
      // The common container supplies legacy line ordering, without a body
      // redaction. All output reads share this snapshot's finite budget.
      safeCommon: lines(scopedText(common, true)) };
  };
  const visible = element => element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden';
  const layers = () => [...document.querySelectorAll('[role~="dialog"], [role~="alertdialog"], [role~="listbox"], [role~="menu"], [aria-modal="true"], dialog, [popover]')]
    .filter(element => !owns(element) && visible(element) && (element.tagName !== 'DIALOG' || element.hasAttribute('open')));
  const layerKind = element => `${element.tagName}:${element.getAttribute('role') ?? ''}:${element.getAttribute('aria-modal') ?? ''}`;
  const before = snapshot(), oldLayers = layers().map(element => ({ element, id: element.id,
    kind: layerKind(element), words: words(element), text: text(element), display: sourceFreeText(element, true), position: position(element) })), oldPosition = position(node);
  const oldNoticeText = [...document.querySelectorAll(noticeSelector)].filter(element => !owns(element) && visible(element)).map(text);
  const oldDisplayLost = bound.exhausted === true;
  const oldParent = node.parentElement;
  const wordSet = value => new Set(clean(value).toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []);
  const headerSelector = 'header, h1, h2, h3, h4, h5, h6, [role~="heading"]';
  // A list wrapper does not hide its column's own heading. Stop at the
  // common container so unrelated page text never supplies identifying words.
  let sourceContainer = oldParent;
  while (sourceContainer?.parentElement && sourceContainer !== common && sourceContainer.parentElement !== common)
    sourceContainer = sourceContainer.parentElement;
  let destinationContainer = destination;
  while (destinationContainer.parentElement && destinationContainer !== common && destinationContainer.parentElement !== common)
    destinationContainer = destinationContainer.parentElement;
  const destinationHeaders = [...destinationContainer.childNodes].filter(child => child.nodeType === 3 || child.nodeType === 1
    && (child.matches(headerSelector) || child.matches('span, label, output') && child.getAttribute('draggable') !== 'true'))
    .map(child => serialize(child)).join('\n');
  const itemSelector = 'article, tr, [role~="row"], [role~="gridcell"], li, [role~="listitem"], [role~="option"], [role~="treeitem"], [draggable="true"]';
  const sourcePeerText = root => {
    if (!root || root === node || root === destinationContainer && !root.contains(node)) return '';
    if (root.nodeType === 3) return root.parentElement === sourceContainer ? root.textContent ?? '' : '';
    if (root.nodeType !== 1 || isNoticeRoot(root)) return '';
    const header = root.parentElement === sourceContainer && (root.matches(headerSelector)
      || root.matches('span, label, output') && root.getAttribute('draggable') !== 'true');
    const peer = root.matches(itemSelector) || root.parentElement === oldParent && root.tagName === node.tagName;
    if (root !== sourceContainer && !root.contains(node) && (header || peer)) return serialize(root);
    return [...root.childNodes].map(sourcePeerText).filter(Boolean).join('\n');
  };
  // D6: capture the source/sibling/header word sets exactly once, O(items +
  // their text). No per-candidate rescans of either container or the document.
  const sharedWords = wordSet(`${sourcePeerText(sourceContainer)}\n${destinationHeaders}`);
  const title = lines(serialize(node)).reduce((longest, line) => line.length > longest.length ? line : longest, '');
  let identifying = [...wordSet(title)].filter(word => !sharedWords.has(word)
    && !/\p{N}/u.test(word) && !['ago', 'now', 'just', 'today', 'yesterday'].includes(word));
  if (!identifying.length) identifying = [...wordSet(title)];
  const names = [input?.phrase ?? '', input?.to ?? '', ...identifying];
  const oldIndex = oldParent ? [...oldParent.children].indexOf(node) : -1;
  const oldUrl = location.href;
  const sourceTag = node.tagName;
  // Preserve the unchanged wordless CLASS/NEIGHBOUR pair: without any title
  // text, retain main's frozen class signature. Classes never identify a
  // word-bearing source or contribute to D6's identifying words.
  const wordlessTokens = title ? null : [...node.classList].sort().join(' ');
  const sourceAttributes = ['draggable', 'role', 'aria-label'].map(name => [name, node.getAttribute(name)]);
  const sourceAncestors = new Set();
  for (let at = oldParent; at; at = at.parentElement) sourceAncestors.add(at);
  let recovered = false;
  // D15b: a single postorder word pass, followed by outermost matching roots.
  // This is source identity evidence, never a whole-document text comparison.
  // No destination-region, adjacency or newly-held-item landing exception.
  const resolveSource = () => {
    const candidates = [];
    serialize(document.documentElement, null, (element, value) => {
      // A retained ancestor is the original container, never a replacement
      // for its detached child, even on pointer-only div lists. Joining inline
      // runs before tokenizing also preserves words split by emphasis markup.
      if (sourceAncestors.has(element) || element.tagName !== sourceTag
        || !sourceAttributes.every(([name, value]) => element.getAttribute(name) === value)) return;
      if (wordlessTokens !== null && (clean(value) || [...element.classList].sort().join(' ') !== wordlessTokens)) return;
      const found = wordSet(value);
      if (identifying.every(word => found.has(word)) && !isNoticeItem(element) && paints(element)) candidates.push(element);
    });
    const matching = new Set(candidates);
    const roots = candidates.filter(element => {
      for (let at = element.parentElement; at; at = at.parentElement) if (matching.has(at)) return false;
      return true;
    });
    return roots.length === 1 ? roots[0] : null;
  };
  const refreshSource = () => {
    if (node.isConnected === false) {
      const replacement = resolveSource();
      if (replacement) { node = replacement; recovered = true; }
    }
    if (node.isConnected) ownedSource = textOwner(node);
    refreshOwnership();
  };
  // An ordinary page can implement a drop by coordinates even when a cover
  // receives the event. Only a verified alternative overrides its normal point.
  const betterPoint = (element, outer, offset) => {
    const supported = __APC_DRAG_SUPPORTED_POINT__;
    const { left, top, width, height } = element.getBoundingClientRect();
    const bounds = { x: left, y: top, width, height };
    const frames = [];
    let view = element.ownerDocument.defaultView;
    // Build local-to-page coordinates and verify that each enclosing frame
    // is itself exposed. A cross-origin boundary cannot supply that proof.
    while (view?.parent && view.parent !== view) {
      const frame = view.frameElement;
      if (!frame || !frame.offsetWidth || !frame.offsetHeight) return null;
      // A bounding rectangle gives an axis-aligned mapping only. An ancestor
      // can rotate or skew the frame as readily as the frame can itself.
      let insetX = frame.clientLeft, insetY = frame.clientTop;
      for (let at = frame; at; at = at.parentElement ?? at.getRootNode().host) {
        const style = frame.ownerDocument.defaultView.getComputedStyle(at);
        if (at === frame) {
          insetX += parseFloat(style.paddingLeft) || 0;
          insetY += parseFloat(style.paddingTop) || 0;
        }
        if (style.rotate && style.rotate !== 'none' || style.perspective && style.perspective !== 'none'
            || style.scale?.split(' ').some(value => Number(value) < 0)) return null;
        if (style.transform && style.transform !== 'none') {
          const matrix = new DOMMatrixReadOnly(style.transform);
          if (!matrix.is2D || matrix.b || matrix.c || matrix.a <= 0 || matrix.d <= 0) return null;
        }
      }
      const rect = frame.getBoundingClientRect();
      const sx = rect.width / frame.offsetWidth, sy = rect.height / frame.offsetHeight;
      if (!(sx > 0 && sy > 0)) return null;
      frames.push({ frame, sx, sy, x: rect.left + insetX * sx, y: rect.top + insetY * sy });
      view = view.parent;
    }
    const preferred = { x: outer.x + outer.width / 2 + offset, y: outer.y + outer.height / 2 + offset };
    for (let i = frames.length - 1; i >= 0; i--) {
      const f = frames[i];
      preferred.x = (preferred.x - f.x) / f.sx;
      preferred.y = (preferred.y - f.y) / f.sy;
    }
    const project = (x, y, checkFrames) => {
      for (const f of frames) {
        x = f.x + x * f.sx;
        y = f.y + y * f.sy;
        if (checkFrames) {
          for (let owner = f.frame; owner;) {
            const root = owner.getRootNode();
            if (root.elementFromPoint(x, y) !== owner) return null;
            owner = root.host;
          }
        }
      }
      return { x, y };
    };
    const point = supported(element, bounds, (hit, x, y) =>
      (hit === element || element.contains(hit)) && (!frames.length || project(x, y, true)), preferred);
    return point && point !== preferred ? project(point.x, point.y, false) : null;
  };
  const contacts = ([sourceBox, targetBox]) => {
    const adjustments = {};
    for (const [key, element, box, offset] of [['start', node, sourceBox, 0], ['release', destination, targetBox, 2]]) {
      try {
        const point = betterPoint(element, box, offset);
        if (point) adjustments[key] = point;
      } catch { /* The normal gesture still works without a contact reading. */ }
    }
    return adjustments;
  };
  return { contacts, noticeContext: { scopes, names, owns, refreshSource, text: sourceFreeText }, read(next = null) {
    const settling = next?.settling === true;
    const detached = common.isConnected === false || destination.isConnected === false;
    if (detached && !next) return { detached: true };
    const scopeLost = detached && !(next?.source?.isConnected && next?.destination?.isConnected);
    if (detached && !scopeLost) {
      // Only the same single phrase ends may regain the original scope.
      // Lost scope never expands to document.body or any other fallback.
      destination = next.destination;
      common = container(next.source, destination);
      retainScopes(next.source);
    }
    refreshSource();
    if (node.isConnected === false && settling) return { sourceMissing: true };
    const after = scopeLost ? null : snapshot();
    const shape = line => line.replace(/\p{N}+/gu, '#');
    let localAdded = [], reordered = false, destinationRemoved = false, said = [];
    if (after) {
      const outsideBefore = before.outside, outsideAfter = after.outside;
      // D17f‴ (Sol 26): an added outside line is chatter only when paired one for one with a removed line of the same
      // digit shape (a clock ticking); a new row beside a similar one ('Text field 2' by 'Text field 1') is not.
      const unpaired = (beforeLines, afterLines) => {
        const left = new Map();
        for (const line of subtract(beforeLines, afterLines)) left.set(shape(line), (left.get(shape(line)) ?? 0) + 1);
        return added(beforeLines, afterLines).filter(line => {
          const count = left.get(shape(line)) ?? 0;
          if (count) left.set(shape(line), count - 1);
          return line !== marker && count === 0;
        });
      };
      localAdded = [...unpaired(outsideBefore, outsideAfter), ...added(before.destination, after.destination)];
      // Reordering compares only shared lines, in their retained order.
      // Removed text and duplicate outside clock shapes are not newly revealed
      // text and cannot invent a reorder. Destination additions still count.
      const sharedOrderChanged = (beforeLines, afterLines) => {
        const shared = (values, other) => subtract(values, subtract(values, other));
        return shared(beforeLines, afterLines).join('\n') !== shared(afterLines, beforeLines).join('\n');
      };
      reordered = sharedOrderChanged(outsideBefore.map(shape), outsideAfter.map(shape))
        || sharedOrderChanged(before.destination, after.destination);
      // D17f′ (Sol 20, 24): the destination's branch losing a line of its source-free text is drop evidence (a canvas's
      // 'Drop fields here' replaced by a blank input, the canvas named by its heading), as a layer's is; removed text is
      // never said. A removed line paired one for one with an added line of the same digit shape is chatter (a clock
      // ticking); a removed line with no such partner is evidence, however many copies of it remain (Sol 25).
      destinationRemoved = subtract(subtract(before.branch, after.branch).map(shape),
        added(before.branch, after.branch).map(shape)).length > 0;
      said = [...unpaired(before.safeOutside, after.safeOutside), ...added(before.safeDestination, after.safeDestination)];
    } else resetBound();
    const replacedLayers = new Set(), layerBaselines = new Map();
    const opened = layers().filter(layer => {
      const retained = oldLayers.find(old => old.element === layer);
      if (retained) { layerBaselines.set(layer, retained); return changedLayer(text(layer), retained.text); }
      const at = position(layer);
      const replacement = oldLayers.find(old => old.element.isConnected === false && !replacedLayers.has(old)
        && old.kind === layerKind(layer) && (old.id && old.id === layer.id || old.words === words(layer))
        && Math.hypot(at.x - old.position.x, at.y - old.position.y) <= 8
        && Math.abs(at.width - old.position.width) <= 8 && Math.abs(at.height - old.position.height) <= 8);
      if (replacement) { replacedLayers.add(replacement); layerBaselines.set(layer, replacement); return changedLayer(text(layer), replacement.text); }
      return true;
    });
    const current = position(node);
    // Parent/index changes decide only for the retained source. A re-render's
    // new DOM ancestry is not movement; its settled page position decides.
    const samePlace = node.isConnected && (recovered || node.parentElement === oldParent
      && (oldParent ? [...oldParent.children].indexOf(node) : -1) === oldIndex);
    const displaced = Math.hypot(current.x - oldPosition.x, current.y - oldPosition.y) > 8;
    const moved = !node.isConnected || !samePlace || displaced;
    const layerText = layer => {
      const old = layerBaselines.get(layer);
      // Removing a line changes the multiset without revealing new text.
      if (old && !freshLayerText(text(layer), [old.text])) return '';
      const display = old ? freshLayerText(sourceFreeText(layer, true), [old.display]) : sourceFreeText(layer, true);
      return oldDisplayLost || bound.exhausted ? '[masked]' : display || (clean(text(layer)) ? '[masked]' : '');
    };
    const notices = opened.filter(layer => layer.matches('dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"], [popover]')
      && freshLayerText(text(layer), [...oldNoticeText, ...oldLayers.map(old => old.text)]))
      .map(layerText).filter(Boolean);
    const legacyMoved = node.isConnected === false || node.parentElement !== oldParent
      || (oldParent ? [...oldParent.children].indexOf(node) : -1) !== oldIndex
      || Math.hypot(current.x - oldPosition.x, current.y - oldPosition.y) > 8;
    const navigated = location.href !== oldUrl;
    // D17f: baseline changes already compare source-free text, including
    // removals. Newly opened layers still exclude source-only text.
    const positiveLayers = opened.filter(layer => layerBaselines.has(layer)
      || !ownedContainers.has(layer) || clean(text(layer)));
    // Compatibility display is confined to the original/re-established scope.
    // Outside notices are read and classified by the notice reader, not by a
    // whole-page text diff. On scope loss only movement, layers and navigation
    // may vote here; the caller also considers classified notices.
    return { moved, samePlace, positionOnly: samePlace && displaced,
      position: { x: current.x, y: current.y }, notices, scopeLost, revealed: [...said, ...opened.map(layerText).filter(Boolean)]
        .map(value => secret.redactLabelled(value)).join('\n').slice(0, 1_000),
      changed: (localAdded.length > 0 || reordered || destinationRemoved) || positiveLayers.length > 0 || navigated,
      legacyMoved, legacyDropped: !scopeLost && (legacyMoved || clean(after.common) !== clean(before.common) || opened.length > 0 || navigated),
      legacyRevealed: withheld || scopeLost ? '' : [...added(before.safeCommon, after.safeCommon),
        ...opened.filter(layer => !common.contains(layer)).map(layerText).filter(Boolean)].join('\n').slice(0, 1_000) };
  } };
}
export const dragEvidenceInDocument = composeSecretPageFunction(pageFunctionOfText(`${dragEvidenceSource.toString()
  .split('__APC_DRAG_SUPPORTED_POINT__').join('(' + supportedDragPoint.toString() + ')')
  .replace('__APC_DRAG_PAINTS__', () => `(${dragPaintsArea})`)
  .replace('__APC_DRAG_NOTICE_ITEM__', () => `(${dragIsNoticeItem})`)}`));

// Lend this miss-only reader describe's exact draggable inventory and its
// corresponding elements. The shared describe reader itself is unchanged.
const gatherDragElements = pageFunctionOfText(`${gatherSurfaceFacts.toString()
  .replace('const draggables = [];', 'const draggables = [], draggableElements = [];')
  .replace('draggables.push({ phrase });', 'draggables.push({ phrase }); draggableElements.push(element);')
  .replace('return withElements ? { facts,', 'return withElements ? { facts, draggableElements,')}`);
function dragNearestSource({ source, destination }) {
  const gather = __APC_DRAG_GATHER__;
  const surface = source ? gather({ withElements: true }) : { facts: {}, draggableElements: [] };
  const namedElements = [];
  const clean = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  let visited = 0;
  for (const element of destination ? document.querySelectorAll('*') : []) {
    if (++visited > 6_000 || namedElements.length >= 1_200) break;
    if (['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(element.tagName)
      || element.getClientRects().length === 0 || getComputedStyle(element).visibility === 'hidden') continue;
    const explicit = element.getAttribute('aria-label') || element.getAttribute('title') || element.getAttribute('alt');
    const own = clean(element.textContent);
    if (!explicit && [...element.children].some(child => clean(child.textContent) === own)) continue;
    const label = clean(explicit || own);
    if (!label || label.length > 128) continue;
    namedElements.push(element);
  }
  return { ...surface, namedElements, dragPrivacy: true };
}
export const dragNearestInDocument = pageFunctionOfText(`${dragNearestSource.toString()
  .replace('__APC_DRAG_GATHER__', () => `(${gatherDragElements})`)}`);
