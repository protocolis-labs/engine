// Serializable composed-tree visibility (FIELDFIX21 K16, scoped 21 Oct 2026). An element is shown by the rule describe has
// always used — rendered (display, visibility, a layout box) — and one more: it does not sit inside a dialog layer that the
// page closed but left behind (faded to opacity 0, made invisible or inert, yet still laid out and hit-testable). Opacity is
// judged on dialog layers ONLY: hover-revealed controls (player buttons, carousel arrows, row actions) and panels fading in
// are opacity 0 for a moment and stay shown, as on main. `labelledNative` is accepted for callers' sake; a transparent native
// input over its label is shown by this rule anyway.
export function pageElementVisible(node, { labelledNative = false, memo = null } = {}) {
  void labelledNative;
  if (!node || node.isConnected === false) return false;
  const view = node.ownerDocument?.defaultView;
  // The element's own rule — rendered, not visibility hidden or collapse, a layout box — by the browser's own check where
  // it has one (cheap); a computed style only where it has not (creating thousands of style objects cost describe ~5%).
  let ownShown = null;
  if (typeof node.checkVisibility === 'function') {
    try { ownShown = node.checkVisibility({ visibilityProperty: true }); } catch { ownShown = null; }
  }
  if (ownShown === null) {
    const style = view?.getComputedStyle?.(node) ?? (typeof getComputedStyle === 'function' ? getComputedStyle(node) : null);
    ownShown = !!style && style.display !== 'none' && style.visibility !== 'hidden' && style.visibility !== 'collapse';
  }
  if (!ownShown) return false;
  if (typeof node.getClientRects !== 'function' || node.getClientRects().length === 0) return false;
  const layers = '[role~="dialog"], [role~="alertdialog"], dialog, [aria-modal="true"]';
  // Whether a dialog layer is closed: inert, its own box gone, faded to 0 (with its ancestors), or invisible.
  const closedLayer = at => {
    if (at.inert === true || at.hasAttribute('inert')) return true;
    // A layer drawn as display:contents has no box of its own (its checkVisibility answers false) and its opacity
    // paints nothing: its children's own boxes say what shows (review P2, 21 Oct 2026). Its ancestors still count.
    const drawn = (view?.getComputedStyle?.(at) ?? null)?.display !== 'contents';
    if (drawn && typeof at.checkVisibility === 'function') {
      let shown = true;
      try { shown = at.checkVisibility({ opacityProperty: true, visibilityProperty: true }); } catch { shown = true; }
      if (!shown) return true;
    }
    // Also the layer's cumulative opacity through its composed ancestors (engines without checkVisibility, and the same
    // answer where it exists); dialog layers are few, so this walk is cheap.
    let opacity = 1;
    for (let up = at, hops = 0; up && hops < 256; up = up.assignedSlot ?? up.parentElement ?? up.getRootNode?.()?.host ?? null, hops += 1) {
      if (up.nodeType !== 1) continue;
      const seen = view?.getComputedStyle?.(up) ?? null;
      if (seen?.display === 'contents') continue;
      if (seen && ['hidden', 'collapse'].includes(seen.visibility)) return true;
      const own = Number(seen?.opacity === '' || seen?.opacity == null ? 1 : seen.opacity);
      if (Number.isFinite(own)) opacity *= own;
      if (opacity === 0) return true;
    }
    return false;
  };
  // A caller that reads many elements of one unchanging page (describe) passes its own `memo` (a WeakMap for that one
  // read): every element shares its ancestors, so the walk then costs about one step per distinct ancestor instead of
  // one per element times depth (FIELDFIX21 R10d). Without one, nothing is kept between calls.
  const known = memo instanceof WeakMap ? memo : null;
  const chain = [];
  let closed = false;
  for (let at = node, depth = 0; at && depth < 256; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host ?? null, depth += 1) {
    if (known?.has(at)) { closed = known.get(at); break; }
    chain.push(at);
    if (at.nodeType === 1 && typeof at.matches === 'function' && at.matches(layers) && closedLayer(at)) { closed = true; break; }
  }
  if (known) for (const at of chain) known.set(at, closed);
  if (closed) return false;
  return true;
}

// GHOSTLAYER32 (FC-0282, 2 Nov 2026): a layer counts by what a person can see of it. A dialog the page keeps shut — parked past
// the view's edge, or given no box — shows nothing and blocks nothing, however it is marked. ONE rule says so: the dialog is gone
// only when nothing in it is on screen. Everything in it is walked — its light tree, every open shadow root, a slot's assigned
// nodes, and (with `within`, the layer that holds it) what else the layer holds — and if ANY element has a box of real size in
// the view, as its holders let it show, the dialog is not gone: 16 px of it wide and 16 px tall. No kind of child decides
// anything; its box does. What cannot be seen into counts as still there: a custom element (a hyphen in its tag) drawn with no
// open root and nothing in its light tree could hold a closed one, and a ::before or ::after with real content that is fixed or
// absolute (it has no box to measure). Two guards stay: a dialog (or what it
// holds) in motion toward the view, a running transition that ends and moves a box (a keyframe's metadata moves none), and the
// caller's `keep` (its own readings, a wall's words). A walk that cannot be made (no view, no layout to judge by, a throw, more
// than 800 elements) leaves the dialog a layer: a false ghost stays said, a real blocker is never hidden. Read only.
// Self-contained: serialized into the page's isolated world, it imports nothing.
export function pageDialogGone(dialog, { keep = null, within = null } = {}) {
  const stays = why => ({ gone: false, why });
  try {
    const doc = dialog?.ownerDocument;
    const view = doc?.defaultView;
    if (!dialog || dialog.nodeType !== 1 || !view || typeof dialog.getBoundingClientRect !== 'function') return stays('unread');
    const viewWidth = view.innerWidth || doc.documentElement?.clientWidth || 0;
    const viewHeight = view.innerHeight || doc.documentElement?.clientHeight || 0;
    if (!(viewWidth > 0 && viewHeight > 0)) return stays('no view');
    if (typeof dialog.getClientRects === 'function' && dialog.getClientRects().length === 0) return stays('not laid out');
    // A document with no layout to judge by (a DOM built without a page) is never judged: the page itself stands in the view.
    const page = doc.documentElement?.getBoundingClientRect?.();
    if (!page || !(page.right - page.left >= viewWidth * 0.5 && page.right > 0 && page.left < viewWidth)) return stays('no layout');
    const boxOf = element => {
      const rect = element.getBoundingClientRect();
      return { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom };
    };
    // What of an element its holders let show: each holder that clips it (overflow not visible, from its containing block up:
    // a fixed box is held only by a holder that moves its frame — transform, filter, contain — an absolute one by a positioned
    // or such a holder) cuts its box. What is not certain to clip never does: the element then shows as it stands.
    const shownBox = element => {
      let box = boxOf(element);
      let mode = view.getComputedStyle(element).position;
      for (let at = element.parentElement ?? element.getRootNode?.()?.host ?? null, hops = 0;
        at && at.nodeType === 1 && at !== doc.body && at !== doc.documentElement && hops < 64;
        at = at.parentElement ?? at.getRootNode?.()?.host ?? null, hops += 1) {
        const look = view.getComputedStyle(at);
        // (A holder with no box of its own — display contents, or inline — clips nothing.)
        if (look.display === 'contents' || look.display === 'inline') continue;
        const moves = look.transform !== 'none' || look.filter !== 'none' || /paint|strict|content/u.test(`${look.contain ?? ''}`);
        if (mode === 'fixed' && !moves) continue;
        if (mode === 'absolute' && look.position === 'static' && !moves) continue;
        // (Each axis by its own overflow: clip in x with visible in y cuts across and not down.)
        const across = /^(?:hidden|clip|auto|scroll)$/u.test(`${look.overflowX}`);
        const down = /^(?:hidden|clip|auto|scroll)$/u.test(`${look.overflowY}`);
        if (across || down) {
          const holder = boxOf(at);
          box = { left: across ? Math.max(box.left, holder.left) : box.left, top: down ? Math.max(box.top, holder.top) : box.top,
            right: across ? Math.min(box.right, holder.right) : box.right, bottom: down ? Math.min(box.bottom, holder.bottom) : box.bottom };
          if (box.right <= box.left || box.bottom <= box.top) return box;
        }
        mode = look.position === 'fixed' || look.position === 'absolute' ? look.position : 'static';
      }
      return box;
    };
    // A box of real size in the view: 16 px of it wide and 16 px tall. The element's own box is asked first (what its holders let
    // show can only be less), then what its holders let show.
    const worth = rect => Math.min(viewWidth, rect.right) - Math.max(0, rect.left) >= 16
      && Math.min(viewHeight, rect.bottom) - Math.max(0, rect.top) >= 16;
    const real = element => {
      if (!worth(boxOf(element))) return false;
      if (typeof element.getClientRects === 'function' && element.getClientRects().length === 0) return false;
      try {
        if (typeof element.checkVisibility === 'function' && !element.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return false;
      } catch { /* an old engine: its box says */ }
      return worth(shownBox(element));
    };
    // Generated content that is fixed or absolute has no box to measure: it counts as there.
    const generated = element => ['::before', '::after'].some(part => {
      const look = view.getComputedStyle(element, part);
      return !/^(?:none|normal|""|'')?$/u.test(`${look?.content ?? ''}`) && /^(?:fixed|absolute)$/u.test(`${look?.position}`);
    });
    // A transition or animation on an element that ends and moves a box (a keyframe's metadata moves nothing).
    const MOVES = /^(?:transform|translate|rotate|scale|left|right|top|bottom|inset|margin|width|height)/u;
    const moving = element => {
      if (typeof element.getAnimations !== 'function') return false;
      for (const animation of element.getAnimations()) {
        const effect = animation.effect;
        if (!effect || effect.pseudoElement || !(animation.playState === 'running' || animation.pending === true)) continue;
        if (effect.getComputedTiming?.().iterations === Infinity) continue;
        const frames = typeof effect.getKeyframes === 'function' ? effect.getKeyframes() : [];
        if (frames.some(frame => Object.keys(frame).some(name => MOVES.test(name)))) return true;
      }
      return false;
    };
    // The walk: roots whose elements are all taken (an element with everything under it, an open shadow root, an element a slot
    // is given), and the held layer's elements without the layer itself, whose own box is no part of what it holds.
    const roots = [dialog];
    const taken = new Set();
    let dropped = false;
    const enter = root => {
      if (!root || roots.includes(root)) return;
      if (roots.length < 64) roots.push(root); else dropped = true;
    };
    const holder = within && within !== dialog ? within : null;
    enter(holder);
    let visits = 0;
    for (let index = 0; index < roots.length; index += 1) {
      const root = roots[index];
      for (const node of [...(root.nodeType === 1 && root !== holder ? [root] : []), ...root.querySelectorAll('*')]) {
        if (taken.has(node)) continue;
        taken.add(node);
        if ((visits += 1) > 800) return stays('not all read');
        if (node.shadowRoot) enter(node.shadowRoot);
        if (node.localName === 'slot') for (const given of node.assignedElements?.({ flatten: true }) ?? []) enter(given);
        if (real(node)) return stays('in view');
        if (generated(node)) return stays('generated content');
        if (moving(node)) return stays('in motion');
        // Drawn, with no open root and nothing in its light tree: a closed root could hold what is not seen.
        if (`${node.localName}`.includes('-') && !node.shadowRoot && node.childNodes?.length === 0
          && node.getClientRects?.().length > 0) return stays('cannot be seen into');
      }
    }
    if (dropped) return stays('not all read');
    // Mid-motion toward the view: the holders of the dialog, a transition that ends and moves a box.
    for (let at = dialog.parentElement ?? dialog.getRootNode?.()?.host ?? null, hops = 0; at && at.nodeType === 1 && hops < 32;
      at = at.parentElement ?? at.getRootNode?.()?.host ?? null, hops += 1) {
      if (moving(at)) return stays('in motion');
    }
    if (typeof keep === 'function') {
      let held = true;
      try { held = keep() === true; } catch { held = true; }
      if (held) return stays('kept');
    }
    return { gone: true, why: 'nothing in view' };
  } catch { return stays('unread'); }
}

// GHOSTLAYER32: whether a layer's words read as a wall or a check — the wall vocabulary's challenge and block wording (the
// patterns are handed in as sources: browser-kernel-wall-vocabulary is their one home), a captcha, an ad blocker. A reading
// that applies keeps a layer that would otherwise not count (pageDialogGone's `keep`): a wall is never dropped for its box.
// Self-contained; `sources` as wallProbeArgs gives them.
export function pageWallReading(words, sources) {
  const text = `${words ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  if (text.length === 0) return false;
  if (/captcha/u.test(text) || /\bad[\s-]?block|\bcontent[\s-]?blockers?\b/u.test(text)) return true;
  if (text.length >= sources.maxChars) return false;
  const scanned = text.slice(0, sources.scanChars);
  return new RegExp(sources.challengeSource, sources.flags).test(scanned) || new RegExp(sources.blockSource, sources.flags).test(scanned);
}

// Clipboard/mirror helpers with no user-facing label are not fields.
export function helperField(node, name) {
  if (`${name ?? ''}`.trim()) return false;
  const rect = node.getBoundingClientRect?.();
  if (rect && rect.width <= 8 && rect.height <= 8) return true;
  const style = node.ownerDocument?.defaultView?.getComputedStyle?.(node);
  return style?.opacity !== '' && style?.opacity != null && Number(style.opacity) === 0;
}
