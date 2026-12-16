// ONTOP01015 (0.10.15 item 1, "what is on top"; the build brief ON-TOP-BUILD-BRIEF.md, D2 to D4). WHICH MODAL DIALOGS
// ARE IN FRONT. One function decides, for every reader that asks (the model's foreground, the `front` field, the region
// word "dialog", the reply for a covered control), so they cannot disagree.
//
// The owner, offered a window because the engine could not press a button in a dialog: "Why do we need to open the window
// every 5 minutes?" With two modal dialogs open the engine worked in the FIRST ONE IN THE DOCUMENT: on his page the only
// "Continue" it could find was the lower dialog's disabled one.
//
// The rule. A modal is BEHIND only on evidence, in this order; every modal that is not behind is in front. Never by its
// size, never by its place in the document.
//   marked  the page itself marks it, or an ancestor, inert or hidden from assistive tools, AND another modal of the
//           census is not so marked (a widget that hides them all says nothing about which is on top);
//   drawn   another modal is drawn over it: at a point inside both boxes (the middle of their overlap first; where what is
//           there belongs to neither, up to four more points of the overlap) the topmost thing that belongs to either
//           belongs to the other one. A modal nested in another is the inner one's;
//   veil    every one of five points of its own box (the middle and four inset points, inside the view) is covered by
//           something that is not inside it and that draws there: another layer, or a frame that shows content;
//   focus   only where the drawing decided nothing between two modals whose boxes overlap: the other one holds the focus.
// What decides nothing: a point outside the view; a point where nothing is hit; a cover that lets the pointer through (it
// is never among the things hit); a frame that draws nothing; a dialog taller than the view.
// A modal that is still ANIMATING IN is not yet where it will be (scaled from nothing, sliding in from outside the view,
// not yet taking the pointer): what is drawn, a veil and the focus decide nothing for it or against it until it has
// settled, so no dialog is called behind because of where an animation happens to be. Only the page's own mark still
// counts. The answer says `moving` then, and a reader that can look again does, after a short timer.
//
// The page's own facts come in through `page`, so the function runs wherever its reader runs and holds no page access of
// its own (a page function inlines its source; it imports nothing and closes over nothing):
//   box(element)        its box in the view: { left, top, right, bottom }
//   at(x, y)            everything hit at the point, topmost first, through open shadow roots; [] where nothing is hit
//   holds(outer, node)  whether node is outer or inside it, through shadow roots and slots
//   owner(node)         the element a hit counts for: itself, or the opener of a menu or a list tied to one
//   marked(element)     whether the page marks it or an ancestor inert or hidden from assistive tools
//   draws(element)      whether a frame shows content at its box (anything that is no frame draws)
//   focused             the focused element, or null
//   moving(element)     whether it is still animating in (an animation that ends is running on it); optional
//   through(element)    whether the modal's own element lets the pointer through (a full-view wrapper around a panel); optional
//   view                { width, height }
// `modals` is the census: the visible modal dialogs, consent layers left out, in any order. With fewer than two modals
// only the veil is asked, and only when `page.frames` names a frame outside the modal that could veil it.
// Returns { front: [element], behind: [{ element, by, over }], moving? }.
// NOTES ON THE BODY BELOW (kept out of it: a page function ships with every character between its braces, in every
// reader that composes it, so a comment inside costs its length many times over in what is sent to the browser).
//   at `const own = (node, some) => {`:
//     The modal a node itself lies in among `some`: the innermost one that holds it.
//   at `const of = (node, some) => own(page.owner(node) `:
//     The modal a hit belongs to: its own, or the one its menu's opener is in (a tied menu is where its opener is).
//   at `const stack = page.at(x, y).map(node => own(node`:
//     (Round 2 of the verify. N5: what is drawn over what is read from each modal's OWN subtree; a menu tied to the lower
//     dialog's opener and left open over the upper dialog is no part of the lower dialog's drawing. M2: "a cover that
//     lets the pointer through is no evidence" holds for a modal too: where the other modal takes nothing at this point
//     and its own element lets the pointer through, the point decides nothing. A modal that is merely blocked there,
//     by a browser-held modal over it, is under it as before.)
//   at `const lets = typeof page.through === 'function' `:
//     (Round 2 of the verify, M2: a modal whose own element lets the pointer through is covered at a point only where it
//     takes the pointer itself and something is over that; where it takes nothing, what is met there is not over it.)
export function dialogsInFront(modals, page) {
  const view = page.view;
  const clip = ({ left, top, right, bottom }) => ({ left: Math.max(0, left), top: Math.max(0, top), right: Math.min(view.width, right), bottom: Math.min(view.height, bottom) });
  const boxes = new Map(modals.map(modal => [modal, clip(page.box(modal))]));
  const real = ({ left, top, right, bottom }) => right - left >= 1 && bottom - top >= 1;
  const points = ({ left, top, right, bottom }, inset) => {
    const w = right - left, h = bottom - top, cx = left + w / 2, cy = top + h / 2;
    return [[cx, cy], [left + w * inset, top + h * inset], [right - w * inset, top + h * inset],
      [left + w * inset, bottom - h * inset], [right - w * inset, bottom - h * inset]];
  };
  const own = (node, some) => {
    let found = null;
    for (const modal of some) if (page.holds(modal, node) && (found === null || page.holds(found, modal))) found = modal;
    return found;
  };
  const of = (node, some) => own(page.owner(node) ?? node, some);
  const behind = new Map();
  const put = (element, by, over = null) => { if (!behind.has(element)) behind.set(element, { element, by, over }); };
  const unmarked = modals.filter(modal => !page.marked(modal));
  if (unmarked.length > 0) for (const modal of modals) if (page.marked(modal)) put(modal, 'marked');
  const moving = new Set(typeof page.moving === 'function' && modals.length > 1 ? modals.filter(modal => !behind.has(modal) && page.moving(modal) === true) : []);
  const undecided = [];
  for (let i = 0; i < modals.length; i += 1) for (let j = i + 1; j < modals.length; j += 1) {
    const a = modals[i], b = modals[j], one = boxes.get(a), two = boxes.get(b);
    if (moving.has(a) || moving.has(b)) continue;
    const overlap = { left: Math.max(one.left, two.left), top: Math.max(one.top, two.top), right: Math.min(one.right, two.right), bottom: Math.min(one.bottom, two.bottom) };
    if (!real(overlap)) continue;
    let top = null;
    for (const [x, y] of points(overlap, 0.25)) {
      const stack = page.at(x, y).map(node => own(node, [a, b])).filter(modal => modal !== null);
      if (stack.length === 0) continue;
      const other = stack[0] === a ? b : a;
      if (!stack.includes(other) && typeof page.through === 'function' && page.through(other) === true) continue;
      top = stack[0];
      break;
    }
    if (top === null) undecided.push([a, b]);
    else put(top === a ? b : a, 'drawn', top);
  }
  for (const modal of modals) {
    if (behind.has(modal) || moving.has(modal) || !real(boxes.get(modal))) continue;
    if (modals.length < 2 && !(page.frames ?? []).some(frame => !page.holds(modal, frame))) continue;
    let cover = null;
    const lets = typeof page.through === 'function' && page.through(modal) === true;
    const veiled = points(boxes.get(modal), 0.1).every(([x, y]) => {
      const met = page.at(x, y);
      const topmost = met.find(node => page.draws(node));
      if (topmost === undefined || page.holds(modal, page.owner(topmost) ?? topmost)) return false;
      if (lets && !met.some(node => page.holds(modal, node))) return false;
      if ([...moving].some(other => page.holds(other, page.owner(topmost) ?? topmost))) return false;
      cover ??= topmost;
      return true;
    });
    if (veiled) put(modal, 'veil', cover);
  }
  for (const [a, b] of undecided) {
    if (behind.has(a) || behind.has(b) || page.focused === null) continue;
    const mine = of(page.focused, [a, b]);
    if (mine !== null) put(mine === a ? b : a, 'focus', mine);
  }
  return { front: modals.filter(modal => !behind.has(modal)), behind: [...behind.values()], ...(moving.size > 0 ? { moving: true } : {}) };
}

// WHAT A CONSENT LAYER IS, for the census above: the overlay code's own test (src/browser-page-overlays.mjs, overlayRulesSource:
// consentBasis and its three word lists), copied here character for character so that a reader which does not carry the whole
// overlay rules (15,800 characters) can still leave consent layers out. tests/ontop01015-dialogs-in-front.test.mjs holds the
// copy to its original: the three lists are found verbatim in overlayRulesSource's own text, and the two answer alike.
// A consent layer is never counted, never evidence, never put behind, and focus inside one decides nothing.
// (Self-contained: a page function inlines its source.)
export function consentLayerSaid(words, marks = '') {
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/[\s\u00a0]+/gu, ' ').trim().toLowerCase();
  const CONSENT_WORDS = /\b(?:cookies?|consent|gdpr|ccpa|tracking technolog(?:y|ies)|personali[sz]ed (?:ads|advertising|content)|legitimate interests?|privacy (?:choices|preferences|settings|center|centre)|we value your privacy|store and\/or access information)\b/u;
  const CONSENT_PLATFORM_HINTS = ['onetrust', 'cookiebot', 'didomi', 'usercentrics', 'trustarc', 'quantcast'];
  const WEAK_CONSENT_WORDS = /\b(?:privacy|personal data|your data|data protection|partners|vendors|purposes|tracking|storage|preferences)\b/u;
  const said = norm(words);
  return CONSENT_WORDS.test(said) || (WEAK_CONSENT_WORDS.test(said) && CONSENT_PLATFORM_HINTS.some(name => norm(marks).includes(name)));
}

// THE CENSUS AND THE PAGE'S FACTS, once, for every reader (D1 and D4). A reader hands over its own document, its own way of
// finding elements (`all(selector)`: the light tree, or through open shadow roots) and its own test of what is shown; this
// function finds the visible modal dialogs as the engine has always recognised a modal (aria-modal="true", or a dialog
// element the browser holds as modal), leaves consent layers out by the overlay code's own test, and asks dialogsInFront.
// Returns the dialogs in front, in the order found:
//   no visible modal        []
//   one                     [it]                       (as always: nothing more is asked of the page)
//   only consent layers     [the first visible modal]  (as always: consent handling does not move)
//   one that is no consent  [it]
//   two or more             the ones dialogsInFront leaves in front ([] where every one is veiled)
//   one, under a frame      [it], as always: it still narrows the look (round 2 of the verify, N7: a control of the page
//                           under that modal is not offered because a frame is drawn over the modal). With `detail` the
//                           front is [] where a frame outside it that draws covers its five points: the layers look says
//                           `behind` of it, the one change for a page with a single modal.
// Bounds: 8 visible modals counted; 2,000 candidates looked at (hidden ones are passed over: a page that keeps eighty
// hidden dialog templates before the one it shows has that one found, as the older loops found it).
// With `detail` it answers { front, census } instead: the census is the modals that were weighed (two or more; or the
// one modal that a frame outside it could veil), else [].
// `ties`, where the reader has it, is the answer of menuOpenersInPage (src/pure/menu-opener.mjs, D8): a hit that lands in a
// menu tied to an opener counts for the opener, so a menu the upper dialog draws over the lower one is the upper dialog's.
// It may be handed over as a function that gives that answer: the page is then asked for its menus only when two or more
// modals are weighed and a hit has to be attributed, so a page with one dialog or none pays nothing for it.
// (Self-contained; `decide` and `consentSaid` are dialogsInFront and consentLayerSaid, composed in by the reader's builder.)
// NOTES ON THE BODY BELOW (kept out of it: a page function ships with every character between its braces, in every
// reader that composes it, so a comment inside costs its length many times over in what is sent to the browser).
//   at `const frames = [];`:
//     ONE modal: only a frame outside it can put it behind (a card issuer's verification frame over a checkout dialog).
//     Where the page shows no such frame, nothing more is asked, as always.
//   at `const lets = element => { try { return view?.get`:
//     (Round 2 of the verify, M2.) A modal whose own element lets the pointer through (a full-view wrapper with
//     pointer-events none around a panel that takes it) is where its parts take the pointer: the box that holds those
//     parts, found through at most three levels and forty elements. One with no such part has no box: it decides nothing
//     and is put behind nothing.
//   at `let x0 = Infinity, y0 = Infinity, x1 = -Infinity`:
//     (Boxes are taken apart by name: no text here reads as an address.)
//   at `draws: node => {`:
//     A frame draws where it is seen to show something: not made transparent by the page, and its own document (readable
//     only when it is the page's own origin) has a background or holds something at its middle. A frame of another origin
//     cannot be read from here: it decides nothing.
//   at `moving: element => {`:
//     Still animating in: an animation that ends is running on the modal or on one of the three elements around it (the
//     wrapper a page animates). One that never ends (a pulse) is no opening.
export function frontDialogsInPage(doc, all, visible, decide, consentSaid, detail = false, ties = null) {
  const modals = [];
  let seen = 0;
  for (const candidate of all('[aria-modal="true"], dialog[open]')) {
    if ((seen += 1) > 2_000 || modals.length >= 8) break;
    let modal = candidate.getAttribute('aria-modal') === 'true';
    if (!modal) { try { modal = candidate.matches(':modal'); } catch { modal = false; } }
    if (modal && visible(candidate)) modals.push(candidate);
  }
  const answer = (front, weighed = []) => (detail ? { front, census: weighed } : front);
  if (modals.length === 0) return answer(modals);
  const up = node => node.assignedSlot ?? node.parentNode ?? node.host ?? null;
  const holds = (outer, node) => { for (let at = node; at; at = up(at)) if (at === outer) return true; return false; };
  const frames = [];
  if (modals.length === 1) {
    let looked = 0;
    for (const frame of all('iframe, frame')) {
      if ((looked += 1) > 40 || frames.length >= 8) break;
      if (visible(frame) && !holds(modals[0], frame)) frames.push(frame);
    }
    if (frames.length === 0) return answer(modals);
  }
  const marksOf = node => `${node.id ?? ''} ${typeof node.className === 'string' ? node.className : ''}`;
  const census = modals.filter(modal => !consentSaid(`${modal.getAttribute('aria-label') ?? ''} ${`${modal.textContent ?? ''}`.slice(0, 3_000)}`,
    [modal, ...modal.querySelectorAll('[class], [id]')].slice(0, 60).map(marksOf).join(' ')));
  if (census.length < 2 && (modals.length > 1 || census.length === 0)) return answer(census.length === 1 ? census : modals.slice(0, 1));
  const view = doc.defaultView;
  let active = doc.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  const lets = element => { try { return view?.getComputedStyle?.(element)?.pointerEvents === 'none'; } catch { return false; } };
  const taken = element => {
    const whole = element.getBoundingClientRect();
    if (!lets(element)) return whole;
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity, looked = 0;
    const walk = (node, depth) => {
      for (const child of node.children ?? []) {
        if ((looked += 1) > 40) return;
        if (!visible(child)) continue;
        if (lets(child)) { if (depth < 3) walk(child, depth + 1); continue; }
        const { left, top, right, bottom } = child.getBoundingClientRect();
        if (right - left < 1 || bottom - top < 1) continue;
        x0 = Math.min(x0, left); y0 = Math.min(y0, top); x1 = Math.max(x1, right); y1 = Math.max(y1, bottom);
      }
    };
    walk(element, 1);
    if (x1 > x0 && y1 > y0) return { left: x0, top: y0, right: x1, bottom: y1 };
    const { left, top } = whole;
    return { left, top, right: left, bottom: top };
  };
  const decided = decide(census, {
    view: { width: view?.innerWidth || 0, height: view?.innerHeight || 0 },
    box: taken,
    through: lets,
    at: (x, y) => (typeof doc.elementsFromPoint === 'function' ? [...doc.elementsFromPoint(x, y)] : []).map(hit => {
      let at = hit;
      for (let depth = 0; depth < 8 && at.shadowRoot; depth += 1) {
        const inner = at.shadowRoot.elementFromPoint?.(x, y);
        if (!inner || inner === at) break;
        at = inner;
      }
      return at;
    }),
    holds,
    owner: node => { if (typeof ties === 'function') ties = ties(); return ties?.openerOf?.(node) ?? node; },
    marked: element => { for (let at = element; at; at = up(at)) if (at.inert === true || at.getAttribute?.('aria-hidden') === 'true') return true; return false; },
    draws: node => {
      if (node.tagName !== 'IFRAME' && node.tagName !== 'FRAME') return true;
      try {
        const style = view?.getComputedStyle?.(node);
        if (style && (Number(style.opacity) === 0 || style.visibility === 'hidden')) return false;
        const inner = node.contentDocument;
        if (!inner?.body || !inner.defaultView) return false;
        const painted = at => { const drawn = inner.defaultView.getComputedStyle(at); return !/^(?:transparent|rgba\(0, 0, 0, 0\))$/u.test(drawn.backgroundColor) || drawn.backgroundImage !== 'none'; };
        if (painted(inner.documentElement) || painted(inner.body)) return true;
        const box = node.getBoundingClientRect();
        const hit = inner.elementFromPoint(box.width / 2, box.height / 2);
        return hit !== null && hit !== inner.body && hit !== inner.documentElement;
      } catch { return false; }
    },
    focused: active && active !== doc.body ? active : null,
    moving: element => {
      for (let at = element, depth = 0; at && depth < 4 && at !== doc.body; at = up(at), depth += 1) {
        let running = [];
        try { running = at.getAnimations?.() ?? []; } catch { running = []; }
        for (const one of running) {
          let ends = true;
          try { ends = Number.isFinite(one.effect?.getComputedTiming?.().endTime ?? 0); } catch { ends = true; }
          if (one.playState === 'running' && ends) return true;
        }
      }
      return false;
    },
    frames,
  });
  if (detail) return { front: decided.front, census, ...(decided.moving === true ? { moving: true } : {}) };
  return census.length === 1 ? census : decided.front;
}

/** The text a reader's builder puts in place of __APC_FRONT_DIALOGS__: (doc, all, visible, detail?, ties?) => the dialogs in front. */
export const frontDialogsSource = () => `((doc, all, visible, detail, ties) => (${frontDialogsInPage})(doc, all, visible, (${dialogsInFront}), (${consentLayerSaid}), detail, ties))`;
