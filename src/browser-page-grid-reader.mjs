// GRID23 (FC-0104): the isolated-world reader of labelled grids. ONE self-contained function, `pageGrids`, copied whole into
// the reads that already run (describe's facts, drag's end lookup) — never a read of its own on a page without a grid — with
// the pure kernel (src/pure/axis-grid.mjs) copied in for every decision.
//
// What it reads, in order, and where it gives up:
//  1. The cheap test (no layout): one walk of the document's text nodes (at most 20,000), keeping runs of 1-12 characters
//     (at most 1,000), each read as an ordered token (a letter, an integer, a time, a weekday or month word of the document's
//     language, from Intl). Unless at least two sequences of 3+ consecutive values appear in document order (kernel: gate),
//     it stops here: no box was read.
//  2. The probe: the first 3 runs of each such sequence (16 at most) measured; unless one lies on a row and one on a column
//     at a regular pitch, it stops here (at most 48 boxes). Then the kept sequences' runs (160 at most), never inside a table,
//     a grid/table/treegrid role, or a navigation, menu, menubar, tablist or toolbar (ruling 5). Axes: 3+ runs on one line
//     at a regular pitch, consecutive values.
//  3. For a row of column labels and a column of row labels: the ONE minimal element holding items whose own box carries that
//     lattice (each label inside its own band, the labels on an edge band): the smallest such element first (below the labels'
//     common ancestor), then upward. Its items: what paints inside it, walked from its children (400 elements for the whole
//     read, ruling 6): an axis label and any element holding one is never an item; a box over half the lattice both ways is
//     a layer (walked into); an element across several cells whose children are cells is a wrapper (walked into); elements
//     one per cell covering EVERY cell are background cells (walked into, never items); anything else that paints, inside the
//     lattice, is an item standing in the cell of its centre (a spanning item: of its start edge). No class name, id, tag name
//     or word decides any of this: geometry and the page's own axis texts do.
//     H5 (round H-1): a container fits only if each label's own box lies 3/4 inside its own band; at the look its items
//     must sit in its cells (as many seated as not); up to 4 such containers are compared, the least misfit wins (ties to
//     the smaller), and two that put a shared item in different cells give NO GRID (`gaveUp: "doubtful"`). See the spec.
//     Round 2b: containers whose lattices are `alike` (within a quarter band) are ONE lattice, read once, from the innermost
//     member that holds the grid (RC3); on a grid where nothing paints content, alpha never decides occupancy (RC1) and two
//     stacked occupants make the look doubtful: NO GRID (RC2). H5's anchoring, H6 (i), H8 and RC2 apply at the look only.
//  4. Words (H2, G5): remembered per document by node and by the item's own-words signature, so decoration appearing or
//     leaving renames no item; `memory: false` (a withheld read) neither reads nor writes them. `shapes: [words]` answers
//     only which words have an address's shape (H1), reading nothing of the page.
//  5. Round H-1c (the act's model; comments here, none added inside the page function). C11, THE GRID'S OWN POPULATION: an
//     occupant belongs when another one has its kind (a control or not; words or not) at its place (its parent once tracks
//     and wrappers are looked through; every background cell is one place), or it is the only one. The odd one out that is a
//     CONTROL where no other occupant at its place is one (decided before H3's decoration test, so it never turns flat pieces
//     into paint; and a control is never decoration: seats drawn as buttons are occupants), or paints WORDS (text) where no
//     other remaining occupant at its place does (after H3, so a seat map's marker among flat seats stays its item; a name
//     alone, aria-label or title, is not painted words: a named piece stays), is FOREIGN: never an item, never the grid's own: a cover (`covers`), its cell COVERED (said
//     "(covered)" by describe after the items; `empty` counts neither covered nor occupied cells). C2, membership: `parts`
//     maps each node the reader classed as the grid's own besides its items to its cell ('' lattice-wide): labels and what
//     holds them, tracks, cell wrappers, layers without words of their own, background cells, printed names, decoration. The
//     act decides "own" by these (src/browser-page-grid.mjs), never by a box's shape. `worded(element, own)`: a name or any
//     text (own: a name or a text node of its own).
//  6. Round 2c (spec "Round 2c"): what an occupant paints (`paintOf`: content, flat or mark); rule D: a box that fills nothing is
//     a mark; on a grid where nothing paints content, at the look, rule A (two kinds by size or shape) and rule C (more than one
//     place) give NO grid; RD1-t: once such a grid is established, its population defines the kind and a box of another kind
//     appearing later is a mark; `layers` for the act (C12 b).
//  7. Round H-1d, D4 (spec "Round H-1d"), REPLACING item 5's C11 population test: occupants are the members of ONE place (the
//     parent once tracks, wrappers, background cells and a box-less wrapper of a single item are looked through) whose members
//     stand in the most cells (a tie: no grid at the look; an established grid keeps its place); members of other places are
//     covers (controls, content) or decoration (colour); on a layer that paints no content, a non-control box of another place
//     makes the first look doubtful (rule C for every grid). D4b: within the layer, members that ARE controls (`ACTS`: the
//     element itself, by tag or role) are covers when they are fewer than half of its members; half or more, they are the pieces.
//  8. Round H-1e, K8-c: memory may only take a claim away. A LOOK reads no memory but the remembered "no grid": no layer, no
//     D4b verdict (neither is remembered any more), no established population, no H8 persistence waiver, and the words the
//     current read gives. The act's reads (`container`) keep the words memory and RD1-t (it only removes an item).
//  9. Round H-1e, part two (spec): R1 `marks` (cell-sized boxes that are no item, and faint members) print `(marked)`, never
//     empty; R2 a member under one half effective opacity is no item; R3 a cell-shaped label holder is a background cell for
//     D4's place; a dialog standing within one cell is a cover of that cell.
// 10. Round H-1f (spec "Round H-1f"): F1, D4b's minority test counts every member standing in the layer now (H3 (a)'s flat boxes
//     and faint members included); F1-b, H3 (a)'s content witness is read before D4b withholds a control, and the flat members
//     only a withheld control witnesses lose their item claim after the admission, as R2's faint members do; F2, at a look, an
//     established container whose label nodes persist and whose reading fails only because it cannot tell marks from pieces is
//     said with NO item, every member standing in a cell (marked): memory keeps the lattice, never a member's class.
// Main document only (ruling 1, v1): in a frame it reads nothing.
import { axisGridKernel } from './pure/axis-grid.mjs';
import { nameGuidedPlaces } from './browser-grid-place-geometry.mjs';
import { compiledPageFunction, pageFunctionOfText } from './page-function-text.mjs';
//
// options: {say(element) → its words through the display contract, sayWords(text) → the same for given words, names: false
// to skip item words (drag's lookup), container: an element to read alone (the act's later reads)}.
// Answers {grids: [{node, lattice, name, numbered, columns, rows, items: [{node, box, at: [c, r], address, item}], empty,
// complete}], cost: {texts, boxes, nodes}, gaveUp}.
const readerRecipe = function pageGrids(options = {}) {
  const kernel = __APC_AXIS_GRID_KERNEL__;
  const LIMITS = kernel.LIMITS;
  const cost = { texts: 0, boxes: 0, nodes: 0 };
  const NONE = Symbol.for('apc.grid23.none');
  let lastLook = null;
  const keep = () => { if (lastLook) { try { globalThis[NONE] = lastLook; } catch (error) { /* nothing kept */ } } };
  const none = gaveUp => { keep(); return { grids: [], cost, gaveUp, kernel }; };
  try { if (typeof window !== 'undefined' && window && window.top && window.top !== window) return none('frame'); } catch (error) { return none('frame'); }
  const body = document.body;
  if (!body) return none('body');
  const say = typeof options.say === 'function' ? options.say : null;
  const sayWords = typeof options.sayWords === 'function' ? options.sayWords : value => value;
  const named = options.names !== false;
  // Weekday and month words of the document's language, from Intl, once per world and language (ruling 12).
  const vocabulary = () => {
    const lang = `${document.documentElement?.getAttribute?.('lang') ?? ''}`.trim() || (typeof navigator !== 'undefined' && navigator.language) || 'en';
    const key = Symbol.for(`apc.grid23.vocab.${lang}`);
    let built = globalThis[key] ?? null;
    if (!built) {
      try {
        const forms = (field, dates) => ['long', 'short', 'narrow'].map(style => {
          const format = new Intl.DateTimeFormat(lang, { [field]: style, timeZone: 'UTC' });
          return dates.map(date => format.format(date));
        });
        const days = forms('weekday', Array.from({ length: 7 }, (_, at) => new Date(Date.UTC(2024, 0, 7 + at))));
        const months = forms('month', Array.from({ length: 12 }, (_, at) => new Date(Date.UTC(2024, at, 15))));
        built = { weekdays: days[0].map((_, at) => days.map(list => list[at])), months: months[0].map((_, at) => months.map(list => list[at])) };
      } catch (error) { built = { weekdays: [], months: [] }; }
      try { globalThis[key] = built; } catch (error) { /* a frozen global keeps no cache */ }
    }
    if (!(built.lookup instanceof Map)) { try { built.lookup = kernel.lexicon(built); } catch (error) { /* read per run */ } }
    return built;
  };
  // H1: which words have an address's shape (no page read).
  if (Array.isArray(options.shapes)) {
    const plain = options.shapes.map(words => kernel.shaped(words, null));
    const wordy = options.shapes.some((words, at) => !plain[at] && /\p{L}{2,}/u.test(`${words ?? ''}`));
    return { shapes: wordy ? options.shapes.map(words => kernel.shaped(words, vocabulary())) : plain };
  }
  // G5 + H2: words said by node and by own-words signature, for this document (this world); none for a withheld read.
  let memory = null;
  if (options.memory !== false) {
    try {
      const key = Symbol.for('apc.grid23.words');
      const held = globalThis[key];
      memory = held && held.nodes instanceof WeakMap && held.kinds instanceof Map ? held : (globalThis[key] = { nodes: new WeakMap(), kinds: new Map() });
    } catch (error) { memory = null; }
  }
  // The cost round, step 3 (spec): a look's "no grid" is kept for this document with the page-change counter's watch and revision
  // as they stood when the look began; a later look with the same counter state reads nothing. A grid is never kept. Only a look
  // that keeps memory (no `container`, `memory` not false); only with the counter of this world, read, never written.
  if (!options.container && options.memory !== false) {
    try {
      const counter = globalThis.__apcSurfaceSettleV4?.counter;
      if (counter && typeof counter.watch === 'string' && Number.isFinite(counter.rev) && !counter.capped?.walk && !counter.capped?.shadow) {
        const kept = globalThis[NONE];
        if (kept && kept.document === document && kept.watch === counter.watch && kept.rev === counter.rev) return { grids: [], cost, gaveUp: 'unchanged', kernel };
        lastLook = { document, watch: counter.watch, rev: counter.rev };
      }
    } catch (error) { lastLook = null; }
  }
  // (H8: a label is never a control.)
  const OWNED = 'table, [role~="grid"], [role~="table"], [role~="treegrid"], nav, [role~="navigation"], [role~="menu"], [role~="menubar"], [role~="tablist"], [role~="toolbar"], a[href], button, input, select, textarea, [role~="button"], [role~="link"]';
  const SEMANTIC = 'table, [role~="grid"], [role~="table"], [role~="treegrid"], [role~="navigation"], [role~="menu"], [role~="menubar"], [role~="tablist"], [role~="toolbar"]';
  const { able, found, words, skippedTags } = __APC_GRID_TEXT_PREFILTER__(body, kernel, cost);
  if (found < 2 * LIMITS.minLabels) return none('runs');
  // The vocabulary (weekday and month words) only when there are words to read, built once per world and language.
  const vocab = words >= LIMITS.minLabels ? vocabulary() : null;
  const runs = [], readings = [];
  for (const run of able) { const read = kernel.token(run.text, vocab); if (read.length > 0) { runs.push(run); readings.push(read); } }
  // H6 (i): no time axis in this version.
  const windows = (kernel.gate(readings) ?? []).filter(window => window.kind !== 'time');
  // A labelled drawing can omit alternate guides or repeat the same word on
  // competing guides. Neither case promises consecutive words in DOM order.
  const hasGuide = runs.some(run => run.parent.localName === 'text' && run.parent.parentElement?.localName === 'g'
    && run.parent.parentElement.querySelector('line'));
  const headerOf = node => node.matches('h1,h2,h3,h4,h5,h6,[role~="heading"],[role~="rowheader"],[role~="columnheader"]')
    || (node.id && node.parentElement?.getAttribute('aria-labelledby')?.split(/\s+/u).includes(node.id));
  const hasTrackHeader = runs.length <= LIMITS.maxRuns && runs.some(({parent})=>headerOf(parent));
  let directed = hasGuide || hasTrackHeader;
  if (windows.length < 2 && !directed) return none('gate');
  // 2. The probe: the first 3 runs of each window measured; a window is kept only when they lie on one line at a regular
  // pitch (a row or a column of labels). Unless a row and a column are kept, it stops here (at most 3 boxes a window).
  // G12: every box read of the whole read counts against one cap (LIMITS.maxBoxes); past it the read says no grid.
  const OVER = {};
  const boxOf = element => { if (cost.boxes >= LIMITS.maxBoxes) throw OVER; cost.boxes += 1; const rect = element.getBoundingClientRect(); return { x: rect.left, y: rect.top, width: rect.width, height: rect.height }; };
  const shown = element => { const style = getComputedStyle(element); return style.display !== 'none' && style.visibility !== 'hidden'; };
  const boxedRun = new Map();
  const runBox = index => {
    if (boxedRun.has(index)) return boxedRun.get(index);
    const run = runs[index];
    let box = null;
    if (!run.parent.closest(OWNED)) {
      if (typeof document.createRange === 'function' && run.parent.childNodes.length > 1) {
        if (cost.boxes >= LIMITS.maxBoxes) throw OVER;
        cost.boxes += 1;
        const range = document.createRange();
        range.selectNodeContents(run.node);
        const rect = range.getBoundingClientRect();
        box = { x: rect.left, y: rect.top, width: rect.width, height: rect.height };
      } else box = boxOf(run.parent);
      if (!(box.width > 0 && box.height > 0)) box = null;
    }
    boxedRun.set(index, box);
    return box;
  };
  const asRun = (index, id) => ({ id, element: runs[index].parent, text: runs[index].text, readings: readings[index], box: runBox(index) });
  try {
  const kept = [];
  const sides = new Set();
  const stripDirections = [];
  for (const window of windows) {
    const first = window.runs.slice(0, 3).map((index, id) => asRun(index, id));
    if (first.some(run => run.box === null)) continue;
    const probe = kernel.axes(first);
    const side = probe.h.length > 0 ? 'h' : probe.v.length > 0 ? 'v' : null;
    if (!directed && runs.length <= LIMITS.maxRuns && first.every(run=>run.element.parentElement===first[0].element.parentElement)) {
      const centres = first.map(({box:b})=>[b.x+b.width/2,b.y+b.height/2]);
      const dx = centres[1][0]-centres[0][0], dy=centres[1][1]-centres[0][1], step=Math.hypot(dx,dy);
      if (step > 2 && Math.hypot(centres[2][0]-centres[1][0]-dx, centres[2][1]-centres[1][1]-dy) <= 0.12*step) {
        stripDirections.push({parent:first[0].element.parentElement, x:dx/step, y:dy/step, oblique:!side});
      }
    }
    if (!side) continue;
    kept.push(window);
    sides.add(side);
  }
  if (!directed) directed = stripDirections.some(a=>a.oblique&&stripDirections.some(b=>b.parent!==a.parent && Math.abs(a.x*b.y-a.y*b.x)>0.15));
  if ((!sides.has('h') || !sides.has('v')) && !directed) return none('probe');
  const boxed = [];
  for (const window of kept) {
    for (const index of window.runs) {
      if (boxed.length >= LIMITS.maxRuns) break;
      if (boxed.some(run => run.index === index)) continue;
      const run = asRun(index, boxed.length);
      if (run.box) boxed.push({ ...run, index });
    }
  }
  const found = kernel.axes(boxed);
  if ((!found.h.length || !found.v.length) && !directed) return none('axes');
  const pairs = kernel.pairs(found);
  if (!pairs.length && !directed) return none('pairs');
  // 3. Containers and their items.
  const NODES = 400;
  const elementOf = id => boxed[id].element;
  const chainOf = element => { const out = []; for (let at = element; at && at !== document.documentElement && out.length < 32; at = at.parentElement) out.push(at); return out; };
  const childBoxes = new Map();
  const box = element => { if (!childBoxes.has(element)) childBoxes.set(element, boxOf(element)); return childBoxes.get(element); };
  // H3, R-D, H4, H6, H8, R-A, R-B, R-C (round 2): the rules are stated in src/pure/axis-grid.spec.md, "Round 2".
  const GRAPHIC = 'img, picture, canvas, video, object, embed, iframe, image, use, path, circle, ellipse, polygon, polyline, line, text, foreignObject';
  const DIALOG = 'dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"], [popover]';
  const CONTROL = 'a[href], button, input, select, textarea, summary, [contenteditable]:not([contenteditable="false"]), [tabindex], [role~="button"], [role~="link"], [role~="checkbox"], [role~="radio"], [role~="switch"], [role~="menuitem"], [role~="tab"], [role~="option"], [role~="slider"], [role~="spinbutton"], [role~="textbox"], [role~="combobox"]';
  // D4b: the control KINDS (a button, a link, a form control, by tag or role; never focusability, editability or a menu, tab or
  // option entry, which pieces and seats may be drawn as).
  const ACTS = 'button, a[href], input, select, textarea, [role~="button"], [role~="link"], [role~="checkbox"], [role~="radio"], [role~="switch"], [role~="slider"], [role~="spinbutton"], [role~="textbox"], [role~="combobox"]';
  const contentOf = new Map();
  // Round 2c: what an occupant paints (spec "Round 2c"): `content` (a name, text, a graphic, a picture, pseudo content), else
  // `flat` (something fills an area) or `mark` (nothing does: rule D); `shape`: of the first box that fills.
  const paintOf = element => {
    if (contentOf.has(element)) return contentOf.get(element);
    let found = { kind: 'content', shape: '' };
    try {
      const blank = value => ['', 'none', 'normal', '""', "''"].includes(`${value ?? ''}`.trim());
      const none = value => ['', 'none'].includes(`${value ?? ''}`.trim());
      const px = value => Number.parseFloat(`${value ?? ''}`) || 0;
      const clear = value => /^(?:transparent|rgba\(.*,\s*0(?:\.0*)?\)|.*\/\s*0(?:\.0*)?%?\s*\))$/u.test(`${value ?? ''}`.trim());
      const shapeOf = style => {
        const side = Math.min(px(style.width), px(style.height));
        const corner = value => { const first = `${value ?? ''}`.trim().split(/\s+/u)[0]; return first.endsWith('%') ? (px(first) / 100) * side : px(first); };
        return side > 0 && ['borderTopLeftRadius', 'borderTopRightRadius', 'borderBottomRightRadius', 'borderBottomLeftRadius'].every(key => corner(style[key]) >= 0.25 * side) ? 'round' : 'square';
      };
      const fills = style => {
        const limit = Math.max(2, 0.15 * Math.min(px(style.width), px(style.height)));
        return !clear(style.backgroundColor) || !none(style.backgroundImage) || !none(style.boxShadow) || !none(style.backdropFilter)
          || ['borderTopWidth', 'borderRightWidth', 'borderBottomWidth', 'borderLeftWidth'].some(key => px(style[key]) > limit);
      };
      if (kernel.tidy(element.getAttribute('aria-label') || element.getAttribute('title') || element.getAttribute('alt') || '') || kernel.tidy(element.textContent ?? '')
        || element.matches(GRAPHIC) || element.querySelector(GRAPHIC)) found = { kind: 'content', shape: '' };
      else {
        let kind = null, shape = '';
        const inner = [element];
        for (let at = 0; at < inner.length && kind === null; at += 1) {
          if (at >= 16) { kind = 'content'; break; }
          const style = getComputedStyle(inner[at]);
          if (/url\(/u.test(`${style.backgroundImage ?? ''}`)) { kind = 'content'; break; }
          for (const pseudo of ['::before', '::after']) {
            const own = getComputedStyle(inner[at], pseudo);
            if (/url\(/u.test(`${own.backgroundImage ?? ''}`) || !blank(own.content)) { kind = 'content'; break; }
            if (!shape && !['', 'none', 'normal'].includes(`${own.content ?? ''}`.trim())) shape = 'pseudo';
          }
          if (kind === null && !shape && fills(style)) shape = shapeOf(style);
          inner.push(...inner[at].children);
        }
        found = { kind: kind ?? (shape ? 'flat' : 'mark'), shape };
      }
    } catch (error) { found = { kind: 'content', shape: '' }; }
    contentOf.set(element, found);
    return found;
  };
  const bearsContent = element => paintOf(element).kind === 'content';
  // Text the element PAINTS: a text node under holders that are shown, of some size, colour and opacity. Whether assistive
  // technology is told of it (aria-hidden) is no evidence of paint. A hidden subtree is not entered, however long.
  // (Written limit L-S-1: text made unseen another way, clipped away, moved off its element, or of its ground's colour,
  // counts as painted.)
  // What the page marks as acting: a control by kind or focus, or any role but none/presentation. With `texted`, C11's standing
  // criterion: an acting element that paints a caption of its own is a command standing over what shares its cell.
  // (A role is read by its tokens: an empty one, blank space, or only none/presentation in any spelling marks nothing.)
  const isActing = node => node.matches(CONTROL) || `${node.getAttribute('role') ?? ''}`.trim().toLowerCase().split(/\s+/u).some(token => token !== '' && token !== 'none' && token !== 'presentation');
  const texted = node => {
    const pending = [node];
    for (let visited = 0; pending.length > 0 && visited < NODES; visited += 1) {
      const element = pending.pop();
      if (['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(element.tagName)) continue;
      const style = getComputedStyle(element);
      if (style.display === 'none' || Number.parseFloat(style.opacity) === 0) continue;
      // (Visibility is each element's own in the end: a hidden holder's own text is unpainted, a child set visible paints.
      // A colour of zero alpha in any notation: "transparent", a comma form ending in 0, a slash form "/ 0" or "/ 0%".)
      const unseen = ['hidden', 'collapse'].includes(style.visibility)
        || /^(?:transparent|rgba\(.*,\s*0(?:\.0*)?\s*\)|.*\/\s*0(?:\.0*)?%?\s*\))$/u.test(`${style.color ?? ''}`.trim()) || Number.parseFloat(style.fontSize) === 0;
      // (A button input paints its value: a caption with no text node.)
      // (A submit or reset input with NO value attribute shows the browser's own caption, whatever its language: painted. One whose
      // value is given empty is blank, as a button input with no value is.)
      if (!unseen && element.matches('input[type="button"], input[type="submit"], input[type="reset"]')
        && (kernel.tidy(element.value ?? element.getAttribute('value') ?? '') || (!element.hasAttribute('value') && element.matches('input[type="submit"], input[type="reset"]')))) return true;
      if (!unseen) for (const child of element.childNodes) if (child.nodeType === 3 && kernel.tidy(child.data ?? '')) return true;
      pending.push(...element.children);
    }
    return false;
  };
  const opacities = new Map();
  const opacityOf = element => {
    if (!element || element.nodeType !== 1) return 1;
    if (opacities.has(element)) return opacities.get(element);
    let own = 1;
    try { const value = Number.parseFloat(getComputedStyle(element).opacity); if (Number.isFinite(value)) own = value; } catch (error) { own = 1; }
    const value = own < 0.5 ? own : own * opacityOf(element.parentElement);
    opacities.set(element, value);
    return value;
  };
  const worded = (element, own) => !!(element.getAttribute('aria-label') || element.getAttribute('title')
    || (own ? [...element.childNodes].some(node => node.nodeType === 3 && node.data.trim()) : kernel.tidy(element.textContent ?? '')));
  const printedName = (element, lattice, at) => {
    if (element.children.length > 0 || element.getAttribute('aria-label') || element.matches(GRAPHIC)) return false;
    const words = kernel.tidy(element.textContent ?? '').toLowerCase();
    if (!words || words.length > 24) return false;
    if (words === `${lattice.columnLabels[at[0]]}`.toLowerCase() || words === `${lattice.rowLabels[at[1]]}`.toLowerCase()) return true;
    const parsed = kernel.parse([{ columns: lattice.columnLabels, rows: lattice.rowLabels }], words);
    return !!parsed && parsed.column === at[0] && parsed.row === at[1];
  };
  // What stands in the cells (400 elements for the whole read): labels skipped; holders, layers, tracks (H4) and cell wrappers
  // walked into; anything else painted in the lattice an occupant whatever its size (R-D), `big` by G11; `spans`: bars (H6).
  // A COMMAND is never the grid's structure. What a grid is built from may carry a role of its own (a grid, its rows and
  // cells, a group, a picture); a native control, or an element with any other role, is the page's own act: it is not admitted
  // as a layer, a track or a wrapper, and nothing inside it is read as the grid's content (its caption is not an item). So a
  // press or a release that would land on it is never the grid's own, whatever its size and wherever its words sit.
  // (Focusable alone is not a command: a grid's rows and cells take focus. A script-only clickable stays L-A-1.)
  const NATIVE = 'a[href], button, input, select, textarea, summary, [contenteditable]:not([contenteditable="false"])';
  const BUILT_OF = new Set(['none', 'presentation', 'generic', 'grid', 'treegrid', 'table', 'rowgroup', 'row', 'gridcell', 'cell', 'columnheader', 'rowheader',
    'group', 'region', 'application', 'img', 'figure', 'list', 'listitem']);
  const command = node => node.matches(NATIVE) || (node.hasAttribute('role')
    && !`${node.getAttribute('role')}`.trim().toLowerCase().split(/\s+/u).every(role => role === '' || BUILT_OF.has(role)));
  const itemsIn = (container, lattice, labels) => {
    const holders = new Set();
    const parts = new Map([...labels].map(label => [label, null]));
    for (const label of labels) for (let at = label.parentElement; at && at !== container; at = at.parentElement) holders.add(at);
    const seen = [];
    const shapedHolders = [];
    const transparent = new Set();
    const tracks = [];
    const spans = [];
    const layers = new Set();
    const loose = new Set();
    const dialogs = [];
    let complete = true;
    const queue = [...container.children];
    const one = own => own.width <= 1.25 * lattice.bw && own.height <= 1.25 * lattice.bh;
    const walk = () => {
      while (queue.length > 0) {
        if (++cost.nodes > NODES) { complete = false; return; }
        const element = queue.shift();
        if (labels.has(element)) continue;
        if (holders.has(element)) {
          const own = box(element);
          const at = kernel.cellShaped(lattice, own);
          parts.set(element, at);
          if (at) shapedHolders.push({ element, at });
          if (kernel.track(lattice, own)) transparent.add(element);
          queue.push(...element.children);
          continue;
        }
        if (!shown(element)) continue;
        // R1 (i): a dialog that stands within one cell over the board covers that cell (a larger one is the act's, G6).
        if (element.matches(DIALOG)) { const own = box(element); const at = own.width >= 2 && own.height >= 2 && one(own) ? kernel.cellOf(lattice, own) : null; if (at) dialogs.push({ node: element, box: own, at }); continue; }
        const own = box(element);
        // C-1, in one place: a COMMAND IS NEVER ENTERED. With no box of its own it is skipped, and what projects out of it with it.
        // Larger than one cell, however exactly it lies on the cells, it is nothing of the grid's: not a layer, a track, a wrapper,
        // a bar or a member, so a press or a release on it, or on anything inside it, is never the grid's own; the act's own
        // hit test says what covers a cell (B1 b: refused before input, "covered", by the command's words). Within one cell it
        // is a member as before (a piece drawn as a control; a cover). (Written limit L-C-4: a piece larger than one cell drawn
        // as a control is not read.)
        // (At a look the readings stand as they stood: a command over half the lattice both ways is not said; any other command
        // larger than a cell is a bar, H6, and the grid is not read through it.)
        if (command(element) && (!(own.width >= 2 && own.height >= 2) || !one(own))) {
          if (own.width >= 2 && own.height >= 2 && !(own.width >= lattice.width * 0.5 && own.height >= lattice.height * 0.5) && kernel.cellOf(lattice, own)) spans.push(element);
          continue;
        }
        if (!(own.width >= 2 && own.height >= 2)) { loose.add(element); queue.push(...element.children); continue; }
        if (own.width >= lattice.width * 0.5 && own.height >= lattice.height * 0.5) {
          if (!worded(element, true)) { parts.set(element, null); layers.add(element); }
          queue.push(...element.children); continue;
        }
        if (kernel.track(lattice, own)) { parts.set(element, null); transparent.add(element); tracks.push(element); queue.push(...element.children); continue; }
        if ((own.width > 1.25 * lattice.bw || own.height > 1.25 * lattice.bh) && element.children.length >= 2) {
          let cells = 0;
          for (const child of element.children) { if (kernel.cellShaped(lattice, box(child))) cells += 1; if (cells >= 2) break; }
          if (cells >= 2) { parts.set(element, null); transparent.add(element); queue.push(...element.children); continue; }
        }
        const at = kernel.cellOf(lattice, own);
        if (!at) continue;
        const big = kernel.occupies(lattice, own);
        if (!one(own) && !big) { spans.push(element); loose.add(element); queue.push(...element.children); continue; }
        seen.push({ node: element, box: own, at, shaped: kernel.cellShaped(lattice, own) !== null, big, spanning: !one(own) });
      }
    };
    walk();
    // Background cells: one per cell covering every cell, one parent once tracks and wrappers are looked through (H4).
    const levelOf = element => { let parent = element.parentElement; while (parent && transparent.has(parent)) parent = parent.parentElement; return parent; };
    const all = lattice.columns * lattice.rows;
    const byParent = new Map();
    for (const entry of [...seen.filter(item => item.shaped).map(item => ({ element: item.node, at: item.at })), ...shapedHolders]) {
      const parent = levelOf(entry.element);
      if (!byParent.has(parent)) byParent.set(parent, new Set());
      byParent.get(parent).add(`${entry.at[0]}:${entry.at[1]}`);
    }
    const cellParents = new Set([...byParent].filter(([, cells]) => cells.size >= all).map(([parent]) => parent));
    // PI-1: where ONE group of congruent boxes stands once in every cell of a level, that group is the cell layer, and another
    // cell-shaped box of the level stands ON it (an occupant), whatever its fill. A level with one size only reads as before.
    const tiles = new Map();
    for (const parent of cellParents) {
      const sizes = new Map();
      for (const item of seen) {
        if (!item.shaped || levelOf(item.node) !== parent) continue;
        const key = [Math.round(item.box.width), Math.round(item.box.height)].join('/');
        if (!sizes.has(key)) sizes.set(key, []);
        sizes.get(key).push(item);
      }
      // Boxes of ONE size: the ones that bear content of their own stand apart from the ones that only fill (a pictured piece as
      // large as its square).
      if (sizes.size === 1) {
        const [only] = sizes.values();
        const bearing = only.filter(item => bearsContent(item.node));
        if (bearing.length > 0 && bearing.length < only.length) { sizes.clear(); sizes.set('content', bearing); sizes.set('fill', only.filter(item => !bearing.includes(item))); }
      }
      if (sizes.size < 2) continue;
      const held = shapedHolders.filter(holder => levelOf(holder.element) === parent).map(holder => String(holder.at));
      const whole = [...sizes.values()].filter(group => {
        const slots = new Set(group.map(item => String(item.at)));
        return slots.size === group.length && new Set([...slots, ...held]).size >= all;
      });
      if (whole.length === 1) tiles.set(parent, new Set(whole[0]));
    }
    const cellOfLevel = item => item.shaped && cellParents.has(levelOf(item.node)) && (!tiles.has(levelOf(item.node)) || tiles.get(levelOf(item.node)).has(item));
    // Place elements can leave a hole. An independently clipped tile has its
    // own boundary. Repeated inset filled regions also establish places when
    // every row repeats the same supported columns and physical inset.
    // (PI-1: a clipped region is a place when it is seen apart from its contents, as a plain tile is: a member that bears content
    // stands over one, or some hold an element and some hold none. Its own outline may be smaller than its band. Clipped flat
    // boxes with nothing on them are tokens like any other.)
    const clipped = seen.filter(item => !worded(item.node,true) && !item.node.matches(CONTROL) && !item.node.matches(GRAPHIC)
      && getComputedStyle(item.node).clipPath?.startsWith('polygon('));
    const clipSlots = new Set(clipped.map(item => String(item.at)));
    const supportedClips = clipSlots.size >= 3 && clipSlots.size === clipped.length
      && new Set(clipped.map(item => item.at[0])).size >= 2 && new Set(clipped.map(item => item.at[1])).size >= 2
      && ((clipped.some(item => item.node.children.length > 0) && clipped.some(item => item.node.children.length === 0))
        || seen.some(item => !clipped.includes(item) && clipSlots.has(String(item.at)) && bearsContent(item.node)));
    // A partial layer of ordinary tile elements can expose a hole just like
    // clipped regions. Corroborate equal band-sized slots with an independent
    // member painted over a slot or inside it. A picture alone has no slots.
    const plainLayers = new Map();
    if (!supportedClips) for (const item of seen) {
      if (!item.shaped || item.node.matches(CONTROL) || item.node.matches(GRAPHIC) || worded(item.node,true)) continue;
      if (Math.abs(item.box.width-lattice.bw)>1 || Math.abs(item.box.height-lattice.bh)>1) continue;
      const style = getComputedStyle(item.node);
      if (/url\(/u.test(style.backgroundImage ?? '') || style.pointerEvents==='none') continue;
      const parent=levelOf(item.node);
      if (!plainLayers.has(parent)) plainLayers.set(parent,[]);
      plainLayers.get(parent).push(item);
    }
    const tilings = [...plainLayers.values()].filter(group=>{
      const slots = new Set(group.map(item=>String(item.at)));
      if (slots.size < all/2 || slots.size === all || slots.size !== group.length) return false;
      // The first pass has already walked label-bearing places. Include their
      // footprints when deciding whether this group is a complete dense tiling.
      const parent = levelOf(group[0].node);
      const physical = new Set(slots);
      for (const holder of shapedHolders) if (levelOf(holder.element)===parent) physical.add(String(holder.at));
      if (physical.size === all) return false;
      const members = new Set(group);
      // PI-1: a slot is a place when it is seen apart from its contents: some members hold an element and some hold none, or an
      // independent member stands over one. Tiles that ALL carry the same kind of child (a numbered puzzle) are the pieces.
      return (group.some(item=>item.node.children.length>0) && group.some(item=>item.node.children.length===0))
        || seen.some(item=>!members.has(item) && slots.has(String(item.at)) && bearsContent(item.node));
    });
    const insetGroups = new Map();
    for (const item of seen) {
      if (!item.shaped) continue;
      const cell = kernel.cellBox(lattice,...item.at), w = item.box.width, h = item.box.height;
      if (w > cell.width - 2 || h > cell.height - 2 || Math.abs(item.box.x + w/2 - cell.x - cell.width/2) > 1
        || Math.abs(item.box.y + h/2 - cell.y - cell.height/2) > 1) continue;
      const style = getComputedStyle(item.node);
      if (item.node.matches(GRAPHIC) || /url\(/u.test(style.backgroundImage ?? '')) continue;
      const color = style.backgroundColor;
      if (!color || color === 'transparent' || /rgba\([^)]*,\s*0(?:\.0*)?\s*\)/u.test(color)) continue;
      const parent = levelOf(item.node);
      if (!insetGroups.has(parent)) insetGroups.set(parent,new Map());
      const groups = insetGroups.get(parent), key = [Math.round(w),Math.round(h)].join('/');
      if (!groups.has(key)) groups.set(key,[]);
      groups.get(key).push(item);
    }
    // (A second member in a token's cell must not unmake the bank: a control that paints a caption of its own and shares its cell
    // with another member of the group is no token of theirs, by C11's standing criterion. Tokens drawn as controls, each alone
    // in its cell, are a bank as before.)
    const alone = group => {
      const count = new Map();
      for (const item of group) count.set(String(item.at), (count.get(String(item.at)) ?? 0) + 1);
      return count.size === group.length ? group : group.filter(item => !(count.get(String(item.at)) > 1 && isActing(item.node) && texted(item.node)));
    };
    const repeating = [...insetGroups.values()].flatMap(groups=>[...groups.values()]).map(alone).filter(group=>{
      const files = new Set(group.map(item=>item.at[0]));
      const occupied = new Set(group.map(item=>String(item.at)));
      if (files.size < 3 || occupied.size !== group.length) return false;
      // A bank that fills its own files is a bank. One that fills EVERY cell of the lattice under other members is the cell layer.
      if (group.length === files.size*lattice.rows) return group.length < all || !seen.some(other => !group.includes(other) && occupied.has(String(other.at)));
      // A bank of places can have different gaps in every row. Their physical
      // insets repeat in both directions. Distinct recurring fills witness
      // states of otherwise congruent places; a single overlay, highlight or
      // isolated diagonal pattern cannot establish the population.
      const fills = new Map();
      for (const item of group) {
        const color = getComputedStyle(item.node).backgroundColor;
        if (!fills.has(color)) fills.set(color,[]);
        fills.get(color).push(item.at);
      }
      const repeatedFills = [...fills.values()].filter(slots=>
        new Set(slots.map(at=>at[0])).size >= 2 && new Set(slots.map(at=>at[1])).size >= 2);
      return repeatedFills.length >= 2 && group.some(({at:[c,r]})=>
        occupied.has([c+1,r].join(',')) && occupied.has([c,r+1].join(',')) && occupied.has([c+1,r+1].join(',')));
    });
    // PI-1, PI-2: a repeating bank of flat tokens is LOCATED, never a role: it is no place population (`observed` is the backing
    // alone) and no background cell; its members stand as the layer's members and the line says the occupancy is not known.
    const states = repeating.length === 1 ? new Set(repeating[0].filter(item => !(tiles.get(levelOf(item.node))?.has(item)))) : new Set();
    const backing = supportedClips ? clipped : tilings.length===1 ? tilings[0] : [];
    const backingParents = new Set(backing.map(item=>levelOf(item.node)));
    const labelPlaces = shapedHolders.filter(holder=>backingParents.has(levelOf(holder.element)));
    const observed = backing.length ? [...backing,...labelPlaces.map(({element,at})=>({node:element,box:box(element),at}))] : [];
    const cells = backing.length ? backing : seen.filter(item => !states.has(item) && cellOfLevel(item));
    let items = seen.filter(item => !cells.includes(item));
    if (cells.length > 0 && complete) {
      for (const cell of cells) queue.push(...cell.node.children);
      const before = seen.length;
      walk();
      items.push(...seen.slice(before));
    }
    for (const track of tracks) {
      if (seen.some(item => track.contains(item.node)) || shapedHolders.some(holder => track.contains(holder.element))) continue;
      if (bearsContent(track)) spans.push(track);
    }
    const named = items.filter(item => !item.spanning && printedName(item.node, lattice, item.at));
    items = items.filter(item => !named.includes(item));
    // R3: a cell-shaped label HOLDER at the background cells' level is a background cell too (a notation square): one place.
    const inCell = new Set([...cells.map(cell => cell.node), ...shapedHolders.filter(holder => cellParents.has(levelOf(holder.element))||backingParents.has(levelOf(holder.element))).map(holder => holder.element)]);
    const control = item => item.node.matches(CONTROL) || !!item.node.querySelector(CONTROL);
    // D4: an occupant's PLACE: its parent once tracks, wrappers and background cells are looked through, and an entered element
    // with no box of its own (zero-size, spanning) that holds no other occupant (a per-piece wrapper belongs to its piece).
    const held = new Map();
    for (const item of items) for (let at = item.node.parentElement; at && at !== container; at = at.parentElement) held.set(at, (held.get(at) ?? 0) + 1);
    const slot = item => {
      let at = item.node.parentElement;
      while (at && at !== container && !inCell.has(at) && (transparent.has(at) || (loose.has(at) && held.get(at) === 1))) at = at.parentElement;
      return inCell.has(at) ? inCell : at;
    };
    const place = item => (slot(item) === inCell ? 'cells' : slot(item));
    const covers = [];
    // T-4 (as built): a member standing over a token keeps the standing reading: a control is a cover; a box that bears content
    // is an item of the layer. The token under either is not said (R1: one state per cell). Where the tokens are themselves
    // controls (seats drawn as buttons), D4b's count cannot tell the one control that stands OVER a token from the bank: the
    // stack does (it lies above the token of its own cell).
    {
      // A control that PAINTS TEXT OF ITS OWN and lies above a member that paints none, in that member's own cell, stands over
      // it: a cover (C11's standing criterion: what the element itself is and shows; T-4: no size and no count decides it).
      // Two controls of one kind in a cell are two members: both are said, and an address takes the one the pointer would. The member beneath is a control, a member that
      // bears content (whatever its size), or a flat box drawn within its cell; a flat box that fills its cell under a piece is
      // the cell's paint (H3 (a)), and the piece stays a piece.
      const byCell = new Map();
      for (const item of items) byCell.set(String(item.at), [...(byCell.get(String(item.at)) ?? []), item]);
      const within = item => { const cell = kernel.cellBox(lattice, ...item.at); return item.box.width <= cell.width - 2 && item.box.height <= cell.height - 2; };
      const over = new Map();
      // (At a LOOK only: within an act a piece that comes to stand on another member is still the piece that was pressed.)
      // (`isActing` stands beside `texted`, above: one predicate for the cover over a member and for the bank's duplicate.)
      // (At a LOOK only: within an act a piece that comes to stand on another member is still the piece that was pressed.)
      for (const group of options.container ? [] : byCell.values()) {
        if (group.length < 2) continue;
        for (const item of group) {
          if (!isActing(item.node) || !texted(item.node)) continue;
          const stack = document.elementsFromPoint?.(item.box.x+item.box.width/2,item.box.y+item.box.height/2) ?? [];
          const top = stack.indexOf(item.node);
          if (top < 0) continue;
          const below = group.find(other => other !== item && !other.node.contains(item.node) && !item.node.contains(other.node)
            && !texted(other.node) && stack.indexOf(other.node) > top && (isActing(other.node) || bearsContent(other.node) || within(other)));
          if (below) over.set(item, below);
        }
      }
      if (over.size) items = items.filter(item => {
        if (!over.has(item)) return true;
        covers.push({ ...item, hides: over.get(item).node });
        return false;
      });
    }
    const settled = options.container && memory?.population instanceof WeakMap && persisted(container, labels) ? memory.population.get(container) ?? null : null;
    const near = (value, [low, high]) => value >= low - Math.max(1, 0.04 * high) && value <= high + Math.max(1, 0.04 * high);
    const stranger = item => !!settled && paintOf(item.node).kind === 'flat' && !(paintOf(item.node).shape === settled.shape && near(item.box.width, settled.w)
      && near(item.box.height, settled.h) && place(item) === settled.place);
    // A flat box that lets the pointer through can take no press: it is never an item (a light, whatever its size or offset).
    // (A cell-sized one keeps the standing reading: H3 (a), F1, F2.)
    const clickThrough = item => !item.shaped && paintOf(item.node).kind === 'flat' && getComputedStyle(item.node).pointerEvents === 'none';
    const marks = items.filter(item => !control(item) && (paintOf(item.node).kind === 'mark' || stranger(item) || clickThrough(item)));
    if (marks.length > 0) items = items.filter(item => !marks.includes(item));
    // D4: the occupants' layer is the place whose members stand in the most cells, decided at every read (K8-c: no layer is
    // remembered); two places tying: doubtful at the look, no items at a later read.
    const count = new Map();
    for (const item of items) { const key = place(item); if (!count.has(key)) count.set(key, new Set()); count.get(key).add(`${item.at}`); }
    const ranked = [...count].sort((a, b) => b[1].size - a[1].size);
    const tie = ranked.length > 1 && ranked[1][1].size === ranked[0][1].size;
    const layer = tie && options.container ? null : ranked[0]?.[0];
    const outside = items.filter(item => place(item) !== layer);
    items = items.filter(item => place(item) === layer);
    // D4b: a member of the layer that IS a control (ACTS: the element itself, by kind or role) is a cover when such members are
    // fewer than half of the layer's members; half or more: they are the pieces. Set aside before the stack test and the words.
    // Decided at every read (K8-c: no verdict is remembered; the act never calls a connected node removed, K8-b).
    // Round H-1f, F1: the members counted are EVERY member of the layer standing there now, those the reading prints (marked)
    // included: H3 (a)'s flat full-cell boxes, faint members (R2), and at the act's reads the cell-sized RD1-t strangers of that
    // place (a look has none: the look and the act's reads count the same members). Rule D's outline boxes are no members.
    const acting = items.filter(item => item.node.matches(ACTS));
    const members = items.length + marks.filter(item => item.shaped && stranger(item) && place(item) === layer).length;
    const minor = acting.length > 0 && 2 * acting.length < members ? acting.filter(item=>!states.has(item)) : [];
    // H3 (a), and F1-b: the content evidence is the layer's own, read BEFORE D4b withholds any control's item claim.
    // (A box that fills exactly the place it stands on, whatever that place's own size, is that place's paint as a full-cell box
    // is a cell's: a light over a tile of a smaller outline.)
    const slotAt = new Map(backing.map(place => [String(place.at), place.box]));
    const fillsPlace = item => { const slot = slotAt.get(String(item.at)); return !!slot && Math.abs(item.box.width - slot.width) <= 2 && Math.abs(item.box.height - slot.height) <= 2
      && Math.abs(item.box.x - slot.x) <= 2 && Math.abs(item.box.y - slot.y) <= 2; };
    const flat = items.filter(item => (item.shaped || fillsPlace(item)) && !states.has(item) && !bearsContent(item.node) && !control(item));
    // (F1-b as amended 25 Nov 2026: a withheld control that paints a CAPTION of its own is a command, by C11's standing criterion,
    // what the element itself is and shows: it says nothing of how the page draws its pieces, so it is no witness. A withheld
    // control that paints a picture may be a piece: it witnesses still, and a light never becomes an item because of it.)
    const witness = items.some(item => !flat.includes(item) && bearsContent(item.node) && !(minor.includes(item) && texted(item.node)));
    if (minor.length > 0) items = items.filter(item => !minor.includes(item));
    const stack = !options.container && kernel.stacked(items);
    const content = (flat.length > 0 || stack) && items.some(item => !flat.includes(item) && bearsContent(item.node));
    const paint = content ? flat : [];
    if (paint.length > 0) items = items.filter(item => !paint.includes(item));
    // F1-b: the flat full-cell members that only a withheld control witnessed: counted as they stand by the stack test, rules A
    // and C, RD1-t's population and the admission (as before this round), then their item claims taken away (`kept`, as R2's
    // faint members are): (marked), never items. So a light never becomes an item because D4b withheld a painted piece.
    const kept = !content && witness ? flat : [];
    // Members of another place: a control or a box that paints content is a cover; a box that paints only colour is decoration.
    const foreign = outside.filter(item => control(item) || bearsContent(item.node));
    // (Covers in the page's own order, whichever rule made them: the control over a member, D4b's minority, another place.)
    const early = covers.splice(0);
    const index = cover => { const at = seen.findIndex(entry => entry.node === cover.node); return at < 0 ? seen.length : at; };
    covers.push(...(minor.length > 0 || early.length > 0 ? [...early, ...minor, ...foreign].sort((a, b) => index(a) - index(b)) : foreign), ...dialogs);
    const deco = outside.filter(item => !foreign.includes(item));
    // Rule A, and rule C stated with D4: on a layer that paints no content, a flat box or a content box in another place (a
    // control aside) makes the first look doubtful.
    const bare = !options.container && items.length > 0 && !items.some(item => bearsContent(item.node));
    const kinds = bare && ((items.length > 1 && (new Set(items.map(item => paintOf(item.node).shape)).size > 1 || kernel.sized(items)))
      || outside.some(item => !control(item)));
    const range = key => [Math.min(...items.map(item => item.box[key])), Math.max(...items.map(item => item.box[key]))];
    const population = items.length > 0 && !items.some(item => bearsContent(item.node)) ? { shape: paintOf(items[0].node).shape, w: range('width'), h: range('height'), place: place(items[0]) } : null;
    for (const item of [...cells, ...named, ...paint, ...marks, ...deco]) parts.set(item.node, item.at);
    // R1: what stands in a cell and is no item prints (marked): a cell-sized box H3 (a) or another place makes paint, a cell-sized
    // member unlike the established population (RD1-t), and a faint member (R2). Rule D's outlines and small dots are unchanged.
    const marked = [...paint, ...deco.filter(item => item.shaped), ...marks.filter(item => (item.shaped && stranger(item)) || clickThrough(item))];
    const columnsSeen = new Set(), rowsSeen = new Set();
    for (const entry of [...items.filter(item => item.big), ...cells, ...paint, ...deco, ...shapedHolders]) { columnsSeen.add(entry.at[0]); rowsSeen.add(entry.at[1]); }
    // F2: `blind`, the doubt is only that nothing tells a mark from a piece (RC2's stack, rules A and C), never a tie; `standing`,
    // the layer's members the reading demoted counted with its items (for an established lattice's admission only); `others`,
    // every other member standing in a cell (rule D's outlines, decoration of another place, whatever their size).
    return { items, complete, spans, big: items.some(item => item.big), evidence: columnsSeen.size >= 2 && rowsSeen.size >= 2, doubtful: (stack && !content) || kinds || tie, parts, covers, layers, population, marked,
      kept, blind: !tie && ((stack && !content) || kinds), standing: [...items, ...paint], others: [...marks, ...deco], observed,
      placed: cells.length > 0 || backing.length > 0, tokens: states };
  };
  const nameOf = element => {
    const ids = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4);
    const by = ids.map(id => document.getElementById(id)?.textContent ?? '').join(' ');
    const raw = kernel.tidy(by || element.getAttribute('aria-label') || element.getAttribute('title') || '');
    return raw ? kernel.tidy(sayWords(raw)).slice(0, 60) : '';
  };
  const pictureWords = element => {
    const files = [];
    try {
      const background = `${getComputedStyle(element).backgroundImage ?? ''}`;
      const url = /url\(["']?([^"')]+)["']?\)/u.exec(background);
      if (url) files.push(url[1]);
    } catch (error) { /* no style: no picture */ }
    const img = element.matches?.('img, image') ? element : element.querySelector?.('img, image');
    if (img) files.push(img.getAttribute('src') ?? img.getAttribute('href') ?? img.getAttribute('xlink:href') ?? '');
    for (const file of files) {
      // The file's own name: no query, no fragment, no directories, no extension; letters only, no digits.
      const last = `${file}`.split(/[?#]/u)[0].split('/').pop() ?? '';
      const stem = last.replace(/\.[A-Za-z0-9]{1,5}$/u, '');
      const parts = stem.split(/[-_.\s]+/u).filter(part => /^\p{L}{1,12}$/u.test(part));
      if (parts.length > 0) return parts.slice(0, 3);
    }
    return [];
  };
  const wordsOfItem = element => {
    const label = kernel.tidy(element.getAttribute('aria-label') || element.getAttribute('title') || element.getAttribute('alt') || '');
    if (label) return { name: kernel.tidy(sayWords(label)) };
    const text = kernel.tidy(element.textContent ?? '');
    if (text && text.length <= 40) return { name: kernel.tidy(say ? say(element) : text) };
    const tokens = `${element.getAttribute('class') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 12);
    return { tokens, picture: pictureWords(element) };
  };
  const grids = [];
  const chosenList = [];
  const taken = new Set();
  // The dense fast path already has bands. A drawing with explicit guides,
  // or with ordered headings that did not form a rectangular pair, needs its
  // own observed place set before any label can authorize an address.
  if (directed) {
    if (runs.length > LIMITS.maxRuns) return none('runs');
    const guidedNames = __APC_GUIDED_PLACE_NAMES__;
    const labels = runs.slice(0,LIMITS.maxRuns).filter(run => !run.parent.closest(OWNED))
      .map(run=>({element:run.parent,text:run.text}));
    const trackNodes = new Set(labels.filter(label=>headerOf(label.element)).map(label=>label.element.parentElement));
    const parents = new Set();
    for (const {element} of labels) {
      for (const ancestor of chainOf(element.parentElement).slice(0,5)) parents.add(ancestor);
    }
    const candidates = new Set();
    if (options.container) candidates.add(options.container);
    else for (const parent of parents) {
      if (parent.children.length > NODES) continue;
      for (const child of parent.children) {
        if (child.children.length >= LIMITS.minLabels && child.localName !== 'svg' && !parents.has(child)) candidates.add(child);
      }
      if (parent !== body && parent.children.length >= LIMITS.minLabels) candidates.add(parent);
    }
    for (const container of candidates) {
      if (container.closest(SEMANTIC) || container.localName === 'svg' || container.closest('svg')) continue;
      const own = box(container);
      if (own.width < 8 || own.height < 8 || !shown(container)) continue;
      const children = [], wrappers = new Set();
      if (container.children.length + cost.nodes > NODES) return none('nodes');
      const pending = [...container.children];
      for (let i=0;i<pending.length;i++) {
        if (++cost.nodes > NODES) return none('nodes');
        const node = pending[i];
        if (trackNodes.has(node)) {
          wrappers.add(node);
          if (pending.length - i - 1 + node.children.length + cost.nodes > NODES) return none('nodes');
          pending.push(...node.children);
        } else if (!parents.has(node) && !headerOf(node)) children.push(node);
      }
      const bounded = children.filter(node => !parents.has(node) && !node.closest(OWNED) && shown(node))
        .map(node => ({node,box:box(node)})).filter(entry=>entry.box.width >= 2 && entry.box.height >= 2);
      const clipped = bounded.filter(({node})=>{
        const path = getComputedStyle(node).clipPath;
        return path && path !== 'none' && opacityOf(node)>=0.5;
      });
      const sites = clipped.length >= LIMITS.minLabels ? clipped :
        bounded.filter(({node})=>!worded(node,true) && !bearsContent(node) && opacityOf(node)>=0.5);
      if (sites.length < LIMITS.minLabels) continue;
      const namedPlaces = guidedNames({places:sites,labels,kernel,boxOf:box,container});
      if (!namedPlaces.handled) continue;
      taken.add(container);
      if (!namedPlaces.names.size) continue;
      // G-3's referent rule: a place whose OWN name (its label or its own text) is the address the guides give to another place
      // competes with the guides: neither address has one referent. Both are withheld, and what stands on them with them.
      const contested = new Set();
      const guided = new Map([...namedPlaces.names].map(([, address]) => [kernel.tidy(address).toLowerCase(), address]));
      for (const site of sites) {
        const own = namedPlaces.names.get(site.node);
        const printed = kernel.tidy(site.node.getAttribute('aria-label') || [...site.node.childNodes].filter(node => node.nodeType === 3).map(node => node.data).join(' ') || '').toLowerCase();
        if (!printed || !guided.has(printed) || (own && kernel.tidy(own).toLowerCase() === printed)) continue;
        contested.add(guided.get(printed));
        if (own) contested.add(own);
      }
      const columns = namedPlaces.columns, rows = namedPlaces.rows;
      const lattice = { ...own, columns:columns.length, rows:rows.length, columnLabels:columns,rowLabels:rows,
        bw:own.width/columns.length,bh:own.height/rows.length,ascending:[true,true] };
      const parts = new Map(), places = new Map(), covers = [], marks = [], members = [];
      const siteNodes = new Set(sites.map(site=>site.node));
      for (const site of sites) {
        const address = namedPlaces.names.get(site.node);
        if (!address || contested.has(address)) continue;
        const at = namedPlaces.byNode.get(site.node);
        places.set(address,{...site,at});
        parts.set(site.node,address);
      }
      // (`complete`: the walk accounted for every site; a contested site is accounted for, and makes the list `partial`.)
      let complete = sites.length === places.size + sites.filter(site => contested.has(namedPlaces.names.get(site.node))).length;
      let partial = contested.size > 0;
      // A member centred on a place must actually stand over that tile. An
      // overlap with an unrelated place cannot resolve a member by proximity.
      const occupants = [...children];
      for (const site of sites) {
        cost.nodes += site.node.children.length;
        if (cost.nodes > NODES) return none('nodes');
        occupants.push(...site.node.children);
      }
      for (const node of occupants) {
        if (siteNodes.has(node) || !shown(node)) continue;
        const b = box(node);
        if (b.width <= 0 || b.height <= 0) continue;
        const cx = b.x + b.width/2, cy = b.y + b.height/2;
        const hits = (document.elementsFromPoint?.(cx,cy) ?? []).filter(hit=>siteNodes.has(hit));
        if (hits.length !== 1) { complete=false; continue; }
        const address = namedPlaces.names.get(hits[0]);
        if (!address) continue;
        if (contested.has(address)) { partial = true; continue; }
        const at = places.get(address).at, entry = {node,box:b,at,address};
        if (node.matches(DIALOG) || node.matches(CONTROL)) covers.push(entry);
        else if (opacityOf(node) < 0.5 || !bearsContent(node)) { marks.push(entry); parts.set(node,address); }
        else members.push(entry);
      }
      members.sort((a,b)=>kernel.rank(lattice,a.at)-kernel.rank(lattice,b.at));
      const words = named ? kernel.words(members.map(member=>wordsOfItem(member.node))) : members.map(()=>'item');
      const items = members.map((member,i)=>({...member,item:words[i],...(options.container?{flat:false}:{})}));
      const filled = new Set([...items,...covers,...marks].map(entry=>entry.address));
      const name = nameOf(container);
      grids.push({node:container,lattice,labels:labels.map(label=>label.element),name:name || 'grid '+(grids.length+1),numbered:!name,
        columns,rows,addresses:[...places.keys()],places,items,covers,
        marks:marks.filter(mark=>!items.some(item=>item.address===mark.address)&&!covers.some(cover=>cover.address===mark.address)),
        parts,layers:wrappers,complete,...(partial?{partial:true}:{empty:places.size-filled.size}),...(contested.size?{contested:[...contested].sort()}:{})});
    }
    if (grids.length > LIMITS.maxGrids) return none('grids');
  }
  let numbered = 0;
  let doubtful = 0, spanned = 0, thin = 0;
  // H8: persistence (container and label nodes kept); a withheld read neither reads nor writes it.
  if (memory && !(memory.established instanceof WeakMap)) { try { memory.established = new WeakMap(); } catch (error) { /* none kept */ } }
  if (memory && !(memory.population instanceof WeakMap)) { try { memory.population = new WeakMap(); } catch (error) { /* none kept */ } }
  const persisted = (node, labels) => {
    const kept = memory?.established instanceof WeakMap ? memory.established.get(node) : null;
    return Array.isArray(kept) && kept.length === labels.size && kept.every(label => labels.has(label) && label.isConnected);
  };
  for (const pair of pairs) {
    if (chosenList.length > LIMITS.maxGrids) break;
    const labels = new Set([...pair.h.ids, ...pair.v.ids].map(elementOf));
    const hChain = chainOf(elementOf(pair.h.ids[0]));
    const vChain = new Set(chainOf(elementOf(pair.v.ids[0])));
    let common = hChain.find(element => vChain.has(element)) ?? body;
    // R-B: an element holding only labels holds no container: start at the nearest ancestor holding more.
    const onlyLabels = element => element.children.length > 0 && [...element.children].every(child => [...labels].some(label => child === label || child.contains(label)));
    for (let depth = 0; common !== body && depth < 8 && onlyLabels(common); depth += 1) common = common.parentElement ?? body;
    // Candidates: below the common ancestor first (smallest first, breadth-first, 120 at most), then it and its ancestors.
    const below = [];
    const queue = [...common.children];
    while (queue.length > 0 && below.length < 120) { const element = queue.shift(); below.push(element); queue.push(...element.children); }
    const candidates = [...below.reverse(), ...chainOf(common)];
    const groups = [];
    let unresolved = false, spanning = false;
    const bare = element => element.children.length > 0 && [...element.children].every(child => labels.has(child) || bare(child));
    const more = (outer, inner) => {
      for (let at = inner; at !== outer; at = at.parentElement) {
        if ([...at.parentElement.children].some(other => other !== at && !labels.has(other) && !skippedTags.includes(other.tagName) && !bare(other))) return true;
      }
      return false;
    };
    for (const candidate of candidates) {
      if (options.container && candidate !== options.container) continue;
      if (labels.has(candidate) || taken.has(candidate) || [...taken].some(field=>directed && (field.contains(candidate) || candidate.contains(field)))) continue;
      const own = box(candidate);
      if (!kernel.fits(pair, own)) continue;
      if (candidate.closest(SEMANTIC)) break;
      if (bare(candidate)) continue;
      const lattice = kernel.bands(pair, own);
      let group = groups.find(entry => entry.lattices.some(other => kernel.alike(other, lattice)));
      if (group) {
        group.lattices.push(lattice);
        const inner = group.readings.filter(entry => candidate.contains(entry.node));
        if (inner.length === 1 && !more(candidate, inner[0].node)) continue;
        group.readings = group.readings.filter(entry => !inner.includes(entry));
      } else {
        if (groups.filter(entry => entry.readings.some(reading => reading.admitted)).length >= LIMITS.maxCandidates) { unresolved = true; break; }
        groups.push(group = { lattices: [lattice], readings: [] });
      }
      if (cost.nodes > NODES) { unresolved = true; break; }
      const { items, complete, spans, big, evidence, doubtful: unsure, parts, covers, layers, population, marked, kept, blind, standing, others, observed, placed, tokens } = itemsIn(candidate, lattice, labels);
      let admitted = items.length >= LIMITS.minOccupants;
      // F2 (round H-1f): memory keeps the LATTICE, never a member's class. An established grid whose container and label nodes
      // persist (H8's own record) is kept when its reading fails ONLY because it cannot tell marks from pieces: the no-content
      // doubt (RC2's stack, rules A and C; never a tie), or an admission that passes once the members it demoted stand with its
      // items. It is then said with NO item: the cold read of this DOM gives no grid, so it classes nothing as an item here.
      let recovered = false;
      if (!options.container) {
        if (spans.length > 0 || items.some(item => item.spanning)) { spanning = true; break; }
        const known = persisted(candidate, labels);
        if (unsure && !(blind && known)) { unresolved = true; break; }
        if (!big) admitted = false;
        else if (!evidence) { thin += 1; admitted = false; } else admitted = kernel.anchored(lattice, items);
        if (known && (unsure || !admitted)) {
          recovered = evidence && standing.length >= LIMITS.minOccupants && standing.some(item => item.big) && kernel.anchored(lattice, standing);
          if (!recovered && unsure) { unresolved = true; break; }
          admitted = recovered;
        }
      }
      group.readings.push({ node: candidate, lattice, items, complete, admitted, misfit: admitted ? kernel.misfit(pair, lattice, recovered ? standing : items) : 0, parts, covers, layers, population, marked, kept, recovered, standing, others, observed, placed, tokens });
      if (options.container) break;
    }
    const fitting = [];
    for (const group of groups) {
      if (group.readings.filter(entry => entry.items.length > 0).length > 1) unresolved = true;
      fitting.push(...group.readings.filter(entry => entry.admitted));
    }
    if (spanning) { spanned += 1; continue; }
    if (unresolved) { doubtful += 1; continue; }
    if (fitting.length === 0) continue;
    // The least misfit, ties to the smaller; two that put a shared item in different cells: doubtful, no grid (P1).
    const chosenGrid = fitting.reduce((best, entry) => (entry.misfit < best.misfit - 1e-6 ? entry : best));
    const cellOfNode = new Map(chosenGrid.items.map(item => [item.node, `${item.at}`]));
    if (fitting.some(entry => entry !== chosenGrid && entry.items.some(item => cellOfNode.has(item.node) && cellOfNode.get(item.node) !== `${item.at}`))) {
      doubtful += 1;
      continue;
    }
    taken.add(chosenGrid.node);
    chosenList.push({ chosenGrid, labels });
  }
  // (Round H-1e: the chosen grids are counted before any of them is described, so a page with too many grids, said as no grid,
  // reads no opacity and writes no memory.)
  if (chosenList.length > 0 || grids.length > 0) lastLook = null;
  if (chosenList.length + grids.length > LIMITS.maxGrids) return none('grids');
  for (const { chosenGrid, labels } of chosenList) {
    // Round H-1f. F2: a lattice kept by memory says no item: every member standing in a cell (marked), whatever its size; covers
    // stay covers. F1-b: the flat members that only a withheld control witnessed: (marked). Both parts at their cell.
    const withdrawn = chosenGrid.recovered ? [...chosenGrid.standing, ...chosenGrid.others] : chosenGrid.kept;
    if (withdrawn.length > 0) {
      chosenGrid.items = chosenGrid.items.filter(item => !withdrawn.includes(item));
      chosenGrid.marked = [...new Set([...chosenGrid.marked, ...withdrawn])];
      for (const item of withdrawn) chosenGrid.parts.set(item.node, item.at);
    }
    // R2: an item whose effective opacity (its own times every ancestor's) is STRICTLY under one half is no item: (marked), a part
    // at its cell. Taken away last, from the chosen grid only: D4b, H3 (a), the stack test, rules A and C and the admission counted
    // it as it stands (transparency only takes its own item claim away, never makes one); a cover keeps its opacity's no say; a
    // page with no grid reads no opacity.
    const faint = chosenGrid.items.filter(item => opacityOf(item.node) < 0.5);
    if (faint.length > 0) {
      chosenGrid.items = chosenGrid.items.filter(item => !faint.includes(item));
      chosenGrid.marked = [...chosenGrid.marked, ...faint];
      for (const item of faint) chosenGrid.parts.set(item.node, item.at);
    }
    // H4: the lattice's own order, never the markup's.
    const walked = new Map(chosenGrid.items.map((item, at) => [item, at]));
    chosenGrid.items.sort((a, b) => kernel.rank(chosenGrid.lattice, a.at) - kernel.rank(chosenGrid.lattice, b.at) || walked.get(a) - walked.get(b));
    if (!options.container && memory?.established instanceof WeakMap) {
      if (memory.population instanceof WeakMap && !persisted(chosenGrid.node, labels)) {
        if (chosenGrid.population) memory.population.set(chosenGrid.node, chosenGrid.population); else memory.population.delete(chosenGrid.node);
      }
      memory.established.set(chosenGrid.node, [...labels]);
    }
    const name = nameOf(chosenGrid.node);
    const placeNodes = new Set([...chosenGrid.observed, ...chosenGrid.tokens].map(place=>place.node));
    const read = chosenGrid.items.map(item => {
      if (!named) return {};
      const words = wordsOfItem(item.node);
      if (words.name || !placeNodes.has(item.node)) return words;
      const img = item.node.querySelector('img, image');
      if (!img || !shown(img)) return words;
      const pic = box(img);
      if (pic.width <= 0 || pic.height <= 0 || pic.x < item.box.x || pic.y < item.box.y
        || pic.x+pic.width > item.box.x+item.box.width || pic.y+pic.height > item.box.y+item.box.height) return words;
      const picture = pictureWords(img);
      return picture.length ? { name: picture.join(' ') } : words;
    });
    // (A member's words are told apart from EVERY wordless member standing in the layer, a withheld control among them: seats of
    // one kind keep their word when the seats of the other kind are buttons that D4b withholds.)
    const withheldReads = named ? chosenGrid.covers.filter(cover => cover.node && !cover.words).map(cover => wordsOfItem(cover.node)).filter(words => !words.name) : [];
    const itemWords = named ? kernel.words([...read, ...withheldReads]).slice(0, read.length) : read.map(() => 'item');
    // G5 + H2 (spec): a moving item keeps its node's earlier words; a node with unchanged own words keeps its words; a node
    // made anew with known own words takes that kind's words; else as read, remembered at rest. Addresses never use words.
    // K8-c: only the act's reads (a `container` read) take remembered words; a look says the words the current read gives
    // (and still remembers them, for the act).
    if (named && memory) {
      chosenGrid.items.forEach((item, at) => {
        const lattice = chosenGrid.lattice;
        const one = item.box.width <= 1.25 * lattice.bw && item.box.height <= 1.25 * lattice.bh;
        const cell = kernel.cellBox(lattice, item.at[0], item.at[1]);
        const moving = one && (Math.abs(item.box.x + item.box.width / 2 - (cell.x + cell.width / 2)) > 0.2 * lattice.bw
          || Math.abs(item.box.y + item.box.height / 2 - (cell.y + cell.height / 2)) > 0.2 * lattice.bh);
        const own = kernel.signature(read[at]);
        const was = memory.nodes.get(item.node);
        // R-A: kept while the node still carries what its words were made of.
        const carries = words => {
          if (typeof words !== 'string' || !words || words === 'item') return false;
          const entry = read[at];
          if (entry.name) { const name = kernel.tidy(entry.name); return name === words || (words.endsWith('…') && name.startsWith(words.slice(0, -1))); }
          const held = new Set([...(Array.isArray(entry.tokens) ? entry.tokens : []), ...(Array.isArray(entry.picture) ? entry.picture : [])]);
          return words.split(' ').every(word => held.has(word));
        };
        if (!options.container) { /* a look: the current read's words */ }
        else if (moving && was) itemWords[at] = was.words;
        else if (was && (was.own === own || carries(was.words))) itemWords[at] = was.words;
        else if (memory.kinds.has(own)) itemWords[at] = memory.kinds.get(own);
        if (!moving) {
          memory.nodes.set(item.node, { own, words: itemWords[at] });
          if (!memory.kinds.has(own) && memory.kinds.size < 512) memory.kinds.set(own, itemWords[at]);
        }
      });
    }
    const address = at => (at ? kernel.address(chosenGrid.lattice, at[0], at[1]) : '');
    // (K8-b within one act: the act's reads say which items are full-cell boxes that paint no content, H3 (a)'s kind.)
    const places = new Map(), conflicts = new Set();
    for (const place of chosenGrid.observed) {
      const key = address(place.at);
      if (places.has(key)) conflicts.add(key);
      places.set(key,place);
    }
    for (const key of conflicts) places.delete(key);
    const elementBacked = chosenGrid.observed.length > 0;
    const supported = entry => !elementBacked || places.has(entry.address);
    // WHAT A COVER HIDES IS DECIDED BY THE STACK, MEMBER BY MEMBER (A-1's reading side): a cover that lies above a member at that
    // member's own middle hides it; a cover lying UNDER every member of its cell takes no pointer and is not said. (Hit tests
    // only where a cover and a member share a cell.)
    const liesAbove = (upper, lower) => {
      const stack = document.elementsFromPoint?.(lower.box.x + lower.box.width / 2, lower.box.y + lower.box.height / 2) ?? [];
      const up = stack.findIndex(node => node === upper.node || upper.node.contains(node)), low = stack.findIndex(node => node === lower.node || lower.node.contains(node));
      return up >= 0 && (low < 0 || up < low);
    };
    const membersAt = new Map();
    for (const item of chosenGrid.items) membersAt.set(String(item.at), [...(membersAt.get(String(item.at)) ?? []), item]);
    const buried = new Set(), underCover = new Set();
    for (const cover of chosenGrid.covers) {
      const here = (membersAt.get(String(cover.at)) ?? []).filter(member => member.node !== cover.node && !cover.node.contains(member.node));
      if (!here.length) continue;
      if (!cover.box) { for (const member of here) underCover.add(member.node); continue; }
      let above = false;
      for (const member of here) if (member.node === cover.hides || liesAbove(cover, member)) { underCover.add(member.node); above = true; }
      if (!above) buried.add(cover.node);
    }
    const covers = chosenGrid.covers.filter(cover => !buried.has(cover.node)).map(item => ({ node: item.node, address: address(item.at), ...(item.words ? {words:item.words} : {}) })).filter(supported);
    // A place may itself paint its state. A foreign cover at that address
    // hides that state alone; adjacent places still report their own state.
    // (Within an act only a token is taken out of the roster under a cover, as before: a piece that comes to stand under one is
    // still followed. `coversAll` keeps every cover for the act's own comparison of covers, so that a piece moving over or off
    // one changes nothing there.)
    const coversAll = chosenGrid.covers.map(item => ({ node: item.node, address: address(item.at), ...(item.words ? {words:item.words} : {}) })).filter(supported);
    const tokenNodes = new Set([...chosenGrid.tokens].map(token => token.node));
    const hiddenStates = new Set([...covers.map(cover=>places.get(cover.address)?.node).filter(Boolean), ...[...underCover].filter(node => !options.container || tokenNodes.has(node)),
      ...[...chosenGrid.tokens].filter(token => !options.container && chosenGrid.items.some(item => item !== token && !chosenGrid.tokens.has(item) && String(item.at) === String(token.at))).map(token => token.node)]);
    const items = chosenGrid.items.map((item, at) => ({ node: item.node, box: item.box, at: item.at, address: address(item.at), item: itemWords[at],
      ...(options.container ? { flat: item.shaped && !bearsContent(item.node) } : {}) })).filter(item=>supported(item) && !hiddenStates.has(item.node));
    // R1: one state per cell: an item, else (covered), else (marked), else empty.
    const marks = [...chosenGrid.marked].sort((a, b) => kernel.rank(chosenGrid.lattice, a.at) - kernel.rank(chosenGrid.lattice, b.at)).map(item => ({ node: item.node, address: address(item.at) }))
      .filter(mark => supported(mark) && !items.some(item => item.address === mark.address) && !covers.some(cover => cover.address === mark.address));
    const filled = new Set([...items, ...covers, ...marks].map(item => item.address)).size;
    // G-3 (a cut list says it is partial): a member of the reading that stands where no established place is (a tile of another
    // outline the backing did not take) shows the place population is not whole: no count, never `complete`.
    const cut = elementBacked && [...chosenGrid.items, ...chosenGrid.marked, ...chosenGrid.covers].some(member => member.at && !places.has(address(member.at)));
    // T-8 (the owner, 24 Nov 2026): "EMPTY" IS COUNTED ONLY WHERE THE PAGE SHOWS THE PLACES THEMSELVES: a cell layer or a backing.
    // On a surface whose squares the engine cannot see (flat tokens, pictured pieces on one painted board, a staggered or
    // hexagonal picture) the line lists what stands there and ends "other cells unknown": no count, no invented place. One rule:
    // no size, fill, word or number of members decides it. A drag by address is still sent and strictly checked (PI-4).
    const unknown = !elementBacked && !chosenGrid.placed;
    grids.push({ node: chosenGrid.node, lattice: chosenGrid.lattice, labels: [...labels], name: name || `grid ${numbered += 1}`, numbered: !name,
      columns: chosenGrid.lattice.columnLabels, rows: chosenGrid.lattice.rowLabels, items, covers, coversAll, marks, parts: new Map([...chosenGrid.parts].map(([node, at]) => [node, address(at)])), layers: chosenGrid.layers,
      ...(elementBacked ? {places} : {}), ...(elementBacked && places.size !== chosenGrid.lattice.columns*chosenGrid.lattice.rows ? {addresses:[...places.keys()]} : {}),
      ...(unknown ? { occupancy: 'unknown' } : cut ? { partial: true } : { empty: (elementBacked ? places.size : chosenGrid.lattice.columns * chosenGrid.lattice.rows) - filled }), complete: chosenGrid.complete && cost.nodes <= NODES });
  }
  if (grids.length === 0) keep();
  return { grids, cost, gaveUp: grids.length === 0 ? (spanned > 0 ? 'spanning' : doubtful > 0 ? 'doubtful' : thin > 0 ? 'thin' : 'containers') : null, kernel, DIALOG, CONTROL, ACTS, worded, isActing, command };
  } catch (error) { if (error === OVER) return none('boxes'); throw error; }
};

// The common declaration carries the bounded text prefilter. A private-world
// handle can supply the larger implementation without changing when the
// prefilter runs, the state it reads, or the supplied function's receiver.
function prefilterGridText(body, kernel, cost) {
  const LIMITS = kernel.LIMITS;
  const SKIP = ['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'TEXTAREA', 'OPTION', 'TITLE', 'SELECT'];
  const able = [];
  let found = 0, words = 0;
  const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (++cost.texts > 20_000) break;
    const data = node.data;
    if (!data || data.length > 40) continue;
    const text = data.trim();
    if (!text || text.length > LIMITS.runChars) continue;
    const parent = node.parentElement;
    if (!parent || SKIP.includes(parent.tagName)) continue;
    if (/^\p{L}{2,}\.?$/u.test(text)) words += 1;
    if (kernel.able(text)) able.push({ node, parent, text });
    if (++found >= 1_000) break;
  }
  return { able, found, words, skippedTags: SKIP };
}

// The reader's text, its kernel copied in: what describe's facts and drag's lookup put in for `__APC_PAGE_GRIDS__`. The cost round,
// step 4: every whole-line comment is left out of the text the page is sent (a line whose first non-blank characters are `//`;
// neither function holds a template or a string that spans lines, so no such line is ever part of a value); the comments stay
// here, in the source.
const uncommented = text => text.split('\n').filter(line => !/^\s*\/\//u.test(line)).join('\n');
// Bind the private recipe once so the public function is callable in the
// module and serializable with native Function#toString. Literal replacement
// keeps dollar sequences in the helpers intact.
const prefilterExpression = `(${prefilterGridText})`;
const publicSource = readerRecipe.toString()
  .split('__APC_AXIS_GRID_KERNEL__').join(`(${axisGridKernel})()`)
  .split('__APC_GUIDED_PLACE_NAMES__').join(`(${nameGuidedPlaces})`)
  .split('__APC_GRID_TEXT_PREFILTER__').join(prefilterExpression);
export const pageGrids = compiledPageFunction(pageFunctionOfText(publicSource));

// The private-world handle keeps the body while each call carries the same
// prefilter. Both paths derive from the public reader and take ordinary options.
export const PAGE_GRIDS_BODY_TEXT = `(function (prefilterGridText, options) { return (${uncommented(
  pageGrids.toString().replace(prefilterExpression, 'prefilterGridText'))})(options); })`;
export const PAGE_GRIDS_TEXT = `((options) => ${PAGE_GRIDS_BODY_TEXT}(${uncommented(prefilterExpression)}, options))`;
