// PAGECOUNTER0105 (0.10.5, the page-change counter, part 1: the watch; design: engine-0105-2026-11-17/reliability-1119/
// pagecounter/PAGECOUNTER-DESIGN.md §1.2, §2.2 I1 and I7, §3; with its author's corrections of 2026-11-21): the
// page-side half. Every function here runs in APC's isolated world only (the probe world the settle wait and the facet
// scan use), never in the page's own world: it writes nothing to the DOM, dispatches nothing, assigns no global the page
// can see, and keeps no timer running (it is driven by events; `requestAnimationFrame` only inside a read's afterFrame).
//
// THE RECORD (pageRecordInPage): settle's change record, `__apcSurfaceSettleV4`, made once per document by the ONE maker
// below, whoever asks first: the landing install, a settle wait (runtime settleInPage, composed with it), or a content
// revision read. Settle's observer and its callback body are moved here unchanged; the counter adds to them:
//   - `rev += records.length` for EVERY record (settle's filters decide `lastSignal` only, never `rev`), kinds, changedAt;
//   - the observer is on `document` (settle's was on documentElement: a replaced <html> is now seen);
//   - listeners (capture, passive) on window, on visualViewport, on document.fonts and on EVERY observed open root (the
//     uncomposed events, scroll, change, load and toggle, do not leave a shadow root);
//   - a layout-shift PerformanceObserver (not buffered), where the browser has one: a net for what nothing else sees.
// THE STAMP (pageStampInPage): what a read takes: it drains the observer (into the same callback), compares digests
// taken at the read with the last read's (control states, the view, the flow's size, the stylesheets, the address),
// optionally sweeps the elements (late-attached open roots, custom elements not yet defined, the pixel and closed-root
// marks), records or re-reads a region's scroll offsets, and says the words that make the token unobservable.
// THE COUNTER CALL (pageCounterInPage): the runtime's page call, for the landing install and runtime.contentRevision.
//
// For a reader (design §1.2): put `__APC_PAGE_STAMP__` where the reader takes its stamp (at its end) and compose the
// reader with withPageStamp(fn). In the page it is a function:
//   __APC_PAGE_STAMP__({ region })  ->  { v: 1, watch, rev, unseen, framed: false, region, ageMs, changedAgoMs, kinds,
//                                         pageMs, callbackMs }
// `region` (optional): the found elements whose scrollable ancestors' offsets the stamp records (the elements
// themselves and every ancestor with content past its box, up through open-root hosts; at most 64); the stamp answers
// `region: { id, digest, count }`, and a later runtime.contentRevision({ region: id }) re-reads those same offsets, so an
// inner scroller moved in the page's own last frame (RES-3) is caught by value. A stamp never makes a record: none gives
// `unseen: ['no_watch']`. The owner completes it with completeStamp (src/pure/page-revision.mjs) and
// runtime.pageRevision() taken before and after the read.

export const PAGE_STAMP_PLACEHOLDER = '__APC_PAGE_STAMP__';
export const PAGE_RECORD_PLACEHOLDER = '__APC_PAGE_RECORD__';
export const PAGE_RECORD_GLOBAL = '__apcSurfaceSettleV4';

// The events that bump the counter (design §3.1), by where they are listened for. None of wheel, mousewheel,
// touchstart, touchmove, beforeunload, unload, message (design §6.1).
const ROOT_EVENTS = Object.freeze(['input', 'change', 'focusin', 'focusout', 'mouseover', 'mouseout', 'mousedown', 'mouseup',
  'scroll', 'scrollend', 'load', 'error', 'loadedmetadata', 'resize', 'beforetoggle', 'toggle',
  'transitionrun', 'transitionstart', 'transitionend', 'transitioncancel',
  'animationstart', 'animationiteration', 'animationend', 'animationcancel']);
export const PAGE_COUNTER_EVENTS = Object.freeze({
  window: Object.freeze([...ROOT_EVENTS, 'fullscreenchange', 'visibilitychange', 'hashchange', 'popstate']),
  // A node's `load` (an image, a stylesheet, a frame, a script) never reaches the window in Chromium (Blink
  // window_event_context.cc: the Window is left out of a load event's path): it is captured on the document.
  document: Object.freeze(['load']),
  root: ROOT_EVENTS,
  viewport: Object.freeze(['resize', 'scroll']),
  fonts: Object.freeze(['loadingdone', 'loadingerror']),
});
export const PAGE_COUNTER_FORBIDDEN_EVENTS = Object.freeze(['wheel', 'mousewheel', 'touchstart', 'touchmove', 'beforeunload',
  'unload', 'message']);
const EVENT_KINDS = Object.freeze({
  input: 'input', change: 'input', focusin: 'focus', focusout: 'focus',
  mouseover: 'pointer', mouseout: 'pointer', mousedown: 'pointer', mouseup: 'pointer',
  scroll: 'scroll', scrollend: 'scroll', resize: 'view', load: 'load', error: 'load', loadedmetadata: 'load',
  beforetoggle: 'toggle', toggle: 'toggle', fullscreenchange: 'toggle', visibilitychange: 'toggle',
  hashchange: 'nav', popstate: 'nav',
  transitionrun: 'motion', transitionstart: 'motion', transitionend: 'motion', transitioncancel: 'motion',
  animationstart: 'motion', animationiteration: 'motion', animationend: 'motion', animationcancel: 'motion',
  loadingdone: 'font', loadingerror: 'font',
});

// THE RECORD's one maker. Self-contained (serialized into the page). `by`: who made it ('install', 'settle', 'read');
// null: settle's record exactly as before the counter (its observer on documentElement, no counter, no listeners), for
// a settle wait on a view that is not APC's isolated world (there the driver's evaluate may be the page's own world,
// where nothing of the counter may be placed).
function pageRecordInPage(by) {
  const counted = typeof by === 'string';
  const now = () => performance.now();
  const options = {
    subtree: true, childList: true, attributes: true, characterData: true, characterDataOldValue: true,
  };
  const elements = nodes => { let n = 0; for (const node of nodes) if (node.nodeType === 1) n += 1; return n; };
  const textOf = nodes => {
    let text = '';
    for (const node of nodes) if (node.nodeType === 3) text += node.data;
    return text;
  };
  // Text grows when new text extends the old (a streaming reply, an
  // appending log). A rewrite grows only while its length never falls and
  // has risen across the node's recent history (a re-rendered token
  // stream); a clock whose digits jitter, a fixed-width counter, or a
  // length that resets (a sawtooth) carries none.
  const appended = (before, after) => (after.length > before.length && after.startsWith(before) ? 1 : 0);
  const state = { lastSignal: now(), lastAny: now(), slots: new WeakMap(), roots: new WeakSet(), rootCount: 0 };
  // PAGECOUNTER0105: the counter, on the same record.
  const events = __APC_PAGE_COUNTER_EVENTS__;
  const counter = !counted ? null : {
    watch: '', by, since: now(), changedAt: now(), rev: 0, kinds: {}, roots: [], rootSet: new WeakSet(), extraRoots: 0,
    capped: { shadow: false, walk: false },
    scrolling: new Set(), scrollAt: -Infinity, callbackMs: 0, eventMs: 0, digests: null, marks: null, undefinedCount: null,
    regions: new Map(), regionSeq: 0, listening: new WeakSet(), shifts: null,
  };
  // PAGECOUNTER0105: a record made by the landing install or a read (not by a settle wait) is taken by the first settle
  // wait as if made then (runtime settleInPage): today's settle timing exactly, unless that wait asks for the history.
  if (counted && by !== 'settle') state.settleFresh = true;
  if (counted) {
    try {
      const bytes = new Uint8Array(8);
      crypto.getRandomValues(bytes);
      counter.watch = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    } catch {
      counter.watch = `${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}`;
    }
    state.counter = counter;
  }
  const bump = (kind, count = 1) => {
    counter.rev += count;
    counter.kinds[kind] = (counter.kinds[kind] ?? 0) + count;
    counter.changedAt = now();
  };
  if (counted) counter.bump = bump;
  const passive = { capture: true, passive: true };
  const onEvent = event => {
    const at = now();
    const type = event.type;
    if (type === 'scroll') { counter.scrolling.add(event.target); counter.scrollAt = at; }
    else if (type === 'scrollend') counter.scrolling.delete(event.target);
    bump(events.kind[type] || 'other');
    counter.eventMs += now() - at;
  };
  const onView = () => { const at = now(); bump('view'); counter.eventMs += now() - at; };
  const adopt = (target, types) => {
    if (!counted || !target || counter.listening.has(target)) return;
    counter.listening.add(target);
    for (const type of types) target.addEventListener(type, onEvent, passive);
  };
  if (counted) counter.adopt = adopt;
  // PAGECOUNTER0105: TWO observers. Settle's (`observer`) is registered exactly as 43a112bb8's: documentElement's tree
  // and the roots of settle's own walk, its callback settle's body; so settle places every record by where its node
  // was when it CHANGED, as before. The counter's (`counterObserver`) watches the document and every root the counter
  // watches (settle's, the sweep's, its own walk's), and only counts. Neither ever feeds the other.
  let counterObserver = null;
  const take = root => {
    if (!counted || counter.rootSet.has(root)) return;
    counter.rootSet.add(root);
    counter.roots.push(root);
    counterObserver.observe(root, options);
    adopt(root, events.root);
  };
  let observer = null;
  // Open shadow roots are observed too: mutations inside them never reach
  // an observer on documentElement. Bounded: 128 roots, 4,000 elements.
  const watchShadowRoots = start => {
    if (!start || start.nodeType !== 1 || state.rootCount >= 128) {
      if (counted && start && start.nodeType === 1) counter.capped.walk = true; // PAGECOUNTER0105: past the bound; the sweep reads on
      return;
    }
    const stack = [start];
    let scanned = 0;
    while (stack.length > 0 && scanned < 4_000 && state.rootCount < 128) {
      const element = stack.pop();
      scanned += 1;
      const root = element.shadowRoot;
      if (root && !state.roots.has(root)) {
        state.roots.add(root);
        state.rootCount += 1;
        observer.observe(root, options);
        take(root); // PAGECOUNTER0105: the counter watches it too (its own events: uncomposed ones stay inside it)
        for (const child of root.children) stack.push(child);
      }
      for (const child of element.children) stack.push(child);
    }
    if (counted && stack.length > 0) counter.capped.walk = true; // PAGECOUNTER0105: a bounded walk; the sweep reads the rest
  };
  // An open root only the counter found (the sweep; or inside a root only the counter watches): observed from now on by
  // the counter's observer alone (settle's is untouched). Bounded: 128 such roots.
  const watchRoot = root => {
    if (!root || counter.rootSet.has(root)) return false;
    if (counter.extraRoots >= 128) { counter.capped.shadow = true; return false; }
    counter.extraRoots += 1;
    take(root);
    return true;
  };
  if (counted) counter.watchRoot = watchRoot;
  // The counter's own walk of nodes added where settle does not look (bounded as settle's: 4,000 elements a pass).
  const counterWalk = start => {
    if (!start || start.nodeType !== 1) return;
    const stack = [start];
    let scanned = 0;
    while (stack.length > 0 && scanned < 4_000) {
      const element = stack.pop();
      scanned += 1;
      const root = element.shadowRoot;
      if (root && watchRoot(root)) for (const child of root.children) stack.push(child);
      for (const child of element.children) stack.push(child);
    }
    if (stack.length > 0) counter.capped.walk = true;
  };
  // TEXTQUIET (17 Oct 2026): a change that carries no words is no sign of
  // the page answering — an advertisement frame inserted, an image lazily
  // loaded, a script or a style attached, their attributes swapped. The
  // looks read structure and text; a change they cannot see is not waited
  // for. Measured: advertisement-heavy pages inserted such nodes for the
  // whole burst, so every wait ran to its DOM ceiling with nothing to read.
  const NON_SIGNAL_TAGS = new Set(['IFRAME', 'FRAME', 'SCRIPT', 'STYLE', 'LINK', 'META', 'IMG', 'PICTURE', 'SOURCE',
    'VIDEO', 'AUDIO', 'CANVAS', 'NOSCRIPT', 'TEMPLATE', 'OBJECT', 'EMBED']);
  const wordless = node => (node.nodeType === 3 ? node.data.trim() === ''
    : node.nodeType === 1 ? NON_SIGNAL_TAGS.has(node.tagName) || `${node.textContent ?? ''}`.trim() === '' : true);
  // Settle's callback body, unchanged (it decides lastSignal and lastAny only).
  const settle = records => {
    const t = now();
    if (records.length > 0) state.lastAny = t;
    for (const record of records) {
      if (record.type === 'childList') {
        for (const node of record.addedNodes) watchShadowRoots(node);
        let silent = true;
        for (const node of record.addedNodes) if (!wordless(node)) { silent = false; break; }
        if (silent) for (const node of record.removedNodes) if (!wordless(node)) { silent = false; break; }
        if (silent) continue;
      } else if (record.type === 'attributes' && record.target.nodeType === 1 && NON_SIGNAL_TAGS.has(record.target.tagName)) {
        continue;
      }
      // Growth: elements added, or text appended (progressive lists,
      // streaming replies). Replacements, toggles and text rewrites
      // (tickers, counters, carousels) carry none.
      let growth = 0;
      let textLength = null;
      if (record.type === 'childList') {
        const elementGrowth = elements(record.addedNodes) - elements(record.removedNodes);
        growth = elementGrowth + appended(textOf(record.removedNodes), textOf(record.addedNodes));
        if (elementGrowth === 0 && elements(record.addedNodes) === 0) {
          textLength = textOf(record.addedNodes).length;
        }
      } else if (record.type === 'characterData') {
        growth = appended(`${record.oldValue ?? ''}`, `${record.target.data ?? ''}`);
        textLength = `${record.target.data ?? ''}`.length;
      }
      // Churn is judged per NODE (per node+attribute for attributes) over
      // a rolling 1.5 s window — never per element type, which would let
      // one ticker silence every later render of the same tag.
      const kind = record.type === 'attributes' ? `a:${record.attributeName}` : record.type;
      let slot = state.slots.get(record.target);
      if (!slot) { slot = new Map(); state.slots.set(record.target, slot); }
      let history = slot.get(kind);
      if (!history) { history = []; slot.set(kind, history); }
      if (growth === 0 && textLength !== null) {
        const lengths = history.filter(([at, , length]) => t - at <= 1_500 && length !== null)
          .map(([, , length]) => length);
        if (lengths.length >= 2 && textLength > lengths[0]
          && [...lengths, textLength].every((length, index, all) => index === 0 || length >= all[index - 1])) {
          growth = 1;
        }
      }
      history.push([t, growth, textLength]);
      while (history.length > 16 || (history.length > 0 && t - history[0][0] > 1_500)) history.shift();
      let net = 0;
      for (const [, g] of history) net += g;
      const churning = history.length >= 3 && t - history[0][0] >= 600 && net <= 1;
      if (!churning) state.lastSignal = t;
    }
  };
  // Settle's observer's callback: settle's body (timed for the census when counted).
  const settleCallback = records => {
    const started = now();
    settle(records);
    if (counted) counter.callbackMs += now() - started;
  };
  // PAGECOUNTER0105: the counter's observer: EVERY record counts (settle's filters decide lastSignal only); nodes added
  // inside a root only the counter watches are walked for their own roots (settle's walk covers its own tree).
  const onCounted = records => {
    const started = now();
    if (records.length > 0) {
      for (const record of records) {
        const kind = record.type === 'childList' ? 'dom' : record.type === 'attributes' ? 'attr' : 'text';
        counter.kinds[kind] = (counter.kinds[kind] ?? 0) + 1;
        if (record.type === 'childList' && record.target.nodeType === 11 && !state.roots.has(record.target)) {
          for (const node of record.addedNodes) counterWalk(node);
        }
      }
      counter.rev += records.length;
      counter.changedAt = started;
    }
    counter.callbackMs += now() - started;
  };
  observer = new MutationObserver(settleCallback);
  if (counted) counterObserver = new MutationObserver(onCounted);
  // A read drains what each observer has queued into its own callback, and the layout-shift net.
  const drain = () => {
    const settles = observer.takeRecords();
    if (settles.length > 0) settleCallback(settles);
    const counts = counterObserver.takeRecords();
    if (counts.length > 0) onCounted(counts);
    if (counter.shifts) {
      const shifts = counter.shifts.takeRecords();
      if (shifts.length > 0) bump('shift', shifts.length);
    }
  };
  observer.observe(document.documentElement, options);
  // PAGECOUNTER0105: the counter's observer on the document (a replaced <html>, a node at the document's level).
  if (counted) counterObserver.observe(document, options);
  watchShadowRoots(document.documentElement);
  if (!counted) {
    window.__apcSurfaceSettleV4 = state;
    return state;
  }
  counter.drain = drain;
  // The first settle wait on an installed record takes it as if it made it then: settle's observer is disconnected and
  // made again, registered as a record made at that moment registers it (documentElement, then settle's own walk), its
  // root set new (a root attached since landing is watched; one beyond the walk is not, as at 43a112bb8).
  counter.settleAnew = () => {
    observer.disconnect();
    observer = new MutationObserver(settleCallback);
    state.roots = new WeakSet();
    state.rootCount = 0;
    observer.observe(document.documentElement, options);
    watchShadowRoots(document.documentElement);
    // Observers' callbacks run in the order the observers were made: the counter's is made again AFTER settle's, so
    // settle's callback runs first and reads its clock as at 43a112bb8 (nothing of APC's runs before it). What the old
    // one holds is counted now; it observes the document and every root the counter watches, as before.
    const pending = counterObserver.takeRecords();
    counterObserver.disconnect();
    counterObserver = new MutationObserver(onCounted);
    counterObserver.observe(document, options);
    for (const root of counter.roots) counterObserver.observe(root, options);
    if (pending.length > 0) onCounted(pending);
  };
  adopt(window, events.window);
  adopt(document, events.document);
  try {
    if (typeof visualViewport === 'object' && visualViewport) {
      for (const type of events.viewport) visualViewport.addEventListener(type, onView, passive);
    }
  } catch { /* no visual viewport: the view digest reads the window */ }
  try {
    if (document.fonts && typeof document.fonts.addEventListener === 'function') {
      for (const type of events.fonts) document.fonts.addEventListener(type, onEvent, passive);
    }
  } catch { /* no font set: a font's arrival is seen by the flow's size only */ }
  try {
    const types = typeof PerformanceObserver === 'function' ? PerformanceObserver.supportedEntryTypes || [] : [];
    if (types.includes('layout-shift')) {
      const shifts = new PerformanceObserver(list => {
        const count = list.getEntries().length;
        if (count > 0) bump('shift', count);
      });
      shifts.observe({ type: 'layout-shift', buffered: false });
      counter.shifts = shifts;
    }
  } catch { counter.shifts = null; }
  window.__apcSurfaceSettleV4 = state;
  return state;
}

// THE STAMP. Self-contained (serialized into the page). It never makes a record.
// options: { region: elements | null, regionId: string | null, sweep: boolean, made: boolean, afterFrame: boolean,
//            framed: boolean }
function pageStampInPage(options) {
  const started = performance.now();
  const input = options && typeof options === 'object' ? options : {};
  const state = globalThis.__apcSurfaceSettleV4;
  const counter = state && state.counter;
  const none = () => ({ v: 1, watch: null, rev: null, unseen: ['no_watch'], framed: false, region: null, ageMs: null,
    changedAgoMs: null, kinds: {}, pageMs: Math.round((performance.now() - started) * 100) / 100, callbackMs: null });
  if (!counter || typeof counter.drain !== 'function') return none();
  try {
    const unseen = new Set();
    const hash = (seed, text) => {
      let value = seed >>> 0;
      for (let index = 0; index < text.length; index += 1) {
        value ^= text.charCodeAt(index);
        value = Math.imul(value, 0x01000193) >>> 0;
      }
      return value;
    };
    counter.drain();
    const HTML = document.documentElement ? document.documentElement.namespaceURI : null; // (an HTML document's own)
    const shown = element => element.getClientRects().length > 0 && (typeof element.checkVisibility !== 'function'
      || element.checkVisibility({ visibilityProperty: true, opacityProperty: true }));
    // A host with no box of its own (display: contents) whose shadow content still renders.
    const boxless = element => typeof getComputedStyle === 'function' && getComputedStyle(element).display === 'contents';
    // The sweep (deciding reads): every element of the document and of its open roots, at most 60,000.
    if (input.sweep === true) {
      const marks = { canvas: false, media: false, closed: false, large: false };
      let visited = 0;
      let undefinedCount = 0;
      let found = 0;
      const containers = [document];
      sweep: for (let at = 0; at < containers.length; at += 1) {
        const list = containers[at].querySelectorAll('*');
        for (let index = 0; index < list.length; index += 1) {
          visited += 1;
          if (visited > 60_000) { marks.large = true; break sweep; }
          const element = list[index];
          const root = element.shadowRoot;
          if (root) {
            if (counter.watchRoot(root)) found += 1;
            containers.push(root);
          }
          const tag = element.localName;
          if (tag.indexOf('-') > 0 && element.namespaceURI === HTML) {
            if (!element.matches(':defined')) undefinedCount += 1;
            if (!root && !marks.closed && (shown(element) || boxless(element))) marks.closed = true;
          } else if (tag === 'canvas') {
            if (!marks.canvas && shown(element)) {
              const box = element.getBoundingClientRect();
              if (box.width >= 40 && box.height >= 20) marks.canvas = true;
            }
          } else if (tag === 'video') {
            if (!marks.media && !element.paused && !element.ended && shown(element)) marks.media = true;
          } else if (tag === 'object' || tag === 'embed') {
            if (!marks.media && shown(element)) marks.media = true;
          }
        }
      }
      if (found > 0) counter.bump('sweep', found);
      if (!marks.large) counter.capped.walk = false;
      if (!marks.large && counter.undefinedCount !== null && counter.undefinedCount !== undefinedCount) counter.bump('define');
      if (!marks.large) counter.undefinedCount = undefinedCount;
      counter.marks = marks;
    }
    // The digests: what can change with no record and no event, compared with the last read's.
    const digests = {};
    const guarded = element => {
      const type = `${element.type ?? ''}`.toLowerCase();
      if (type === 'password') return true;
      const auto = `${element.getAttribute('autocomplete') ?? ''}`.toLowerCase();
      if (/cc-|one-time-code|password/u.test(auto)) return true;
      const words = `${element.getAttribute('name') ?? ''} ${element.id ?? ''}`.toLowerCase();
      return /pass|pwd|cvc|cvv|card.?(?:num|no)|otp|one.?time|secret|ssn|(?:^|[^a-z])pin(?:[^a-z]|$)/u.test(words);
    };
    let controls = 0;
    let chars = 0;
    let capped = false;
    let value = 0x811c9dc5;
    for (const scope of [document, ...counter.roots]) {
      if (capped) break;
      let list;
      try { list = scope.querySelectorAll('input, select, textarea'); } catch { continue; }
      for (let index = 0; index < list.length; index += 1) {
        if (controls >= 4_000 || chars > 1_000_000) { capped = true; break; }
        controls += 1;
        const element = list[index];
        let part;
        if (element.tagName === 'SELECT') {
          part = `s${element.selectedIndex}`;
          if (element.multiple) for (const option of element.options) part += option.selected ? '1' : '0';
        } else {
          const type = `${element.type ?? ''}`.toLowerCase();
          if (type === 'checkbox' || type === 'radio') part = `c${element.checked ? 1 : 0}${element.indeterminate ? 1 : 0}`;
          else if (type === 'file') part = `f${element.files ? element.files.length : 0}`;
          else if (guarded(element)) part = `g${`${element.value ?? ''}`.length}`;
          else part = `v${element.value ?? ''}`;
        }
        part += `${element.disabled ? 'd' : ''}${element.readOnly ? 'r' : ''};`;
        chars += part.length;
        value = hash(value, part);
      }
    }
    if (capped) unseen.add('controls_cap');
    digests.controls = `${controls}:${value.toString(16)}`;
    const viewport = typeof visualViewport === 'object' && visualViewport ? visualViewport : null;
    digests.view = [scrollX, scrollY, innerWidth, innerHeight, devicePixelRatio, viewport?.offsetLeft, viewport?.offsetTop,
      viewport?.pageLeft, viewport?.pageTop, viewport?.width, viewport?.height, viewport?.scale].join(',');
    const flow = document.scrollingElement || document.documentElement;
    digests.flow = flow ? `${flow.scrollWidth}x${flow.scrollHeight}` : '';
    const sheetPart = sheet => {
      let rules = -1;
      try { rules = sheet.cssRules.length; } catch { rules = -1; }
      let media = '';
      try { media = sheet.media ? `${sheet.media.mediaText}` : ''; } catch { media = ''; }
      return `|${rules},${sheet.disabled ? 1 : 0},${media}`;
    };
    const adopted = scope => {
      const list = scope.adoptedStyleSheets;
      if (!list) return '';
      let out = `#${list.length}`;
      for (const sheet of list) out += sheetPart(sheet);
      return out;
    };
    let style = `${document.styleSheets.length}`;
    let sheets = 0;
    for (const sheet of document.styleSheets) { sheets += 1; if (sheets > 2_000) break; style += sheetPart(sheet); }
    style += adopted(document);
    for (const root of counter.roots) {
      const own = root.styleSheets ? root.styleSheets.length : 0;
      const taken = root.adoptedStyleSheets ? root.adoptedStyleSheets.length : 0;
      if (own === 0 && taken === 0) continue;
      style += `/${own}`;
      for (const sheet of root.styleSheets || []) style += sheetPart(sheet);
      style += adopted(root);
    }
    digests.style = hash(0x811c9dc5, style).toString(16);
    digests.address = hash(0x811c9dc5, `${location.href}`).toString(16);
    const before = counter.digests;
    if (before) for (const key of Object.keys(digests)) if (before[key] !== digests[key]) counter.bump(key);
    counter.digests = digests;
    // The region: the found values' scrollable ancestors, their offsets recorded (by elements) or re-read (by id).
    let region = null;
    const offsets = list => {
      let text = '';
      for (const element of list) text += element.isConnected ? `${element.scrollTop},${element.scrollLeft};` : 'x;';
      return hash(0x811c9dc5, text).toString(16);
    };
    if (input.region && typeof input.region === 'object' && typeof input.region.length === 'number') {
      const list = [];
      const seen = new Set();
      for (const item of Array.from(input.region).slice(0, 64)) {
        let node = item && item.nodeType === 1 ? item : item && item.parentElement ? item.parentElement : null;
        for (let depth = 0; node && depth < 512 && list.length < 64; depth += 1) {
          if (node.nodeType === 1 && !seen.has(node)
            && (node.scrollHeight > node.clientHeight || node.scrollWidth > node.clientWidth)) { seen.add(node); list.push(node); }
          let parent = node.parentElement;
          if (!parent) {
            const top = typeof node.getRootNode === 'function' ? node.getRootNode() : null;
            parent = top && top !== node && top.host ? top.host : null;
          }
          node = parent;
        }
      }
      counter.regionSeq += 1;
      const id = `r${counter.regionSeq}`;
      counter.regions.set(id, list);
      while (counter.regions.size > 16) counter.regions.delete(counter.regions.keys().next().value);
      region = { id, digest: offsets(list), count: list.length };
    } else if (typeof input.regionId === 'string') {
      const list = counter.regions.get(input.regionId);
      if (!list) { unseen.add('region_gone'); region = { id: input.regionId, digest: 'gone', count: 0 }; }
      else region = { id: input.regionId, digest: offsets(list), count: list.length };
    }
    // The words: why nothing may be skipped on this read.
    const marks = counter.marks;
    if (marks) {
      if (marks.canvas) unseen.add('canvas');
      if (marks.media) unseen.add('media');
      if (marks.closed) unseen.add('closed_shadow');
      if (marks.large) unseen.add('too_large');
    }
    if (counter.capped.shadow || counter.capped.walk) unseen.add('shadow_cap');
    try {
      // getAnimations() is per tree scope (Blink document_animations.cc): the document's, then each watched root's.
      const animations = typeof document.getAnimations === 'function' ? [...document.getAnimations()] : [];
      for (const root of counter.roots) {
        if (animations.length > 256) break;
        if (typeof root.getAnimations === 'function') for (const animation of root.getAnimations()) animations.push(animation);
      }
      if (animations.length > 256) unseen.add('animating');
      else for (const animation of animations) if (animation.playState === 'running') { unseen.add('animating'); break; }
    } catch { unseen.add('animating'); }
    const ended = performance.now();
    if (counter.scrolling.size > 0) {
      if (ended - counter.scrollAt > 1_000) counter.scrolling.clear();
      else unseen.add('scrolling');
    }
    if (document.visibilityState === 'hidden') unseen.add('hidden');
    if (input.made === true) unseen.add('new_watch');
    if (input.afterFrame === true && input.framed !== true) unseen.add('no_frame');
    return { v: 1, watch: counter.watch, rev: counter.rev, unseen: Array.from(unseen).sort(), framed: input.framed === true,
      region, ageMs: Math.round(ended - counter.since), changedAgoMs: Math.round(ended - counter.changedAt),
      kinds: { ...counter.kinds }, pageMs: Math.round((performance.now() - started) * 100) / 100,
      callbackMs: Math.round((counter.callbackMs + counter.eventMs) * 100) / 100 };
  } catch {
    return none();
  }
}

// THE COUNTER CALL (the runtime's). input: { mode: 'install' | 'read', afterFrame, regionId, sweep }.
// install: makes the record if this world has none, then a baseline read (sweep and digests); never before the document
// has parsed (`loading`: the landing listener installs at DOMContentLoaded). read: makes the record if none (the token
// says `new_watch`), waits for one rendering update when asked (a requestAnimationFrame callback, then a task; bounded
// 50 ms: `no_frame`), then the stamp with the sweep.
function pageCounterInPageSource(input) {
  const started = performance.now();
  const options = input && typeof input === 'object' ? input : {};
  const makeRecord = __APC_PAGE_RECORD__;
  const stamp = __APC_PAGE_STAMP__;
  if (options.mode === 'install' && document.readyState === 'loading') return { v: 1, installed: false, why: 'loading' };
  let made = false;
  let state = globalThis.__apcSurfaceSettleV4;
  if (!state) { state = makeRecord(options.mode === 'install' ? 'install' : 'read'); made = true; }
  if (options.mode === 'install') {
    if (!state || !state.counter) return { v: 1, installed: false, why: 'no_counter' };
    const baseline = stamp({ sweep: true });
    return { v: 1, installed: true, made, watch: state.counter.watch, rev: baseline.rev, unseen: baseline.unseen,
      pageMs: Math.round((performance.now() - started) * 100) / 100 };
  }
  const read = framed => stamp({ sweep: options.sweep !== false, regionId: typeof options.regionId === 'string' ? options.regionId : null,
    made, framed, afterFrame: options.afterFrame === true });
  if (options.afterFrame !== true) return read(false);
  return new Promise(resolve => {
    let done = false;
    const end = framed => { if (done) return; done = true; resolve(read(framed)); };
    const bound = setTimeout(() => end(false), 50);
    try {
      requestAnimationFrame(() => { setTimeout(() => { clearTimeout(bound); end(true); }, 0); });
    } catch { /* no frames here: the bound ends the wait */ }
  });
}

const once = (text, placeholder) => {
  if (text.split(placeholder).length !== 2) throw new Error(`a page function takes exactly one ${placeholder}`);
  return text;
};
const composed = text => new Function(`return (${text});`)(); // eslint-disable-line no-new-func

export const PAGE_RECORD_SOURCE = `(${once(`${pageRecordInPage}`, '__APC_PAGE_COUNTER_EVENTS__')
  .replace('__APC_PAGE_COUNTER_EVENTS__', () => JSON.stringify({ ...PAGE_COUNTER_EVENTS, kind: EVENT_KINDS }))})`;
// The stamp's source, for a reader's placeholder.
export const PAGE_STAMP_SOURCE = `(${pageStampInPage})`;

// A page function with its `__APC_PAGE_STAMP__` replaced by the stamp's source (exactly one placeholder).
export function withPageStamp(fn) {
  return composed(once(`${fn}`, PAGE_STAMP_PLACEHOLDER).replace(PAGE_STAMP_PLACEHOLDER, () => PAGE_STAMP_SOURCE));
}

// A page function with its `__APC_PAGE_RECORD__` replaced by the record's one maker (runtime settleInPage).
export function withPageRecord(fn) {
  return composed(once(`${fn}`, PAGE_RECORD_PLACEHOLDER).replace(PAGE_RECORD_PLACEHOLDER, () => PAGE_RECORD_SOURCE));
}

export const pageCounterInPage = composed(once(once(`${pageCounterInPageSource}`, PAGE_RECORD_PLACEHOLDER), PAGE_STAMP_PLACEHOLDER)
  .replace(/^function pageCounterInPageSource\(/u, 'function pageCounterInPage(')
  .replace(PAGE_RECORD_PLACEHOLDER, () => PAGE_RECORD_SOURCE)
  .replace(PAGE_STAMP_PLACEHOLDER, () => PAGE_STAMP_SOURCE));
