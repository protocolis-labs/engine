// Pure rules for the elastic window (WINDOWGROW, 16 Nov 2026; see window-grow.spec.md beside this file): how tall the
// window may grow on a document, whether a scroll or a bring-into-view grows it instead of turning the page, what a
// growth achieved, and whether a page sized itself to the window. No I/O, no globals, no clock: every input comes in
// as plain JSON and every answer goes out as plain JSON (windowGrow). The golden vectors in
// tests/vectors/window-grow.vectors.json are the contract any implementation must pass.

export const WINDOW_GROW_MODES = Object.freeze(['off', 'run', 'all']);
// The setting's default (coordinator, 16 Nov 2026: ON by default, `all`: the finish's evidence view grows too, because one
// judge call on tall frames, sent as the judge harness sends them, read every row, an 11 px footnote and a count across
// twenty rows on a 1400x2319 and a 1440x2700 frame: build/window-grow-main/tall-frame/). The ONE place it is said: the
// schema's compaction, the reader, the catalogue and the Engine page read it from here.
export const WINDOW_GROW_DEFAULT = 'all';
// The window grows to at most this many base screens.
export const WINDOW_GROW_SCREENS = 3;
// A step the screen leaves that is smaller than this share of a base screen is not worth a resize (and its
// resize event): growth is said to be unavailable instead.
const MIN_STEP_SHARE = 0.25;
// What a bring-into-view leaves below its target, in CSS pixels, so the target's last line is not on the edge.
export const WINDOW_GROW_MARGIN = 24;
// A document that grows at once by this share of the height added sizes itself to the window.
const SIZED_SHARE = 0.5;
// After a growth: how long the page may take to build or load more before geometry is read again (milliseconds).
export const WINDOW_GROW_SETTLE_MS = 800;
const MAX_PX = 100_000;

const px = value => Number.isFinite(value) && value >= 0 && value <= MAX_PX;
const pos = value => Number.isFinite(value) && Math.abs(value) <= 10 * MAX_PX;
const obj = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const bad = Object.freeze({ error: 'bad_input' });

// base: the window as the document found it. inner: its innerHeight; outer: its outerHeight (the browser's own
// chrome is outer - inner, and stays that when the window grows).
function baseOk(base) {
  return obj(base) && px(base.inner) && px(base.outer) && base.inner >= 100 && base.outer >= base.inner;
}

// cap: the tallest inner height growth may reach. The smaller of three base screens and what the screen's work area
// leaves below the window's top edge (the window is never moved and never leaves the work area).
function cap({ base, screen, windowTop }) {
  if (!baseOk(base) || !obj(screen) || !px(screen.availTop) || !px(screen.availHeight) || !px(windowTop)) return bad;
  const chrome = base.outer - base.inner;
  const room = Math.floor(screen.availTop + screen.availHeight - windowTop - chrome);
  const wanted = WINDOW_GROW_SCREENS * base.inner;
  const reach = Math.min(wanted, room);
  if (reach < base.inner + Math.ceil(MIN_STEP_SHARE * base.inner)) {
    return { cap: base.inner, grow: false, clamped: true };
  }
  return { cap: reach, grow: true, clamped: reach < wanted };
}

// The inner height after `steps` more base screens from `inner`, never past the cap; the last step may be partial
// when the screen ends first (and is then taken only when it is worth a resize).
function stepped(base, capInner, inner, steps) {
  const next = Math.min(capInner, inner + steps * base.inner);
  return next - inner >= Math.ceil(MIN_STEP_SHARE * base.inner) ? next : inner;
}
const answer = (base, inner, kind) => ({ grow: true, inner, outer: inner + (base.outer - base.inner), kind });

function stateOk(input) {
  return WINDOW_GROW_MODES.includes(input.mode) && baseOk(input.base) && px(input.cap) && px(input.inner)
    && input.cap >= input.base.inner && input.inner >= input.base.inner - 2 && input.inner <= input.cap + 2
    && (input.sized === undefined || typeof input.sized === 'boolean')
    && (input.unavailable === undefined || typeof input.unavailable === 'boolean');
}
// Why growth is not even considered: the person's setting, a page that sizes itself to the window, an environment
// that gave no growth, or a window already at its cap.
function held(input) {
  if (input.mode === 'off') return 'off';
  if (input.unavailable === true) return 'unavailable';
  if (input.sized === true) return 'sized';
  if (input.inner >= input.cap - 2) return 'at_cap';
  return null;
}

// scroll: the agent's own scroll op. Only down on the page itself grows (an inner scroller turns as today); a plain
// turn takes one base screen a turn (times turns at most), to the end takes the window to its cap, and toward words
// grows just enough to show them when they lie below the view within the cap (words above, or beyond the cap, turn
// the page as today). `rest` says how many of the turns asked are left for the page's own scroll.
function scroll(input) {
  if (!stateOk(input) || !['down', 'up', 'end', 'top', 'words'].includes(input.kind) || typeof input.page !== 'boolean'
    || !(Number.isSafeInteger(input.times) && input.times >= 1 && input.times <= 10)
    || (input.below !== undefined && !px(input.below))
    || (input.kind === 'words' && input.target !== null && !(obj(input.target) && pos(input.target.top) && pos(input.target.bottom)
      && input.target.bottom >= input.target.top))) return bad;
  const why = held(input);
  if (why !== null) return { grow: false, why };
  if (!input.page) return { grow: false, why: 'inner' };
  if (input.kind === 'up' || input.kind === 'top') return { grow: false, why: 'not_down' };
  // Nothing of the document below the view: nothing to show by growing (the page is at its end).
  if (input.below !== undefined && input.below <= 2) return { grow: false, why: 'at_end' };
  // Never more base screens than the document has left below the view.
  const wanted = steps => (input.below === undefined ? steps : Math.min(steps, Math.ceil(input.below / input.base.inner)));
  if (input.kind === 'end') {
    const tallest = stepped(input.base, input.cap, input.inner, wanted(WINDOW_GROW_SCREENS));
    return tallest === input.inner ? { grow: false, why: 'at_cap' } : answer(input.base, tallest, 'end');
  }
  if (input.kind === 'words') return toward(input, input.target, 'words');
  const next = stepped(input.base, input.cap, input.inner, wanted(input.times));
  if (next === input.inner) return { grow: false, why: 'at_cap' };
  const used = Math.min(input.times, Math.ceil((next - input.inner) / input.base.inner));
  return { ...answer(input.base, next, 'turn'), rest: input.times - used };
}

// A target measured against the current view (top and bottom in CSS pixels from the view's top edge): grow to the
// smallest whole step that shows it with the margin below, when that is within the cap.
function toward(input, target, kind) {
  if (target === null) return { grow: false, why: 'no_target' };
  if (target.top < 0) return { grow: false, why: 'above' };
  if (target.bottom <= input.inner) return { grow: false, why: 'in_view' };
  const needed = Math.ceil(target.bottom + WINDOW_GROW_MARGIN);
  if (needed > input.cap) return { grow: false, why: 'beyond_cap' };
  const steps = Math.ceil((needed - input.inner) / input.base.inner);
  const next = Math.max(needed, stepped(input.base, input.cap, input.inner, steps));
  return answer(input.base, Math.min(input.cap, next), kind);
}

// reveal: the engine's own bring-into-view before it acts on or reads an element.
function reveal(input) {
  if (!stateOk(input) || !(obj(input.target) && pos(input.target.top) && pos(input.target.bottom)
    && input.target.bottom >= input.target.top)) return bad;
  const why = held(input);
  if (why !== null) return { grow: false, why };
  return toward(input, input.target, 'reveal');
}

// achieved: what a resize actually gave, read back from the page. The window height relation innerHeight <=
// outerHeight <= screen height must hold; a window that broke it is undone. Less than asked is a clamp: the cap
// becomes what was achieved. Nothing gained is growth unavailable.
function achieved({ asked, before, got }) {
  if (!px(asked) || !px(before) || !obj(got) || !px(got.inner) || !px(got.outer) || !px(got.screen)) return bad;
  if (!(got.inner <= got.outer && got.outer <= got.screen)) return { keep: false, why: 'invariant', clamped: true };
  if (got.inner <= before + 1) return { keep: false, why: 'unavailable', clamped: true };
  const clamped = got.inner < asked - 2;
  return { keep: true, inner: got.inner, clamped, ...(clamped ? { cap: got.inner } : {}) };
}

// sized: the document's height measured before the first growth on a document and at once after it. A page that
// grew by half or more of the height added sizes itself to the window (a full-height banner, a layout in vh): the
// growth is undone and the document marked. A feed that loads more later is not this (it is measured after settling).
function sized({ added, before, after, inner }) {
  if (!px(added) || !px(before) || !px(after) || added === 0 || (inner !== undefined && !px(inner))) return bad;
  // A document no taller than the grown view is a page wholly shown: its height is the view's, not its own.
  if (inner !== undefined && after <= inner + 1) return { sized: false };
  return { sized: after - before >= SIZED_SHARE * added };
}

// fit (stage 2, mode all only): the finish's evidence view found the answer's parts on the page but could not show
// them in one view. One more base screen (the caller shows them again, and asks again while they still do not fit);
// at the cap, or in any other mode, nothing: the finish behaves as today.
// EVIDENCEFIT (0.10.4): the finish's resting view knows the height it needs (`need`: the smallest inner height at which
// the view holds more of what the answer rests on; `all`: the smallest at which it holds all it can). One growth to the
// smallest whole step that reaches `all` (the cap when `all` lies beyond it); a `need` beyond the cap grows nothing,
// and no resize is made to find that out.
function fit(input) {
  if (!stateOk(input) || (input.need !== undefined && !(px(input.need) && input.need > 0))
    || (input.all !== undefined && !(px(input.all) && input.need !== undefined && input.all >= input.need))) return bad;
  const why = held(input);
  if (why !== null) return { grow: false, why };
  if (input.mode !== 'all') return { grow: false, why: 'not_all' };
  if (input.need !== undefined) {
    if (input.need <= input.inner) return { grow: false, why: 'in_view' };
    if (input.need > input.cap) return { grow: false, why: 'beyond_cap' };
    const wanted = Math.min(input.cap, Math.ceil(input.all ?? input.need));
    const whole = stepped(input.base, input.cap, input.inner, Math.ceil((wanted - input.inner) / input.base.inner));
    return answer(input.base, Math.min(input.cap, Math.max(wanted, whole)), 'fit');
  }
  const next = stepped(input.base, input.cap, input.inner, 1);
  return next === input.inner ? { grow: false, why: 'at_cap' } : answer(input.base, next, 'fit');
}

const OPS = { cap, scroll, reveal, achieved, sized, fit };
export function windowGrow(input) {
  if (!obj(input) || !Object.hasOwn(OPS, input.op)) return obj(input) ? { error: 'unknown_op' } : bad;
  try { return OPS[input.op](input); } catch { return bad; }
}
