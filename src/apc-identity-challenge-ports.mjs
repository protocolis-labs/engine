// The account browser's narrowed challenge ports: one solver, two adapters.
//
// The challenge solver (src/pure/challenge-solver.mjs) speaks one port contract: discover, measure, capture, input. The session
// browser's adapter serves it broadly; this module is the second adapter, the policy layer the identity kernel's account browser puts
// over its own page primitives (injected as `view`). It is site-neutral: geometry and frames decide, never a vendor or a site name.
//
// What it narrows, and why (the account page is authenticated and may hold an account identifier or a one-time-code field):
//  - Issued only while the gate holds a challenge verdict whose origin is EXACTLY the page's origin; otherwise there are no ports.
//  - Revoked, stickily, by a main-frame navigation, the page closing, the verdict leaving challenge for that origin, or release().
//    Every port checks this before EVERY primitive, through any reference taken earlier. A region also dies when its own frame or an
//    ancestor navigates or detaches (isDetached() is read on every call, because an event can be missed).
//  - A region is accepted only as a child challenge frame or a widget holding no credential field (credential === false); never the
//    main element or the whole page.
//  - Geometry is the kernel's alone: it is measured again before every act and capture; the caller's region object supplies its id only.
//  - Input takes no coordinates: {kind:'cell',index}, {kind:'fraction',value} or {kind:'submit'}, validated whole before any pointer
//    action, at most 32 per call, serialised. A drag's pointer is always lifted (finally).
//  - Capture is the measured box, in memory, with no caller options.
//  - Refusals carry a code only; the journal holds an op, the region id and a validated cell / fraction / submit; nothing is logged.
//
// accountActionsFromPlan is the pure glue from the solver's plan into those forms; it refuses an unmappable plan WHOLE, never "nearest".

import { randomUUID } from 'node:crypto';

const MAX_ACTIONS = 32;
const MAX_CELLS = 100;
const MAX_SURFACES = 32;
const MAX_INSTRUCTIONS = 2_000;

const REVOKED = 'challenge_ports_revoked';
const REGION_REFUSED = 'challenge_region_refused';
const REGION_REVOKED = 'challenge_region_revoked';
const REGION_UNKNOWN = 'challenge_region_unknown';
const INPUT_REFUSED = 'challenge_input_refused';
const PLAN_REFUSED = 'challenge_plan_refused';
const DISCOVER_FAILED = 'challenge_discover_failed';
const MEASURE_FAILED = 'challenge_measure_failed';
const CAPTURE_FAILED = 'challenge_capture_failed';
const INPUT_FAILED = 'challenge_input_failed';

const ours = new WeakSet();
// An error that carries its code and nothing else: message = code, no cause, no other own enumerable key.
function codeError(code) {
  const error = new Error(code);
  error.code = code;
  ours.add(error);
  return error;
}
const isOurs = error => typeof error === 'object' && error !== null && ours.has(error);

const finite = value => typeof value === 'number' && Number.isFinite(value);
const plainObject = value => {
  if (typeof value !== 'object' || value === null) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};
// An own data property's value, never through a getter; undefined when absent or an accessor.
function own(object, key) {
  if (typeof object !== 'object' || object === null) return undefined;
  let descriptor;
  try { descriptor = Object.getOwnPropertyDescriptor(object, key); } catch { return undefined; }
  return descriptor && 'value' in descriptor ? descriptor.value : undefined;
}
const inside = (point, rect) => point.x >= rect.x && point.y >= rect.y && point.x < rect.x + rect.width && point.y < rect.y + rect.height;
const contains = (outer, inner) => inner.x >= outer.x && inner.y >= outer.y
  && inner.x + inner.width <= outer.x + outer.width && inner.y + inner.height <= outer.y + outer.height;
const centre = rect => ({ x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 });

// A rectangle copied to plain numbers; null when it is not one.
function rect(value) {
  if (typeof value !== 'object' || value === null) return null;
  const x = own(value, 'x'), y = own(value, 'y'), width = own(value, 'width'), height = own(value, 'height');
  if (!finite(x) || !finite(y) || !finite(width) || !finite(height) || width <= 0 || height <= 0) return null;
  return { x, y, width, height };
}
function sliderRect(value) {
  const base = rect(value);
  if (!base) return null;
  const out = { ...base };
  if (own(value, 'vertical') === true) out.vertical = true;
  if (own(value, 'rotation') === true) out.rotation = true;
  for (const key of ['min', 'max']) if (finite(own(value, key))) out[key] = own(value, key);
  return out;
}

// The kernel's region, checked against the account rules and copied to plain geometry. Throws REGION_REFUSED.
function acceptRegion(raw, mainFrame) {
  if (typeof raw !== 'object' || raw === null) throw codeError(REGION_REFUSED);
  const scope = own(raw, 'scope');
  if (own(raw, 'credential') !== false) throw codeError(REGION_REFUSED); // fail closed: a missing, unknown or true credential fact refuses
  const frame = own(raw, 'frame');
  if (scope === 'frame') {
    if (typeof frame !== 'object' || frame === null || frame === mainFrame) throw codeError(REGION_REFUSED);
    let parent;
    try { parent = frame.parentFrame(); } catch { throw codeError(REGION_REFUSED); }
    if (parent === null || parent === undefined) throw codeError(REGION_REFUSED);
  } else if (scope !== 'widget') throw codeError(REGION_REFUSED);
  // A widget in the main document is tracked through the main frame's own revocation; one inside a child frame through that frame.
  // A frame already detached is refused at discovery as well as on every later call (isDetached() is read on every call).
  const tracked = typeof frame === 'object' && frame !== null && frame !== mainFrame ? frame : null;
  if (tracked !== null && frameDead(tracked)) throw codeError(REGION_REFUSED);

  const box = rect(own(raw, 'box'));
  if (!box) throw codeError(REGION_REFUSED);
  const rawCells = own(raw, 'cells') ?? [];
  if (!Array.isArray(rawCells) || rawCells.length > MAX_CELLS) throw codeError(REGION_REFUSED);
  const cells = [];
  for (let i = 0; i < rawCells.length; i += 1) {
    const cell = rect(own(rawCells, String(i)));
    if (!cell || !contains(box, cell)) throw codeError(REGION_REFUSED);
    cells.push(cell);
  }
  const rawSlider = own(raw, 'slider'), rawSubmit = own(raw, 'submit');
  const slider = rawSlider === null || rawSlider === undefined ? null : sliderRect(rawSlider);
  const submit = rawSubmit === null || rawSubmit === undefined ? null : rect(rawSubmit);
  if ((rawSlider != null && (!slider || !contains(box, slider))) || (rawSubmit != null && (!submit || !contains(box, submit)))) {
    throw codeError(REGION_REFUSED);
  }
  const rawSurfaces = own(raw, 'surfaces');
  const surfaces = [];
  if (Array.isArray(rawSurfaces)) {
    for (let i = 0; i < Math.min(rawSurfaces.length, MAX_SURFACES); i += 1) {
      const surface = rect(own(rawSurfaces, String(i)));
      if (surface) surfaces.push(surface);
    }
  }
  const text = own(raw, 'instructions');
  const instructions = typeof text === 'string' ? text.slice(0, MAX_INSTRUCTIONS) : '';
  return { scope, frame: tracked, geometry: { box, cells, slider, submit, surfaces, instructions } };
}

function frameDead(frame) {
  try { return typeof frame.isDetached === 'function' && frame.isDetached() === true; } catch { return true; }
}
// True when `ancestor` is `frame` or one of its parents.
function under(frame, ancestor) {
  let current = frame;
  for (let depth = 0; current && depth < 64; depth += 1) {
    if (current === ancestor) return true;
    try { current = typeof current.parentFrame === 'function' ? current.parentFrame() : null; } catch { return true; }
  }
  return false;
}

// A fresh plain copy for the caller: exactly the region keys, no handle, no scope facts, no page URL.
function publicRegion(id, geometry) {
  const copy = r => r && { ...r };
  return {
    id,
    box: copy(geometry.box),
    cells: geometry.cells.map(copy),
    slider: copy(geometry.slider),
    submit: copy(geometry.submit),
    surfaces: geometry.surfaces.map(copy),
    instructions: geometry.instructions,
  };
}

// One action, read once from own data keys into a fresh object; null when it is not exactly an account form.
function readAction(action) {
  if (!plainObject(action)) return null;
  let keys;
  try { keys = Reflect.ownKeys(action); } catch { return null; }
  const values = {};
  for (const key of keys) {
    if (typeof key !== 'string') return null;
    let descriptor;
    try { descriptor = Object.getOwnPropertyDescriptor(action, key); } catch { return null; }
    if (!descriptor || !('value' in descriptor)) return null;
    values[key] = descriptor.value;
  }
  const names = Object.keys(values).sort().join(',');
  if (values.kind === 'cell' && names === 'index,kind') {
    const index = values.index;
    if (typeof index !== 'number' || !Number.isInteger(index) || index < 0) return null;
    return { kind: 'cell', index: index + 0 };
  }
  if (values.kind === 'fraction' && names === 'kind,value') {
    const value = values.value;
    if (!finite(value) || value < 0 || value > 1) return null;
    return { kind: 'fraction', value: value + 0 };
  }
  if (values.kind === 'submit' && names === 'kind') return { kind: 'submit' };
  return null;
}
function readActions(list) {
  if (!Array.isArray(list) || Object.getPrototypeOf(list) !== Array.prototype) return null;
  const length = list.length;
  if (length < 1 || length > MAX_ACTIONS) return null;
  const out = [];
  for (let i = 0; i < length; i += 1) {
    const action = readAction(own(list, String(i)));
    if (!action) return null;
    out.push(action);
  }
  return out;
}

export function createAccountChallengePorts({ page, view, verdict, journal } = {}) {
  if (typeof verdict !== 'function' || !page || !view) return null;
  const originOf = () => {
    try {
      const origin = new URL(page.url()).origin;
      return origin && origin !== 'null' ? origin : null;
    } catch { return null; }
  };
  const verdictHolds = origin => {
    let current;
    try { current = verdict(); } catch { return false; }
    if (typeof current !== 'object' || current === null) return false;
    const state = own(current, 'state'), named = own(current, 'origin');
    return state === 'challenge' && typeof named === 'string' && named === origin;
  };
  const origin = originOf();
  if (!origin || !verdictHolds(origin)) return null;
  let mainFrame = null;
  try { mainFrame = page.mainFrame(); } catch { return null; }

  const note = entry => { try { if (typeof journal === 'function') journal(Object.freeze(entry)); } catch { /* the journal never breaks a port */ } };

  let revoked = false;
  let pointerDown = false;
  let queue = Promise.resolve();
  const regions = new Map(); // id -> { frame, scope, dead }

  const isMain = frame => {
    if (frame === mainFrame) return true;
    try { if (frame === page.mainFrame()) return true; } catch { return true; }
    try { return typeof frame?.parentFrame !== 'function' || frame.parentFrame() == null; } catch { return true; }
  };
  const onNavigated = frame => {
    if (revoked) return;
    if (isMain(frame)) { revokeAll(); return; }
    for (const entry of regions.values()) if (entry.frame && under(entry.frame, frame)) entry.dead = true;
  };
  const onDetached = frame => {
    for (const entry of regions.values()) if (entry.frame && under(entry.frame, frame)) entry.dead = true;
  };
  const onClose = () => revokeAll();
  const off = (event, listener) => { try { (page.off ?? page.removeListener).call(page, event, listener); } catch { /* nothing to detach */ } };
  function revokeAll() {
    if (revoked) return;
    revoked = true;
    for (const entry of regions.values()) entry.dead = true;
    off('framenavigated', onNavigated); off('framedetached', onDetached); off('close', onClose);
  }
  try {
    page.on('framenavigated', onNavigated);
    page.on('framedetached', onDetached);
    page.on('close', onClose);
  } catch { return null; }

  // The lease: checked before every primitive. Any doubt revokes, and revocation is sticky.
  function live() {
    if (revoked) throw codeError(REVOKED);
    let closed = false;
    try { closed = typeof page.isClosed === 'function' && page.isClosed() === true; } catch { closed = true; }
    if (closed || originOf() !== origin || !verdictHolds(origin)) { revokeAll(); throw codeError(REVOKED); }
  }
  function regionLive(entry) {
    if (entry.dead || (entry.frame && frameDead(entry.frame))) { entry.dead = true; throw codeError(REGION_REVOKED); }
  }
  const check = entry => { live(); if (entry) regionLive(entry); };

  // A primitive call: its own error is replaced by a bare code; our refusals pass through.
  async function primitive(code, run) {
    try { return await run(); } catch (error) { throw isOurs(error) ? error : codeError(code); }
  }
  // Every port's refusal is journaled as an op alone: no caller value reaches the journal.
  async function guarded(run) {
    try { return await run(); } catch (error) {
      const failure = isOurs(error) ? error : codeError(INPUT_FAILED);
      note({ op: failure.code === REVOKED ? 'revoked' : 'refused' });
      throw failure;
    }
  }

  function entryFor(regionOrId, unknownCode) {
    const id = typeof regionOrId === 'string' ? regionOrId : own(regionOrId, 'id');
    if (typeof id !== 'string') throw codeError(unknownCode);
    const entry = regions.get(id);
    if (!entry) throw codeError(unknownCode);
    return { id, entry };
  }
  // A fresh measure of the region, held to the same frame and the same account rules as at discovery.
  async function remeasure(entry) {
    check(entry);
    const raw = await primitive(MEASURE_FAILED, () => view.measure());
    check(entry);
    let accepted;
    try { accepted = acceptRegion(raw, mainFrame); } catch (error) { entry.dead = true; throw error; }
    if (accepted.frame !== entry.frame || accepted.scope !== entry.scope) { entry.dead = true; throw codeError(REGION_REFUSED); }
    return accepted.geometry;
  }

  async function discover() {
    return guarded(async () => {
      live();
      const raw = await primitive(DISCOVER_FAILED, () => view.discover());
      live();
      const accepted = acceptRegion(raw, mainFrame);
      const id = randomUUID();
      regions.set(id, { frame: accepted.frame, scope: accepted.scope, dead: false });
      note({ op: 'discover', regionId: id });
      return publicRegion(id, accepted.geometry);
    });
  }

  async function measure(regionId) {
    return guarded(async () => {
      live();
      const { id, entry } = entryFor(typeof regionId === 'string' ? regionId : null, REGION_UNKNOWN);
      const geometry = await remeasure(entry);
      note({ op: 'measure', regionId: id });
      return publicRegion(id, geometry);
    });
  }

  // Capture takes the region (for its id) and nothing else: any further argument is ignored.
  async function capture(region) {
    return guarded(async () => {
      live();
      const { id, entry } = entryFor(region, REGION_UNKNOWN);
      const { box } = await remeasure(entry);
      check(entry);
      const bytes = await primitive(CAPTURE_FAILED, () => view.screenshot({ clip: { x: box.x, y: box.y, width: box.width, height: box.height } }));
      check(entry);
      note({ op: 'capture', regionId: id });
      return bytes;
    });
  }

  // Each validated action into its pointer steps on the measured geometry, all decided before the first primitive.
  function steps(actions, geometry) {
    const { box, cells, slider, submit } = geometry;
    const hits = point => cells.reduce((n, cell) => n + (inside(point, cell) ? 1 : 0), 0);
    return actions.map(action => {
      if (action.kind === 'cell') {
        const cell = cells[action.index];
        if (!cell) throw codeError(INPUT_REFUSED);
        const at = centre(cell);
        if (hits(at) !== 1 || (submit && inside(at, submit)) || !inside(at, box)) throw codeError(INPUT_REFUSED);
        return { action, click: at };
      }
      if (action.kind === 'submit') {
        if (!submit) throw codeError(INPUT_REFUSED);
        const at = centre(submit);
        if (hits(at) !== 0 || !inside(at, box)) throw codeError(INPUT_REFUSED);
        return { action, click: at };
      }
      if (!slider) throw codeError(INPUT_REFUSED);
      const f = action.value;
      const from = slider.vertical
        ? { x: slider.x + slider.width / 2, y: slider.y + slider.height - Math.min(2, slider.height / 2) }
        : { x: slider.x + Math.min(2, slider.width / 2), y: slider.y + slider.height / 2 };
      const to = slider.vertical
        ? { x: from.x, y: Math.min(slider.y + (1 - f) * slider.height, slider.y + slider.height - 0.5) }
        : { x: Math.min(slider.x + f * slider.width, slider.x + slider.width - 0.5), y: from.y };
      if (!inside(from, box) || !inside(to, box)) throw codeError(INPUT_REFUSED);
      return { action, from, to };
    });
  }
  const journalAction = (id, action) => note(action.kind === 'cell' ? { op: 'input', regionId: id, cell: action.index }
    : action.kind === 'fraction' ? { op: 'input', regionId: id, fraction: action.value } : { op: 'input', regionId: id, submit: true });

  async function drag(entry, from, to) {
    check(entry);
    await primitive(INPUT_FAILED, () => view.mouse.move(from.x, from.y));
    check(entry);
    pointerDown = true;
    try {
      await primitive(INPUT_FAILED, () => view.mouse.down());
      check(entry);
      await primitive(INPUT_FAILED, () => view.mouse.move(to.x, to.y));
    } finally {
      if (pointerDown) {
        pointerDown = false;
        try { await view.mouse.up(); } catch { /* the lift is best effort; the lease decides what follows */ }
      }
    }
  }

  async function input(region, actions) {
    return guarded(async () => {
      live();
      const { id, entry } = entryFor(region, INPUT_REFUSED);
      const list = readActions(actions);
      if (!list) throw codeError(INPUT_REFUSED);
      const run = async () => {
        const geometry = await remeasure(entry);
        const plan = steps(list, geometry);
        for (const step of plan) {
          if (step.click) {
            check(entry);
            await primitive(INPUT_FAILED, () => view.mouse.click(step.click.x, step.click.y));
          } else {
            await drag(entry, step.from, step.to);
          }
          check(entry);
          journalAction(id, step.action);
        }
      };
      const turn = queue.then(run, run);
      queue = turn.then(() => {}, () => {});
      await turn;
    });
  }

  async function release() {
    const wasLive = !revoked;
    revokeAll();
    if (pointerDown) {
      pointerDown = false;
      try { await view.mouse.up(); } catch { /* best effort */ }
    }
    if (wasLive) note({ op: 'release' });
  }

  return Object.freeze({ discover, measure, capture, input, release });
}

// The solver's plan into the account forms over a measured region. Refuses the plan WHOLE (challenge_plan_refused); never "nearest".
export function accountActionsFromPlan(plan, region) {
  const refuse = () => { throw codeError(PLAN_REFUSED); };
  if (typeof plan !== 'object' || plan === null || own(plan, 'answered') !== true) refuse();
  const actions = own(plan, 'actions');
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > MAX_ACTIONS) refuse();
  if (typeof region !== 'object' || region === null) refuse();
  const rawCells = own(region, 'cells') ?? [];
  if (!Array.isArray(rawCells)) refuse();
  const cells = rawCells.map(cell => rect(cell) ?? refuse());
  const rawSlider = own(region, 'slider'), rawSubmit = own(region, 'submit');
  const slider = rawSlider == null ? null : (sliderRect(rawSlider) ?? refuse());
  const submit = rawSubmit == null ? null : (rect(rawSubmit) ?? refuse());
  const point = value => {
    const x = own(value, 'x'), y = own(value, 'y');
    if (!finite(x) || !finite(y)) refuse();
    return { x, y };
  };
  const cellsAt = at => cells.reduce((found, cell, index) => (inside(at, cell) ? [...found, index] : found), []);
  const unit = value => {
    if (!finite(value)) refuse();
    const snapped = Math.abs(value) < 1e-9 ? 0 : Math.abs(value - 1) < 1e-9 ? 1 : value;
    if (snapped < 0 || snapped > 1) refuse();
    return snapped + 0;
  };

  return actions.map(action => {
    if (typeof action !== 'object' || action === null) refuse();
    const kind = own(action, 'kind');
    if (kind === 'cell') {
      const at = point(action);
      const found = cellsAt(at);
      if (found.length !== 1 || (submit && inside(at, submit))) refuse();
      return { kind: 'cell', index: found[0] };
    }
    if (kind === 'verify') {
      const at = point(action);
      if (!submit || !inside(at, submit) || cellsAt(at).length !== 0) refuse();
      return { kind: 'submit' };
    }
    if (kind === 'progress') {
      // Ruling B: the jigsaw drag starts on the piece, so it maps by displacement over the measured track's width.
      if (!slider || slider.vertical) refuse();
      const from = point(own(action, 'from')), to = point(own(action, 'to'));
      return { kind: 'fraction', value: unit((to.x - from.x) / slider.width) };
    }
    if (kind === 'rotation') {
      if (!slider) refuse();
      const to = point(own(action, 'to'));
      if (!inside(to, slider)) refuse();
      const value = slider.vertical
        ? (slider.height > 2 ? 1 - (to.y - slider.y - 1) / (slider.height - 2) : refuse())
        : (slider.width > 2 ? (to.x - slider.x - 1) / (slider.width - 2) : refuse());
      return { kind: 'fraction', value: unit(value) };
    }
    return refuse();
  });
}
