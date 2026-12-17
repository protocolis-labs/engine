// Portable person-view rules. No browser, filesystem, clock or process access.
export const PERSON_MODES = Object.freeze(['off', 'chat', 'request-open', 'auto-open']);
export const HELP_METHODS = Object.freeze(['chat', 'window']);
// Snapshot at session creation. Legacy modes allowed explicit picture/window overrides,
// so migration retains both methods without enabling an off setting.
export function challengePolicy(challenge) {
  const value = challenge ?? { person: 'off' };
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid verification help setting');
  const hasAutoSolve = Object.hasOwn(value, 'autoSolve');
  if (hasAutoSolve && !['on', 'off'].includes(value.autoSolve)) {
    throw new Error('verification help autoSolve is on/off');
  }
  const keys = Object.keys(value);
  // The solver's switch rides on either form: {person, autoSolve?} legacy or
  // {enabled, methods, window, autoSolve?} canonical. The pure policy passes
  // presence through; the arm's default belongs to the caller (the session
  // builder arms it unless the person says off — CAPTCHASOLVER, 19 Nov 2026).
  const legacy = Object.hasOwn(value, 'person') && keys.every(key => key === 'person' || key === 'autoSolve') && keys.length <= 2;
  let policy;
  if (legacy && PERSON_MODES.includes(value.person)) {
    const windowFirst = ['request-open', 'auto-open'].includes(value.person);
    policy = { enabled: value.person !== 'off', methods: windowFirst ? ['window', 'chat'] : ['chat', 'window'],
      window: value.person === 'auto-open' ? 'auto' : 'ask' };
  } else {
    if ((keys.length !== 3 && keys.length !== 4)
      || keys.some(key => !['enabled', 'methods', 'window', 'autoSolve'].includes(key))
      || !Object.hasOwn(value, 'enabled') || !Object.hasOwn(value, 'methods') || !Object.hasOwn(value, 'window')
      || typeof value.enabled !== 'boolean' || !Array.isArray(value.methods) || !value.methods.length
      || value.methods.length > 2 || new Set(value.methods).size !== value.methods.length
      || [...value.methods].some(method => !HELP_METHODS.includes(method)) || !['ask', 'auto'].includes(value.window)) {
      throw new Error('verification help needs enabled, ordered chat/window methods, and window ask/auto');
    }
    policy = { enabled: value.enabled, methods: [...value.methods], window: value.window };
  }
  if (hasAutoSolve) policy.autoSolve = value.autoSolve;
  return Object.freeze({ ...policy, methods: Object.freeze(policy.methods) });
}
export const PENDING_MS = 10 * 60_000;
export const ANSWER_FORMS = Object.freeze(['3 5 7', 'B4 C2', '62%', '90deg', '-45deg', 'text: xk7p2', 'drag 4 to 7', 'drag B2 to D5', 'verify', 'submit']);
export function answerForms(region) {
  return [
    ...(region.cells?.length ? ['3 5 7'] : []), 'B4 C2',
    ...(region.slider ? ['62%'] : []), ...(region.slider?.rotation ? ['90deg', '-45deg'] : []),
    ...(region.textbox ? ['text: xk7p2'] : []), ...(region.cells?.length ? ['drag 4 to 7'] : []),
    'drag B2 to D5', ...(region.submit ? ['verify', 'submit'] : []),
  ];
}
export function availability({ person = 'off', challenge, passive = false }) {
  if (passive) return { available: false, reason: 'passive_gate' };
  let policy; try { policy = challengePolicy(challenge ?? { person }); } catch { return { available: false, reason: 'invalid_setting' }; }
  return !policy.enabled ? { available: false, reason: 'setting_off' } : { available: true };
}
export function qualifies({ profileWritten, stoppedBecause, resolved }) {
  return profileWritten === 'stood' && resolved !== true
    && ['window_exhausted', 'page_idle_awaiting_interaction'].includes(stoppedBecause);
}
export function complexRegion(region) {
  return Boolean(region && (region.cells?.length >= 4 || region.slider || region.textbox || region.pointerSurface));
}
export const expired = (at, now) => now - at >= PENDING_MS;
export function viewKind({ person = 'off', challenge, window = false, picture = false, display }) {
  const policy = challengePolicy(challenge ?? { person });
  if (!policy.enabled) return { kind: null, reason: 'setting_off' };
  if (window && picture) return { kind: null, reason: 'choose_one_method' };
  const requested = window ? 'window' : picture ? 'chat' : policy.methods[0];
  if (!policy.methods.includes(requested)) return { kind: null, reason: 'method_not_allowed' };
  if (requested === 'window' && !display) return policy.methods.includes('chat')
    ? { kind: 'picture', fallback: 'no_display' } : { kind: null, reason: 'no_display' };
  return { kind: requested === 'chat' ? 'picture' : 'window' };
}
const refuse = () => { throw new Error('answer must name an available target inside the verification region'); };
export function inside(point, box) {
  return point && ['x', 'y'].every(k => Number.isFinite(point[k]))
    && point.x >= box.x && point.y >= box.y && point.x < box.x + box.width && point.y < box.y + box.height;
}
export function pointInClip(point, box) { if (!inside(point, box)) refuse(); return { x: point.x, y: point.y }; }
export const center = b => ({ x: b.x + b.width / 2, y: b.y + b.height / 2 });
function fullGrid(boxes) {
  const sorted = [...boxes].sort((a, b) => Math.abs(a.y - b.y) > 3 ? a.y - b.y : a.x - b.x);
  const first = sorted[0];
  if (!sorted.every(b => Math.abs(b.width - first.width) < 3 && Math.abs(b.height - first.height) < 3)) return [];
  const xs = [...new Set(sorted.map(b => Math.round(b.x)))], ys = [...new Set(sorted.map(b => Math.round(b.y)))];
  if (xs.length < 2 || ys.length < 2 || xs.length * ys.length !== sorted.length) return [];
  if (!ys.every(y => xs.every(x => sorted.some(b => Math.abs(b.x - x) < 2 && Math.abs(b.y - y) < 2)))) return [];
  return sorted;
}
export function equalCells(boxes) {
  if (boxes.length < 4 || boxes.length > 100) return [];
  const whole = fullGrid(boxes);
  if (whole.length > 0) return whole;
  // CAPTCHAAUTOSOLVE1612: a challenge's tiles sit beside its own toolbar (reload, audio, help), buttons of another size.
  // Those made every tile set fail the one-size check. The largest same-size set that is a full grid is the cells
  // (ties: the larger tile); the rest is the noise this check keeps out. No full grid is still no cells.
  const groups = [];
  for (const b of boxes) {
    const group = groups.find(g => Math.abs(g[0].width - b.width) < 3 && Math.abs(g[0].height - b.height) < 3);
    if (group) group.push(b); else groups.push([b]);
  }
  let best = [];
  for (const group of groups) {
    const cells = group.length >= 4 ? fullGrid(group) : [];
    if (cells.length > best.length || (cells.length > 0 && cells.length === best.length
      && cells[0].width * cells[0].height > best[0].width * best[0].height)) best = cells;
  }
  return best;
}
// CAPTCHAAUTOSOLVE1612: a tile or verify click measured on one layout, placed on the same control in a re-laid one: the
// same number of cells, each the same size (and the same verify control), so cell i is still cell i. Null otherwise.
export function relaidAction(action, before, after) {
  if (!action || !['cell', 'verify'].includes(action.kind) || !before || !after) return null;
  const same = (a, b) => a && b && Math.abs(a.width - b.width) < 2 && Math.abs(a.height - b.height) < 2;
  const was = before.cells ?? [], now = after.cells ?? [];
  if (was.length !== now.length || !was.every((cell, index) => same(cell, now[index]))) return null;
  const place = (from, to) => ({ ...action, x: to.x + (action.x - from.x), y: to.y + (action.y - from.y) });
  const index = was.findIndex(cell => inside(action, cell));
  if (action.kind === 'cell' && index >= 0) return place(was[index], now[index]);
  if (action.kind === 'verify' && same(before.submit, after.submit) && inside(action, before.submit)) return place(before.submit, after.submit);
  return null;
}
export function parseAnswer(text, region) {
  if (typeof text !== 'string' || !text.trim() || text.length > 1024) refuse();
  const { box, cells = [], columns = 6, rows = 6 } = region;
  const target = word => {
    if (/^[1-9]\d*$/u.test(word)) return pointInClip(center(cells[Number(word) - 1] ?? {}), box);
    const m = /^([A-Z])([1-9]\d*)$/iu.exec(word);
    if (!m) refuse();
    const col = m[1].toUpperCase().charCodeAt(0) - 65, row = Number(m[2]) - 1;
    if (col >= columns || row >= rows) refuse();
    return pointInClip({ x: box.x + (col + .5) * box.width / columns, y: box.y + (row + .5) * box.height / rows }, box);
  };
  const value = text.trim();
  if (/^text:/iu.test(value)) {
    const content = value.slice(5).trimStart();
    if (!content || /[\x00-\x1f\x7f]/u.test(content) || !region.textbox) refuse();
    return [{ kind: 'text', ...pointInClip(center(region.textbox), box), text: content }];
  }
  const drag = /^drag\s+(\S+)\s+to\s+(\S+)$/iu.exec(value);
  if (drag) return [{ kind: 'drag', from: target(drag[1]), to: target(drag[2]) }];
  const progress = /^(-?\d+(?:\.\d+)?)(%|deg)$/iu.exec(value);
  if (progress) {
    const slider = region.slider, n = Number(progress[1]);
    if (!slider) refuse();
    const rotation = progress[2].toLowerCase() === 'deg';
    if (rotation && !slider.rotation) refuse();
    const fraction = rotation ? (n - slider.min) / (slider.max - slider.min) : n / 100;
    if (!Number.isFinite(fraction) || fraction < 0 || fraction > 1) refuse();
    const from = pointInClip(center(slider), box);
    const to = pointInClip(slider.vertical
      ? { x: from.x, y: slider.y + 1 + (1 - fraction) * (slider.height - 2) }
      : { x: slider.x + 1 + fraction * (slider.width - 2), y: from.y }, box);
    return [{ kind: rotation ? 'rotation' : 'progress', from, to }];
  }
  return value.split(/\s+/u).map(word => /^(?:verify|submit)$/iu.test(word)
    ? { kind: 'verify', ...pointInClip(center(region.submit ?? {}), box) }
    : { kind: /^[0-9]/u.test(word) ? 'cell' : 'point', ...target(word) });
}
export function answerCounts(actions) {
  return { kinds: [...new Set(actions.map(a => a.kind))], counts: Object.fromEntries([...new Set(actions.map(a => a.kind))].map(k => [k, actions.filter(a => a.kind === k).length])) };
}
export function mapViewEvent(event, region) {
  if (!event || typeof event !== 'object') refuse();
  if (['down', 'move', 'up'].includes(event.kind)) {
    const p = pointInClip({ x: region.box.x + event.x, y: region.box.y + event.y }, region.box);
    return { kind: event.kind, ...p };
  }
  if (event.kind === 'key' && typeof event.key === 'string'
    && (/^[\x20-\x7e]$/u.test(event.key) || ['Enter', 'Backspace', 'Delete', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End', 'Escape'].includes(event.key))) {
    return { kind: 'key', key: event.key };
  }
  refuse();
}
export function guideSvg(region) {
  const { box, cells = [], columns = 6, rows = 6 } = region;
  const label = (x, y, text) => `<rect x="${x}" y="${y}" width="26" height="20" fill="white" fill-opacity=".85"/><text x="${x + 3}" y="${y + 15}" fill="black" font-size="14" font-family="sans-serif">${text}</text>`;
  let content = '';
  if (cells.length) cells.forEach((b, i) => { content += label(b.x - box.x + 2, b.y - box.y + 2, i + 1); });
  else {
    for (let c = 0; c < columns; c++) for (let r = 0; r < rows; r++) {
      const x = c * box.width / columns, y = r * box.height / rows;
      content += `<rect x="${x}" y="${y}" width="${box.width / columns}" height="${box.height / rows}" fill="none" stroke="white" stroke-opacity=".5"/>${label(x, y, `${String.fromCharCode(65 + c)}${r + 1}`)}`;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${box.width}" height="${box.height}">${content}</svg>`;
}

// Allowlisted owner-journal projection, never arbitrary runtime or person data.
export function challengeViewJournal(op, data = {}) {
  if (op === 'gate.person-ready') return { outcome: 'stood', stoppedBecause: data.stoppedBecause };
  if (op === 'challengeView.pending') {
    let origin; try { origin = new URL(data.origin).origin; } catch { origin = null; }
    // (TYPEDCHECK0105: a typed image check's region says so.)
    return { origin, width: data.width, height: data.height, pendingAt: data.at, ...(data.typed === true ? { typed: true } : {}) };
  }
  if (op === 'challengeView.shown') return { kind: data.kind === 'window' ? 'window' : 'picture',
    ...(data.kind === 'window' && ['person_said_yes', 'auto'].includes(data.consent) ? { consent: data.consent } : {}),
    ...(data.kind === 'window' && data.consent === 'person_said_yes' ? { assertedBy: 'agent' } : {}) };
  if (op === 'challengeView.answer') {
    const allowed = ['cell', 'point', 'verify', 'text', 'drag', 'progress', 'rotation', 'down', 'move', 'up', 'key'];
    const kinds = allowed.filter(k => data.kinds?.includes(k));
    return { kinds, counts: Object.fromEntries(kinds.map(k => [k, Number.isSafeInteger(data.counts?.[k]) ? data.counts[k] : 0])) };
  }
  if (op === 'challengeView.cleared') return { clearedAt: data.at, msPending: data.msPending };
  if (op === 'challengeView.closed') return { why: ['timeout', 'navigation', 'cleared', 'region_lost', 'hide', 'skip', 'shutdown', 'opener_failed', 'switch', 'consent_changed', 'consent_unrecorded', 'answered', 'filled'].includes(data.why) ? data.why : 'unavailable' };
  return {};
}
