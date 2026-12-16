// Pure rules for pressing a control as a person would (see press-reach.spec.md beside this file). There are four:
// - motion: whether a control is kept moving forever, so that the driver's wait for it to rest never ends;
// - log: whether the driver's call log shows that no press was sent and that only that wait stood in the way;
// - free: which point of a control's own box to press when something else lies over its centre;
// - covering: whether a fully containing interactive layer is itself the hit target.
// No DOM, no globals, no clock: the page is read elsewhere, and this decides. Every input comes in as plain JSON and
// every answer goes out as plain JSON (pressReach). The golden vectors in tests/vectors/press-reach.vectors.json are
// the contract any implementation must pass (JS today; Rust → WebAssembly later).

// Style properties whose change moves or resizes a box, as a keyframe names them (camelCase).
const GEOMETRY = /^(?:transform|translate|rotate|scale|top|right|bottom|left|inset\w*|width|height|(?:min|max)(?:Width|Height)|margin\w*|padding\w*|border\w*Width|fontSize|letterSpacing|lineHeight|offset(?:Path|Distance|Rotate|Anchor|Position)|perspective|zoom)$/u;
// A keyframe's own keys, not properties.
const KEYFRAME_KEYS = new Set(['offset', 'computedOffset', 'easing', 'composite']);

const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const finite = value => typeof value === 'number' && Number.isFinite(value);

// motion: an animation keeps the box moving forever when it runs, never ends, and changes a geometry property.
function motion({ animations }) {
  if (animations === undefined || animations === null) return { endless: false };
  if (!Array.isArray(animations) || !animations.every(plainObject)) return { error: 'bad_input' };
  const moving = animations.filter(entry => entry.running === true && entry.endless === true
    && Array.isArray(entry.properties)
    && entry.properties.some(name => typeof name === 'string' && !KEYFRAME_KEYS.has(name) && GEOMETRY.test(name)));
  return moving.length > 0 ? { endless: true, moving: moving.length } : { endless: false };
}

// log: the driver's words, read line by line. A press that began (or one whose navigation is awaited) is never sent
// again, nor one another element intercepts. The last word the driver said about the element's state decides.
const PERFORMED = /performing click action|click action done|waiting for scheduled navigations/iu;
const INTERCEPTED = /intercepts pointer events/iu;
const STATE = /element (?:is|was) ([a-z][a-z ,]*[a-z])/giu;

function log({ log: text }) {
  if (typeof text !== 'string') return { error: 'bad_input' };
  const performed = PERFORMED.test(text);
  const intercepted = INTERCEPTED.test(text);
  let state = null;
  for (const match of text.matchAll(STATE)) state = match[1].toLowerCase();
  return { performed, intercepted, state, force: !performed && !intercepted && state === 'not stable' };
}

// free: of the points sampled over the control's box, those the control itself answers at (own), inside both its box
// and the view; the one nearest the box's centre (the earlier one on a tie). Its position is given from the top-left
// of the control's padding box, as the driver takes it.
const round = value => Math.round(value * 100) / 100;

function free({ rect, viewport, borders = { left: 0, top: 0 }, points }) {
  if (!plainObject(rect) || !['left', 'top', 'right', 'bottom'].every(key => finite(rect[key]))
    || !plainObject(viewport) || !finite(viewport.width) || !finite(viewport.height)
    || !plainObject(borders) || !finite(borders.left ?? 0) || !finite(borders.top ?? 0)
    || !Array.isArray(points) || !points.every(point => plainObject(point) && finite(point.x) && finite(point.y))) {
    return { error: 'bad_input' };
  }
  const centre = { x: (rect.left + rect.right) / 2, y: (rect.top + rect.bottom) / 2 };
  let best = null;
  let bestDistance = Infinity;
  for (const point of points) {
    if (point.own !== true) continue;
    if (point.x < rect.left || point.x > rect.right || point.y < rect.top || point.y > rect.bottom) continue;
    if (point.x < 0 || point.y < 0 || point.x >= viewport.width || point.y >= viewport.height) continue;
    const distance = Math.hypot(point.x - centre.x, point.y - centre.y);
    if (distance < bestDistance) { best = point; bestDistance = distance; }
  }
  if (!best) return { point: null };
  return { point: { x: round(best.x), y: round(best.y) },
    position: { x: round(Math.max(0, best.x - rect.left - (borders.left ?? 0))), y: round(Math.max(0, best.y - rect.top - (borders.top ?? 0))) } };
}

// A transparent interactive wrapper can be the control's actual hit target.
// Full containment is required; modal and consent layers keep their refusals.
function covering({ rect, viewport, cover }) {
  const box = value => plainObject(value) && ['left', 'top', 'right', 'bottom'].every(key => finite(value[key]))
    && value.right > value.left && value.bottom > value.top;
  if (!box(rect) || !plainObject(viewport) || !finite(viewport.width) || !finite(viewport.height)) return { error: 'bad_input' };
  if (!plainObject(cover) || cover.interactive !== true || cover.disabled === true || cover.modal !== false || cover.consent !== false || typeof cover.dialog === 'string'
    || !plainObject(cover.control) || cover.control.same !== true
    || !box(cover.controlRect) || cover.controlRect.left > rect.left || cover.controlRect.top > rect.top
    || cover.controlRect.right < rect.right || cover.controlRect.bottom < rect.bottom) return { point: null };
  const x = (rect.left + rect.right) / 2, y = (rect.top + rect.bottom) / 2;
  return x >= 0 && y >= 0 && x < viewport.width && y < viewport.height ? { point: { x, y } } : { point: null };
}

// Names supplied here have already passed the page's secret-display contract.
function coverNext({ control, closeTried = false }) {
  if (!plainObject(control) || control.same !== false) return {};
  const role = typeof control.role === 'string' && /^(?:button|link|checkbox|radio|switch|tab|menuitem|option)$/u.test(control.role) ? control.role : 'control';
  const name = typeof control.name === 'string' ? control.name.normalize('NFKC').replace(/["'`\r\n]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, 80) : '';
  const unknown = control.complete === false || typeof control.name !== 'string';
  const named = unknown ? 'a control whose name could not be read' : control.roleOnly === true ? name : name ? `${role} "${name}"` : `an unnamed ${role}`;
  const action = closeTried ? "the layer's close control was pressed once; this control was not pressed"
    : 'neither it nor this control was pressed';
  return { next: `a different control lies over this one: ${named}; ${action}. Close or dismiss what covers it, or scroll it clear, then try again${name && !unknown && !control.roleOnly && !closeTried ? `; to press ${named} itself, name it` : ''}` };
}

// The foreground reader supplies the actual layer associated with the hit
// point. Preserve the geometric cover and add that layer's reviewable words.
function cover({ cover: given, layer }) {
  if (!plainObject(given)) return { error: 'bad_input' };
  // PRESS27-A: an unread {pending:true} cover marker is internal to the press and never forwarded.
  const coveredBy = given.control?.pending === true ? (({ control: _pending, ...rest }) => rest)(given) : given;
  if (!plainObject(layer) || typeof layer.name !== 'string' || !layer.name.trim()) return { coveredBy };
  const dismissWord = /^(?:close|dismiss|got it|okay|ok|done|not now|no thanks|×|✕|✖)(?:\b|$)/iu;
  const controls = Array.isArray(layer.controls) ? layer.controls : [];
  const names = [...controls, layer.close?.words, ...(layer.close?.mark ? ['×'] : [])]
    .map(value => typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '')
    .filter(value => value && dismissWord.test(value));
  const dismiss = [...new Set([...(Array.isArray(coveredBy.dismiss) ? coveredBy.dismiss : []), ...names])].slice(0, 8);
  return { coveredBy: { ...coveredBy, dialog: typeof coveredBy.dialog === 'string' ? coveredBy.dialog : layer.name.trim().slice(0, 120),
    ...(dismiss.length ? { dismiss } : {}) } };
}

// The one entry: { op: 'motion' | 'log' | 'free' | 'covering', ... } in, plain JSON out; an unknown op answers { error: 'unknown_op' }.
export function pressReach(input) {
  switch (input?.op) {
    case 'motion': return motion(input);
    case 'log': return log(input);
    case 'free': return free(input);
    case 'covering': return covering(input);
    case 'cover': return cover(input);
    case 'coverNext': return coverNext(input);
    default: return { error: 'unknown_op' };
  }
}
