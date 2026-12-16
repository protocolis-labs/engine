import { createHmac } from 'node:crypto';
import { recipeCaseFold } from './apc-recipe-casefold.mjs';
import { personalIn } from './browser-page-facet-address.mjs';
import { opLimitMs, OP_LIMIT_DEFAULT_MS } from './apc-op-bounds.mjs';
import { recipePageUnsettled } from './apc-recipe-page-state.mjs';
import { recipeShapeValue, recipeValueDigest, recipeBoundValueDigest, recipePathSlotValue, recipeBoundPathDigest } from './apc-recipe-slot-shapes.mjs';
import { sendContinuation } from './pure/send-continuation.mjs';

// Replay's stricter privacy shape is separate from the unchanged warm lane.
export const literalPathSegment = segment => /^[a-z0-9_-]{1,24}$/u.test(segment)
  && !/\d{3,}/u.test(segment) && !/^(?:\d+|[0-9a-f]{8,})$/u.test(segment) && !personalIn(segment);
// Shapes contain no path literals. Command URL templates retain the separate
// literalPathSegment rule above; route identity uses this store-owned key.
const normalSegment = part => {
  try { part = decodeURIComponent(part); } catch {}
  return recipeCaseFold(part.normalize('NFKC'));
};
export const recipeIdSegment = part => {
  let segment;
  try { segment = decodeURIComponent(part).normalize('NFKC'); } catch { segment = part.normalize('NFKC'); }
  return /\d{3,}/u.test(segment)
    || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(segment)
    || /^[0-9a-f]{8,}$/iu.test(segment)
    || /^[a-z0-9_+=-]{24,}$/iu.test(segment) && (/\d/u.test(segment) || /[+=]/u.test(segment));
};
function pathEntries(pathname, shapeKey, slotForValue = () => null) {
  if (!Buffer.isBuffer(shapeKey) || shapeKey.length !== 32) throw new TypeError('shape_key');
  return pathname.split('/').filter(Boolean).map(part => {
    const value = recipePathSlotValue(part), slot = value.length >= 3 ? slotForValue(part, 'path') : null;
    const shape = typeof slot === 'string' && /^s[1-9]\d?$/u.test(slot) ? `:${slot}` : recipeIdSegment(part) ? ':id'
      : `~${createHmac('sha256', shapeKey).update(normalSegment(part)).digest('hex').slice(0, 16)}`;
    return { shape, digest: recipeBoundPathDigest(part, shapeKey) };
  });
}
export function recipePathShape(pathname, shapeKey, slotForValue) {
  return `/${pathEntries(pathname, shapeKey, slotForValue).map(part => part.shape).join('/')}`;
}
const digestSegment = (value, key) => `~${createHmac('sha256', key).update(value).digest('hex').slice(0, 16)}`;
// Query tokens rotate between sessions. Keep the path id rule separate: route
// words containing digits are not necessarily session identifiers.
const caseTransitions = value => [...value].slice(1).reduce((n, c, i) => n + Number(
  /[a-z]/u.test(value[i]) && /[A-Z]/u.test(c)
  || i > 0 && /[A-Z]/u.test(value[i]) && /[a-z]/u.test(c)), 0);
const queryIdValue = value => recipeIdSegment(value)
  || value.length >= 16 && /^[a-z0-9_+=/-]+(?:[.:][a-z0-9_+=/-]+)+$/iu.test(value)
  || value.length >= 8
  && /^[a-z0-9_+/=-]+$/iu.test(value)
  && (/[a-z]/iu.test(value) && /\d/u.test(value)
    || /[=+/]/u.test(value) && Buffer.from(value, 'base64url').toString('base64url')
      === value.replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
    || caseTransitions(value) >= 3
    || value.length >= 16 && caseTransitions(value) > 0);
const routeFragment = url => /^#(?:!\/|\/)/u.test(url.hash) ? url.hash.slice(url.hash.startsWith('#!') ? 2 : 1) : null;
const fragmentParts = url => {
  const route = routeFragment(url);
  if (route === null) return null;
  const at = route.indexOf('?');
  return { pathname: at < 0 ? route : route.slice(0, at), query: new URLSearchParams(at < 0 ? '' : route.slice(at + 1)) };
};
function queryEntries(query, key, slotForValue = () => null) {
  return [...query].map(([name, value]) => {
    // Fixed identity digests use URLSearchParams' single decode. Slot matching
    // separately uses bounded repeated decoding, shared with typed-input masking.
    const folded = recipeShapeValue(value), slot = folded.length >= 3 ? slotForValue(folded) : null;
    const digest = recipeValueDigest(value, key);
    const shape = typeof slot === 'string' && /^s[1-9]\d?$/u.test(slot) ? `:${slot}`
      : queryIdValue(value.normalize('NFKC')) ? ':id' : digest;
    return { name: digestSegment(recipeShapeValue(name), key), shape, digest: recipeBoundValueDigest(value, key), pathDigest: recipeBoundPathDigest(value, key) };
  });
}
function queryShape(query, key, slotForValue) {
  const pairs = queryEntries(query, key, slotForValue).map(({ name, shape }) => `${name}=${shape}`).sort();
  return pairs.length ? `?${pairs.join('&')}` : '';
}
// pathShape remains the store/schema key, but now covers every route-bearing
// URL component. Only keyed digests and class markers may reach the store.
export function recipeUrlShape(value, key, privateValue = () => false) {
  const url = value instanceof URL ? value : new URL(value), fragment = fragmentParts(url);
  // Allocate pre-existing query operands first so adding path operands does
  // not reorder the query slot names in otherwise identical recordings.
  const query = queryShape(url.searchParams, key, privateValue), hashQuery = fragment ? queryShape(fragment.query, key, privateValue) : '';
  return recipePathShape(url.pathname, key, privateValue) + query
    + (fragment ? `#${recipePathShape(fragment.pathname, key, privateValue)}${hashQuery}` : '');
}
const shapePath = '/(?:(?:~[0-9a-f]{16}|:id|:s[1-9][0-9]?)(?:/(?:~[0-9a-f]{16}|:id|:s[1-9][0-9]?))*)?';
const shapeQuery = '(?:\\?~[0-9a-f]{16}=(?:~[0-9a-f]{16}|:id|:s[1-9][0-9]?)(?:&~[0-9a-f]{16}=(?:~[0-9a-f]{16}|:id|:s[1-9][0-9]?))*)?';
const shapePattern = new RegExp(`^(${shapePath})(${shapeQuery})(?:#(${shapePath})(${shapeQuery}))?$`, 'u');
export const validRecipePathShape = value => typeof value === 'string' && shapePattern.test(value);
function pathMatches(want, got, slotDigests = {}, inferSlots = false) {
  if (want === undefined || got === undefined) return want === got;
  const parts = value => value.split('/').filter(Boolean);
  const expected = parts(want), actual = Array.isArray(got) ? got : parts(got).map(shape => ({ shape,
    digest: shape.startsWith(':s') ? slotDigests[`path:${shape.slice(1)}`] : shape }));
  return expected.length === actual.length && expected.every((shape, i) => {
    if (!shape.startsWith(':s')) return shape === actual[i].shape;
    const key = `path:${shape.slice(1)}`, bound = slotDigests[key];
    if (typeof bound === 'string') return bound === actual[i].digest;
    if (!inferSlots || typeof actual[i].digest !== 'string') return false;
    slotDigests[key] = actual[i].digest; return true;
  });
}
function queryMatches(want, got, slotDigests = {}, inferSlots = false) {
  const pairs = value => value ? value.slice(1).split('&').map(pair => pair.split('=')) : [];
  const expected = pairs(want), remaining = Array.isArray(got) ? [...got]
    : pairs(got).map(([name, shape]) => ({ name, shape, digest: shape.startsWith('~') ? shape : slotDigests[shape.slice(1)] }));
  if (expected.length !== remaining.length) return false;
  // Exact bound values take priority over session-id classes for duplicates.
  for (const [name, value] of expected.sort((a, b) => Number(a[1] === ':id') - Number(b[1] === ':id'))) {
    const bound = value.startsWith(':s') ? slotDigests[value.slice(1)] : null;
    const pathBound = slotDigests[`path:${value.slice(1)}`];
    const at = remaining.findIndex(live => live.name === name && (value.startsWith(':s')
      ? typeof bound === 'string' ? bound === live.digest : inferSlots && (!pathBound || pathBound === live.pathDigest) : value === live.shape));
    if (at < 0) return false;
    if (inferSlots && value.startsWith(':s') && !bound) {
      slotDigests[value.slice(1)] = remaining[at].digest;
      slotDigests[`path:${value.slice(1)}`] = remaining[at].pathDigest;
    }
    remaining.splice(at, 1);
  }
  return true;
}
export function recipeShapesMatch(actual, expected, slotDigests) {
  const got = typeof actual === 'string' && shapePattern.exec(actual), want = typeof expected === 'string' && shapePattern.exec(expected);
  return !!(got && want && pathMatches(want[1], got[1], slotDigests) && pathMatches(want[3], got[3], slotDigests)
    && queryMatches(want[2], got[2], slotDigests) && queryMatches(want[4], got[4], slotDigests));
}

// A site's landing may append routing/session parameters. The bound URL must
// keep its path and parameter names; recorded-vs-live shape checks below still
// compare the landing's values. Repeated names retain their multiplicity.
function boundLandingMatches(bound, actual, expectedShape, recordingPathSlots = false) {
  const shapes = shapePattern.exec(expectedShape ?? '');
  const samePath = (a, b, shape) => {
    const wanted = a.split('/'), landed = b.split('/'), markers = shape?.split('/').filter(Boolean) ?? [];
    let segment = 0;
    return wanted.length === landed.length && wanted.every((part, i) => {
      const marker = part ? markers[segment++] : null;
      const normalize = marker?.startsWith(':s') || recordingPathSlots && recipePathSlotValue(part).length >= 3
        ? recipePathSlotValue : decodedSegment;
      return normalize(part) === normalize(landed[i]);
    });
  };
  const namesContained = (a, b) => {
    const remaining = [...b.keys()].map(name => recipeCaseFold(name.normalize('NFKC')));
    return [...a.keys()].every(name => {
      const index = remaining.indexOf(recipeCaseFold(name.normalize('NFKC')));
      if (index < 0) return false;
      remaining.splice(index, 1); return true;
    });
  };
  const wanted = fragmentParts(bound), landed = fragmentParts(actual);
  return bound.origin === actual.origin && samePath(bound.pathname, actual.pathname, shapes?.[1])
    && namesContained(bound.searchParams, actual.searchParams)
    && (wanted === null ? landed === null : landed !== null && samePath(wanted.pathname, landed.pathname, shapes?.[3])
      && namesContained(wanted.query, landed.query));
}

// Match a complete live URL, never a pathname re-parsed as a relative URL.
export function recipeLocationMatches(url, expected, shapeKey, slotDigests, inferSlots = false) {
  try {
    const actual = new URL(url);
    if (!expected || !validRecipePathShape(expected.pathShape) || !['http:', 'https:'].includes(actual.protocol)
      || actual.username || actual.password || actual.origin !== expected.origin) return false;
    const want = shapePattern.exec(expected.pathShape), fragment = fragmentParts(actual);
    return pathMatches(want[1], pathEntries(actual.pathname, shapeKey), slotDigests, inferSlots)
      && pathMatches(want[3], fragment ? pathEntries(fragment.pathname, shapeKey) : undefined, slotDigests, inferSlots)
      && queryMatches(want[2], queryEntries(actual.searchParams, shapeKey), slotDigests, inferSlots)
      && queryMatches(want[4], fragment ? queryEntries(fragment.query, shapeKey) : [], slotDigests, inferSlots);
  } catch { return false; }
}

// Discovery can infer equalities from this page, but cannot authorize a run.
// Setup must independently compare every value with the agent's bound slots.
export const recipeStartMatches = (url, expected, key) => recipeLocationMatches(url, expected, key, Object.create(null), true);

const READS = new Set(['find', 'extract', 'read', 'describe', 'waitFor']);
const MOVES = new Set(['navigate', 'back', 'forward', 'clickPhrase', 'submit', 'press', 'fill', 'check', 'refine', 'search', 'hover', 'scroll', 'dismiss', 'dismissConsent']);
const OPS = new Set([...READS, ...MOVES]);
const HELD = new Set(['applied', 'inside', 'already', 'earlier']);
const EFFECTS = new Set(['target_state', 'region_state', 'new_node', 'nothing', 'unreadable']);
const own = (value, key) => value !== null && typeof value === 'object' && Object.hasOwn(value, key);
const bool = value => typeof value === 'boolean' ? value : null;
const normal = value => typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim() : null;
const textOf = reply => typeof reply === 'string' ? reply : typeof reply?._presentation?.text === 'string' ? reply._presentation.text : null;
const resultOf = reply => reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply;
const classOf = opClass => typeof opClass === 'string' ? opClass : opClass?.op;
const decision = (verdict, reason, kind = 'witnessed', detail) => ({ verdict, reason, kind, ...(detail ? { detail } : {}) });
const blocked = reply => !!(reply?.walled || reply?.wall || reply?.blocked || reply?.blocking || reply?.adBlockWall);
// Unknown outranks known acts, and any nested act outranks an outer false.
// Arrays and future receipt wrappers obey the same rule as direct replies.
export function actedAnywhere(reply, seen = new Set()) {
  if (!reply || typeof reply !== 'object' || seen.has(reply)) return null;
  seen.add(reply);
  let acted = reply.unconfirmed === true || reply.unknown === true || ['unknown', 'unconfirmed'].includes(reply.acted)
    ? 'unknown' : bool(reply.acted);
  for (const value of Object.values(reply)) {
    const nested = actedAnywhere(value, seen);
    if (nested === 'unknown' || acted === 'unknown') return 'unknown';
    if (nested === true || acted === null && nested === false) acted = nested;
  }
  return acted;
}
// An owner-stamped top-level act is the receipt authority. Older replies that
// have no stamp retain the recursive conservative interpretation.
const ownerActed = reply => {
  if (!own(reply, 'acted')) return actedAnywhere(reply);
  return reply.acted === true || reply.acted === false ? reply.acted : 'unknown';
};
const unconfirmed = reply => actedAnywhere(reply) === 'unknown';
// Page-text outputs, derived from projectSurfaceModel (surface-model:1868–2075),
// describePage/findText/extractItems/keyFacts (surface-actions:1388–1480,
// 2660–2671, 2913, 2981–3080, 3548, 3675), and facetSummary (facets:5550–5588).
// Tables expose columns/rows, not a guessed `cells` or `caption` property.
const CONTENT_FIELDS = new Set(['text', 'name', 'label', 'value', 'title', 'content', 'line',
  'phrase', 'headings', 'alerts', 'images', 'draggables', 'placeholder', 'shows', 'options',
  'context', 'says', 'buttons', 'sample', 'under', 'before', 'after', 'columns', 'rows',
  'price', 'date', 'time', 'author', 'reviews', 'rating', 'image', 'markers', 'pages', 'facet', 'results']);
const EXCLUDED_CONTENT_FIELDS = new Set(['url', 'href', 'id', 'ref', 'metadata', 'meta', 'key',
  'kind', 'role', 'region', 'type', 'nameFrom', 'stateFrom', 'frame', 'form', 'schema',
  'modelDigest', 'frameOrigin', 'recordKeys', 'memberKeys', 'invalidFieldIds', 'listSig', 'listShape',
  // These can be IDs, synthesized aliases or frame paths, even when readable.
  'alias', 'group', 'fieldset', 'frameName',
  // describePage echoes the requested query here; it is not observed text.
  'query', 'blocking']);
const arrayElementField = field => field === 'lines' ? 'line' : field === 'items' || field === 'records' ? 'content' : field;
// Content is a text-bearing field, never merely an array member or metadata.
// The same traversal finds named/labelled controls without treating IDs as UI.
function contentPresent(value, field = 'content', controlsOnly = false, seen = new Set(), inControls = false, ancestors = []) {
  if (EXCLUDED_CONTENT_FIELDS.has(field)) return false;
  // `fields[].name` is an HTML attribute; `frames[].name` may be a URL path.
  // A named control elsewhere still uses the established name witness.
  if (field === 'name' && (ancestors.includes('fields') || ancestors.includes('frames'))) return false;
  // Native projectors can manufacture these names without any page words.
  // The ambiguous literal defaults are conservatively unwitnessed.
  if (field === 'label' && ancestors.includes('dialogs') && value === 'dialog') return false;
  if (['next', 'previous'].includes(value) && (field === 'next' && ancestors.at(-1) === 'list'
    || field === 'phrase' && ['next', 'previous'].includes(ancestors.at(-1)))) return false;
  const contextual = field === 'next' && ancestors.at(-1) === 'list'
    || field === 'current' && ancestors.at(-1) === 'sort'
    || ['min', 'max'].includes(field) && ancestors.at(-1) === 'range'
    || field === 'applied' && ancestors.includes('facets')
    || field === 'path' && ancestors.includes('hidden');
  if (typeof value === 'string') return value.trim().length > 0 && (CONTENT_FIELDS.has(field) || contextual) && (!controlsOnly || inControls);
  if (typeof value === 'number') return false;
  if (!value || typeof value !== 'object' || seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    const elementField = arrayElementField(field);
    return value.some(entry => contentPresent(entry, elementField, controlsOnly, seen, inControls, ancestors));
  }
  return Object.entries(value).some(([key, entry]) => !(key === 'label' && entry === value.alias)
    && contentPresent(entry, key, controlsOnly, seen, inControls || key === 'controls', [...ancestors, field]));
}
const readPresent = reply => contentPresent(reply);
const controlsPresent = reply => contentPresent(reply, '', true);
const pendingPresent = value => Array.isArray(value) ? value.length > 0 : typeof value === 'string' ? value.trim().length > 0
  : value && typeof value === 'object' ? Object.keys(value).length > 0 : value === true;
function unsettledAnywhere(reply, seen = new Set()) {
  if (typeof reply === 'string') return /^(?:pending|loading|searching|fetching|please wait)(?:\s*(?:\.{1,3}|…))?$/iu.test(normal(reply));
  if (!reply || typeof reply !== 'object' || seen.has(reply)) return false;
  seen.add(reply);
  // §9: settled:false is uncertainty; it alone does not prove that the owner
  // exhausted its settle allowance. A matching URL never supplies readiness.
  if (recipePageUnsettled(reply) || reply.settled === false || reply.readiness?.settled === false) return true;
  if (reply?.unsettled === true || pendingPresent(reply?.pending) || reply?.loading === true) return true;
  return Object.values(reply).some(value => unsettledAnywhere(value, seen));
}
const decodedSegment = part => { try { return decodeURIComponent(part).normalize('NFKC'); } catch { return part.normalize('NFKC'); } };
export const pathSegmentClass = part => {
  const segment = decodedSegment(part);
  if (/^\d+$/u.test(segment)) return 'numeric';
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(segment)) return 'uuid';
  if (/^[0-9a-f]{8,}$/iu.test(segment)) return 'hex';
  if (/^[a-z0-9_-]+$/iu.test(segment)) return /\d/u.test(segment) ? 'alphanumeric' : 'slug';
  return 'text';
};
const urlOf = reply => reply?._landed?.url ?? reply?.landed?.url ?? reply?.page?.url ?? reply?.url ?? reply?.model?.page?.url ?? reply?.model?.url;
function pageOf(reply, shapeKey, privateValue) {
  const candidate = reply?._landed?.url ? reply._landed : reply?.landed?.url ? reply.landed : reply?.page ?? reply?.model?.page;
  if (typeof candidate?.origin === 'string' && typeof candidate?.pathShape === 'string') {
    return { origin: candidate.origin, pathShape: candidate.pathShape,
      ...(Array.isArray(candidate.pathClasses) ? { pathClasses: candidate.pathClasses } : {}) };
  }
  try {
    const url = new URL(urlOf(reply) ?? '');
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    return { origin: url.origin, pathShape: recipeUrlShape(url, shapeKey, privateValue),
      pathClasses: [url.pathname, fragmentParts(url)?.pathname ?? ''].flatMap(path => path.split('/').filter(Boolean).map(pathSegmentClass)) };
  } catch { return null; }
}

// Direct port of wr1c_witness.py's ordered compact-read extraction. No read
// values, prose, needles or source code enter the persisted projection.
function textEvidence(text) {
  const signals = [];
  for (const [kind, pattern] of [
    ['find', /(?:^|\n|find:\s*\n?\s*)(\d+) match(?:es)?\b/gu],
    ['extract', /(?:^|\n|\]\s*extract:\s*|— extract:\s*\n?\s*)(\d+) items\b/gu],
  ]) {
    for (const match of (text ?? '').matchAll(pattern)) signals.push({ at: match.index, kind, count: Number(match[1]) });
  }
  return signals.sort((a, b) => a.at - b.at).map(({ kind, count }) => ({ kind, count }));
}

function evidenceOf(reply, op) {
  if (Array.isArray(reply?.evidence)) return reply.evidence.filter(item => ['find', 'extract'].includes(item?.kind)
    && Number.isSafeInteger(item.count) && item.count >= 0).map(({ kind, count }) => ({ kind, count }));
  const compact = textOf(reply);
  if (compact !== null) return textEvidence(compact);
  if (!reply || typeof reply !== 'object') return [];
  const count = op === 'find' ? (typeof reply.matches === 'number' ? reply.matches : Array.isArray(reply.matches)
    ? reply.matches.length : reply.matched ?? reply.count) : op === 'extract'
    ? reply.count ?? (Array.isArray(reply.items) ? reply.items.length : Array.isArray(reply.records) ? reply.records.length : undefined) : undefined;
  const evidence = Number.isSafeInteger(count) && count >= 0 ? [{ kind: op, count }] : [];
  const then = reply.view ?? reply.then;
  if (then && typeof then === 'object') {
    if (then.op) evidence.push(...evidenceOf(then.result ?? then, then.op));
    else for (const [kind, value] of Object.entries(then)) if (READS.has(kind)) evidence.push(...evidenceOf(value, kind));
  }
  for (const kind of ['find', 'extract']) if (reply[kind] && typeof reply[kind] === 'object') evidence.push(...evidenceOf(reply[kind], kind));
  return evidence;
}

/** Privacy-safe reply witness; the builder still scans its bounded literals. */
export function projectWitness(command, original, shapeKey, privateValue, act) {
  const op = classOf(command);
  const reply = resultOf(original);
  const landing = reply?._landed ?? reply?.landed;
  const evidence = evidenceOf(reply, op);
  let readback = bool(reply?.readback);
  if (own(reply, 'value') && reply.filled === true) {
    readback = typeof command === 'object' && typeof command.value === 'string'
      ? normal(reply.value) === normal(command.value)
      : true;
  }
  // filled is already a runtime readback assertion (including typed dates and
  // option controls); when an actual value is present, compare it above.
  if (readback === null && reply?.filled === true) readback = true;
  const widget = reply?.widget;
  const widgetState = widget && typeof widget === 'object' ? Object.fromEntries(['checked', 'pressed', 'selected']
    .filter(key => typeof widget[key] === 'boolean').map(key => [key, widget[key]])) : null;
  const effectReading = EFFECTS.has(reply?.effect?.reading) ? reply.effect.reading : null;
  const engineConfirmed = reply?.ok === true && reply?.activated === true && !unconfirmed(reply)
    && ((widgetState && Object.keys(widgetState).length > 0) || !!reply?.pager);
  const facets = (Array.isArray(reply?.criteria) ? reply.criteria : []).map(item => ({
    name: typeof item?.facet === 'string' ? item.facet : item?.sort ? 'sort' : '',
    status: HELD.has(item?.status) ? item.status : 'not_held',
  }));
  const viewReply = reply?.view;
  const viewOp = viewReply?.op ?? (typeof command?.then === 'string' ? command.then : command?.then?.op);
  const view = READS.has(viewOp) ? { op: viewOp, ok: viewReply?.ok === true, readPresent: readPresent(viewReply), controlsPresent: controlsPresent(viewReply),
    blocked: blocked(viewReply), unconfirmed: unconfirmed(viewReply) } : null;
  return {
    op, ok: reply?.ok === true,
    ...(typeof act?.expanded?.before === 'boolean' ? { expanded: { before: act.expanded.before, after: act.expanded.after ?? null } } : {}),
    ...(unsettledAnywhere(original) ? { thin: true } : {}),
    page: pageOf(reply, shapeKey, privateValue),
    landed: landing === 'pending' || landing?.pending === true ? 'pending'
      : landing === true || (landing && typeof landing === 'object') ? true : landing === false ? false : null,
    activated: bool(reply?.activated),
    confirmed: reply?.confirmed === true || reply?.widget?.confirmed === true || reply?.pager?.confirmed === true || engineConfirmed
      ? true : reply?.confirmed === false || reply?.widget?.confirmed === false || reply?.pager?.confirmed === false ? false : null,
    widgetKind: typeof widget?.kind === 'string' ? widget.kind : null,
    widgetState: widgetState && Object.keys(widgetState).length > 0 ? widgetState : null,
    pager: !!reply?.pager,
    readback, checked: bool(reply?.checked), facets,
    searchedBy: typeof reply?.searched?.by === 'string' ? reply.searched.by : null,
    layerGone: reply?.layerGone === true || (Array.isArray(reply?.closed) && !reply?.blocking && !reply?.stillCovering
      && !reply?.remaining && !unconfirmed(reply) && reply?.complete !== false) ? true : null,
    effectRead: effectReading !== null && effectReading !== 'unreadable', effectReading,
    opened: (Array.isArray(reply?.opened) && reply.opened.length > 0) || (Array.isArray(reply?.held) && reply.held.length > 0),
    evidence,
    readPresent: readPresent(reply), controlsPresent: controlsPresent(reply), view,
    moved: bool(reply?.moved), hovered: bool(reply?.hovered), met: bool(reply?.met),
    pressed: bool(reply?.pressed), sent: bool(reply?.sent),
    focusRole: typeof reply?.focus?.role === 'string' ? reply.focus.role : null,
    followed: reply?.followed === true || (reply?.followed !== null && typeof reply?.followed === 'object'),
  };
}

function witnessOf(input, command, shapeKey, act) {
  const value = input?.witness ?? input;
  return value && Array.isArray(value.evidence) && own(value, 'effectRead') ? value : projectWitness(command, value, shapeKey, undefined, act);
}

function evidenceCheck(recorded, replayed) {
  for (const kind of ['find', 'extract']) {
    const rec = recorded.filter(item => item.kind === kind).map(item => item.count);
    const rep = replayed.filter(item => item.kind === kind).map(item => item.count);
    for (let index = 0; index < rec.length; index++) {
      const want = rec[index], got = rep[index];
      if (want > 0 && got === undefined) return `${kind}_missing_read_${index}`;
      if (kind === 'find' && want >= 1 && got < 1) return `find_${index}_matched_${got}_recorded_${want}`;
      if (kind === 'extract' && want >= 1 && got < Math.ceil(want / 2)) return `extract_${index}_items_${got}_recorded_${want}`;
    }
  }
  return null;
}

/** Per-op evidence only; this does not replace the owner's pre-input guards. */
export function checkStep(recorded, replayed, opClass, shapeKey, { recording = false, recordingPathSlots = false, slotDigests, act } = {}) {
  const command = typeof opClass === 'object' ? opClass : { op: opClass };
  const op = command.op;
  const live = resultOf(replayed);
  const rec = witnessOf(recorded, command, shapeKey), rep = witnessOf(replayed, command, shapeKey, act);
  if (live?.ok === false || rep.ok !== true) return decision('fail', 'operation_failed');
  const failure = [live?.code, live?.reason, live?.refused].find(value => ['target_replaced', 'op_deadline'].includes(value));
  if (failure) return decision(failure === 'op_deadline' ? 'uncertain' : 'fail', failure);
  if (blocked(live)) return decision('fail', 'blocked');
  if (unconfirmed(replayed)) return decision('uncertain', 'unconfirmed');
  if (rep.landed === 'pending') return decision('uncertain', 'landing_pending');
  if (live?.view?.ok === false) return decision('fail', 'view_failed', 'read');
  if (!recording && unsettledAnywhere(replayed)) return decision('uncertain', rec.view ? 'view_unsettled' : 'read_unsettled', 'read');
  if (rec.view) {
    if (!rep.view) return decision('uncertain', 'view_missing', 'read');
    if (rec.view.op !== rep.view.op) return decision('fail', 'view_changed', 'read');
    if (rep.view.blocked) return decision('fail', 'view_blocked', 'read');
    if (rep.view.unconfirmed) return decision('uncertain', 'view_unconfirmed', 'read');
    if (rep.view.ok !== true) return decision('fail', 'view_failed', 'read');
    if (rec.view.controlsPresent && !rep.view.controlsPresent) return decision('fail', 'view_controls_missing', 'read');
    // Find/extract have their own numeric witnesses below. A count alone is
    // never general read content, but it remains valid evidence for those ops.
    if (!rep.view.readPresent && !['find', 'extract'].includes(rep.view.op)) return decision(rec.view.readPresent ? 'fail' : 'uncertain', 'view_read_missing', 'read');
  }
  // Native finds carry hit text as well as the count. A vanished hit must
  // reach the owner's bounded evidence retry before generic read absence.
  if (op === 'find') {
    const evidence = evidenceCheck(rec.evidence ?? [], rep.evidence ?? []);
    if (evidence) return decision('fail', 'evidence_witness', 'read', evidence);
  }
  if (['find', 'read', 'describe'].includes(op)) {
    if (op === 'describe' && rec.controlsPresent && !rep.controlsPresent) return decision('fail', 'controls_missing', 'read');
    if (rec.readPresent && !rep.readPresent) return decision('fail', 'read_missing', 'read');
  }
  if (rec.effectRead === true && rep.effectRead !== true) return decision('uncertain', 'effect_read_missing');
  if (rec.effectRead && rec.effectReading !== 'nothing' && rep.effectReading === 'nothing') return decision('fail', 'effect_missing');
  if (rep.opened === true && rec.opened !== true) return decision('fail', 'unexpected_window');
  if (rep.followed === true && rec.followed !== true) return decision('fail', 'unexpected_window');
  const evidence = evidenceCheck(rec.evidence ?? [], rep.evidence ?? []);
  if (evidence) return decision('fail', 'evidence_witness', 'read', evidence);
  // A counted view needs evidence of its own; an outer extract/find count
  // cannot witness an empty then view of the same class.
  if (rec.view && !rep.view.readPresent && !evidenceOf(resultOf(live?.view), rep.view.op)
    .some(item => item.kind === rep.view.op && item.count > 0)) return decision('uncertain', 'view_read_missing', 'read');
  const landing = () => {
    if (rep.landed === 'pending') return decision('uncertain', 'landing_pending');
    if (!rec.page || !rep.page) return decision('uncertain', 'landing_missing');
    // A navigate has a live bound destination: privacy masking never grants a
    // redirect permission. Query and fragment routes use the same identity.
    if (op === 'navigate' && typeof command.url === 'string') {
      try {
        const bound = new URL(command.url), actual = new URL(urlOf(live));
        if (!boundLandingMatches(bound, actual, rec.page.pathShape, recording && recordingPathSlots)) return decision('fail', 'landing_changed');
      } catch { return decision('uncertain', 'landing_missing'); }
    }
    const pathParts = shape => { const match = shapePattern.exec(shape); return match ? [match[1], match[3] ?? ''].flatMap(path => path.split('/').filter(Boolean)) : []; };
    const want = pathParts(rec.page.pathShape), got = pathParts(rep.page.pathShape);
    if (want.some((part, i) => part === ':id' && (!rec.page.pathClasses?.[i] || !rep.page.pathClasses?.[i]))) return decision('uncertain', 'path_class_missing');
    const sameShape = urlOf(live) ? recipeLocationMatches(urlOf(live), rec.page, shapeKey, slotDigests)
      : recipeShapesMatch(rep.page.pathShape, rec.page.pathShape, slotDigests);
    return rec.page.origin === rep.page.origin && sameShape && want.length === got.length
      && want.every((part, i) => part === ':id' ? rec.page.pathClasses[i] === rep.page.pathClasses[i] : part.startsWith(':s') || part === got[i])
      ? decision('pass', 'landing_matches') : decision('fail', 'landing_changed');
  };
  const stableLanding = () => {
    if (rep.landed === 'pending') return decision('uncertain', 'landing_pending');
    if (rec.landed !== rep.landed) return decision('fail', 'landedness_changed');
    if (rec.page || rec.landed === true) {
      const compared = landing();
      if (compared.verdict !== 'pass') return compared;
    }
    return null;
  };
  const required = (value, name) => value === true ? decision('pass', name) : value === false
    ? decision('fail', `${name}_failed`) : decision('uncertain', `${name}_missing`);
  const movement = (value, name) => {
    const drift = stableLanding();
    if (drift) return drift;
    return required(value, name);
  };
  switch (op) {
    case 'navigate': case 'back': case 'forward': return landing();
    case 'clickPhrase': case 'submit': case 'press': {
      if (rep.landed === 'pending') return decision('uncertain', 'landing_pending');
      const activated = op === 'press' ? rep.pressed : op === 'submit' ? rep.sent : rep.activated;
      if (activated !== true) return required(activated, 'activation');
      if (rec.landed !== rep.landed) return decision('fail', 'landedness_changed');
      if (rec.widgetKind !== rep.widgetKind) return decision('fail', 'widget_changed');
      if (rec.pager !== rep.pager) return decision('fail', 'pager_changed');
      if (op === 'clickPhrase' && rec.expanded && JSON.stringify(rec.expanded) !== JSON.stringify(rep.expanded)) return decision('fail', 'widget_state_changed');
      if (rec.widgetState && JSON.stringify(rec.widgetState) !== JSON.stringify(rep.widgetState)) return decision('fail', 'widget_state_changed');
      if (rec.focusRole && rec.focusRole !== rep.focusRole) return decision('fail', 'focus_changed');
      if (rec.landed === true) return landing();
      if (rep.effectRead && rep.effectReading !== 'nothing' || rep.confirmed === true && (rep.widgetState || rep.pager)) return decision('pass', 'activation_confirmed');
      return decision('uncertain', 'activation_effect_missing');
    }
    case 'widget': case 'pager': return required(rep.confirmed, 'engine_confirmation');
    case 'fill': return required(rep.readback, 'readback');
    case 'check': {
      const wanted = typeof command.checked === 'boolean' ? command.checked : rec.checked;
      return wanted === null || rep.checked === null ? decision('uncertain', 'check_state_missing')
        : wanted === rep.checked ? decision('pass', 'check_state_matches') : decision('fail', 'check_state_changed');
    }
    case 'refine':
      if (!rec.facets.length || !rep.facets.length || rec.facets.some(item => !item.name)) return decision('uncertain', 'facets_missing');
      if (rec.facets.length !== rep.facets.length || JSON.stringify(rec.facets.map(item => item.name).sort()) !== JSON.stringify(rep.facets.map(item => item.name).sort())) return decision('fail', 'facets_changed');
      return rep.facets.every(item => HELD.has(item.status)) ? decision('pass', 'criteria_held') : decision('fail', 'criteria_not_held');
    case 'search': {
      if (rec.searchedBy === null || rep.searchedBy === null) return decision('uncertain', 'search_witness_missing');
      const drift = stableLanding();
      if (drift) return drift;
      return rec.searchedBy === rep.searchedBy ? decision('pass', 'searched_by_matches') : decision('fail', 'searched_by_changed');
    }
    case 'dismiss': case 'dismissConsent': return required(rep.layerGone, 'layer_gone');
    case 'scroll': return movement(rep.moved, 'scroll');
    case 'hover': return movement(rep.hovered, 'hover');
    case 'waitFor': return movement(rep.met, 'wait_condition');
    case 'extract':
      if (!(rep.evidence ?? []).some(item => item.kind === 'extract' && item.count > 0)) return decision('fail', 'evidence_witness', 'read', 'extract_empty');
      return decision('pass', 'evidence_matches', 'read');
    case 'find':
      if (!rep.readPresent && !(rep.evidence ?? []).some(item => item.kind === 'find' && item.count > 0)) return decision(rec.readPresent ? 'fail' : 'uncertain', 'read_missing', 'read');
      return decision('pass', 'read_present', 'read');
    case 'read': case 'describe':
      if (!rep.readPresent) return decision(rec.readPresent ? 'fail' : 'uncertain', 'read_missing', 'read');
      return decision('pass', 'read_present', 'read');
    default: return decision('uncertain', 'unsupported_witness');
  }
}

const viewOf = command => {
  const spec = command?.then;
  if (typeof spec === 'string') return { op: spec, pages: command.pages, dialog: command.dialog };
  if (!spec || typeof spec !== 'object') return spec;
  if (spec.op) return spec;
  if (typeof spec.query === 'string') return { ...spec, op: 'describe' };
  if (spec.find !== undefined) return { ...spec, op: 'find' };
  if (spec.waitFor !== undefined) return { ...spec, op: 'waitFor' };
  for (const op of ['describe', 'read', 'extract']) if (spec[op] !== undefined) {
    const nested = spec[op];
    return { ...spec, ...(nested && typeof nested === 'object' ? nested : {}), op };
  }
  return spec;
};
export const isRecipeReadCommand = command => READS.has(command?.op);
export const isReadOnlyCommand = command => READS.has(command?.op)
  && (command.dialog === undefined || command.dialog === 'dismiss')
  && !(Number(command.pages) > 1)
  && (!command.then || READS.has(viewOf(command)?.op) && !(Number(viewOf(command)?.pages) > 1)
    && (viewOf(command)?.dialog === undefined || viewOf(command)?.dialog === 'dismiss'));
// The owner and its offline seams share the production diagnostic vocabulary.
// These operations inspect state only; observe and other gate-capable commands
// deliberately remain outside this set.
export const RECIPE_DIAGNOSTIC_PAGE_OPS = new Set(['network', 'screenshot', 'image', 'document', 'localStorage',
  'frameworkState', 'embeddedState', 'ariaRegion']);
// REPLAYFIX26: session and settings are status reads too. The Protocolis Sessions tab probes every running
// session with `session` about every 5 s; outside this set each probe discarded the recording in progress (and
// counted as foreign input during a replay), so nothing recorded while the app was open. `capability` stays out:
// it negotiates.
// WARM RECORDING (release A): `compact` touches no page and reports only; a recording or a replay never counts it.
export const RECIPE_DIAGNOSTIC_OPS = new Set(['status', 'journal', 'artifacts', 'profile', 'challengeTools', 'responses',
  'session', 'settings', 'compact', ...RECIPE_DIAGNOSTIC_PAGE_OPS]);
export const isPassiveCommand = command => command?.op === 'settle'
  ? isReadOnlyCommand({ ...command, op: 'waitFor' })
  : isReadOnlyCommand(command) || (['verify', 'finish'].includes(command?.op) || RECIPE_DIAGNOSTIC_OPS.has(command?.op))
    && (command.dialog === undefined || command.dialog === 'dismiss') && !command.then;
const hasRead = command => READS.has(command.op) || READS.has(viewOf(command)?.op);
const validVerdict = verdict => verdict && ['pass', 'uncertain', 'fail'].includes(verdict.verdict)
  && typeof verdict.reason === 'string' && verdict.reason.length > 0
  && (!own(verdict, 'final') || typeof verdict.final === 'boolean');
const GAP_KINDS = new Set(['agent_js', 'agent_step', 'find_sensitive', 'unwitnessed', 'page_literal']);
export { recipeGapLabel } from './apc-recipe-gap-label.mjs';

// A send the replay continued past was the agent's own step, never replayed.
const continuedSend = (step, k, steps) => !!step?.barrier && sendContinuation({ op: 'offers', kind: step.barrier.kind,
  bound: !!step.command, act: step.command?.op ?? null, k, steps: steps.length }).continues === true;
// A completed procedure may include the agent's own gap steps and sends. They never
// become APC passes: the owner's count must exclude exactly those indices.
export function replayCompletionMatches(reply, steps) {
  const agentSteps = reply?.agentSteps === undefined ? [] : reply.agentSteps;
  if (!Array.isArray(steps) || !Array.isArray(agentSteps)) return false;
  const gaps = new Set(steps.flatMap((step, index) => GAP_KINDS.has(step?.gap) || continuedSend(step, index + 1, steps) ? [index + 1] : []));
  return agentSteps.length === gaps.size && new Set(agentSteps).size === gaps.size
    && agentSteps.every(k => Number.isSafeInteger(k) && gaps.has(k))
    && reply?.stepsVerified === `${steps.length - agentSteps.length}/${steps.length}`;
}

/**
 * The owner supplies already-bound commands and the run token. All indices are
 * 1-based. ask(command, {signal, timeoutMs}) is the injected ordinary transport.
 * No client result grants authority, advances an owner ledger or writes counts.
 *
 * Each step and retry needs replayStep {k, attempt, verdict, reason}; attempts
 * are zero-based. Only an explicit final:false evidence_witness verdict holds
 * a read pending for a bounded retry. Acts never retry or settle client-side.
 * replay.readiness requests the owner's waitFor before a read after movement,
 * and before retries with WR-1c's additional 1.5s/3s delays. These waits belong
 * inside the owner's call deadline; this pure runner never sleeps.
 */
export async function runReplay({ ask, run, steps, from = 1, lookFirst = false, gap, send,
  now = Date.now, capMs = 110_000, stepBoundMs = OP_LIMIT_DEFAULT_MS,
  reserveMs = 10_000, onStep } = {}) {
  const calls = { step: [], retry: [], settle: [], look: [], completion: [] };
  if (typeof ask !== 'function' || typeof run !== 'string' || !run || !Array.isArray(steps)
      || steps.length === 0 || steps.length > 32 || !Number.isSafeInteger(from) || from < 1 || from > steps.length + 1 || from === steps.length + 1 && !lookFirst
      || ![capMs, stepBoundMs, reserveMs].every(x => Number.isFinite(x) && x >= 0)
      || capMs <= 0 || stepBoundMs <= 0) return { ok: false, code: 'replay_invalid', calls };
  // Callers may shorten, never enlarge, the hard cap or reduce the reserve.
  capMs = Math.min(capMs, 110_000);
  reserveMs = Math.max(reserveMs, 10_000);
  stepBoundMs = Math.max(stepBoundMs, OP_LIMIT_DEFAULT_MS);
  const start = now(), reads = [], verdicts = [];
  let previous = from > 1 ? steps[from - 2]?.command : null, needsLook = lookFirst;
  // A resume index proves no earlier verdict: only the owner ledger can add it.
  const verifiedCount = () => verdicts.length;
  const left = () => capMs - (now() - start);
  const stop = (k, reason, { acted = false, code = 'replay_handback', reply, extra = {}, phase = 'step' } = {}) => {
    acted = acted === true || acted === false ? acted : 'unknown';
    return {
    ok: false, code,
    replay: { verified: verifiedCount(),
      total: steps.length, step: k, op: steps[k - 1]?.command?.op ?? null, phase, reason, acted },
    ...(code === 'replay_barrier' ? {} : { resume: { from: phase !== 'look' && (acted === true || acted === 'unknown') ? k + 1 : k, ...((needsLook || acted === true || acted === 'unknown') ? { lookFirst: true } : {}) } }),
    reads, verdicts, calls, ...(reply ? { reply } : {}), ...extra,
    };
  };
  const invoke = async (command, bound, kind) => {
    if (bound + reserveMs > left()) return { before: true };
    const call = { command }; calls[kind].push(call);
    const controller = new AbortController();
    let timer;
    const remaining = left();
    try {
      const reply = await Promise.race([
        Promise.resolve().then(() => ask(command, { signal: controller.signal, timeoutMs: Math.min(bound, remaining) })),
        new Promise(resolve => { timer = setTimeout(() => { controller.abort(); resolve({ capExpired: true }); }, remaining); }),
      ]);
      if (left() <= 0 || reply?.capExpired === true) { call.error = 'cap'; return { expired: true }; }
      call.reply = reply;
      return { reply };
    } catch { call.error = 'transport'; return { transport: true }; }
    finally { clearTimeout(timer); }
  };
  if (lookFirst) {
    const looked = await invoke({ op: 'describe', replay: { run, k: from, attempt: 0, lookFirst: true } }, stepBoundMs, 'look');
    if (looked.before) return stop(from, 'budget', { code: 'replay_cap' });
    if (looked.expired || looked.transport) return stop(from, looked.expired ? 'budget' : 'transport', { acted: false, code: looked.expired ? 'replay_cap' : 'replay_handback' });
    const reply = looked.reply;
    const acted = ownerActed(reply);
    if (reply?.ok !== true || acted === 'unknown' || acted === true || unsettledAnywhere(reply)
      || !validVerdict(reply?.replayStep) || reply.replayStep.verdict !== 'pass' || reply.replayStep.k !== from
      || reply.replayStep.attempt !== 0 || reply.replayStep.final === false) return stop(from, 'resume_look_failed', { reply, acted: acted ?? false, phase: 'look' });
    reads.push({ k: from, lookFirst: true, reply });
    gap = reply.gap; send = reply.send;
    needsLook = false;
  }
  for (let k = from; k <= steps.length; k++) {
    const step = steps[k - 1];
    if (step?.barrier) {
      const credential = step.barrier.kind === 'credential';
      // The send is never asked of the owner; only the owner offers to continue after the agent's step.
      const continues = !credential && step.command && send?.k === k && send.resume?.from === k + 1 && send.resume.lookFirst === true;
      return stop(k, step.barrier.reason ?? step.barrier.kind, { code: 'replay_barrier', extra: credential
        ? { message: 'credential step: use the broker' }
        : { ...(step.command ? { next: step.command } : {}), ...(continues ? { send: { k, resume: { from: k + 1, lookFirst: true } } } : {}) } });
    }
    if (GAP_KINDS.has(step?.gap)) {
      const authorized = gap?.k === k && gap.kind === step.gap
        && gap.resume?.from === k + 1 && gap.resume.lookFirst === true;
      return stop(k, step.gap, { code: 'replay_paused', acted: true,
        extra: authorized ? { gap } : {} });
    }
    const command = step?.command;
    if (!command || !OPS.has(command.op) || own(command, 'replay') || command.then && !READS.has(typeof command.then === 'string' ? command.then : command.then?.op)) return stop(k, 'invalid_step', { code: 'replay_invalid' });
    const ownerBound = opLimitMs(command, { defaultMs: stepBoundMs });
    if (ownerBound === null) return stop(k, 'unbounded_step', { code: 'replay_invalid' });
    const bound = Math.max(ownerBound, Number.isFinite(step.boundMs) && step.boundMs > 0 ? step.boundMs : 0);
    const readonly = isReadOnlyCommand(command);
    const followsMove = previous && !isReadOnlyCommand(previous);
    let attempts = 0;
    for (;;) {
      const delayMs = attempts === 1 ? 1_500 : attempts === 2 ? 3_000 : 0;
      const readiness = readonly && (attempts > 0 || command.op !== 'waitFor' && followsMove)
        ? { op: 'waitFor', delayMs } : null;
      const envelope = { run, k, attempt: attempts, ...(readiness ? { readiness } : {}) };
      const request = { ...command, replay: envelope };
      const called = await invoke(request, bound + delayMs, attempts > 0 ? 'retry' : 'step');
      if (called.before) return stop(k, 'budget', { code: 'replay_cap' });
      if (called.expired || called.transport) {
        needsLook = true;
        return stop(k, called.expired ? 'budget' : 'transport', { acted: readonly ? false : 'unknown', code: called.expired ? 'replay_cap' : 'replay_handback' });
      }
      const reply = called.reply;
      const verdict = reply?.replayStep;
      if (hasRead(command)) reads.push({ k, attempt: attempts, reply });
      const explicitActed = ownerActed(reply);
      const acted = explicitActed ?? (readonly ? false : reply?.ok === true && verdict?.verdict === 'pass' ? true : 'unknown');
      if (explicitActed === 'unknown') return stop(k, 'acted_unknown', { acted: 'unknown', reply });
      if (reply?.ok !== true) { needsLook = true; return stop(k, reply?.code ?? 'operation_failed', { acted, reply }); }
      if (readonly) needsLook = true;
      if (unsettledAnywhere(reply)) return stop(k, 'read_unsettled', { acted, reply });
      if (!verdict) return stop(k, 'missing_verdict', { acted, reply });
      if (verdict.k !== k) return stop(k, 'step_out_of_order', { acted, reply });
      if (verdict.attempt !== attempts) return stop(k, 'attempt_out_of_order', { acted, reply });
      if (!validVerdict(verdict)) return stop(k, 'invalid_verdict', { acted, reply });
      if (verdict.final === false) {
        if (verdict.verdict !== 'pass' && verdict.reason === 'evidence_witness' && isReadOnlyCommand(command) && acted === false && attempts < 2) {
          attempts++;
          continue;
        }
        return stop(k, verdict.reason, { acted, reply });
      }
      if (verdict.verdict !== 'pass') return stop(k, verdict.reason, { acted, reply });
      verdicts.push({ k, attempt: attempts, verdict: 'pass', kind: verdict.kind ?? 'unknown', reason: verdict.reason });
      if (typeof onStep === 'function') {
        try { await onStep({ k, total: steps.length, reply }); }
        catch { needsLook = true; return stop(k, 'on_step_failed', { acted, reply }); }
      }
      needsLook = false;
      gap = reply.gap; send = reply.send;
      break;
    }
    previous = command;
  }
  const closed = await invoke({ op: 'recipe', run, complete: true }, Math.min(stepBoundMs, 10_000), 'completion');
  // The last step has passed already. Even failure to start/confirm the owner
  // completion handshake must never suggest replaying that verified input.
  // Completion conservatively reserves its own 10s bound plus the 10s margin.
  if (closed.before || closed.expired || closed.transport) return stop(steps.length, 'completion_unconfirmed', { acted: true, phase: 'completion' });
  if (closed.reply?.ok !== true || closed.reply?.status !== 'procedure_completed') return stop(steps.length, 'completion_unconfirmed', { acted: true, phase: 'completion', reply: closed.reply });
  if (!replayCompletionMatches(closed.reply, steps) || ownerActed(closed.reply) === 'unknown' || unsettledAnywhere(closed.reply)) return stop(steps.length, 'completion_unconfirmed', { acted: true, phase: 'completion', reply: closed.reply });
  return { ok: true, status: 'procedure_completed', stepsVerified: closed.reply.stepsVerified,
    ...(closed.reply.agentSteps?.length ? { agentSteps: [...closed.reply.agentSteps] } : {}),
    taskVerified: false, reads, verdicts, calls, owner: closed.reply };
}
