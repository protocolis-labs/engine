// A route is a contiguous prefix of a validated, locally taught recipe. The
// owner binds and dispatches only the slots and commands needed by that prefix.
import { isDeepStrictEqual } from 'node:util';
import { personalIn } from '../browser-page-facet-address.mjs';
import { commandMayContainBrokerRef } from '../apc-broker-blind-fill-guard.mjs';
import { warmLinkCommitment, warmOpenAddress, warmSealedAddress, warmSlotCommitment } from '../apc-warm-route-store.mjs';
import { recipeSlotValue } from '../apc-recipe-slot-shapes.mjs';
import { COMMIT, elementsOf } from './fast-surface.mjs';
import { stepClassOf } from './fast-choice.mjs';

const reads = {
  describe: ['op', 'links', 'full'],
  read: ['op', 'limit'],
  find: ['op', 'text', 'around'],
  extract: ['op', 'what', 'limit', 'fields', 'links'],
};
const inputs = { clickPhrase: ['op', 'phrase'], navigate: ['op', 'url'] };
export const warmInput = command => Object.hasOwn(inputs, command.op);
// A dash, path separator or percent escape inside an identifier is not a
// boundary. Look at adjacent scalar values only, even for a long task.
const word = /[\p{L}\p{M}\p{N}\p{Pc}]/u;
const joiner = /[\p{Pd}.'’%+/@:#]/u;
function scalarAt(s, i) {
  const point = s.codePointAt(i);
  return point === undefined ? '' : String.fromCodePoint(point);
}
function scalarBefore(s, i) {
  return scalarAt(s, i - (i > 1 && /[\uDC00-\uDFFF]/u.test(s[i - 1]) ? 2 : 1));
}
function boundary(s, i) {
  if (i === 0 || i === s.length) return true;
  if (/[\uDC00-\uDFFF]/u.test(s[i])) return false;
  const left = scalarBefore(s, i), right = scalarAt(s, i);
  if (/[\p{Pd}_/%@#]/u.test(left) || /[\p{Pd}_/%@#]/u.test(right)) return false;
  return !(word.test(left) && (word.test(right) || joiner.test(right) && word.test(scalarAt(s, i + right.length)))
    || word.test(right) && joiner.test(left) && word.test(scalarBefore(s, i - left.length)));
}
const completeSpan = (task, start, end) => Number.isSafeInteger(start) && Number.isSafeInteger(end)
  && start >= 0 && start < end && end <= task.length && end - start <= 256 && boundary(task, start) && boundary(task, end);
function spanOf(task, value, unique) {
  if (typeof value !== 'string' || !value.length || value.length > 256) return null;
  let found = null;
  for (let at = task.indexOf(value); at >= 0; at = task.indexOf(value, at + 1)) {
    if (!completeSpan(task, at, at + value.length)) continue;
    if (found) return null;
    found = { start: at, end: at + value.length };
    if (!unique) break;
  }
  return found;
}
const literalIn = (task, value) => !!spanOf(task, value, false);
// Rule set 10: where in the task a find's words are (the first whole-word occurrence; the task is the same string, byte
// for byte, at every visit a route is offered), when they are words a route may send. Null otherwise.
export const warmFindSpan = (task, value) => typeof task === 'string' && task.length <= 32_768 && task.isWellFormed() && permittedValue(value)
  ? spanOf(task, value, false) : null;
// A find a route sends itself: its words cut from this visit's task at the recorded span, and checked against the
// recorded commitment of them.
const findEntry = value => value !== null && typeof value === 'object' && !Array.isArray(value) && Number.isSafeInteger(value.start)
  && Number.isSafeInteger(value.end) && typeof value.commitment === 'string' && /^[0-9a-f]{64}$/u.test(value.commitment)
  && typeof value.said === 'string' && /^[0-9a-f]{32}$/u.test(value.said) && Number.isSafeInteger(value.age) && value.age >= 0 && value.age <= 20_000
  // (placing look) and the keyed commitment of the placements on its page before it.
  && typeof value.view === 'string' && /^[0-9a-f]{32}$/u.test(value.view);
export const webOrigin = value => {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url.origin : null;
  } catch { return null; }
};
function permittedValue(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 256 || !value.isWellFormed()) return false;
  const canonical = recipeSlotValue(value).replace(/\p{Cf}/gu, '');
  return !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(value) && !personalIn(canonical)
    && !/(?:\p{Nd}[\s.-]*){7,}/u.test(canonical) && !/\b[a-z][a-z0-9+.-]*:\/\//iu.test(canonical)
    && !commandMayContainBrokerRef(canonical);
}
// Recorder SENDING and compact COMMIT both apply to the full node name.
export const warmSending = /\b(?:submit|send|upload|cart|basket|checkout|book|booking|reserve|purchase|buy|pay|place order|register|sign up)\b/iu;
// Both a live link name and its destination can identify an account, payment
// or submission operation, including a hyphenated or percent-encoded one.
// B2 R5 (a backstop only; R1's plain page-to-page rule is the boundary): link names and destinations that act on a GET.
export const warmGetActions = /\b(?:mark (?:all )?(?:as )?(?:un)?read|archive|(?:un)?like|(?:up|down)vote|vote|(?:un)?follow|(?:un)?star|(?:un)?watch|join|leave|cancel|empty|clear|reset|undo|approve|reject|decline|enrol+|redeem|claim|(?:de)?activate|revoke|(?:un)?block|(?:un)?mute|opt ?(?:in|out)|hide|dismiss|toggle|switch account)\b|^report\b/iu;
function actionableWords(text, b2 = true) {
  const words = recipeSlotValue(text).replace(/\p{Cf}/gu, '').replace(/[\p{Pd}_\s]+/gu, ' ').trim();
  return COMMIT.test(words) || warmSending.test(words) || b2 && warmGetActions.test(words)
    || /\b(?:payment|purchase|authenticate|authentication|authorize|oauth2?|sso|magic link|access token|id token|password|passcode|passkey)\b/iu.test(words);
}
function permittedDestination(href) {
  if (!webOrigin(href)) return false;
  const url = new URL(href);
  return !actionableWords([url.hostname, url.pathname, url.search, url.hash].join(' '));
}
// `b2: false` is release B's own rule (no R5 words): the hosted service's teaching uses it (F1).
export function warmLinkNameAllowed(name, { b2 = true } = {}) {
  if (!permittedValue(name)) return false;
  return !actionableWords(name, b2);
}
function namesUsed(value, names) {
  if (!value || typeof value !== 'object') return;
  if (typeof value.$slot === 'string') names.add(value.$slot);
  if (typeof value.pathShape === 'string')
    for (const match of value.pathShape.matchAll(/:(s[1-9]\d*)\b/gu)) names.add(match[1]);
  for (const child of Object.values(value)) namesUsed(child, names);
}
// B3: `linked` is a recorded link click that carries a keyed entry (B2-1): it is repeated on the entry's whole link
// name. An id-like path no longer stops a B2 plan: every page of a route is pinned exactly (the landing key, then each
// click's committed destination). A landing that wrote, and an any-site mark, stop the plan as they always did.
// B3 search (prototype): `sealed` is a recorded site search that carries a sealed landing address; it is replayed as a
// navigation to that address (an input), judged like a keyed link click.
const searchKeys = ['op', 'text', 'label'];
// B3 rule set 3, strict (attacks 2 and 3): `allowance` is what the recording vouches for an input: [0, chain]: nothing
// was written to any site from the input to the next one (or the finish), and the page landed by 1 one document request
// or 0 none in the same document. Null when it recorded none; undefined under an earlier rule set. An input without
// one is never repeated; a sealed search (replayed as a navigation) needs chain 1.
// B19 (prototype, family 03): a recorded click whose only extra key is a then-look the route can leave out. The route sends
// every click as {op, phrase} (bindWarmPlan), never its then. Taken only when that look is a read or a describe in the
// forms a route replays (no slot, no show, no query), it answered ok, unblocked and confirmed, and it added no evidence:
// the click's recorded evidence is then the click's own (empty), so the route judges the click alone as a plain one.
const thenLook = step => {
  const then = step.template?.then;
  if (!then || typeof then !== 'object' || Array.isArray(then) || !['read', 'describe'].includes(then.op)
    || Object.keys(then).some(key => !reads[then.op].includes(key)) || Object.values(then).some(value => value !== null && typeof value === 'object')) return false;
  const view = step.witness?.view;
  return view?.op === then.op && view.ok === true && view.blocked !== true && view.unconfirmed !== true
    && Array.isArray(step.witness.evidence) && step.witness.evidence.length === 0;
};
export const warmThenClick = step => step?.op === 'clickPhrase' && step.template?.then !== undefined && thenLook(step);
function recordedStop(step, origin, writes, inputsUsed, b2 = true, linked = false, sealed = false, allowance = undefined, covered = false) {
  if (sealed) linked = true;
  if (step.barrier?.kind === 'credential') return 'access';
  // B2-2: a look before the first input is not stopped by an any-site mark (somebody else's traffic, the entry's
  // own window); an input's own window, and every step after the first input, are judged as before.
  // Rule set 4 (prototype): a look in the span of an input whose recorded landing writes are named (`covered`) is not
  // stopped by a mark either: the live guard holds those writes to the recorded ones.
  const lookBeforeInput = b2 && (inputsUsed === 0 || covered) && Object.hasOwn(reads, step.op) && step.op === step.template?.op;
  // An input that carries a keyed entry and whose allowance names its landing's own writes is not stopped by them.
  const named = linked && Array.isArray(allowance) && Array.isArray(allowance[0]) && allowance[0].length > 0 && allowance[1] === 1;
  if (step.wrote === true || step.safety?.landingWrote && !named || step.safety?.sending || step.safety?.dialogAccepted
    || step.barrier?.kind === 'consequential' || writes !== 0 && !lookBeforeInput && !named) return 'recorded_write';
  if (step.gap || step.barrier || step.layer || !step.witness?.ok || step.witness.thin || step.witness.opened
    || step.wrote !== false || !step.safety || !step.template || step.template.op !== step.op) return 'unproved';
  const allowedKeys = sealed ? searchKeys : Object.hasOwn(reads, step.op) ? reads[step.op] : inputs[step.op];
  if (!Array.isArray(allowedKeys) || Object.keys(step.template).some(key => !allowedKeys.includes(key)
    && !(b2 && key === 'then' && warmThenClick(step)))) return 'unproved'; // B19: a then-look the route leaves out
  if (!b2 && [step.shapes?.before, step.shapes?.after, step.pin?.destShape].some(shape => shape?.pathShape?.includes(':id'))) return 'unproved';
  if (step.shapes?.before?.origin !== origin || step.shapes?.after?.origin !== origin
    || step.witness.page && step.witness.page.origin !== origin) return 'unproved';
  if (step.landed === 'pending' || (!isDeepStrictEqual(step.shapes.before, step.shapes.after) && step.landed !== true)) return 'unproved';
  if (!warmInput(step) && !sealed) return null;
  if (inputsUsed >= 4 || step.safety.writeObservable !== true) return 'unproved';
  if (allowance !== undefined && !(Array.isArray(allowance) && Array.isArray(allowance[0]) && (allowance[1] === 1 || allowance[1] === 0 && !sealed && allowance[0].length === 0))) return 'unproved';
  if (sealed) return step.landed === true && step.safety.formMethod !== 'nonGET' ? null : 'unproved';
  // B3 (prototype): a click that carries a keyed entry is repeated on the entry's whole link name, not on its phrase.
  if (step.op === 'clickPhrase' && (step.pin?.role !== 'link' || !linked && step.pin.nameRel !== 'equal'
    || step.pin.destShape?.origin !== origin || step.pin.windowTarget && step.pin.windowTarget !== '_self'
    || !linked && typeof step.template.phrase === 'string' && !warmLinkNameAllowed(step.template.phrase))) return 'unproved';
  // A whole-address slot grants destination authority. Only the builder's
  // structured, fixed-origin URL can be bound, then checked against a live link.
  if (step.op === 'navigate' && step.template.url?.$url?.origin !== origin) return 'unproved';
  return null;
}
export const warmStartOrigin = recipe => webOrigin(recipe.steps[0]?.shapes?.before?.origin);

// `b2: false` is release B's plan (no B2-2): the hosted service's teaching uses it (F1).
// B16 (prototype, family 20; attacks 15 and 15b): `moves` lists the looks whose recorded rows may have moved the view (rule
// set 10's test, src/apc-recipe.mjs mayMoveView). After its FIRST input a route sends no such look: the plan ends at the
// first one (`unproved`, why `look_moves`), so a route never scrolls a page its own input opened; the agent's own look
// does, as on any visit, and what the page writes then is the agent's visit, not the route's. No list: no look after the
// first input was recorded moving the view (or not asked: release B's plan, the hosted service's teaching).
export function warmPlan(recipe, anySiteWrites = {}, { b2 = true, linkNames = null, landing = null, finds = null, moves = undefined } = {}) {
  const origin = warmStartOrigin(recipe);
  const steps = [], names = new Set();
  let reason, inputsUsed = 0, covered = false, thenEnd = false;
  for (const [index, step] of recipe.steps.entries()) {
    const k = index + 1;
    // Rule set 10: a find the recipe keeps as a gap (its words are the task's) is a look the route sends itself, while it
    // has sent nothing, when the recording taught where in the task its words are and what it said. Any other gap ends
    // the plan, as before.
    if (b2 && inputsUsed === 0 && step.gap === 'find_sensitive' && Object.keys(step).length === 1 && k > 1 && findEntry(finds?.[k])) {
      steps.push({ k, step, find: finds[k] });
      continue;
    }
    reason = recordedStop(step, origin, Object.hasOwn(anySiteWrites, k) ? anySiteWrites[k] : 0, inputsUsed, b2,
      b2 && step.op === 'clickPhrase' && committedEntry(linkNames?.[k]), b2 && step.op === 'search' && warmSealedAddress(linkNames?.[k]),
      landing === null || typeof landing !== 'object' ? undefined : Object.hasOwn(landing, k) ? landing[k] : null, covered);
    if (reason) break;
    steps.push({ k, step });
    if (warmInput(step) || step.op === 'search') { inputsUsed++; covered = Array.isArray(landing?.[k]?.[0]) && landing[k][0].length > 0; }
    // B19: the plan ends after a click whose then-look it left out (what the teacher looked at next was in that look's view).
    if (b2 && warmThenClick(step)) { reason = 'unproved'; thenEnd = true; break; }
  }
  let why = thenEnd ? 'then_view' : null;
  if (b2 && Array.isArray(moves)) {
    const first = steps.findIndex(({ step }) => warmInput(step) || step.op === 'search');
    const cut = first < 0 ? -1 : steps.findIndex(({ k, step, find }, i) => i > first && !find && Object.hasOwn(reads, step.op)
      && moves.includes(k));
    if (cut >= 0) { steps.length = cut; reason = 'unproved'; why = 'look_moves'; }
  }
  for (const { step, find } of steps) if (!find) namesUsed(step, names);
  for (const slot of recipe.slots) if (names.has(slot.name) && slot.source) names.add(slot.source.slot);
  return { steps, slots: recipe.slots.filter(slot => names.has(slot.name)), reason, ...(why ? { why } : {}) };
}
// The worker alone sees the actual command operands. Only commitments and
// offsets cross the worker boundary. Unsupported slots invalidate the evidence.
export function taughtSlotSpans(plan, task, values, key) {
  if (typeof task !== 'string' || !task.length || task.length > 32_768 || !task.isWellFormed()) return null;
  const spans = {};
  for (const { name, kind, source } of plan.slots) {
    const value = values.get(name);
    if (kind !== 'identity' || source || !permittedValue(value)) return null;
    const span = spanOf(task, value, true);
    if (!span) return null;
    spans[name] = { ...span, commitment: warmSlotCommitment(value, key) };
  }
  return spans;
}

// Discovery and admission do a bounded slice for each operand. Neither pass
// searches the task for a value or accepts an offset supplied by the drive.
export function warmBindings(plan, task, spans, key) {
  if (!spans || typeof spans !== 'object' || Array.isArray(spans) || Object.keys(spans).length !== plan.slots.length) return null;
  const bindings = Object.create(null);
  for (const { name, kind, source } of plan.slots) {
    const span = Object.hasOwn(spans, name) && spans[name];
    if (kind !== 'identity' || source || !span || !completeSpan(task, span.start, span.end)) return null;
    const value = task.slice(span.start, span.end);
    if (!permittedValue(value) || warmSlotCommitment(value, key) !== span.commitment) return null;
    bindings[name] = value;
  }
  return bindings;
}
function bind(value, bindings) {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(child => bind(child, bindings));
  if (Object.hasOwn(value, '$slot')) return bindings[value.$slot];
  if (value.$url) {
    const spec = value.$url, url = new URL(spec.origin);
    url.pathname = spec.path.map(part => encodeURIComponent(bind(part, bindings))).join('/');
    for (const pair of spec.query) url.searchParams.append(bind(pair.key, bindings), bind(pair.value, bindings));
    if (spec.hash) url.hash = bind(spec.hash, bindings);
    return url.href;
  }
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, bind(child, bindings)]));
}
// B2-1 (with R3 and F6): the live link for a recorded click is found by its keyed commitments, not by the task's words:
// exactly one live link carries the name (case-folded), on the route's origin, opening in this tab, with the committed
// destination (the exact address, fragment included) and the committed previous and next link names (document order).
const fold = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
export const warmHref = value => { try { return new URL(value).href; } catch { return null; } };
const standalone = (task, digits) => new RegExp(`(?<![\\p{L}\\p{N}])${digits}(?![\\p{L}\\p{N}])`, 'u').test(task);
// R3(b): a number in a link's name must stand as its own word in the task.
export const warmNumbersHeld = (name, task) => typeof task === 'string'
  && [...String(name).matchAll(/\p{Nd}+/gu)].every(([digits]) => standalone(task, digits));
const committedEntry = entry => entry !== null && typeof entry === 'object' && !Array.isArray(entry)
  && ['name', 'destination', 'previous', 'next'].every(key => typeof entry[key] === 'string' && /^[0-9a-f]{64}$/u.test(entry[key]));
export function warmLinkEntry({ name, destination, previous, next }, key) {
  const entry = { name: warmLinkCommitment('name', name, key), destination: warmLinkCommitment('destination', warmHref(destination), key),
    previous: warmLinkCommitment('previous', previous ?? '', key), next: warmLinkCommitment('next', next ?? '', key) };
  return committedEntry(entry) ? entry : null;
}
function committedLink(state, task, origin, entry, key) {
  if (!committedEntry(entry) || !Buffer.isBuffer(key)) return null;
  const listed = Array.isArray(state.model?.links) ? state.model.links : [];
  const at = listed.flatMap((link, i) => typeof link?.phrase === 'string' && warmLinkCommitment('name', link.phrase, key) === entry.name ? [i] : []);
  if (at.length !== 1) return null;
  const link = listed[at[0]], name = link.phrase;
  if (listed.filter(other => fold(other?.phrase) === fold(name)).length !== 1) return null;
  const href = typeof link.href === 'string' ? link.href : null;
  if (!href || webOrigin(href) !== origin || !permittedDestination(href) || !warmLinkNameAllowed(name) || !warmNumbersHeld(name, task)
    || link.target !== undefined && !['', '_self'].includes(link.target)
    || warmLinkCommitment('destination', warmHref(href), key) !== entry.destination
    || warmLinkCommitment('previous', listed[at[0] - 1]?.phrase ?? '', key) !== entry.previous
    || warmLinkCommitment('next', listed[at[0] + 1]?.phrase ?? '', key) !== entry.next) return null;
  const elements = elementsOf({ model: state.model, startUrl: origin, task, identity: true });
  const rows = elements.filter(row => row.kind === 'link' && row.href === href && row.source?.label === name);
  if (rows.length !== 1 || rows[0].duplicate || stepClassOf({ op: 'CLICK', target: rows[0].i }, elements) !== 'navigate') return null;
  return { href, name };
}
// B3 (prototype): the one live link a keyed entry identifies, whatever the task says.
// B3 search (prototype): an address the route may open itself: the route's origin, no credentials, no action words.
export function warmAddressAllowed(href, origin) {
  try { const url = new URL(href); return url.origin === origin && !url.username && !url.password && permittedDestination(url.href); } catch { return false; }
}
export function warmTemplateSlots(template) { const names = new Set(); namesUsed(template, names); return names; }
// The opened sealed searches of a recording, by step number, and the slot names their values stand for (the search's own
// and any slot derived from one).
export function warmSealedSearches(recipe, linkNames, task, key) {
  const opened = new Map(), values = {};
  for (const [ordinal, sealed] of Object.entries(linkNames ?? {})) {
    const k = Number(ordinal), step = recipe.steps[k - 1];
    if (step?.op !== 'search' || !warmSealedAddress(sealed)) continue;
    const value = warmOpenAddress(sealed, task, key);
    if (!value || !warmAddressAllowed(value.address, warmStartOrigin(recipe))) continue;
    opened.set(k, value);
    Object.assign(values, value.slots);
  }
  const given = new Set(Object.keys(values));
  for (const slot of recipe.slots) if (slot.source && given.has(slot.source.slot)) given.add(slot.name);
  return { opened, values, given };
}
export const warmCommittedTarget = (state, task, origin, entry, key) => state?.model ? committedLink(state, task, origin, entry, key) : null;
// B3 (prototype): the slots whose only use is the whole phrase of link clicks that carry a keyed entry. Their value is
// read from the live link the entry identifies (and checked against the recorded slot digest), not from the task.
export function warmLinkBoundSlots(recipe, linkNames) {
  const uses = new Map();
  const use = name => uses.get(name) ?? uses.set(name, { clicks: [], other: false }).get(name);
  for (const [index, step] of recipe.steps.entries()) {
    const phrase = step.op === 'clickPhrase' && step.template?.phrase && typeof step.template.phrase.$slot === 'string'
      && Object.keys(step.template.phrase).length === 1 ? step.template.phrase.$slot : null;
    const rest = new Set();
    namesUsed(phrase ? { ...step, template: { ...step.template, phrase: null } } : step, rest);
    for (const name of rest) use(name).other = true;
    if (phrase) use(phrase).clicks.push(index + 1);
  }
  const bound = new Set();
  for (const slot of recipe.slots) {
    const found = uses.get(slot.name);
    if (slot.kind !== 'identity' || slot.source || !found || found.other || !found.clicks.length
      || recipe.slots.some(other => other.source?.slot === slot.name)
      || !found.clicks.every(k => committedEntry(linkNames?.[k]))) continue;
    bound.add(slot.name);
  }
  return bound;
}
export function listedTarget(command, state, task, origin, startUrl, link = null) {
  if (!state.model) return null;
  if (command.op === 'clickPhrase') {
    const target = link ? committedLink(state, task, origin, link.entry, link.key) : null;
    return target && target.name === command.phrase ? target : null;
  }
  const elements = elementsOf({ model: state.model, startUrl: origin, task, identity: true });
  const links = elements.filter(row => row.kind === 'link' && webOrigin(row.href) === origin && permittedDestination(row.href)
    && command.url === row.href
    && stepClassOf({ op: 'CLICK', target: row.i }, elements) === 'navigate');
  if (links.length !== 1 || links[0].duplicate || !warmLinkNameAllowed(links[0].source.label) || !literalIn(task, links[0].source.label)) return null;
  return { href: links[0].href, name: links[0].source.label };
}
export function bindWarmPlan(plan, bindings, task, state, origin, linkNames, key, late = new Set(), searches = new Map()) {
  const steps = [];
  let reason = plan.reason;
  for (const { k, step, find } of plan.steps) {
    // Rule set 10: the find's words are this visit's task's, cut at the recorded span and equal to the recorded words.
    if (find) {
      const text = completeSpan(task, find.start, find.end) ? task.slice(find.start, find.end) : null;
      if (!text || !permittedValue(text) || warmSlotCommitment(text, key) !== find.commitment) { reason = 'unproved'; break; }
      steps.push({ k, command: { op: 'find', text, ...(find.around !== undefined ? { around: find.around } : {}), show: false },
        find: { said: find.said, age: find.age, view: find.view } });
      continue;
    }
    // B3 search (prototype): a sealed search is sent as a navigation to its recorded landing address; nothing is typed.
    if (step.op === 'search') {
      const opened = searches.get(k);
      if (!opened) { reason = 'unproved'; break; }
      steps.push({ k, command: { op: 'navigate', url: opened.address }, target: { href: opened.address, name: '' }, address: true });
      continue;
    }
    const command = bind(step.template, bindings);
    // B3 (prototype): every link click is sent by the name of the live link its keyed entry identifies, found at
    // dispatch. `expect`: the phrase the task itself binds, when the recorded click was by the link's whole name.
    if (step.op === 'clickPhrase') {
      if (!committedEntry(linkNames?.[k])) { reason = 'unproved'; break; }
      const isLate = late.has(step.template?.phrase?.$slot);
      steps.push({ k, command: { op: 'clickPhrase', phrase: { $link: k } },
        ...(!isLate && step.pin?.nameRel === 'equal' && typeof command.phrase === 'string' ? { expect: command.phrase } : {}) });
      continue;
    }
    // B2-1: a click is repeated on the strength of last time's click (its keyed entry), not on the task naming it.
    if (commandMayContainBrokerRef(command)
      || command.op === 'find' && (!literalIn(task, command.text) || !permittedValue(command.text))
      || command.op === 'clickPhrase' && (!warmLinkNameAllowed(command.phrase) || !warmNumbersHeld(command.phrase, task)
        || !committedEntry(linkNames?.[k]))) {
      reason = 'unproved'; break;
    }
    // (attack 13, 13.2) every find a route sends is a look: show:false, so the owner neither brings its first hit into view
    // nor sends any input for it (without it, the owner scrolls a found hit into view by wheel input).
    if (command.op === 'find') command.show = false;
    let target;
    if (command.op === 'navigate') {
      target = listedTarget(command, state, task, origin);
      if (!target || warmSlotCommitment(target.name, key) !== linkNames?.[k]) { reason = 'unproved'; break; }
    }
    steps.push({ k, command, ...(target ? { target } : {}) });
  }
  return { steps, reason, ...(plan.why && steps.length === plan.steps.length ? { why: plan.why } : {}) };
}

// B2-4: one unbindable slot shortens the opening. The opening is cut before the first step that uses a slot (or a
// slot's source) the predicate does not accept; the steps before it, and their slots, stand.
export function warmOpening(recipe, plan, bindable) {
  const steps = [], names = new Set();
  for (const entry of plan.steps) {
    const used = new Set();
    namesUsed(entry.step, used);
    for (const slot of recipe.slots) if (used.has(slot.name) && slot.source) used.add(slot.source.slot);
    if ([...used].some(name => !bindable(name))) return { steps, slots: recipe.slots.filter(slot => names.has(slot.name)), reason: 'slots' };
    steps.push(entry);
    for (const name of used) names.add(name);
  }
  return { steps, slots: recipe.slots.filter(slot => names.has(slot.name)), reason: plan.reason, ...(plan.why ? { why: plan.why } : {}) };
}
// Teaching: the spans of the slots the opening up to the first unbindable slot uses.
export function taughtOpeningSpans(recipe, plan, task, values, key, linkBound = new Set()) {
  if (typeof task !== 'string' || !task.length || task.length > 32_768 || !task.isWellFormed()) return null;
  const spans = {};
  for (const { name, kind, source } of recipe.slots) {
    const value = values.get(name);
    if (kind !== 'identity' || source || !permittedValue(value)) continue;
    const span = spanOf(task, value, true);
    if (span) spans[name] = { ...span, commitment: warmSlotCommitment(value, key) };
  }
  const opening = warmOpening(recipe, plan, name => Object.hasOwn(spans, name) || linkBound.has(name));
  return Object.fromEntries(opening.slots.filter(({ name }) => Object.hasOwn(spans, name)).map(({ name }) => [name, spans[name]]));
}
