// WARM RECORDING (release A), R3: the pure part of making an automatic recording. Rows in; out, as plain fields that
// survive a thread boundary, `{ recipe, digest, warmSteps, slotRecorded, diagnostics }`. Nothing is returned by
// object identity (the builder's WeakMaps are read here and copied out). No IO, no store, no clock of its own.
import { isDeepStrictEqual } from 'node:util';
import { taughtOpeningSpans, taughtSlotSpans, warmAddressAllowed, warmFindSpan, warmHref, warmInput, warmLinkBoundSlots, warmLinkEntry, warmLinkNameAllowed, warmNumbersHeld, warmPlan, warmStartOrigin, warmTemplateSlots } from './pure/warm-route-plan.mjs';
import { warmFindStep, warmFindView, warmSaidCommitment, warmSealAddress, warmSlotCommitment, warmWriteCommitment } from './apc-warm-route-store.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { isHosted } from './apc-hosted.mjs';
import { isMainThread, workerData } from 'node:worker_threads';
import { buildRecipes, validateRecipe, recipeSlotRecorded } from './apc-recipe.mjs';

// The builder's own named refusal reasons (ported from build/warm-route 55ad4cb13, WARM_BUILD_REASONS): a reason the
// builder names is reported as itself; anything else is `other`, so no exception text ever reaches a report.
export const RECORDING_BUILD_REASONS = Object.freeze([
  'records', 'shape_key', 'record', 'discard_op', 'parameters', 'wall', 'uncertain_act',
  'unstable_revision', 'finish_uncertain', 'budget_prompted', 'unrecovered_read',
  'bounds', 'address', 'literal_scan', 'unsupported_then', 'credential_echo', 'slot_bound',
  'template', 'unsupported_op', 'step_bound', 'effect_schema', 'empty', 'missing_place',
  'schema', 'byte_bound', 'slot_schema', 'place_schema', 'slot_kind', 'url_schema', 'step_schema',
  'phrase_slot', 'op_schema', 'barrier', 'witness_schema', 'indices', 'version', 'barrier_position',
  'barrier_bound', 'provenance_schema', 'broker_ref', 'digest',
]);
export const recordingBuildReason = reason => RECORDING_BUILD_REASONS.includes(reason) ? reason : 'other';

const toBuffer = value => Buffer.isBuffer(value) ? value : value instanceof Uint8Array ? Buffer.from(value)
  : Array.isArray(value) ? Buffer.from(value) : null;

// B2-1 with R1, R3 and R5: a recorded link click is taught (its keyed entry stored at its step number) only when it was a
// plain page-to-page link on the route's origin, in this tab, whose own window was observable and wrote nothing, whose
// landing was its own destination (no redirect) and differs from the page it was clicked on, listed once on that page's
// own most recent look, whose name is allowed and holds no number the task does not hold. At most four are taught.
function taughtClicks(recipe, clicks, task, key) {
  const out = {};
  if (!clicks || typeof task !== 'string') return out;
  const origin = warmStartOrigin(recipe);
  const strip = href => { const at = warmHref(href); return at && at.split('#')[0]; };
  for (const [k, click] of [...clicks].sort(([a], [b]) => a - b)) {
    if (Object.keys(out).length >= 4) break;
    const step = recipe.steps[k - 1];
    if (step?.op !== 'clickPhrase' || step.template?.phrase !== click.name && typeof step.template?.phrase?.$slot !== 'string' || step.pin?.role !== 'link'
      || typeof click.name !== 'string' || step.pin.windowTarget && step.pin.windowTarget !== '_self' || step.wrote !== false || step.safety?.writeObservable !== true
      || !origin || step.pin.destShape?.origin !== origin || step.shapes?.before?.origin !== origin) continue;
    const destination = warmHref(click.destination);
    if (!destination || new URL(destination).origin !== origin || warmHref(click.landing) !== destination
      || strip(destination) === strip(click.page) || !isDeepStrictEqual(step.shapes.after, step.pin.destShape)) continue;
    // B3 (prototype): two pages of one shape (`/:id/` to `/:id/`) are told apart by the exact destination the entry
    // commits to and the replay's exact-landing check, no longer excluded.
    if (!Array.isArray(click.links)) continue;
    const fold = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    // B3 (prototype): the clicked link is the one listed link that leads to the click's own destination and whose name is
    // the phrase (or, for a click by part of a name, holds it). The entry commits to that link's WHOLE name.
    const part = fold(click.name);
    const led = click.links.filter(link => typeof link?.phrase === 'string' && warmHref(link.href) === destination
      && (link.phrase === click.name || step.pin.nameRel !== 'equal' && part.length >= 2 && fold(link.phrase).includes(part)));
    const whole = [...new Set(led.map(link => link.phrase))];
    if (whole.length !== 1) continue;
    const name = whole[0];
    if (!warmLinkNameAllowed(name) || !warmNumbersHeld(name, task)) continue;
    if (click.links.filter(link => fold(link.phrase) === fold(name)).length !== 1) continue;
    const at = click.links.findIndex(link => link.phrase === name);
    if (at < 0 || warmHref(click.links[at].href) !== destination) continue;
    const entry = warmLinkEntry({ name, destination, previous: click.links[at - 1]?.phrase, next: click.links[at + 1]?.phrase }, key);
    if (entry) out[k] = entry;
  }
  return out;
}

// B3 search (prototype): a recorded site search is taught (its landing address and typed words sealed under the task,
// at its step number) only when it had no barrier, its own window was observable and wrote nothing (so the page moved by
// a GET), it landed on the route's origin on another address than the page it was typed on, and that address carries no
// credentials or action words. At most two.
function taughtSearches(recipe, searches, values, task, key) {
  const out = {};
  if (!searches || typeof task !== 'string') return out;
  const origin = warmStartOrigin(recipe);
  const strip = href => { const at = warmHref(href); return at && at.split('#')[0]; };
  for (const [k, search] of [...searches].sort(([a], [b]) => a - b)) {
    if (Object.keys(out).length >= 2) break;
    const step = recipe.steps[k - 1];
    if (step?.op !== 'search' || step.barrier || step.gap || step.layer || step.wrote !== false || step.safety?.writeObservable !== true
      || step.safety.formMethod === 'nonGET' || step.landed !== true || !origin
      || step.shapes?.before?.origin !== origin || step.shapes?.after?.origin !== origin) continue;
    const landing = warmHref(search.landing);
    if (!landing || landing.length > 2000 || !warmAddressAllowed(landing, origin) || strip(landing) === strip(search.page)) continue;
    const slots = {};
    let whole = true;
    for (const name of warmTemplateSlots(step.template)) {
      const value = values.get(name);
      if (typeof value !== 'string' || !value.length || value.length > 256) { whole = false; break; }
      slots[name] = value;
    }
    if (!whole) continue;
    const sealed = warmSealAddress({ address: landing, slots }, task, key);
    if (sealed) out[k] = sealed;
  }
  return out;
}

// Rule set 10: a find of its own that the recipe keeps as a gap (its words are the task's) is taught, at most four, when
// its words are a literal span of the task with whole-word edges and are words a route may send (no personal data, no
// long number, no address): where in the task they are (start, end, the keyed commitment of the words; never the words)
// and the keyed commitment of what its reply said. Any other find stays a gap and ends the route there, as before.
// (placing look) and the keyed commitment of the placements stated on its page before it (view): unknown, not taught.
function taughtFinds(recipe, finds, task, key) {
  const out = {};
  if (!finds || typeof task !== 'string') return out;
  for (const [k, find] of [...finds].sort(([a], [b]) => a - b)) {
    if (Object.keys(out).length >= 4) break;
    if (!warmFindStep(recipe.steps[k - 1]) || typeof find?.said !== 'string' || !/^[0-9a-f]{32}$/u.test(find.said)
      || !Number.isSafeInteger(find.age) || find.age < 0 || find.age > 20_000 || find.age % 250 !== 0
      || find.around !== undefined && !(Number.isSafeInteger(find.around) && find.around >= 0 && find.around <= 2000)) continue;
    const span = warmFindSpan(task, find.text), view = Array.isArray(find.placed) ? warmFindView(find.placed, key) : null;
    if (!span || !view) continue;
    out[k] = { ...span, commitment: warmSlotCommitment(find.text, key), said: find.said, age: find.age, view, ...(find.around !== undefined ? { around: find.around } : {}) };
  }
  return out;
}

/**
 * rows: the episode's rows (objects, or the recorder's JSON snapshots).
 * options: { shapeKey, recordedAt, protectedDigests?: iterable, protectedKey?, withheld?: number[] }
 *   withheld: row indices whose write window is not clean (the recorder's attribution); `-1` marks the entry's own.
 */
export function buildRecordingJob(rows, { shapeKey, recordedAt, protectedDigests = [], protectedKey, withheld = [], landings = null, task, times = null } = {}) {
  const diagnostics = [];
  const none = reason => ({ recipe: null, digest: null, warmSteps: null, slotRecorded: null, diagnostics: [...diagnostics, { reason }] });
  if (!Array.isArray(rows)) return none('records');
  const held = new Set(Array.isArray(withheld) ? withheld : []);
  const replied = new WeakMap();
  let inputs;
  try {
    inputs = rows.map((row, index) => {
      const input = typeof row === 'string' ? JSON.parse(row) : structuredClone(row);
      if (held.has(index)) input.warmWindowClean = false;
      // B3 rule set 3 (strict): the recorder's allowance for an act row: [0 writes tolerated, chain 1 | 0 | 2].
      const allowance = landings && typeof landings === 'object' && Object.hasOwn(landings, index) ? landings[index] : null;
      // Rule set 10, attack 13c (13c.2): when the row replied (the recorder's times, beside the rows), for a find's page
      // age, kept beside the parsed row too (a WeakMap): a field on the row would enter what the recipe is built from
      // and change its bytes. Never on the hosted service, where no find is taught.
      const at = times && typeof times === 'object' && Object.hasOwn(times, index) ? times[index] : null;
      if (Number.isFinite(at) && !(isHosted() || (!isMainThread && workerData?.hosted === true))) replied.set(input, at);
      if (Array.isArray(allowance) && allowance.length === 2 && Array.isArray(allowance[0]) && allowance[0].length <= 32
        && allowance[0].every(id => typeof id === 'string' && id) && [0, 1, 2].includes(allowance[1])) input.warmLanding = [[...allowance[0]], allowance[1]];
      else delete input.warmLanding;
      return input;
    });
  } catch { return none('record'); }
  const warmSteps = new WeakMap(), warmLanding = new WeakMap(), warmLooks = new WeakMap(), warmMoves = new WeakMap();
  const key = toBuffer(protectedKey);
  const evidence = new WeakMap(), storeKey = toBuffer(shapeKey);
  // B2 (B2-1 link entries, B2-4 the shortened opening) never runs on the hosted service: there the teaching is release B's.
  const hosted = isHosted() || (!isMainThread && workerData?.hosted === true);
  // The slots a replay gets elsewhere than from the task: a keyed link's own name, a sealed search's own words (and slots derived from them).
  const givenSlots = (recipe, linkNames) => {
    const given = warmLinkBoundSlots(recipe, linkNames);
    for (const [k, value] of Object.entries(linkNames)) if (typeof value === 'string' && value.startsWith('u1.') && recipe.steps[Number(k) - 1]?.op === 'search')
      for (const name of warmTemplateSlots(recipe.steps[Number(k) - 1].template)) given.add(name);
    for (const slot of recipe.slots) if (slot.source && given.has(slot.source.slot)) given.add(slot.name);
    return given;
  };
  const teachRoute = (recipe, values, names, clicks, searches, findRows) => {
    const blocked = { ...warmSteps.get(recipe), ...(held.has(-1) ? { 1: 1 } : {}) };
    // F1: on the hosted service nothing of B2 runs: release B's plan and release B's name rule, byte for byte.
    const linkNames = Object.fromEntries([...names].filter(([, name]) => warmLinkNameAllowed(name, { b2: !hosted }))
      .map(([k, name]) => [k, warmSlotCommitment(name, storeKey)]));
    if (!hosted) Object.assign(linkNames, taughtClicks(recipe, clicks, task, storeKey), taughtSearches(recipe, searches, values, task, storeKey));
    // B3 (prototype): the plan and the opening know which clicks carry a keyed entry.
    // B3 rule set 3: and what each input's landing was recorded to do (kept only for the steps a route may send).
    // A link click or a navigation is repeated only when it landed by one request, no redirect (or none, in the same
    // document). A sealed search is replayed as a navigation to its landing address, so it is taught only when that address
    // is the form's own request (one request, no redirect): an address a redirect chose (a stored result, a one-time token)
    // is the server's of that moment, not the search's (attack 4, item 11).
    const landing = hosted ? null : Object.fromEntries(Object.entries(warmLanding.get(recipe) ?? {}).flatMap(([k, value]) => {
      if (!Object.hasOwn(linkNames, k) || !Array.isArray(value) || !Array.isArray(value[0])) return [];
      // rule set 4 (prototype): where the landing's own writes went, as keyed digests only (sorted: a multiset).
      // rule set 5: a place on another site than the route's START site is committed by its address and path only. The
      // START origin, as the replay judges it (attack 6, 6.3): recipe.origin is where the recording FINISHED.
      const writes = value[0].map(id => warmWriteCommitment(id, storeKey, siteOfAddress(warmStartOrigin(recipe)))).sort();
      if (writes.some(id => id === null) || writes.length > 0 && value[1] === 0) return [];
      if (recipe.steps[Number(k) - 1]?.op === 'search') return value[1] === 1 ? [[k, [writes, 1]]] : [];
      return value[1] === 2 ? [] : [[k, [writes, value[1]]]];
    }));
    // Rule set 10: the finds the plan sends itself (before its first input); only those are kept.
    const found = hosted ? {} : taughtFinds(recipe, findRows, task, storeKey);
    // B16 (prototype, family 20): the looks whose recorded rows may have moved the view; the plan ends at the first one
    // after its first input (warmPlan), and the list is kept with the route so a replay ends where this plan does.
    const moved = hosted ? null : warmMoves.get(recipe) ?? [];
    const plan = warmPlan(recipe, blocked, { b2: !hosted, ...(hosted ? {} : { linkNames, landing, finds: found, moves: moved }) });
    // Rule set 8: what each look said that the plan replays before an input (the last input's own later looks are the
    // caller's to read). A look whose reply could not be committed carries none, and a route stops at it.
    const acts = ({ step }) => warmInput(step) || step.op === 'search';
    const said = warmLooks.get(recipe) ?? {};
    const looks = hosted ? null : Object.fromEntries(plan.steps.slice(0, Math.max(plan.steps.findLastIndex(acts), 0))
      .flatMap(entry => !acts(entry) && !entry.find && typeof said[entry.k] === 'string' ? [[entry.k, said[entry.k]]] : []));
    // Rule set 10: the finds the plan sends itself before its first input (an input follows each); only those are kept.
    const finds = Object.fromEntries(plan.steps.slice(0, Math.max(plan.steps.findIndex(acts), 0)).filter(entry => entry.find).map(entry => [entry.k, found[entry.k]]));
    // B16: kept only when a look after the plan's first input moved the view (the replay's plan ends at the first of them).
    const firstInput = plan.steps.find(acts)?.k ?? Infinity;
    const moves = hosted ? [] : moved.filter(k => k > firstInput);
    evidence.set(recipe, { slotSpans: hosted ? taughtSlotSpans(plan, task, values, storeKey) : taughtOpeningSpans(recipe, plan, task, values, storeKey, givenSlots(recipe, linkNames)),
      linkNames, ...(hosted ? {} : { rules: 6, landing, looks, ...(Object.keys(finds).length ? { finds } : {}), ...(moves.length ? { moves } : {}) }) });
  };
  const result = buildRecipes(inputs, { recordedAt, shapeKey: storeKey, warmSteps, ...(hosted ? {} : { warmLanding, warmLooks, warmMoves, warmFinds: true, warmReplied: replied, warmLookSaid: (reply, command) => warmSaidCommitment(command, reply, storeKey) }), ...(task ? { teachRoute } : {}),
    ...(key ? { protectedKey: key, protectedDigests: new Set(protectedDigests) } : {}) });
  for (const entry of result.diagnostics) diagnostics.push({ reason: recordingBuildReason(entry?.reason) });
  if (result.diagnostics.some(entry => entry?.reason === 'credential_echo')) return { recipe: null, digest: null, warmSteps: null, slotRecorded: null, diagnostics };
  for (const recipe of result.recipes) {
    if (!validateRecipe(recipe).ok) { diagnostics.push({ reason: 'schema' }); continue; }
    const steps = { ...(warmSteps.get(recipe) ?? Object.fromEntries(recipe.steps.map((_, i) => [i + 1, 1]))) };
    // The entry navigation's own window, when it was not clean, blocks the first step (the branch's `-1`).
    if (held.has(-1)) steps[1] = 1;
    return { recipe: structuredClone(recipe), ...evidence.get(recipe), digest: recipe.recordDigest, warmSteps: steps,
      slotRecorded: recipeSlotRecorded.has(recipe) ? { ...recipeSlotRecorded.get(recipe) } : null, diagnostics };
  }
  return { recipe: null, digest: null, warmSteps: null, slotRecorded: null, diagnostics: diagnostics.length ? diagnostics : [{ reason: 'empty' }] };
}
