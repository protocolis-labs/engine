// Owner-private automatic replay. The owner binds the registered task, selects
// commands, holds the durable claim, and counts matched steps and inputs.
import { randomUUID, createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { actedAnywhere, checkStep, projectWitness, recipeLocationMatches } from './apc-recipe-replay.mjs';
import { RECORDING_BUILD_REASONS } from './apc-recipe-build-job.mjs';
import { recipePageBlocked, recipePageUnsettled } from './apc-recipe-page-state.mjs';
import { bindRecipePinShapeKey } from './apc-recipe-runtime.mjs';
import { recipeSlotDigests } from './apc-recipe-slot-shapes.mjs';
import { warmFindView, warmLandingKey, warmPrincipalCommitment, warmSaidCommitment, warmTaskFingerprint, warmWriteCommitment } from './apc-warm-route-store.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { bindWarmPlan, listedTarget, warmAddressAllowed, warmBindings, warmCommittedTarget, warmInput, warmLinkBoundSlots, warmOpening, warmPlan, warmSealedSearches, warmStartOrigin, warmThenClick, webOrigin } from './pure/warm-route-plan.mjs';

// The journal accepts protocol words only, even if a store or future caller
// returns a diagnostic containing a path, task, exception or other private text.
export const WARM_ROUTE_REASONS = Object.freeze([
  'no_rows', 'no_evidence', 'not_unique', 'start', 'no_prefix', 'spent', 'not_eligible', 'task_differs',
  'store', 'key', 'write', 'unobservable', 'credential', 'literal', 'gap', 'discard',
  'delivery', 'session', 'changed', 'assisted', 'corrected', 'no_recipe', 'validation_rejected', ...RECORDING_BUILD_REASONS,
  'unavailable', 'candidate', 'candidate_expired', 'candidate_changed', 'task_used', 'recording', 'slots', 'expired', 'claim',
  'access', 'recorded_write', 'unproved', 'offsite', 'timeout', 'coverage', 'uncertain', 'completed', 'invalidated', 'other',
  // B2-5: discovery names the key that failed.
  'landing', 'no_landing',
]);
export const warmRouteReason = value => WARM_ROUTE_REASONS.includes(value) ? value : 'other';

const refuse = reason => ({ ok: false, acted: false, code: 'warm_route_stopped', reason });
const taskKey = (request, state) => state.taskId ?? createHash('sha256').update(request.task).digest('hex');
const identityFields = ['taskId', 'holderEpoch', 'invocationId', 'accountId', 'browserIdentity', 'custodyGeneration'];
const identityChanged = (left, right) => identityFields.some(key => left[key] !== right[key]);
const changedDocument = (left, right) => left.kernelEpoch !== right.kernelEpoch || left.documentGeneration !== right.documentGeneration;
// R4 (B2; replaces B2-3): the replay guard. The observer's new counter (`routeWrites`, Automatic only) splits what
// `sequence` counts: a cross-site document (form or navigation) POST stops a route as `changed` and does not retire it;
// every other write `sequence` counts is a write to the site the page is on, which during a route is the route's own
// site (any other landing stops the route as offsite): it stops the route and retires the recording. Other sites'
// background writes stop a route only inside a click's own window (from preDispatch to after), as `changed`. A state
// without the counter (a scripted one) has no cross-site documents apart: every `sequence` write is the site's.
// Preflights (OPTIONS) are never counted by it. `sequence` and `anySiteWrites` keep their meaning everywhere else.
const routeCount = (state, part) => {
  const value = state?.routeWrites?.[part];
  return Number.isSafeInteger(value) ? value : null;
};
const foreignDocuments = state => routeCount(state, 'foreignDocument') ?? 0;
const delta = (left, right, read) => {
  const a = read(left), b = read(right);
  return Number.isSafeInteger(a) && Number.isSafeInteger(b) ? b - a : 0;
};
const siteWrites = (left, right) => delta(left, right, s => Number.isSafeInteger(s?.sequence) ? s.sequence - foreignDocuments(s) : null) > 0;
const foreignDocumentWrote = (left, right) => delta(left, right, foreignDocuments) > 0;
const anyWrites = state => routeCount(state, 'any') ?? (Number.isSafeInteger(state?.anySiteWrites) ? state.anySiteWrites : null);
// B3: the one thing a route tolerates, and only before its first input (it has sent nothing): every write (any site)
// between the two states was the page's own (the observer's strict split: not an act's, in a committed document), and
// all of them were made in `document`. Their number, or null when a counter is unreadable, an act wrote, an own write
// was counted in any other document, or the counts do not add up.
// B3 (prototype; attack finding 7): the main-frame document requests between two snapshots. 'one': a single request,
// to `href`, that no redirect led to. 'same_document': none, in a document that did not change. Anything else is named.
function navChain(left, right, href) {
  const from = left?.routeWrites?.navCount, to = right?.routeWrites?.navCount, navs = right?.routeWrites?.navs;
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || !Array.isArray(navs) || to < from) return 'unread';
  const mine = navs.filter(row => Number.isSafeInteger(row?.n) && row.n > from);
  if (mine.length !== to - from) return 'unread';
  if (mine.length === 0) return left.documentGeneration === right.documentGeneration ? 'same_document' : 'unwitnessed';
  if (mine.length > 1 || mine[0].hop !== false || typeof mine[0].url !== 'string') return 'redirect';
  return bareAddress(mine[0].url) === bareAddress(href) ? 'one' : 'request_elsewhere';
}
const routeOwn = state => { const value = state?.routeWrites?.ownByGeneration; return value && typeof value === 'object' ? value : null; };
const ownCount = (left, right, document) => {
  const a = routeCount(left, 'anyAct'), b = routeCount(right, 'anyAct'), was = routeOwn(left), now = routeOwn(right);
  if (a === null || b === null || a !== b || !was || !now || !Number.isSafeInteger(document)) return null;
  let grown = 0;
  for (const [generation, count] of Object.entries(now)) {
    const more = count - (was[generation] ?? 0);
    if (more < 0 || more > 0 && Number(generation) !== document) return null;
    grown += more;
  }
  return grown === delta(left, right, anyWrites) ? grown : null;
};
const bareAddress = value => { try { const url = new URL(value); url.hash = ''; return url.href; } catch { return null; } };
const counterReset = (left, right) => ['sequence', 'anySiteWrites'].some(key => right?.[key] < left?.[key]);
const blocked = state => recipePageBlocked(state) || !Array.isArray(state.layers)
  || state.layers.some(layer => !layer || layer.kind === 'consent' || layer.modal || layer.blocking);
const visibility = state => state.observable === true && [state.sequence, state.anySiteWrites].every(n => Number.isSafeInteger(n) && n >= 0);
function pageProblem(state) {
  if (!state || !visibility(state)) return 'coverage';
  if (blocked(state)) return 'access';
  if (!webOrigin(state.url) || state.navigationPending !== false || recipePageUnsettled(state)
    || state.kernelEpoch == null || state.documentGeneration == null) return 'changed';
  return null;
}
function validStart(request, state, recipe) {
  const requested = webOrigin(request.startUrl), origin = warmStartOrigin(recipe);
  return !!requested && webOrigin(state.requestedUrl) === requested && siteOfAddress(requested) === siteOfAddress(origin)
    && webOrigin(state.startLandedUrl ?? state.url) === origin && webOrigin(state.url) === origin;
}
function exactLanding(recorded, state, key) {
  return !!recorded && recorded === warmLandingKey(state.url, key)
    && recorded === warmLandingKey(state.startLandedUrl, key);
}
function samePrincipal(taught, state, key) {
  if (!state) return false;
  const principal = state.sitePrincipal;
  if (taught == null) return principal == null || principal === '';
  return warmPrincipalCommitment(principal, key) === taught;
}
const stampView = state => Object.fromEntries([...identityFields, 'kernelEpoch', 'documentGeneration', 'url', 'sequence', 'anySiteWrites', 'routeWrites']
  .map(key => [key, key === 'routeWrites' && state[key] ? { ...state[key] } : state[key]]));
function exactCommand(command, step, token) {
  if (!step || command?.warm?.run !== token || command.warm.k !== step.k || Object.keys(command.warm).length !== 2) return false;
  // Correlation and owner transport metadata never select an action. All other
  // fields, including nested operations and positional picks, must match.
  const actual = Object.fromEntries(Object.entries(command).filter(([key]) => !['warm', 'id', 'invocationId', 'consumerId', 'lease'].includes(key)));
  return isDeepStrictEqual(actual, step.command);
}
// Rule set 10: a find the route sends itself kept no shapes in the recipe (its step is a gap). It left the page where it
// was, so it ran on the page the next recorded step starts on.
const shapeBefore = (recipe, index) => recipe.steps[index]?.shapes?.before ?? recipe.steps.slice(index + 1).find(step => step?.shapes)?.shapes.before ?? null;
// What a find the route sent itself returned, handed to whoever goes on (the page's words, its counts and the words sought;
// nothing the engine adds around a reply).
// (attack 13) the same keys its commitment covers; never the view's (a route's find never scrolls: no onScreen, no shown).
const FOUND = ['found', 'matches', 'complete', 'hits', 'omitted', 'hidden', 'hiddenTruncated', 'scope', 'under', 'count'];
const foundReply = (command, reply) => ({ op: 'find', text: command.text, ok: true,
  ...Object.fromEntries(FOUND.filter(key => reply?.[key] !== undefined).map(key => [key, structuredClone(reply[key])])) });
function suffix(run, stop, end) {
  const k = stop?.k ?? run.matched + 1;
  if (!stop) return 'The recorded route ended here. Continue from the current page.';
  switch (stop.reason) {
    case 'write': {
      const when = stop.during ? `during step ${k}` : end ? 'after the last step' : `before step ${k}`;
      return `APC observed an unexpected write ${when}. The route stopped and this recording was retired from automatic use.`;
    }
    case 'offsite': return stop.during ? `Step ${k} reached another site. The route stopped and this recording was retired from automatic use.`
      : 'The live page left the site. The route stopped and this recording was retired from automatic use.';
    case 'recorded_write': return `Stopped before step ${k}. It recorded a write or requires a fresh decision.`;
    case 'access': return stop.during ? `Step ${k} reached a sign-in or access check. The route stopped there.`
      : `Stopped before step ${k} at a sign-in or access check.`;
    case 'timeout': return `Stopped before step ${k}. The time limit was reached.`;
    case 'session': return `Stopped before step ${k}. The active task or session changed.`;
    case 'coverage': return `Stopped before step ${k}. APC lost visibility into page activity.`;
    case 'changed': return run.observed === 'write' ? `A write to another site was observed after an input the route sent. The route stopped.`
      : run.observed === 'landing_write' ? `The page the route landed on wrote something its recording did not. The route stopped and this recording was ${run.again ? 'set aside: a later visit can record the task again' : 'retired from automatic use'}.`
      : stop.during ? `Step ${k} began, but its result differed from the recording. The route stopped.`
      : `Stopped before step ${k}. The live page differed from the recording.`;
    case 'uncertain': return `Step ${k} began. APC could not verify its outcome and stopped the route.`;
    default: return `Stopped before step ${k}. APC could not verify that step for this task.`;
  }
}
// B3 (prototype): a click whose phrase is bound late, and the live link its entry identifies when that link's name
// digests to the recorded slot value.
const lateLink = command => command?.op === 'clickPhrase' && command.phrase !== null && typeof command.phrase === 'object';
// B3 (prototype): the live link a click step's keyed entry identifies (name, destination and both neighbours committed).
// A click recorded by the link's whole name must also agree with the phrase the task binds (`expect`), or, when the
// task does not hold it, with the recorded slot's digest. A click recorded by part of a name has the entry alone.
function lateTarget(recipe, entry, state, task, origin, linkNames, recordedSlots, key) {
  const k = entry?.k, step = recipe.steps[k - 1], slot = step?.template?.phrase?.$slot;
  const target = warmCommittedTarget(state, task, origin, linkNames?.[k], key);
  if (!target) return null;
  if (typeof entry.expect === 'string') return target.name === entry.expect ? { ...target, digests: {} } : null;
  if (typeof slot !== 'string') return step?.pin?.nameRel === 'equal' ? null : { ...target, digests: {} };
  const recorded = recordedSlots?.[slot];
  if (step.pin?.nameRel === 'equal') {
    const digest = recipeSlotDigests([{ name: slot, kind: 'identity' }], { [slot]: target.name }, key);
    if (!digest[slot] || digest[slot] !== recorded) return null;
  }
  return { ...target, slot, digests: typeof recorded === 'string' ? { [slot]: recorded } : {} };
}
function prepareOpening(recording, state, task, key) {
  const { recipe } = recording, origin = warmStartOrigin(recipe);
  if (!recording.slotSpans || typeof recording.slotSpans !== 'object') return { refusal: 'slots' };
  // B2-4: the opening runs up to the first step whose slot was not taught.
  // B3 (prototype): a slot that is only the phrase of keyed link clicks, and that the task does not hold, is bound late
  // from the live link (its recorded digest must exist to check it against).
  const linkBound = warmLinkBoundSlots(recipe, recording.linkNames);
  const late = new Set([...linkBound].filter(name => !Object.hasOwn(recording.slotSpans, name) && Object.hasOwn(recording.recordedSlots ?? {}, name)));
  // B3 search (prototype): a sealed search opens with this exact task only; its words (and slots derived from them) are
  // given by it, not by the task.
  const searches = warmSealedSearches(recipe, recording.linkNames, task, key);
  const whole = warmOpening(recipe, warmPlan(recipe, recording.anySiteWrites, { linkNames: recording.linkNames, landing: recording.landing ?? {}, finds: recording.finds ?? null,
    moves: recording.moves }),
    name => Object.hasOwn(recording.slotSpans, name) || late.has(name) || searches.given.has(name));
  const plan = { ...whole, slots: whole.slots.filter(({ name }) => !late.has(name) && !searches.given.has(name)) };
  const spans = Object.fromEntries(plan.slots.map(({ name }) => [name, recording.slotSpans[name]]));
  const taskBindings = warmBindings(plan, task, spans, key);
  if (!taskBindings) return { refusal: 'slots' };
  const bindings = { ...taskBindings, ...searches.values };
  let digests;
  try { digests = recipeSlotDigests(whole.slots.filter(({ name }) => !late.has(name)), bindings, key); } catch { return { refusal: 'slots' }; }
  if (plan.slots.some(({ name }) => !Object.hasOwn(recording.recordedSlots ?? {}, name)
    || recording.recordedSlots[name] !== digests[name])) return { refusal: 'slots' };
  if (!recipeLocationMatches(state.url, recipe.steps[0]?.shapes?.before, key, digests)) return { refusal: 'start' };
  let opening = bindWarmPlan(plan, bindings, task, state, origin, recording.linkNames, key, late, searches.opened);
  // A sealed address that is not on the route's origin, or does not have the recorded landing's shape, ends the opening.
  const off = opening.steps.findIndex(entry => entry.address && !(warmAddressAllowed(entry.target.href, origin)
    && recipeLocationMatches(entry.target.href, recipe.steps[entry.k - 1].shapes.after, key, digests)));
  if (off >= 0) opening = { steps: opening.steps.slice(0, off), reason: 'unproved' };
  const first = opening.steps.find(({ command }) => warmInput(command));
  if (!first) return { refusal: 'no_prefix', plan: opening };
  const target = first.address ? first.target : lateLink(first.command) ? lateTarget(recipe, first, state, task, origin, recording.linkNames, recording.recordedSlots, key)
    : listedTarget(first.command, state, task, origin, undefined, { entry: recording.linkNames?.[first.k], key });
  if (!target || first.command.op === 'clickPhrase' && !recipeLocationMatches(target.href, recipe.steps[first.k - 1].pin.destShape, key, digests))
    return { refusal: 'no_prefix', plan: { steps: opening.steps.slice(0, first.k - 1), reason: 'unproved' } };
  return { ...opening, digests };
}

export function createWarmRouteOwner({ store, mode = 'off', now = Date.now, ttlMs = 5000, runMs = Math.max(ttlMs, 30_000), requireCandidate = false, stateAtDispatch = null, journal = null } = {}) {
  let current = null, candidate = null, spent = null, generation = 0, admitting = false;
  const enabled = () => (typeof mode === 'function' ? mode() : mode) === 'always';
  function dispatchState() { try { return stateAtDispatch?.(); } catch { return null; } }
  function matchesDispatchPrincipal(taught, key) {
    // A configured reader must return a snapshot, even when the account field is absent.
    return stateAtDispatch ? samePrincipal(taught, dispatchState(), key) : taught == null;
  }
  function retainsPrincipal(run, state) {
    if (!samePrincipal(run.principalCommitment, state, run.shapeKey)) {
      run.principalChanged = true;
      run.unresolved = true;
    }
    return !run.principalChanged;
  }
  const wants = (request, state) => enabled() && state?.registration?.by === 'drive' && state.registration.task === request?.task
    && typeof request.task === 'string' && request.task.length > 0 && request.task.length <= 32_768
    && !pageProblem(state) && (!Object.hasOwn(state, 'task') || state.task === request.task);
  function record(row, sink = journal) {
    if (!sink || !enabled()) return;
    try { Promise.resolve(sink(row)).catch(() => {}); } catch { /* Diagnostics cannot change a route decision. */ }
  }
  function refuseAdmission(reason) {
    record({ stage: 'admit', outcome: 'refused', reason: warmRouteReason(reason) });
    return refuse(reason);
  }
  function receipt(run, reason, duringStep) {
    const pendingInput = run.pending?.dispatched && warmInput(run.steps[run.matched].command);
    return { stop: warmRouteReason(reason), duringStep, matched: run.matched,
      inputs: run.inputs + (pendingInput ? 1 : 0), confirmed: run.confirmed,
      // (attack 10, E4) a retirement leaves the outcome open only when the route may have sent something: with no input
      // sent and none pending, there is no outcome to be unsure of (the recording is retired all the same), and the
      // visit goes on. Anything uncertain stays open whatever was counted, and whatever stop is named in the end
      // (attack 10b: `run.uncertain` is set where the doubt arises and never cleared).
      unresolved: !!(pendingInput || run.unresolved || !run.finished
        || run.retired && run.quiet !== true && (run.inputs > 0 || run.uncertain === true)),
      // B3 (prototype): what was observed of an input that did not go as recorded (a closed word; absent otherwise).
      ...(run.observed ? { observed: run.observed } : run.landed ? { observed: 'recorded_write' } : {}) };
  }
  function endRun(run, fields, retired) {
    // Both terminal paths take run.closed before their first await. Only
    // the path that acquired it records the end, even on late hand-back.
    record({ stage: 'end', ...fields, retired, why: run.stop?.why ?? null, k: run.stop?.k ?? 0, ms: Number.isSafeInteger(run.startedAt) ? Math.max(0, now() - run.startedAt) : 0 });
    if (current === run) current = null;
  }
  // Rule set 6 (re-teach): `drift` says this retirement is a QUIET one (reason `changed`, after an input that went as
  // recorded, nothing unresolved or pending, the same person, and no write to another site or cross-site document:
  // attack 7): the store writes it as re-teachable while the task's budget lasts, and an ordinary visit can then record
  // the task again. A retirement first written as re-teachable is made final when anything later in the run is not a
  // quiet stop.
  const quietNow = run => run.quiet === true && !run.unresolved && !run.principalChanged && !run.pending && run.stop?.reason === 'changed' && run.observed !== 'write';
  async function persist(run, retire, { drift = false } = {}) {
    if (run.finished) {
      if (retire && !drift && run.again) { run.again = false; try { await store.hardenWarm?.(run.recipe.id, run.seal); } catch { /* stays as written */ } }
      return;
    }
    // An interrupted or failed update leaves an exclusive, ineligible claim
    // on disk. A later owner never assumes its predecessor finished cleanly.
    const saved = await store.finishWarm(run.recipe.id, run.claim, { retire, drift: retire && drift }).catch(() => null);
    if (saved?.ok) { run.finished = true; run.again = saved.drift === true; }
  }
  // B3 (prototype): `why` names the check that stopped the route (a closed word, journal only).
  // `quiet`: the recording is retired, but the outcome of what was sent is known (the receipt stays resolved).
  async function stop(run, reason, { during = false, retire = false, quiet = false, k = run.matched + 1, why = null } = {}) {
    // (attack 4, item 11) after a confirmed input, a page that is not what the recording says next retires the recording.
    // What was sent is known, so the receipt stays. Rule set 6: such a quiet retirement is re-teachable (the next ordinary
    // visit records the task again, a bounded number of times in a row); every other retirement is for good: the store
    // refuses every later recording of this task from this start.
    if (reason === 'changed' && run.sent && !retire) { retire = true; quiet = true; }
    if (reason === 'uncertain') run.uncertain = true;
    if (retire && quiet && !run.retired) run.quiet = true;
    if (retire && !quiet) run.quiet = false;
    if (!run.stop || reason === 'write' && run.stop.reason !== 'write') run.stop = { reason, k, during: during || run.stop?.during === true, why: why ?? run.stop?.why ?? null };
    if (retire || run.principalChanged) { run.retired = true; await persist(run, true, { drift: retire && quiet && quietNow(run) }); }
    return refuse(reason);
  }
  function contextIssue(run, state) {
    if (!retainsPrincipal(run, state)) return 'session';
    if (!enabled() || identityChanged(run.state, state) || (requireCandidate || state.registration)
      && (state.registration?.by !== run.registrar || state.registration?.task !== run.task)) return 'session';
    if (now() >= Math.min(run.expiresAt, state.deadlineAtMs ?? Infinity)) return 'timeout';
    if (!visibility(state) || counterReset(run.state, state)) return 'coverage';
    return pageProblem(state);
  }
  // B3 rule set 4 (prototype; attack 3: A, B, C, F). What the writes between two states mean for a route: null (none, or
  // only tolerated ones), 'site' (the route's site received a write, or a document request, that is not tolerated),
  // 'third' (only other sites did: the base's R4 kind), 'landing' (see below). Tolerated: before the route's first input,
  // the page's own writes in the document it is on. After an input (`sent`): the own writes of the document that input
  // LANDED in (the one after() verified: one request to the committed address, no redirect), each one a POST to an
  // "origin path" its recording saw there, no more often than it saw it. When every write since the input is that
  // landing document's own but one is not as recorded: 'landing': the input's outcome is known (any visitor who opens
  // that page causes its writes), so the route stops quietly, the recording is retired and the caller is told. The
  // act's writes, and a write in any other document, are 'site' or 'third' as before.
  function writesMean(run, left, right, sent = run.sent) {
    if (!(delta(left, right, anyWrites) > 0) && !siteWrites(left, right)) return null;
    if (!sent) { if (ownCount(left, right, right?.documentGeneration) !== null) return null; }
    else if (Number.isSafeInteger(sent.landing) && sent.landing !== sent.stamp.documentGeneration) {
      const grown = ownCount(sent.stamp, right, sent.landing);
      if (grown !== null) {
        const ids = right?.routeWrites?.ownIds?.[sent.landing], spare = [...sent.allowed];
        if (!(Array.isArray(ids) && ids.length === grown && ids.every(id => {
          const at = typeof id === 'string' ? spare.indexOf(warmWriteCommitment(id, run.shapeKey, siteOfAddress(run.origin))) : -1;
          if (at < 0) return false;
          spare.splice(at, 1); return true;
        }))) return 'landing';
        // (attack 4, finding 1) a tolerated write is still a write: the caller is told the landing wrote as recorded, and
        // the finish never calls that input "checked".
        if (grown > 0) run.landed = true;
        return null;
      }
    }
    return siteWrites(left, right) ? 'site' : 'third';
  }
  // Only other sites received a write after an input: the route stops, the input stays confirmed, the recording is
  // retired and the caller is told a write was observed.
  const landingAfterInput = (run, options) => { run.observed = 'landing_write'; return stop(run, 'changed', { ...options, retire: true, quiet: true }); };
  const thirdAfterInput = (run, options) => { run.observed = 'write'; return stop(run, 'changed', { ...options, retire: true, quiet: true }); };
  // (attack 3: A, E) after a confirmed input, a page that left the document the route verified, or asked another site
  // for a document, retires the recording too; what the input did is known, so the visit goes on.
  const afterInput = run => run.sent ? { retire: true, quiet: true } : {};
  async function guard(run, state) {
    const wrote = writesMean(run, run.state, state);
    if (wrote === 'site') return stop(run, 'write', { retire: true, why: 'guard_site_write' });
    if (wrote === 'landing') return landingAfterInput(run, { why: 'guard_landing_write' });
    // (freeze finding 2) a document asked of another site is named as that, here and at the hand-back, as after() names it.
    if (wrote === 'third' && run.sent) return thirdAfterInput(run, { why: foreignDocumentWrote(run.state, state) ? 'guard_foreign_document' : 'guard_third_write' });
    if (foreignDocumentWrote(run.state, state)) { if (run.sent) run.observed = 'write'; return stop(run, 'changed', { why: 'guard_foreign_document', ...afterInput(run) }); }
    if (webOrigin(state.url) && webOrigin(state.url) !== run.origin) return stop(run, 'offsite', { retire: true, why: 'guard_offsite' });
    const problem = contextIssue(run, state);
    if (problem) return stop(run, problem, { why: `guard_${problem}` });
    const before = shapeBefore(run.recipe, run.matched);
    if (changedDocument(run.state, state) || run.state.url !== state.url || !before || !matches(run, state.url, before))
      return stop(run, 'changed', { why: changedDocument(run.state, state) ? 'guard_document' : run.state.url !== state.url ? 'guard_address' : 'guard_shape',
        ...(changedDocument(run.state, state) ? afterInput(run) : {}) });
    return null;
  }
  const matches = (run, url, shape) => recipeLocationMatches(url, shape, run.shapeKey, run.digests);
  const activeStep = command => current && !current.closed && !current.stop
    && exactCommand(command, current.steps[current.matched], current.token) ? current : null;
  async function freshClaim(run) {
    try { return (await store.checkWarmClaim(run.recipe.id, run.claim, run.seal))?.ok === true; } catch { return false; }
  }
  return {
    teach(id, evidence) {
      if (!enabled() || !evidence || !Object.hasOwn(evidence, 'anySiteWrites')) return refuse('teacher');
      return store.teachWarm(id, evidence, evidence.seal);
    },
    // Receiving an offer consumes the task's one opportunity, even if the
    // drive disconnects before admission.
    async candidate(request, state, row, journalCandidate = journal) {
      function noCandidate(reason, plan) {
        const row = { stage: 'candidate', outcome: 'none', reason: warmRouteReason(reason) };
        if (plan) {
          row.planStop = warmRouteReason(plan.reason ?? 'completed');
          row.planStep = plan.reason ? plan.steps.length + 1 : plan.steps.length;
        }
        record(row, journalCandidate);
        return null;
      }
      const started = now(), initialGeneration = generation;
      if (!wants(request, state)) return noCandidate('not_eligible');
      if (current || candidate || admitting || taskKey(request, state) === spent) return noCandidate('spent');
      let match, shapeKey;
      try {
        match = row ? row.warmEvidence && { ...row.warmEvidence, recipe: row.recipe, ok: !row.stale && !row.safetyLocked }
          : await store.loadWarm(request.id);
        if (!match?.ok || match.recipe.id !== request.id) return noCandidate('no_evidence');
        // B3 rule set 3 (attack 2 C): a recording is replayed only under the rule set it was taught with.
        if (match.rules !== 6) return noCandidate('not_eligible');
        if (!validStart(request, state, match.recipe)) return noCandidate('start');
        shapeKey = await store.shapeKey();
      } catch { return noCandidate('no_evidence'); }
      if (!match.taskFingerprint || warmTaskFingerprint(request.task, shapeKey) !== match.taskFingerprint) return noCandidate('task_differs');
      if (!samePrincipal(match.principalCommitment, state, shapeKey)
        || !matchesDispatchPrincipal(match.principalCommitment, shapeKey)) return noCandidate('session');
      if (!exactLanding(match.landingKey, state, shapeKey)) return noCandidate('start');
      const expiresAt = Math.min(started + 5000, state.deadlineAtMs ?? Infinity);
      const opening = prepareOpening(match, state, request.task, shapeKey);
      if (opening.refusal) return noCandidate(opening.refusal, opening.plan);
      if (current || candidate || admitting) return noCandidate('spent');
      if (now() >= expiresAt || initialGeneration !== generation) return noCandidate('not_eligible');
      spent = taskKey(request, state);
      candidate = { id: request.id, seal: match.seal, nonce: randomUUID(), key: spent, task: request.task, state: stampView(state),
        startUrl: request.startUrl, opening, slotSpans: structuredClone(match.slotSpans), principalCommitment: match.principalCommitment, expiresAt };
      record({ stage: 'candidate', outcome: 'offered' }, journalCandidate);
      return { id: request.id, nonce: candidate.nonce, selectedAtMs: started };
    },
    async admit(request, state) {
      if (!wants(request, state) || current || admitting) return refuseAdmission('unavailable');
      const key = taskKey(request, state), offered = candidate;
      if (requireCandidate || offered) {
        if (!offered || offered.id !== request.id || offered.key !== key || offered.nonce !== request.nonce) return refuseAdmission('candidate');
        candidate = null;
        if (offered.task !== request.task) return refuseAdmission('task_differs');
        if (offered.startUrl !== request.startUrl || !isDeepStrictEqual(offered.state, stampView(state))
          || now() >= offered.expiresAt) return refuseAdmission('candidate_expired');
      } else if (key === spent) return refuseAdmission('task_used');
      const initialGeneration = generation;
      spent = key; admitting = true;
      try {
        const loaded = await store.loadWarm(request.id);
        if (!loaded?.ok || loaded.rules !== 6 || offered && loaded.seal !== offered.seal || !validStart(request, state, loaded.recipe)) return refuseAdmission('recording');
        const { recipe, seal } = loaded, origin = warmStartOrigin(recipe), shapeKey = await store.shapeKey();
        if (!loaded.taskFingerprint || warmTaskFingerprint(request.task, shapeKey) !== loaded.taskFingerprint) return refuseAdmission('task_differs');
        const principal = loaded.principalCommitment;
        if (offered && offered.principalCommitment !== principal || !samePrincipal(principal, state, shapeKey)) return refuseAdmission('session');
        if (!exactLanding(loaded.landingKey, state, shapeKey)) return refuseAdmission('start');
        const opening = prepareOpening(loaded, state, request.task, shapeKey);
        if (opening.refusal) return refuseAdmission(opening.refusal);
        if (Object.hasOwn(request, 'answer') || offered && !isDeepStrictEqual(offered.slotSpans, loaded.slotSpans))
          return refuseAdmission('slots');
        if (offered && !isDeepStrictEqual(offered.opening, opening)) return refuseAdmission('candidate_changed');
        const { steps, reason, digests, why: planWhy = null } = opening;
        // B3 (prototype): the offer must be taken within its 5 s; the admitted run then has its own budget (real pages load
        // in seconds, not milliseconds), still inside the drive's deadline.
        const expiresAt = Math.min(now() + runMs, state.deadlineAtMs ?? Infinity);
        if (initialGeneration !== generation || now() >= expiresAt || offered && now() >= offered.expiresAt) return refuseAdmission('expired');
        if (!matchesDispatchPrincipal(principal, shapeKey)) return refuseAdmission('session');
        const claimed = await store.claimWarm(request.id, seal, principal);
        if (!claimed?.ok) return refuseAdmission('claim');
        if (!matchesDispatchPrincipal(principal, shapeKey)) {
          await store.finishWarm(request.id, claimed.claim, { retire: true }); return refuseAdmission('session');
        }
        if (initialGeneration !== generation || now() >= expiresAt) {
          await store.finishWarm(request.id, claimed.claim, { retire: false }); return refuseAdmission('expired');
        }
        current = { recipe, origin, seal, principalCommitment: principal, anySite: loaded.anySiteWrites ?? {}, landing: loaded.landing ?? {}, looks: loaded.looks ?? {}, linkNames: loaded.linkNames ?? {}, recordedSlots: loaded.recordedSlots ?? {}, registrar: state.registration.by, claim: claimed.claim, token: randomUUID(), shapeKey, digests, steps, reason, planWhy,
          expiresAt, startedAt: now(), state: stampView(state), matched: 0, inputs: 0, confirmed: 0, unresolved: false, startUrl: request.startUrl, task: request.task };
        record({ stage: 'admit', outcome: 'admitted' });
        return { ok: true, run: current.token, steps: steps.map(({ k, command }) => ({ k, input: warmInput(command) })) };
      } catch { return refuseAdmission('unavailable'); }
      finally { admitting = false; }
    },
    command(token, k) {
      const run = current;
      if (!run || run.token !== token || run.closed || run.stop || run.pending || k !== run.matched + 1 || now() >= run.expiresAt) return null;
      const step = run.steps[run.matched];
      return step?.k === k ? { ...structuredClone(step.command), warm: { run: token, k } } : null;
    },
    // Rule set 10, attack 13c (13c.2): a find the route sends itself looks at a page no younger than the teacher's find
    // did. Before it is sent, the route waits until this visit's page is at least the taught age old: from the reply of
    // this visit's entry navigation (`openedAtMs`, the owner process's monotonic clock, performance.now, as the recorder
    // stamped the teacher's rows) to now.
    // Bounded by the taught age (at most 20 s), cut by the run's own end and the caller's `untilMs` as any step is: a page
    // that cannot reach the age in time gets no find (timeout, no input). With no known opening, no find either (a quiet
    // stop, no input). Null: go on (not such a find, or the page is old enough).
    async findAge(command, openedAtMs, untilMs = Infinity) {
      const run = activeStep(command), age = run?.steps[run.matched]?.find?.age;
      if (!run || run.pending || run.checking || !Number.isSafeInteger(age)) return null;
      if (!Number.isFinite(openedAtMs)) return stop(run, 'unproved', { why: 'find_age_unknown' });
      const due = openedAtMs + age;
      // (The run's end and the caller's are on the wall clock: the wait left is compared with them.)
      if (now() + Math.max(0, due - performance.now()) > Math.min(run.expiresAt, untilMs)) return stop(run, 'timeout', { why: 'find_age_deadline' });
      while (performance.now() < due) {
        if (activeStep(command) !== run || run.pending || run.checking) return refuse('expired');
        await new Promise(resolve => { setTimeout(resolve, Math.max(1, Math.min(100, due - performance.now()))); });
      }
      return activeStep(command) === run ? null : refuse('expired');
    },
    // Rule set 10, a placing look before a find (CAPTURE-F12-ARXIV): a find the route sends itself was taught after the
    // placements its page's looks stated since the entry navigation's reply (the view commitment). Before it is sent, this
    // visit's placements over the same stretch (the drive's own looks since this visit's entry navigation, then the
    // route's replayed looks: `placed`, in order) must commit equal: the route then looks in the view the teacher looked
    // in. Unequal or unknown (null): stop, no input (unproved, why view_differs). Null: go on (not such a find, or equal).
    findView(command, placed) {
      const run = activeStep(command), find = run?.steps[run.matched]?.find;
      if (!run || run.pending || run.checking || !find) return null;
      if (typeof find.view !== 'string' || !Array.isArray(placed) || warmFindView(placed, run.shapeKey) !== find.view)
        return stop(run, 'unproved', { why: 'view_differs' });
      return null;
    },
    // Reserves one step. The serialized owner also calls preDispatch on a
    // fresh offer just before actual input and binds the returned pin to the
    // resolved node. Neither preflight permits an arbitrary client command.
    async before(command, state) {
      const run = activeStep(command);
      if (!run || run.pending || run.checking) return refuse('step');
      run.checking = true;
      try {
        const failure = await guard(run, state);
        if (failure) return failure;
        if (warmInput(command) && (run.inputs >= 4 || !requireCandidate && !await freshClaim(run))) return stop(run, 'unproved');
        if (activeStep(command) !== run || now() >= run.expiresAt) return refuse('expired');
        run.pending = { k: command.warm.k, from: stampView(state) };
        return { ok: true };
      } finally { run.checking = false; }
    },
    async preDispatch(command, state) {
      const run = activeStep(command);
      if (!run?.pending || run.pending.dispatched) return refuse('step');
      const pending = run.pending;
      const failure = await guard(run, state);
      if (failure) return failure;
      if (warmInput(command)) {
        if (!await freshClaim(run)) return stop(run, 'unproved');
        let target;
        const entry = run.steps[run.matched];
        if (entry?.address) target = warmAddressAllowed(entry.target.href, run.origin) && command.url === entry.target.href ? entry.target : null;
        else if (lateLink(command)) {
          // B3 (prototype): the phrase is the name of the one live link the entry identifies; from here on the step's
          // command (the owner's and the one being dispatched) carries it.
          const found = lateTarget(run.recipe, run.steps[run.matched], state, run.task, run.origin, run.linkNames, run.recordedSlots, run.shapeKey);
          if (found) {
            run.steps[run.matched].command.phrase = found.name; command.phrase = found.name;
            run.digests = { ...run.digests, ...found.digests };
            target = { href: found.href, name: found.name };
          }
        } else target = listedTarget(command, state, run.task, run.origin, run.startUrl, { entry: run.linkNames?.[command.warm.k], key: run.shapeKey });
        if (!target || command.op === 'navigate' && !isDeepStrictEqual(target, run.steps[run.matched]?.target)
          || command.op === 'clickPhrase' && !matches(run, target.href, run.recipe.steps[run.matched].pin.destShape)) return stop(run, 'changed', { why: target ? 'target_shape' : 'target_missing' });
        pending.target = target;
      }
      if (activeStep(command) !== run || pending !== run.pending || pending.dispatched || now() >= run.expiresAt) return refuse('expired');
      if (!retainsPrincipal(run, dispatchState())) return stop(run, 'session');
      // B3 rule set 3: what the recording vouches for this input ([0, chain]); an input without it is never sent.
      const allowance = warmInput(command) ? run.landing?.[command.warm.k] : null;
      if (warmInput(command) && !(Array.isArray(allowance) && Array.isArray(allowance[0]))) return stop(run, 'unproved', { why: 'no_allowance' });
      if (allowance) { pending.allowed = allowance[0]; pending.nav = allowance[1]; }
      // R4: the click's own window opens here.
      pending.window = stampView(state);
      pending.dispatched = true;
      return { ok: true };
    },
    pin(command) {
      const run = activeStep(command), pending = run?.pending;
      if (!pending || now() >= run.expiresAt) return { refused: true };
      const step = run.recipe.steps[run.matched];
      return bindRecipePinShapeKey({ ...step.pin, warmOrigin: run.origin,
        ...(run.steps[run.matched]?.address ? { warmAddress: true } : {}),
        ...(command.op === 'clickPhrase' || command.op === 'navigate' && pending.target?.href ? {
          role: 'link', nameRel: 'equal', windowTarget: step.pin?.windowTarget ?? '',
          warmHref: pending.target?.href, warmName: pending.target?.name ?? command.phrase } : {}),
        isCurrent: () => {
          if (current !== run || run.pending !== pending || run.closed || run.stop || now() >= run.expiresAt) return false;
          const live = dispatchState();
          return !contextIssue(run, live) && !changedDocument(pending.from, live)
            && live.url === pending.from.url && !['site', 'landing'].includes(writesMean(run, pending.from, live)) && !foreignDocumentWrote(pending.from, live)
            // Inside the input's own window, before it is sent, any site's write refuses it.
            && !(pending.window && delta(pending.window, live, anyWrites) > 0);
        } },
      run.shapeKey, run.digests);
    },
    // B2 landed-state re-read (ATTACK-WARM-APPLY-B2-REREAD.md W1-W5): a click's landing read that is not observable (its
    // write-coverage probe did not finish) may be read again before after() judges it. Null: judge the first read as it
    // is. Retried only after a clean send (W4): the dispatch returned, acted true, reply ok, the same kernel. next(read)
    // answers 'judge' (an observable read, or a stop the counters can only confirm is already visible: judged at once),
    // 'again' (read once more, while the bound allows), or 'relanded' (W3: the page is no longer the document the click
    // landed on: judged changed). Nothing here moves a baseline (pending.from, pending.window, run.state).
    landingWatch(command, reply, first, input) {
      const run = activeStep(command), pending = run?.pending;
      if (!pending?.dispatched || !warmInput(command) || input?.acted !== true || reply?.ok !== true
        || !first || first.kernelEpoch !== pending.from.kernelEpoch) return null;
      const settled = read => read?.navigationPending === false && read.documentGeneration != null;
      // W3: the document the click landed on: the first read when it was settled, else the first settled one after it,
      // which may be at most one commit past the document the click was sent on (pending.from; V1): more is changed.
      let anchor = settled(first) ? first : null;
      return {
        expiresAt: run.expiresAt,
        next(read) {
          if (current !== run || run.pending !== pending || run.closed || run.stop) return 'judge';
          // A first-party write (and the other stops below) leaves at once. A third-party write or a cross-site document
          // stop does not (V3): read on until observable or the bound, so an observable landing ends changed, not
          // retired (R4 iii, in after()); only an unobservable one at the bound is uncertain and retired.
          if (writesMean(run, pending.window ?? pending.from, read, pending.window ? { stamp: pending.window, landing: read.documentGeneration, allowed: pending.allowed ?? [] } : run.sent) === 'site' || counterReset(pending.from, read)
            || read.kernelEpoch !== pending.from.kernelEpoch
            || webOrigin(read.url) && webOrigin(read.url) !== run.origin) return 'judge';
          if (anchor && read !== first && (read.documentGeneration !== anchor.documentGeneration || read.url !== anchor.url)) return 'relanded';
          if (!anchor && settled(read)) {
            if (!Number.isSafeInteger(read.documentGeneration) || !Number.isSafeInteger(pending.from.documentGeneration)
              || read.documentGeneration - pending.from.documentGeneration > 1) return 'relanded';
            anchor = read;
          }
          return read.observable === true ? 'judge' : 'again';
        },
      };
    },
    async after(command, reply, state, input) {
      const run = current, pending = run?.pending;
      if (!pending || run.closed || !exactCommand(command, run.steps[run.matched], run.token)) return refuse('step');
      // Consume before any asynchronous retirement so a duplicate reply can
      // never add another match or claim a second dispatch.
      run.pending = null;
      const acted = input?.acted ?? actedAnywhere(reply);
      // The observed effect and every witness must agree before the next
      // automatic input. An exception after dispatch leaves that input open.
      const possibleInput = pending.dispatched && warmInput(command) && acted !== false;
      if (possibleInput) { run.inputs++; run.unresolved = true; }
      // B3 rule set 3: an input's writes are judged from the moment it was sent; none is tolerated.
      const ownInput = pending.dispatched && warmInput(command) && !!pending.window;
      const sent = ownInput ? { stamp: pending.window, landing: state.documentGeneration, allowed: pending.allowed ?? [] } : run.sent;
      const wroteAfter = writesMean(run, ownInput ? pending.window : pending.from, state, sent);
      // (attack 10b) a step whose outcome is in doubt is remembered as that, even when a write stop is named first.
      if (state.kernelEpoch !== pending.from.kernelEpoch || acted === 'unknown' || acted == null) run.uncertain = true;
      if (wroteAfter === 'site') return stop(run, 'write', { during: true, retire: true, why: 'after_site_write' });
      if (run.stop) return refuse(run.stop.reason);
      const landedOrigin = webOrigin(state.url);
      if (landedOrigin && landedOrigin !== run.origin) return stop(run, 'offsite', { during: true, retire: true });
      const problem = contextIssue(run, state);
      if (problem === 'access') return stop(run, 'access', { during: true });
      if (problem || state.kernelEpoch !== pending.from.kernelEpoch || acted === 'unknown' || acted == null)
        return stop(run, 'uncertain', { during: true, retire: true, why: problem ? `after_${problem}` : state.kernelEpoch !== pending.from.kernelEpoch ? 'after_epoch' : 'after_acted_unknown' });
      // W3: a re-read after the click found another document or address than the one it landed on: changed (the input
      // stays unresolved, so the handback retires it).
      if (input?.relanded === true) return stop(run, 'changed', { during: true, why: 'relanded' });
      // F2: an input the performer refused before dispatch (the pin was no longer current) was never sent: the route
      // stops before that step, with nothing unresolved and nothing retired.
      if (warmInput(command) && acted === false) return stop(run, 'changed', { k: pending.k,
        why: typeof reply?.why === 'string' && /^[a-z_]{1,30}$/u.test(reply.why) ? `link_${reply.why}` : 'not_sent' });
      const moved = state.url !== pending.from.url || state.documentGeneration !== pending.from.documentGeneration;
      const step = run.recipe.steps[run.matched];
      const addressStep = run.steps[run.matched]?.address === true;
      // Rule set 10: a find the route sent itself (its recipe step is a gap: no witness, no shapes, no words were kept).
      const findStep = run.steps[run.matched]?.find ?? null;
      // B3 rule set 3 (attack 2: A, E, base finding 7; attack 3: D). An input the route sent either did exactly what its
      // recording did, or the outcome cannot be vouched for: the route stops as uncertain, the recording is retired and
      // the drive tells its caller the outcome could not be verified. Exactly as recorded means: the performer returned
      // normally; the page is on the address the entry commits to (fragment aside); and it got there as recorded, by ONE
      // main-frame document request to that address that no redirect led to, or with none in the same document.
      // (A click that left the page where it was is not "nothing happened": a new window, a download, an answer with no
      // page, or something scheduled for later cannot be ruled out by one read.)
      if (possibleInput && pending.target?.href) {
        if (reply?.ok !== true) return stop(run, 'uncertain', { during: true, retire: true, why: 'performer_failed' });
        if (bareAddress(state.url) !== bareAddress(pending.target.href))
          return stop(run, 'uncertain', { during: true, retire: true, why: moved ? 'landing_elsewhere' : 'landing_not_moved' });
        const chain = navChain(pending.from, state, pending.target.href);
        if (chain !== (pending.nav === 1 ? 'one' : 'same_document')) return stop(run, 'uncertain', { during: true, retire: true, why: `landing_${chain}` });
      }
      if (acted !== warmInput(command) || !warmInput(command) && (moved || actedAnywhere(reply) === true))
        return stop(run, 'changed', { during: true, why: acted !== warmInput(command) ? 'acted_mismatch' : 'look_moved',
          ...(!warmInput(command) && state.documentGeneration !== pending.from.documentGeneration ? afterInput(run) : {}) });
      const observed = { ...reply, page: reply.page ?? { url: state.url }, ...(moved ? { _landed: { url: state.url } } : {}) };
      // B3 search (prototype): the recorded step was a typed search, the replayed one a navigation to its landing: it is
      // judged by the landing alone (another document, the exact address checked above, the recorded landing's shape).
      if (addressStep) {
        if (!moved || reply?.ok !== true || !matches(run, state.url, step.shapes.after)) return stop(run, 'changed', { during: true, why: !moved ? 'address_not_moved' : reply?.ok !== true ? 'address_reply' : 'after_shape' });
      } else if (findStep) {
        // It is judged by its words below (what it said, by keyed commitment), on the page the next recorded step starts on.
        const before = shapeBefore(run.recipe, run.matched);
        if (reply?.ok !== true || !before || !matches(run, state.url, before)) return stop(run, 'changed', { during: true, why: reply?.ok !== true ? 'find_reply' : 'after_shape' });
      } else {
      const witness = projectWitness(command, observed, run.shapeKey, undefined, input?.act);
      // B3 (prototype): a click recorded by PART of the link's name is replayed by the whole name, so its recorded
      // witness (the phrase's relation to the name) cannot be compared: it is judged by the click having moved the
      // page to the exact committed address (checked above), in this tab, on the recorded landing's shape.
      const byPart = command.op === 'clickPhrase' && step.pin?.nameRel !== 'equal';
      // B19 (prototype): a click recorded with a then-look the route left out (warmThenClick) is judged as the click alone: its
      // recorded witness without that look's part (the look added no evidence: the plan takes no other).
      const recorded = warmThenClick(step) ? { ...step.witness, view: null } : step.witness;
      const verdict = byPart ? { verdict: moved ? 'pass' : 'not_moved' } : checkStep(recorded, observed, command, run.shapeKey, { slotDigests: run.digests, act: input?.act });
      if (verdict.verdict !== 'pass'
        || !byPart && !isDeepStrictEqual(witness.evidence, recorded.evidence) || witness.opened || witness.followed
        || !matches(run, state.url, step.shapes.after)) return stop(run, 'changed', { during: true,
          why: verdict.verdict !== 'pass' ? `witness_${String(verdict.reason ?? verdict.verdict ?? 'fail').replace(/[^a-z_]/giu, '_').toLowerCase().slice(0, 22)}`
            : !byPart && !isDeepStrictEqual(witness.evidence, recorded.evidence) ? 'witness_evidence' : witness.opened || witness.followed ? 'witness_opened' : 'after_shape' });
      }
      // Rule set 8 (attack 9): a look that an input of this route still follows must have SAID what it said when it
      // was recorded: every word, state and count of its reply, by keyed commitment. Otherwise the route stops here,
      // before that input: the page is not the page the recorded decision was made on. (A look after the last input
      // is the caller's to read; it is not compared.)
      if (!warmInput(command) && run.steps.slice(run.matched + 1).some(later => warmInput(later.command))) {
        // Rule set 10: a find the route sent itself is compared the same way, against what it said when it was recorded.
        // (attack 13, 13.1) a find's reply by everything of the page a find prints (warmFindCommitment), kept or sent itself.
        const recorded = findStep ? findStep.said : run.looks?.[pending.k], said = typeof recorded === 'string' ? warmSaidCommitment(command, reply, run.shapeKey) : null;
        if (!said || said !== recorded) return stop(run, 'changed', { during: true, why: typeof recorded === 'string' ? 'look_words' : 'look_unrecorded' });
      }
      if (possibleInput) { run.confirmed++; run.unresolved = false; run.sent = sent; }
      run.matched++; run.state = stampView(state);
      // R4: the step matched the recording, but a cross-site document POST during it stops the route here as changed (the
      // click is confirmed, nothing is left unresolved). Rule set 3: after an input it also retires the recording, and so
      // do other sites' writes after an input; the caller is told a write was observed.
      if (foreignDocumentWrote(pending.from, state)) {
        if (run.inputs > 0) run.observed = 'write';
        return stop(run, 'changed', { during: true, k: pending.k, quiet: true, retire: run.inputs > 0, why: 'after_foreign_document' });
      }
      if (wroteAfter === 'landing') return landingAfterInput(run, { during: true, k: pending.k, why: 'after_landing_write' });
      if (wroteAfter === 'third' && run.sent) return thirdAfterInput(run, { during: true, k: pending.k, why: 'after_third_write' });
      // Rule set 10: what the route's own find returned goes back with its step, for whoever goes on after the route.
      return findStep ? { ok: true, found: foundReply(command, reply) } : { ok: true };
    },
    async handback(token, state, deliveryUnresolved = false) {
      const run = current;
      if (!run || run.token !== token || run.closed) return refuse('run');
      run.closed = true;
      let fields;
      try {
        if (deliveryUnresolved === true) {
          run.unresolved = true;
          await stop(run, 'uncertain', { during: true, retire: true, why: 'delivery' });
        }
        const end = run.matched === run.steps.length && !run.reason;
        const wroteLast = writesMean(run, run.state, state);
        if (wroteLast === 'site') await stop(run, 'write', { during: !!run.pending, retire: true, why: 'handback_site_write' });
        else if (wroteLast === 'landing' && !run.pending && !run.stop) await landingAfterInput(run, { why: 'handback_landing_write' });
        else if (wroteLast === 'third' && run.sent && !run.pending && !run.stop)
          await thirdAfterInput(run, { why: foreignDocumentWrote(run.state, state) ? 'handback_foreign_document' : 'handback_third_write' });
        if (!run.stop && webOrigin(state.url) && webOrigin(state.url) !== run.origin)
          await stop(run, 'offsite', { during: !!run.pending, retire: true });
        if (!run.stop && foreignDocumentWrote(run.state, state)) {
          if (run.sent && !run.pending) run.observed = 'write';
          await stop(run, 'changed', { during: !!run.pending, why: 'handback_foreign_document', ...(run.pending ? {} : afterInput(run)) });
        }
        // B3 (prototype): a LOOK that did not answer in time sent nothing: the route stops as timed out, the recording is
        // kept and the visit goes on as usual. Only a step that may have sent an input leaves the outcome uncertain.
        if (!run.stop && run.pending && !(run.pending.dispatched && warmInput(run.steps[run.matched].command)) && !warmInput(run.steps[run.matched].command))
          await stop(run, 'timeout', { during: true, why: 'look_pending' });
        if (!run.stop && run.pending) await stop(run, 'uncertain', { during: true, retire: true, why: 'handback_pending' });
        const issue = contextIssue(run, state);
        if (!run.stop && issue) await stop(run, issue, { retire: issue === 'coverage', why: `handback_${issue}` });
        if (!run.stop && (changedDocument(run.state, state) || run.state.url !== state.url))
          await stop(run, 'changed', { why: changedDocument(run.state, state) ? 'handback_document' : 'handback_address', ...(changedDocument(run.state, state) ? afterInput(run) : {}) });
        if (!run.stop && !end) await stop(run, run.matched === run.steps.length ? run.reason : 'unproved', { why: run.matched === run.steps.length ? run.planWhy : null });
        if (run.unresolved) run.retired = true;
        // Rule set 6 (attack 7, 7.2): the checks above are for a route still going. After a quiet stop, anything they
        // would have stopped for (another site, a cross-site document, a lost session or view, a page that moved by
        // itself) makes the retirement final.
        const later = run.again === true && Boolean(webOrigin(state.url) && webOrigin(state.url) !== run.origin || foreignDocumentWrote(run.state, state)
          || contextIssue(run, state) || changedDocument(run.state, state) || run.state.url !== state.url);
        await persist(run, run.retired === true, { drift: run.retired === true && !later && quietNow(run) });
        fields = receipt(run, run.stop?.reason ?? (run.finished ? 'completed' : 'uncertain'), run.stop?.during === true);
        if (identityChanged(run.state, state)) return refuse('session');
        const count = run.matched;
        const words = [`Recorded route: ${count} step${count === 1 ? '' : 's'} matched the recording.`];
        words.push(suffix(run, run.stop, end));
        if (!run.finished) words.push('APC could not verify that the recording claim closed.');
        if (state.viewAvailable === false || !state.url) words.push('A current page view was unavailable.');
        return { ok: true, line: words.join(' '), receipt: { run: run.token, ...fields } };
      } finally {
        endRun(run, fields ?? receipt(run, run.stop?.reason ?? 'uncertain', run.stop?.during === true || !!run.pending), run.retired === true);
      }
    },
    async invalidate(state) {
      generation++; candidate = null;
      const run = current;
      if (!run || run.closed) return;
      run.closed = true;
      // Without a final current observation an orphaned claim is unsafe to
      // release, even if the last matched step has already returned.
      // (attack 4) an unrecorded write of the landing seen only here retires the recording as its stop would have.
      const meant = writesMean(run, run.state, state), wrote = meant === 'site';
      const retire = Boolean(!retainsPrincipal(run, state) || run.retired || run.unresolved || run.pending || !visibility(state) || wrote || meant === 'landing');
      const during = !!run.pending && (!requireCandidate || !!run.pending.dispatched);
      const stopped = wrote && run.stop?.reason !== 'write' ? { reason: 'write', during: during || run.stop?.during === true } : run.stop;
      // Rule set 6: re-teachable only when the one reason is the landing's own unrecorded write, or an earlier quiet stop.
      const hard = Boolean(!retainsPrincipal(run, state) || run.unresolved || run.pending || !visibility(state) || wrote || run.retired && !quietNow(run));
      try { await persist(run, retire, { drift: retire && !hard && run.sent != null }); }
      finally { endRun(run, receipt(run, stopped?.reason ?? 'invalidated', stopped?.during ?? during), retire); }
    },
  };
}
