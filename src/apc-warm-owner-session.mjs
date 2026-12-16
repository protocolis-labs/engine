// The native drive registers one task at the owner. All route authority dies
// with that registration, its holder or its browser. Socket JSON is data only.
import { createWarmRouteOwner, warmRouteReason } from './apc-warm-route.mjs';
import { warmStartKey, warmLandingKey, warmTaskFingerprint } from './apc-warm-route-store.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { warmInput } from './pure/warm-route-plan.mjs';

const refuse = () => ({ ok: false, code: 'warm_route_unavailable', acted: false });
// Rule set 10, a placing look before a find: what a reply stated it placed (its own inView, a navigation's aside, and its
// view's), in order, as the teacher's rows are read (apc-recipe.mjs placedBy).
const placedIn = (command, reply) => {
  const answer = reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply ?? {};
  const view = answer.view?.result && typeof answer.view.result === 'object' ? { ...answer.view, ...answer.view.result } : answer.view;
  return [...(command?.op !== 'navigate' && answer.inView !== undefined ? [answer.inView] : []), ...(view?.inView !== undefined ? [view.inView] : [])];
};
const quietOps = new Set(['hello', 'ping', 'status', 'journal', 'taskReport']);
const controls = new Set(['admit', 'step', 'handback']);
const routeKinds = new Set([...controls, 'view']);
export function prepareWarmCommand(command, context, prepare) {
  if (!command || typeof command !== 'object') return prepare(command);
  if (Object.hasOwn(command, 'warm') || (command.op === 'warmRoute') !== controls.has(context?.kind))
    return { error: refuse() };
  if (command.op !== 'warmRoute') return prepare(command);
  const { op, id, nonce, deadlineAtMs, run, k, handback, unresolved, ...envelope } = command;
  // The private clients add only caller identity. A lease may scope that
  // caller. Page commands, replay and gear overrides have no meaning here.
  if (Object.keys(envelope).some(key => key !== 'consumerId' && key !== 'lease')
    || deadlineAtMs !== undefined && (context.kind !== 'admit' || !Number.isSafeInteger(deadlineAtMs))) return { error: refuse() };
  let fields;
  if (context.kind === 'admit' && typeof id === 'string' && typeof nonce === 'string'
    && run === undefined && k === undefined && handback === undefined && unresolved === undefined) fields = { id, nonce };
  if (context.kind === 'step' && typeof run === 'string' && Number.isSafeInteger(k) && k > 0
    && id === undefined && nonce === undefined && handback === undefined && unresolved === undefined) fields = { run, k };
  if (context.kind === 'handback' && typeof run === 'string' && handback === true
    && id === undefined && nonce === undefined && k === undefined && (unresolved === undefined || unresolved === true)) fields = { run, handback, ...(unresolved ? { unresolved } : {}) };
  if (!fields) return { error: refuse() };
  // Retain the public validator's checks on the caller envelope.
  const result = prepare({ ...envelope, op: 'ping' });
  if (result.error || result.warnings?.length || result.metaDropped?.length) return { error: refuse() };
  Object.assign(result.command, fields, { op });
  return result;
}

// Presentation and caller metadata have already been removed at ingress.
function gearLook(command, context) {
  if (context?.kind !== 'look' || !context.lookId || !Number.isSafeInteger(context.lookIndex)
    || context.lookIndex < 0 || command?.op !== context.lookPart) return false;
  const { op, lease, id, ...fields } = command;
  return op === 'describe' ? fields.full === true && fields.links === 300 && Object.keys(fields).length === 2
    : op === 'read' && fields.limit === 60 && Object.keys(fields).length === 1;
}

// The owner journal accepts only this closed projection of a route decision.
export function warmJournalFields(row) {
  const count = n => Number.isSafeInteger(n) && n >= 0 ? Math.min(n, 32) : 0;
  const reason = () => ({ reason: warmRouteReason(row.reason) });
  switch (row?.stage) {
    case 'teach':
      return { stage: 'teach', ...(typeof row.recipe === 'string' && /^recipe-[0-9a-f]{24}$/u.test(row.recipe) ? { recipe: row.recipe } : {}),
        ...(row.outcome === 'taught' ? { outcome: 'taught' } : { outcome: 'refused', ...reason() }),
        steps: count(row.steps), blockedSteps: count(row.blockedSteps) };
    case 'candidate':
      return { stage: 'candidate', ...(row.outcome === 'offered' ? { outcome: 'offered' } : { outcome: 'none', ...reason(),
        ...(row.reason === 'no_prefix' ? { planStop: warmRouteReason(row.planStop), planStep: count(row.planStep) } : {}) }) };
    case 'admit':
      return { stage: 'admit', ...(row.outcome === 'admitted' ? { outcome: 'admitted' } : { outcome: 'refused', ...reason(),
        ...(typeof row.why === 'string' && /^[a-z_]{1,40}$/u.test(row.why) ? { why: row.why } : {}) }) };
    case 'end':
      return { stage: 'end', matched: count(row.matched), inputs: count(row.inputs), confirmed: count(row.confirmed), unresolved: row.unresolved === true,
        stop: warmRouteReason(row.stop), duringStep: row.duringStep === true, retired: row.retired === true,
        // B3 (prototype): which check stopped it (a closed word), at which step, after how long.
        ...(typeof row.why === 'string' && /^[a-z_]{1,40}$/u.test(row.why) ? { why: row.why } : {}),
        ...(['write', 'landing_write', 'recorded_write'].includes(row.observed) ? { observed: row.observed } : {}),
        ...(Number.isSafeInteger(row.k) && row.k > 0 ? { k: Math.min(row.k, 32) } : {}),
        ...(Number.isSafeInteger(row.ms) && row.ms >= 0 ? { ms: Math.min(row.ms, 120_000) } : {}) };
    default:
      return null;
  }
}

export function createWarmOwnerSession({ store, mode, recorder, snapshot, guards, model, taskText, journal }) {
  let registered = null, checked = null, routeSite = null;
  const sites = new Map();
  // Site-account identity can only come from the owner's trusted snapshot.
  // Page guards and surface data cannot supply an absent principal.
  const state = (live = snapshot()) => ({ ...checked, ...live, sitePrincipal: live.sitePrincipal,
    taskId: registered?.id, invocationId: registered?.id, task: registered?.task, taskBy: 'drive',
    registration: registered ? { task: registered.task, by: 'drive' } : null,
    requestedUrl: registered?.startUrl, startLandedUrl: registered?.landing,
    deadlineAtMs: registered?.until });
  const record = row => {
    if (mode !== 'always') return;
    if (row.stage === 'admit' && row.outcome === 'admitted') {
      routeSite = siteOfAddress(registered?.landing);
    } else if (row.stage === 'end' && routeSite) {
      const counts = sites.get(routeSite) ?? { applied: 0, matched: 0, inputs: 0 };
      if (row.confirmed > 0) counts.applied++;
      counts.matched += row.matched;
      counts.inputs += row.inputs;
      sites.set(routeSite, counts);
      routeSite = null;
    }
    try { Promise.resolve(journal?.(row)).catch(() => {}); } catch {}
  };
  const core = createWarmRouteOwner({ store, mode, requireCandidate: true, stateAtDispatch: state, journal: record });
  const bound = context => !!registered && context?.invocation === registered.id && snapshot().holderEpoch === registered.holder;
  const negotiates = (context, command) => context?.kind === 'negotiate' && command?.op === 'hello' && bound(context);
  const fresh = async (withModel = false, seal = false) => {
    const revision = { ...snapshot() };
    const observed = await guards(seal);
    const surface = withModel ? await model().catch(() => null) : null;
    const end = snapshot();
    checked = samePage(revision, end) ? observed : { wall: true, layers: [] };
    return { ...state(end), model: surface };
  };
  const request = fields => ({ task: registered.task, taskBy: 'drive', startUrl: registered.startUrl, ...fields });
  const boundary = async () => {
    registered = null;
    checked = null;
    await core.invalidate();
  };
  const cancelOffer = (why = 'look') => {
    if (!registered?.offered || registered.admitted) return;
    registered.cancelled ??= typeof why === 'string' ? why : 'look';
    registered.suffix = null;
    registered.reading = null;
    registered.readOK = false;
    void core.invalidate();
  };
  const samePage = (a, b) => !!a && !!b && a.kernelEpoch === b.kernelEpoch
    && a.documentGeneration === b.documentGeneration && a.url === b.url && !b.navigationPending
    && a.sitePrincipal === b.sitePrincipal;
  const steady = (a, b) => samePage(a, b) && a.sequence === b.sequence && a.anySiteWrites === b.anySiteWrites;
  return {
    cancelOffer,
    negotiates,
    countsBySite() {
      return Object.fromEntries(Array.from(sites, ([site, counts]) => [site, { ...counts }]));
    },
    async enter(command, context) {
      if (negotiates(context, command)) return null;
      if (routeKinds.has(context?.kind)) {
        // A late reply from the previous drive cannot disturb the current one.
        if (!bound(context) || !registered.landing || taskText() !== registered.task) {
          if (context.kind === 'admit') record({ stage: 'admit', outcome: 'refused', reason: 'unavailable' });
          return refuse();
        }
        if (context.kind === 'admit' && registered.readDelivery) {
          const delivered = await registered.readDelivery;
          if (!bound(context) || !delivered) return refuse();
        }
        if (context.kind === 'admit' && !registered.readOK) {
          const why = registered.cancelled ?? 'read_not_ok';
          cancelOffer();
          record({ stage: 'admit', outcome: 'refused', reason: 'candidate', why });
          return refuse();
        }
        if (context.kind === 'view' && (!steady(registered.handedBack, snapshot()) || !['describe', 'read'].includes(command.op))) return refuse();
        return null;
      }
      if (context?.kind === 'register' && command.op === 'navigate' && command.url && command.task
        && command.identityId === undefined && ['drive', 'drive-run'].includes(command.taskBy)
        && context.deadlineAtMs > Date.now() && context.invocation !== registered?.id) {
        await boundary();
        registered = { id: context.invocation, task: command.task, startUrl: command.url, holder: snapshot().holderEpoch,
          until: context.deadlineAtMs, visits: new Set(), disqualified: command.record === true, placed: [] };
      } else if (registered && (registered.offered && !registered.admitted || !['hello','ping','status','journal','taskReport'].includes(command.op))) {
        if (!bound(context) || command.op === 'close' || command.replay) {
          await boundary();
        } else {
          // Only the read immediately following the offering describe can finish its look.
          const expected = registered.suffix;
          registered.suffix = null;
          if (expected && gearLook(command, context) && command.op === 'read'
              && context.lookId === expected.id && context.lookIndex === expected.index) {
            registered.reading = context;
          } else if (registered.offered && !registered.handedBack) {
            cancelOffer(`op_${String(command.op).replace(/[^a-z]/giu, '').toLowerCase().slice(0, 20)}`);
            if (registered.admitted) await core.invalidate();
          }
          if (command.op === 'eval' || command.op === 'finish' || command.record === true) registered.disqualified = true;
        }
      }
      return null;
    },
    landed(command, context, reply, delivery) {
      if (registered?.reading && registered.reading === context) {
        registered.reading = null;
        registered.readDelivery = delivery;
        registered.readOK = reply?.ok === true && !reply.error && bound(context);
        if (!registered.readOK) cancelOffer('read_failed');
      }
      if (bound(context) && context.kind === 'register' && command.op === 'navigate' && reply?.ok && taskText() === registered.task) {
        registered.landing = snapshot().url;
        // (13c.2) when this visit's page was opened: its entry navigation's reply, on the owner process's monotonic clock
        // (the recorder stamps a teacher's rows with the same clock at the same point of the reply).
        registered.openedAtMs = performance.now();
      }
      // (placing look) what the drive's own page commands placed since this visit's entry navigation, before a route runs
      // (the route's own looks add theirs in perform). A page command that did not succeed leaves the placements unknown.
      if (registered && bound(context) && registered.landing && !registered.admitted && Array.isArray(registered.placed)
        && ['ordinary', 'register', 'look'].includes(context.kind) && !quietOps.has(command?.op)) {
        if (reply?.ok === true) registered.placed.push(...placedIn(command, reply));
        else registered.placed = null;
      }
    },
    async discovery(context, rows, supplied, report) {
      const none = reason => { report?.({ stage: 'candidate', outcome: 'none', reason }); return null; };
      if (!bound(context) || context.lookPart !== 'describe' || !registered.look || registered.look.context !== context) return null;
      if (!registered.landing || registered.disqualified
        || registered.until <= Date.now() || taskText() !== registered.task) return none('not_eligible');
      if (registered.offered) return none('spent');
      const here = snapshot();
      const key = JSON.stringify([here.kernelEpoch, here.documentGeneration, here.url]);
      if (!registered.visits.has(key) || registered.visits.size > 3) return none('not_eligible');
      const taught = rows.filter(row => row.warmEvidence && !row.stale && !row.safetyLocked);
      if (!taught.length) return none('no_evidence');
      const shapeKey = await store.shapeKey();
      const fingerprint = warmTaskFingerprint(registered.task, shapeKey);
      const startKey = warmStartKey(registered.landing, shapeKey);
      const landingKey = warmLandingKey(registered.landing, shapeKey);
      if (!startKey || !landingKey || warmLandingKey(here.url, shapeKey) !== landingKey) return none('start');
      // B2-5: name the key that failed, in order: the task, the start (origin and path), the recording's landing.
      const sameTask = taught.filter(row => fingerprint && row.warmEvidence.taskFingerprint === fingerprint);
      const sameStart = sameTask.filter(row => row.warmEvidence.startKey === startKey);
      const matches = sameStart.filter(row => row.warmEvidence.landingKey === landingKey);
      if (matches.length !== 1) {
        if (matches.length) return none('not_unique');
        if (!sameTask.length) return none('task_differs');
        if (!sameStart.length) return none('start');
        return none(sameStart.some(row => typeof row.warmEvidence.landingKey === 'string') ? 'landing' : 'no_landing');
      }
      const at = await fresh();
      if (!bound(context) || !steady(registered.look.stamp, at)) return none('start');
      const candidate = await core.candidate(request({ id: matches[0].recipe.id }), { ...at, model: supplied }, matches[0], report ?? null);
      if (candidate && bound(context)) {
        registered.offered = true;
        registered.suffix = { id: context.lookId, index: context.lookIndex + 1 };
        // B3 (prototype): the bound of the run's own steps (the offer's 5 s is the core's to enforce at admission).
        registered.selectionUntil = Math.min(registered.until, candidate.selectedAtMs + 35_000);
        return candidate;
      }
      return null;
    },
    until() { return registered?.selectionUntil ?? registered?.until ?? 0; },
    arrival(context, command) {
      const task = registered;
      if (!task || !gearLook(command, context) || command.op !== 'describe' || context.invocation !== task.id) return;
      const s = snapshot();
      if (s.holderEpoch !== task.holder || s.navigationPending || s.documentGeneration == null) return;
      if (task.visits.size <= 3) task.visits.add(JSON.stringify([s.kernelEpoch, s.documentGeneration, s.url]));
      // The empty-index path receives this receipt from the already observed
      // arrival. Reporting a look neither re-observes its page nor reads disk.
      if (task.look?.epoch !== s.kernelEpoch || task.look?.doc !== s.documentGeneration)
        task.look = { epoch: s.kernelEpoch, doc: s.documentGeneration, reported: false };
      const look = task.look;
      look.context = context;
      look.stamp = { ...s };
      return row => {
        if (registered !== task || task.look !== look || look.reported) return;
        look.reported = true;
        record(row);
      };
    },
    async perform(command, context, dispatch) {
      if (!bound(context) || !registered.landing || taskText() !== registered.task) {
        if (context?.kind === 'admit') record({ stage: 'admit', outcome: 'refused', reason: 'unavailable' });
        return refuse();
      }
      if (context.kind === 'handback') {
        const at = await fresh(false, true);
        const result = await core.handback(command.run, at, command.unresolved === true);
        if (result.ok && bound(context) && result.receipt?.unresolved === false) registered.handedBack = at;
        return result;
      }
      if (context.kind === 'admit') {
        if (!registered.readOK) return refuse();
        registered.readOK = false;
        const at = await fresh(true, true);
        if (!bound(context)) return refuse();
        const admitted = await core.admit(request({ id: command.id, nonce: command.nonce }), at);
        // Rule set 8: admission alone no longer keeps this visit from teaching. A route that stops before it sends any
        // input (the page no longer says what its recording saw) has changed nothing: the agent goes on from its own
        // looks, and that ordinary visit may be recorded, replacing the recording that no longer fits. The visit is
        // excluded at the first input the route sends (below).
        if (admitted.ok) { registered.admitted = true; registered.disqualified = true; }
        return admitted;
      }
      if (context.kind !== 'step') return refuse();
      command = core.command(command.run, command.k);
      if (!command) return refuse();
      // Rule set 10, a placing look before a find: a find the route sends itself only after the same placements.
      const viewed = core.findView(command, registered.placed);
      if (viewed) return viewed;
      // Rule set 10, attack 13c (13c.2): a find the route sends itself waits for this visit's page to be as old as the
      // teacher's was when its find was sent (nothing else waits).
      const aged = await core.findAge(command, registered.openedAtMs,
        Math.min(registered.until, Number.isSafeInteger(context.deadlineAtMs) ? context.deadlineAtMs : Infinity));
      if (aged) return aged;
      if (!bound(context)) return refuse();
      const at = await fresh(warmInput(command), true);
      const before = await core.before(command, at);
      if (!before.ok) return before;
      const verified = await core.preDispatch(command, { ...at, ...state() });
      if (!verified.ok) return verified;
      // From here the route may act on the page: a visit a route sent an input in is never recorded.
      if (warmInput(command)) recorder.excludeWarmTeacher();
      let result;
      // B16 (prototype, family 20): a route's look step is the engine's own looking, as the recording's was: marked so for the
      // route's split alone while it runs (apc-recipe-runtime.mjs, routeInputGeneration).
      const look = warmInput(command) ? null : snapshot()?.routeWrites?.look ?? null;
      try { look?.(true); result = await dispatch(command, core.pin(command), registered.startUrl); }
      catch { result = { reply: refuse(), acted: 'unknown' }; }
      finally { look?.(false); }
      // (placing look) and what the route's own step placed, in order after the drive's.
      if (Array.isArray(registered?.placed)) {
        if (result.reply?.ok === true) registered.placed.push(...placedIn(command, result.reply));
        else registered.placed = null;
      }
      // B2 landed-state re-read (ATTACK-WARM-APPLY-B2-REREAD.md W1-W5): the coverage probe of the page a click opened can
      // miss its bound on a loaded machine (observable false). Read again until the earliest of 1000 ms after the click
      // returned, the route's expiry, the registration's deadline and the step's deadline (W2); nothing is sent meanwhile
      // and the write counters run from pre-dispatch, so a write in the wait still counts. Only the last read is judged
      // (W1); one never observable is judged as before (uncertain, retired: W5).
      const returnedAtMs = Date.now();
      let first = await fresh(false, true);
      // B3 (prototype): a link click the performer reports as sent, with the page still on the address and document it was sent from:
      // the navigation has not committed yet (real run WRF4, family 07). Read again, sending nothing, until the page
      // moves or 6 s pass (bounded by the route's and the step's deadlines); the write counters run on throughout.
      if (warmInput(command) && result.acted === true && result.reply?.ok === true && first.url === at.url && first.documentGeneration === at.documentGeneration) {
        const waitUntil = Math.min(Date.now() + 6000, registered.until, Number.isSafeInteger(context.deadlineAtMs) ? context.deadlineAtMs : Infinity);
        while (Date.now() < waitUntil && bound(context) && first.url === at.url && first.documentGeneration === at.documentGeneration) {
          await new Promise(resolve => setTimeout(resolve, 150));
          first = await fresh(false, true);
        }
      }
      let landed = first, relanded = false;
      const watch = first.observable === true ? null : core.landingWatch(command, result.reply, first, { acted: result.acted });
      if (watch) {
        // B3 (prototype): 8 s, not 1 s: a real page is often still loading a second after the click returned; nothing is
        // sent meanwhile and the loop ends at the first observable read.
        const untilMs = Math.min(returnedAtMs + 8000, watch.expiresAt, registered.until,
          Number.isSafeInteger(context.deadlineAtMs) ? context.deadlineAtMs : Infinity);
        let next = watch.next(first);
        while (next === 'again' && Date.now() < untilMs) {
          await new Promise(resolve => setTimeout(resolve, Math.max(0, Math.min(100, untilMs - Date.now()))));
          if (!bound(context)) break;
          landed = await fresh(false, true);
          next = watch.next(landed);
        }
        relanded = next === 'relanded';
      }
      return core.after(command, result.reply, landed, { acted: result.acted, act: result.act, ...(relanded ? { relanded } : {}) });
    },
    boundary,
  };
}
