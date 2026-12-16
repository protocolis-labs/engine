// The one measurement of a host-bound task's gated finish. It is the only
// place of the done feature that asks the kernel to read for the proof, and it
// asks three things, in this order, once per gated finish:
//
//   runtime.overlays()         the kernel's existing layer look (is a layer in the way)
//   runtime.taskLook({proof})  one isolated evaluation: the projection, the node-bound
//                              display receipts, the list keys, the open-DOM guard walk
//   runtime.taskRootClosure()  the closed-shadow-root inventory (the kernel's one added read)
//
// The host calls it only after its own gate (task-proof-host.mjs: a bound task,
// an accepted finish of a closed contract whose answer has the contract's
// shape). Nothing here runs for a session with no task bound. The record is
// private; it never reaches a reply. Every fact that was not observed stays
// null or unavailable, by name.
//
// CERT8 lane F: the one exception to "once" is the fenced guard read. A first
// read whose inventory answered but whose element tree could not be fenced
// against the projection (a mutation during the read) is retried ONCE as a
// whole fresh bracket — a new proof read and a new inventory, fenced against
// each other — inside the op's remaining spare time (spareMs, below). A retry
// still unfenced keeps its null facts; the pre-gate still abstains.
//
// Time (CERT r4, the director's ruling, set from real-page measurement). Time is an operational bound and never
// a reason to weaken a rule: a gated finish of a bound task may spend TASK_PROOF_BUDGET.ceilingMs in total on
// the certificate's reads and proof. Inside it each read has its own deadline (the closed-root inventory, the
// guard walk, the projection read) and is given the smaller of that and what is left of the ceiling. A read
// that runs out states nothing in its place: the record names the stage (`budget.stage`), the host states it
// as a fact, and the finish answers NOT VERIFIED with a need that names the stage. A session with no task
// bound never reaches this module.
import { decodeTaskProofProjectionWire, TASK_PROOF_PROJECTION_BUDGET_MS } from './browser-page-task-proof.mjs';
import { taskGuardRootCoverage, TASK_GUARD_WALK_BUDGET_MS } from './browser-page-task-guards.mjs';
import { rootClosureNow, ROOT_CLOSURE_DEADLINE_MS } from './browser-root-closure-data.mjs';
import { createRootClosureWorkerPool } from './browser-root-closure-worker-pool.mjs';

export const TASK_PROOF_CLOCK = 'host-monotonic-ms';
/** The certificate's time budgets, in milliseconds (constants; no setting and no environment reads them). */
export const TASK_PROOF_BUDGET = Object.freeze({ ceilingMs: 2_500, inventoryMs: ROOT_CLOSURE_DEADLINE_MS,
  guardWalkMs: TASK_GUARD_WALK_BUDGET_MS, projectionMs: TASK_PROOF_PROJECTION_BUDGET_MS, layerLookMs: 1_000 });
/** CERT8 lane F: the least op spare time within which the one fenced-guard-read retry is worth starting
 * (a fresh proof read plus a fresh closed-root inventory; measured p50 ≈ 540 ms together on real pages).
 * A retry that cannot fit whole inside the op's remaining spare time never begins. */
export const TASK_PROOF_GUARD_RETRY_MIN_MS = 1_000;
/** CERT8 lane F: kept off the retry's own ceiling so it ends strictly inside the op's spare time. */
export const TASK_PROOF_GUARD_RETRY_RESERVE_MS = 250;
/** The stages a gated finish can run out of time in, as the need names them. */
export const TASK_PROOF_STAGES = Object.freeze(['layer look', 'proof read', 'guard walk', 'projection read', 'closed-root inventory', 'proof']);
const INVENTORY_TIMEOUTS = new Set(['root_acquisition_timeout', 'root_acquisition_budget', 'time_budget']);
/** CERT r7. Why a gated finish's measurement left no proof to attempt, as one enumerated word (the record's
 * `stage`; null: a projection with complete guard negatives was kept, so the proof can be asked). It names what
 * was observed and adds nothing: `loading` (the document was still navigating, or the page states it is busy),
 * `time` (a read ran out of its time: budget.stage names it), `moved` (the page or the binding changed while it
 * was read: a revision, the binding, or the element tree between the two reads; an inventory that could not bind
 * the answer's neighbourhood at all is `page`), `covered` (a layer, a wall or a blocking state in the way), `list` (the list or record holding the
 * answer states no identity for each of its members), `page` (the page cannot be read whole: a cap, a parser
 * loss, an unread or opaque root), `unavailable` (a read did not come back). */
export const TASK_PROOF_MEASURE_STAGES = Object.freeze(['loading', 'time', 'moved', 'covered', 'list', 'page', 'unavailable']);
export const taskProofNow = rootClosureNow;
const clone = value => structuredClone(value);
const settled = revision => typeof revision?.url === 'string' && revision.url.length > 0
  && Number.isSafeInteger(revision.documentGeneration) && Number.isSafeInteger(revision.navigationEpoch) && revision.navigationPending === false;
const sameRevision = (a, b) => settled(a) && settled(b) && a.url === b.url
  && a.documentGeneration === b.documentGeneration && a.navigationEpoch === b.navigationEpoch;

export function createTaskProofMeasure({ runtime, now = taskProofNow, wallNow = Date.now } = {}) {
  let pool = null, readSerial = 0;
  const revision = () => { try { const value = runtime().pageRevision(); return value ? clone(value) : null; } catch { return null; } };
  const api = {
    /** A bound task was seen: start the closure worker ahead of its finish (no browser call). */
    prepare() { try { (pool ??= createRootClosureWorkerPool()).prewarm(); } catch { pool = null; } },
    close() { try { pool?.close(); } catch {} pool = null; },
    /**
     * request: { sequence, answers, ownerOperation, bindingGeneration, bindingHash, inputGeneration, current() }
     * current() is the host's own statement that the binding and the op are still the ones measured.
     *
     * CERT8 lane F: request.spareMs() (optional) states the op's remaining spare time, in milliseconds
     * (null without a live op bound). When the first guard read comes back unfenced — the closed-root
     * inventory answered but the element tree moved between the projection and the inventory, a mutation
     * during the read — and that spare time has room for a whole fresh read, the measurement retries the
     * fenced guard read ONCE: a new proof read and a new inventory, fenced against each other, inside the
     * op's remaining spare time (the retry's own ceiling is the smaller of the standard ceiling and that
     * spare time less TASK_PROOF_GUARD_RETRY_RESERVE_MS; the measurement's own first ceiling is not
     * extended). A retry still unfenced keeps its null guard facts (the pre-gate still abstains) and the
     * kept record states the retry and the discarded first read's cost; nothing else changes. Without
     * spareMs, or without room, the first read's record stands as before, byte for byte.
     */
    async measure(request) {
      const started = now(), r = runtime();
      // CERT8 lane F: the retry attempt's own ceiling (the op's remaining spare time less its reserve);
      // a request without one keeps the standard ceiling.
      const ceilingMs = Number.isFinite(request.ceilingMs) && request.ceilingMs > 0
        ? Math.min(request.ceilingMs, TASK_PROOF_BUDGET.ceilingMs) : TASK_PROOF_BUDGET.ceilingMs;
      const record = { phase: 'finish', measurementSequence: request.sequence, ownerOperation: request.ownerOperation,
        bindingGeneration: request.bindingGeneration, bindingHash: request.bindingHash, inputGeneration: request.inputGeneration,
        clock: TASK_PROOF_CLOCK, complete: false, reads: [], receipts: [], projection: null, rootClosure: null, rootPresence: null,
        identity: null, commands: [], availability: { unknown: true } };
      // The total ceiling, on the host clock, from the first instant of this measurement.
      const left = () => Math.max(0, ceilingMs - (now() - started));
      const budget = { clock: TASK_PROOF_CLOCK, ceilingMs, stage: null, part: null, spentMs: null };
      record.budget = budget;
      // The first stage that ran out of its time is the one named; `at` is the stage running when the ceiling passed.
      const ranOut = (stage, part = null) => { if (budget.stage === null) { budget.stage = stage; budget.part = part; } };
      const ceiling = at => { if (now() - started > ceilingMs) ranOut(at, 'ceiling'); };
      // CERT r7: the proof read's own payload once it came back (`seen`), for the stage word of a measurement that kept no proof.
      let seen = null;
      const word = out => out.reason === 'revision_unsettled' ? 'loading'
        : budget.stage !== null ? 'time'
        : !seen ? 'unavailable'
        : out.revisionStable !== true || out.bindingStable !== true || out.availability?.closureBindingChanged === true
          || out.rootClosure?.reasons?.includes('closure_structure_changed') ? 'moved'
        : out.layers?.[0]?.blocking === true || seen.observableDomGuardFacts?.wall === true || seen.observableDomGuardFacts?.blocking === true ? 'covered'
        : seen.observableDomGuardFacts?.busy === true ? 'loading'
        : out.layers?.[0]?.blocking !== false ? 'unavailable'
        : out.layers[0].complete !== true ? 'covered'
        : (seen.availability?.capsHit ?? []).length > 0 || (seen.availability?.parserLosses ?? []).length > 0 ? 'page'
        : seen.complete !== true ? 'list'
        : out.projection && out.runtimeFactsComplete === true ? null : 'page';
      const close = value => { ceiling(value.budgetAt ?? 'proof read'); budget.spentMs = now() - started; const { budgetAt, ...out } = value; return { ...out, stage: word(out), addedMs: budget.spentMs }; };
      const refuse = (reason, budgetAt) => close({ ...record, reason, budgetAt });
      const before = revision();
      if (!settled(before)) return refuse('revision_unsettled');
      record.revisionBefore = before; record.documentGeneration = before.documentGeneration;
      // 1. The kernel's own layer look. Its display keeps six layers: a full list is not a complete one.
      let over = null;
      const timing = { overlaysMs: null, lookMs: null, closureMs: null };
      record.timing = timing;
      const layerAllowed = Math.min(TASK_PROOF_BUDGET.layerLookMs, left());
      try { over = await r.overlays({ deadlineAtMs: wallNow() + layerAllowed }); } catch { over = null; }
      timing.overlaysMs = now() - started;
      if (over?.complete !== true && timing.overlaysMs >= layerAllowed) ranOut('layer look');
      const listed = Array.isArray(over?.overlays) ? over.overlays : null;
      const layers = [{ complete: over?.complete === true && listed !== null && listed.length < 6,
        blocking: listed === null ? null : over.locked === true || listed.some(layer => layer?.modal === true || layer?.covering === true || layer?.kind === 'adblock') }];
      record.layers = clone(layers);
      // 2. The proof read, bracketed on the host clock.
      const context = { pageId: null, documentId: null, documentGeneration: before.documentGeneration, inputGeneration: request.inputGeneration,
        bindingGeneration: request.bindingGeneration, bindingHash: request.bindingHash, ownerOperation: request.ownerOperation,
        measurementSequence: request.sequence, revisionBefore: before, url: before.url, project: true, requireGuardAdmission: true };
      const a = now(), lookAllowed = left();
      let look = null;
      // The one evaluation is told what is left of the ceiling and its two own budgets; the host deadline is the same remainder.
      try { look = await r.taskLook({ proof: { answers: request.answers, context, layers,
        budget: { totalMs: lookAllowed, guardWalkMs: TASK_PROOF_BUDGET.guardWalkMs, projectionMs: TASK_PROOF_BUDGET.projectionMs } },
        deadlineAtMs: wallNow() + lookAllowed }); } catch { look = null; }
      const b = now();
      timing.lookMs = b - a;
      // The stage the evaluation itself names; else, a read that did not come back inside what it was allowed.
      const inPage = look?.proof?.budget ?? null;
      timing.guardWalkMs = Number.isFinite(inPage?.guardWalkMs) ? inPage.guardWalkMs : null;
      timing.projectionMs = Number.isFinite(inPage?.projectionMs) ? inPage.projectionMs : null;
      if (TASK_PROOF_STAGES.includes(inPage?.stage)) ranOut(inPage.stage, typeof inPage.part === 'string' ? inPage.part : null);
      else if (!look?.proof && (look?.proofReason === 'deadline' || timing.lookMs >= lookAllowed)) ranOut('proof read');
      const payload = look?.proof ?? null, afterRead = revision();
      seen = payload;
      const revisionStable = sameRevision(before, afterRead) && sameRevision(before, look?.revision) && sameRevision(before, look?.revisionAfter);
      const bindingStable = request.current() === true;
      record.a = a; record.b = b; record.revisionAfter = afterRead; record.revisionStable = revisionStable; record.bindingStable = bindingStable;
      record.readMs = Number.isFinite(payload?.readMs) ? payload.readMs : null;
      record.complete = payload?.complete === true && revisionStable && bindingStable;
      record.availability = { ...(payload?.availability ?? {}), sourceIncomplete: !payload,
        unknown: payload?.availability?.unknown === true || !payload || !revisionStable || !bindingStable };
      if (!record.complete) record.availability.complete = false;
      if (!payload) return refuse(look?.proofReason ?? 'proof_read_unavailable', 'proof read');
      let projection = payload.projection ?? null;
      if (projection?.schema === 'apc-task-proof-wire.v1') {
        try { projection = decodeTaskProofProjectionWire(projection); }
        catch { projection = null; record.complete = false; record.availability = { ...record.availability, complete: false, unknown: true, wireError: true }; }
      }
      // A projection the reader discarded because its own time ran out.
      if (projection?.availability?.budgetExceeded === true || (projection?.availability?.capsHit ?? []).includes('budget')) ranOut('projection read', 'projection');
      ceiling('proof read');
      // 3. The closed-root inventory, only behind a complete projection of this same bracket.
      let identity = null;
      if (record.complete && projection) {
        let got = null;
        const closing = now();
        // The inventory's own deadline, or what is left of the ceiling if that is less.
        const inventoryAllowed = Math.min(TASK_PROOF_BUDGET.inventoryMs, left());
        try { got = await r.taskRootClosure({ gated: true, op: 'finish', sequence: request.sequence, revisionBefore: before,
          neighbourhood: projection.rootNeighbourhood ?? null, deadlineMs: inventoryAllowed, workerPool: pool ??= createRootClosureWorkerPool() }); }
        catch { got = null; }
        timing.closureMs = now() - closing;
        if ([got?.reason, ...(got?.closure?.reasons ?? []), ...(got?.closure?.rootPresence?.reasons ?? [])].some(reason => INVENTORY_TIMEOUTS.has(reason))
          || (!got?.closure && timing.closureMs >= inventoryAllowed)) ranOut('closed-root inventory');
        ceiling('closed-root inventory');
        const observed = got?.closure ?? null; identity = got?.identity ?? null;
        record.commands = Array.isArray(got?.commands) ? [...got.commands] : [];
        // The native graph follows the isolated read in another renderer turn: only a graph whose element
        // tree equals the projection's stands for the same document state.
        const fenced = observed?.rootPresence?.structureFence === 'element-tree-equal'
          && observed.rootPresence.currentComplete === true && observed.rootPresence.certificationEligible === true;
        record.rootClosure = !observed ? null : fenced ? clone(observed) : { ...clone(observed), currentComplete: false,
          reasons: [...new Set([...(observed.reasons ?? []), 'closure_transaction_unfenced'])],
          rootPresence: { ...clone(observed.rootPresence), certificationEligible: false, currentComplete: false,
            reasons: [...new Set([...(observed.rootPresence?.reasons ?? []), 'closure_transaction_unfenced'])] } };
        if (!observed) record.closureReason = got?.reason ?? 'root_closure_unavailable';
        const afterClosure = revision();
        if (!sameRevision(before, afterClosure) || request.current() !== true) {
          record.complete = false; record.bindingStable = false;
          record.availability = { ...record.availability, complete: false, unknown: true, closureBindingChanged: true };
        }
        record.rootPresence = record.complete ? record.rootClosure?.rootPresence ?? null : null;
        // Frame elements take their native frame ids from the same fenced graph (metadata only).
        const native = record.rootPresence;
        if (native?.structureFence === 'element-tree-equal' && Array.isArray(native.frameBindings) && Array.isArray(projection.frames)) {
          projection = { ...projection, frames: projection.frames.map(frame => {
            const matches = native.frameBindings.filter(row => row.nodeId === frame.nodeId);
            return matches.length === 1 ? { ...frame, frameId: matches[0].frameId } : frame;
          }) };
        }
      }
      // Identity is the closure read's own: the page target, its main frame, that frame's loader.
      record.identity = identity ? clone(identity) : null;
      record.pageId = identity?.pageId ?? null; record.documentId = identity?.documentId ?? null;
      record.reads = (payload.reads ?? []).map(read => ({ ...read, id: `host-read:${++readSerial}`, a, b, clock: TASK_PROOF_CLOCK,
        pageId: record.pageId, documentGeneration: before.documentGeneration, inputGeneration: request.inputGeneration,
        complete: read.complete === true && record.complete === true && record.pageId !== null }));
      record.receipts = (payload.receipts ?? []).map(receipt => ({ ...receipt, strictRevision: clone(before),
        inputGeneration: request.inputGeneration, bindingGeneration: request.bindingGeneration,
        complete: receipt.complete === true && revisionStable && bindingStable }));
      // Guard negatives belong to this bracket: the open-DOM walk, complete only with the native root inventory.
      const observableComplete = record.complete && payload.observableDomGuardCoverage?.scope === 'document-and-open-shadow-roots'
        && payload.observableDomGuardCoverage.complete === true
        && ['busy', 'wall', 'blocking'].every(key => typeof payload.observableDomGuardFacts?.[key] === 'boolean');
      record.observableDomGuardFacts = Object.fromEntries(['busy', 'wall', 'blocking'].map(key => [key,
        observableComplete ? payload.observableDomGuardFacts[key] : null]));
      record.observableDomGuardCoverage = { scope: 'document-and-open-shadow-roots', complete: observableComplete };
      record.guardRootCoverage = taskGuardRootCoverage({ pageId: record.pageId, documentGeneration: before.documentGeneration,
        measurementSequence: request.sequence, revisionBefore: before, ...(record.rootPresence ? { rootPresence: record.rootPresence } : {}) });
      if (record.rootClosure?.reasons?.includes('closure_transaction_unfenced')) record.guardRootCoverage.reason = 'closure_transaction_unfenced';
      const guardsComplete = observableComplete && record.guardRootCoverage.complete && record.rootPresence?.source === 'gated-finish-pierced-graph';
      record.runtimeFactsComplete = guardsComplete;
      record.runtimeFacts = Object.fromEntries(['busy', 'wall', 'blocking'].map(key => [key, guardsComplete ? record.observableDomGuardFacts[key] : null]));
      record.runtimeFacts.navigationPending = guardsComplete ? before.navigationPending : null;
      // A projection is kept only for a page whose every observable guard is clear and whose roots are all read.
      if (record.guardRootCoverage.knownOpaque || !observableComplete || !Object.values(record.observableDomGuardFacts).every(value => value === false)) projection = null;
      if (projection) {
        if (record.guardRootCoverage.complete) {
          // Replace only the missing-native-root marker; no frame, parser, cap or closed-root refusal is erased.
          const remaining = projection.coverage?.remainingOpaque;
          const opaque = Array.isArray(remaining) ? remaining.filter(item => item?.kind !== 'root-presence') : remaining;
          projection = { ...projection, coverage: { ...projection.coverage, relevantClosedRootsResolved: true, remainingOpaque: opaque },
            availability: { ...projection.availability, rootPresence: 'available', remainingOpaque: opaque } };
        }
        projection = { ...projection, pageId: record.pageId, documentId: record.documentId,
          revisionBefore: clone(before), revisionAfter: clone(afterRead), revisionAtProof: clone(afterRead),
          read: record.reads.at(-1) ?? null,
          ...(!record.guardRootCoverage.complete ? { coverage: { ...projection.coverage, relevantClosedRootsResolved: false } } : {}),
          availability: { ...projection.availability,
            ...(!record.guardRootCoverage.complete ? { complete: false, unknown: true, rootPresence: 'unavailable' } : {}),
            ...(record.availability.unknown ? { unknown: true, complete: false } : {}),
            ...(!bindingStable ? { bindingChangedOrUnavailable: true } : {}),
            ...(!revisionStable ? { unknown: true, revisionChanged: true } : {}) } };
      }
      record.projection = projection;
      record.proofMs = Number.isFinite(projection?.metrics?.elapsedMs) ? projection.metrics.elapsedMs : null;
      const outcome = close({ ...record, budgetAt: record.rootClosure || record.closureReason ? 'closed-root inventory' : 'proof read' });
      // CERT8 lane F: the first guard read was unfenced — the inventory answered, but the element tree
      // moved between the projection and it (a mutation during the read), so the guard facts cannot be
      // fenced inside the closure transaction and stay null. One whole fresh fenced read (a new proof
      // read and a new inventory, fenced against each other) is tried again inside the op's remaining
      // spare time; the record kept is the retry's, with the retry and the discarded first read's cost
      // stated on it. Still unfenced after the retry, the facts stay null (the pre-gate still abstains).
      if (outcome.complete === true && !request.guardReadRetry
        && outcome.rootClosure?.reasons?.includes('closure_transaction_unfenced') === true && typeof request.spareMs === 'function') {
        let spare = null;
        try { spare = request.spareMs(); } catch { spare = null; }
        if (Number.isFinite(spare) && spare >= TASK_PROOF_GUARD_RETRY_MIN_MS) {
          const retry = await api.measure({ ...request, guardReadRetry: true,
            ceilingMs: Math.max(TASK_PROOF_GUARD_RETRY_MIN_MS, Math.min(TASK_PROOF_BUDGET.ceilingMs, spare - TASK_PROOF_GUARD_RETRY_RESERVE_MS)) });
          if (retry) return { ...retry, guardReadRetry: { retried: true, reason: 'closure_transaction_unfenced',
            firstSpentMs: Number.isFinite(outcome.budget.spentMs) ? outcome.budget.spentMs : null, firstStage: outcome.stage ?? null } };
        }
      }
      return outcome;
    },
    /**
     * CORE-4 (the director's stability ruling, 11 Oct 2026): a second read of the same lists, for the stability witness
     * of a page whose network never quiets. The same proof read (the same answers, so the same lists), bracketed by the
     * page revision on the host clock; only its list keys (identities, count, subtree digest) are kept. allowedMs bounds it.
     */
    async stabilityRead(request, allowedMs) {
      const r = runtime(), before = revision();
      if (!settled(before) || !(allowedMs > 0)) return { complete: false, reason: !settled(before) ? 'revision_unsettled' : 'no_time' };
      const context = { pageId: null, documentId: null, documentGeneration: before.documentGeneration, inputGeneration: request.inputGeneration,
        bindingGeneration: request.bindingGeneration, bindingHash: request.bindingHash, ownerOperation: request.ownerOperation,
        measurementSequence: request.sequence, revisionBefore: before, url: before.url, project: false, requireGuardAdmission: true };
      const a = now();
      let look = null;
      try { look = await r.taskLook({ proof: { answers: request.answers, context, layers: [],
        budget: { totalMs: allowedMs, guardWalkMs: Math.min(TASK_PROOF_BUDGET.guardWalkMs, allowedMs), projectionMs: Math.min(TASK_PROOF_BUDGET.projectionMs, allowedMs) } },
        deadlineAtMs: wallNow() + allowedMs }); } catch { look = null; }
      const b = now(), after = revision(), payload = look?.proof ?? null;
      const reads = (payload?.reads ?? []).map(read => ({ listId: read.listId, extent: read.extent, complete: read.complete === true,
        sequence: (read.sequence ?? []).map(member => ({ identityTuple: clone(member.identityTuple ?? null), identityComplete: member.identityComplete === true })),
        subtreeDigest: typeof read.subtreeDigest === 'string' ? read.subtreeDigest : null }));
      return { complete: payload?.complete === true && sameRevision(before, after) && request.current() === true, a, b, clock: TASK_PROOF_CLOCK,
        revisionBefore: before, revisionAfter: after, reads };
    },
    /**
     * CORE-5 (the director's ruling DR-103, 11 Oct 2026): the load-time witness of a newly loaded document. The kernel's
     * layer look and ONE proof read with no answers (its projection: rule R's facts, the population's members, the
     * controls), bracketed by the page revision; no closed-root inventory. allowedMs bounds it. The projection is kept
     * only when the read came back whole on one settled revision with the binding current (else `complete: false`).
     */
    async loadWitnessRead(request, allowedMs) {
      const started = now(), r = runtime(), before = revision();
      if (!settled(before) || !(allowedMs > 0)) return { complete: false, reason: !settled(before) ? 'revision_unsettled' : 'no_time', revision: before };
      const left = () => Math.max(0, allowedMs - (now() - started));
      // CERT9 lane c (CERT9-c-4): a renderer the kernel marked unresponsive (an earlier page action of the op outlived
      // its deadline on a loaded machine) fails every read at once, so the witness came back empty in 1-40 ms. It is
      // asked once more first, as the owner asks before it gives a page up (confirmResponsive: one trivial unwatched
      // evaluation, at most half of this read's time): a page that answers was busy, not lost, and is read now; one
      // still silent leaves the witness unavailable as before. Nothing on the page is touched, and the read below is
      // kept only whole on the revision taken above, so it states the document as loaded, before any op began on it.
      try {
        if (r.health?.()?.state === 'renderer_unresponsive' && typeof r.confirmResponsive === 'function') {
          await r.confirmResponsive({ deadlineAtMs: wallNow() + Math.floor(left() / 2) });
        }
      } catch { /* the read below says whether the page answers */ }
      let over = null;
      try { over = await r.overlays({ deadlineAtMs: wallNow() + Math.min(TASK_PROOF_BUDGET.layerLookMs, left()) }); } catch { over = null; }
      const listed = Array.isArray(over?.overlays) ? over.overlays : null;
      const layers = [{ complete: over?.complete === true && listed !== null && listed.length < 6,
        blocking: listed === null ? null : over.locked === true || listed.some(layer => layer?.modal === true || layer?.covering === true || layer?.kind === 'adblock') }];
      const context = { pageId: null, documentId: null, documentGeneration: before.documentGeneration, inputGeneration: request.inputGeneration,
        bindingGeneration: request.bindingGeneration, bindingHash: request.bindingHash, ownerOperation: request.ownerOperation,
        measurementSequence: null, revisionBefore: before, url: before.url, project: true, requireGuardAdmission: true };
      const lookAllowed = left();
      let look = null;
      if (lookAllowed > 0) {
        try { look = await r.taskLook({ proof: { answers: [], context, layers, budget: { totalMs: lookAllowed,
          guardWalkMs: Math.min(TASK_PROOF_BUDGET.guardWalkMs, lookAllowed), projectionMs: Math.min(TASK_PROOF_BUDGET.projectionMs, lookAllowed) } },
          deadlineAtMs: wallNow() + lookAllowed }); } catch { look = null; }
      }
      const after = revision(), payload = look?.proof ?? null;
      let projection = payload?.projection ?? null;
      if (projection?.schema === 'apc-task-proof-wire.v1') { try { projection = decodeTaskProofProjectionWire(projection); } catch { projection = null; } }
      const stable = sameRevision(before, after) && sameRevision(before, look?.revision) && sameRevision(before, look?.revisionAfter) && request.current() === true;
      const reason = !payload ? look?.proofReason ?? 'proof_read_unavailable' : !stable ? 'moved' : !projection ? 'no_projection' : null;
      return { complete: reason === null, reason, revision: before, projection: reason === null ? projection : null, ms: now() - started, clock: TASK_PROOF_CLOCK };
    },
  };
  return Object.freeze(api);
}
