// Private owner joins for a host-bound task's finish. The freshness facts come
// from outputs the kernel and the owner already provide: the runtime's
// networkQuietSinceMs() and pageRevision(), the finish reply's own evidence,
// and the owner's record of the ops it began. No hook is installed and no
// input is observed.
//
// The page proof (the projection, the node-bound display receipts, the guard
// negatives and the closed-root inventory) is read once, by measure(), at the
// gated finish of a bound task: an accepted finish of a closed contract whose
// answer has the contract's shape. Without that measurement those facts stay
// unavailable, by name, and are never inferred; the engine lane is the one the
// owner states for the runtime it built. A finish whose facts are unavailable
// is NOT VERIFIED.
import { isDeepStrictEqual as same } from 'node:util';
import { finishEvidenceRecords } from './task-finish-check.mjs';
import { TASK_PROOF_QUIET_SOURCE, TASK_PROOF_QUIET_MS } from './task-proof-freshness-reader.mjs';
import { currentOp, OP_RESERVE_MS } from './apc-op-bounds.mjs';
import { taskDonePreGate } from './task-done.mjs';
import { createTaskProofMeasure, taskProofNow, TASK_PROOF_CLOCK, TASK_PROOF_BUDGET } from './task-proof-measure.mjs';
import { loadWitnessSummary, loadWitnessCompare, TASK_PROOF_LOAD_WITNESS, TASK_PROOF_LOAD_WITNESS_OPS, TASK_PROOF_LOAD_WITNESS_BASIS } from './task-proof-load-witness.mjs';
import { agentStateOps } from './pure/agent-state-ops.mjs';

const clone = value => structuredClone(value);
const answerValues = value => typeof value === 'string' ? [value]
  : Array.isArray(value) && value.every(item => typeof item === 'string') ? clone(value) : null;
// The form in which a finish reply names a value (the owner's own normal form).
const normal = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 200);
const commandKey = command => Object.fromEntries(Object.entries(command ?? {}).filter(([key]) => !['id', 'presentation'].includes(key)));
const ROOT_PRESENCE_UNAVAILABLE = Object.freeze({ schema: 'apc-root-presence.v1', available: false, complete: false,
  certificationEligible: false, source: 'unavailable', reasons: Object.freeze(['closed_root_presence_unobservable']) });

/** isInput(command): whether an owner op can change the page (the owner passes its page-free set).
 * isRead(command): whether an owner op only watches or shows the page (the owner's read-only set, and finish, which
 * turns the wheel and presses nothing); every other op may define the list.
 * lane: the engine lane of the runtime the owner built ('chromium' for the driver it injects), or null. */
/** CORE-4 (ruling A): the measurement's wait for the host to be quiet, at most `ms`, polled every `pollMs`. */
export const TASK_PROOF_QUIET_WAIT = Object.freeze({ ms: 1_500, pollMs: 50 });
/** CORE-4 (the stability ruling): the second read starts at least `gapMs` (+ `marginMs`) after the first read ended; it may take `readMs`. */
export const TASK_PROOF_STABILITY = Object.freeze({ gapMs: 300, marginMs: 10, readMs: 1_500 });
/** The source the freshness rule's stability witness names (task-proof-freshness-reader.mjs). */
export const TASK_PROOF_STABILITY_SOURCE = 'host.stabilityPair';

export function createTaskProofHost({ runtime, binding, ports, isInput = () => true, isRead = () => false, lane = null, now = taskProofNow }) {
  // One record per op entry: a finish answers for itself even when a later op has begun (its count says so).
  let records = new WeakMap(), latest = null, serial = 0, inputSerial = 0, pendingNext = null, chain = [], chainOperations = [], presented = [];
  // The owner's own dispatch record, with host times: every op it began that can touch the page.
  let ops = [], opsLost = false, measureSerial = 0, documentSeen = null;
  // CORE-5: the load-time witness of the latest document loaded during an op of this task (task-proof-load-witness.mjs).
  let loadWitness = null;
  const measurer = createTaskProofMeasure({ runtime, now });
  const sameDocument = (a, b) => !!a && !!b && a.url === b.url && a.documentGeneration === b.documentGeneration && a.navigationEpoch === b.navigationEpoch;
  const enabled = record => !!record?.token && binding.isCurrent(record.token);
  // The kernel's passive document identity; null while no http(s) page is open.
  const revision = () => { try { return runtime().pageRevision() ?? null; } catch { return null; } };
  const quiet = () => { try { return runtime().networkQuietSinceMs(); } catch { return undefined; } };
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const stabilityPair = async (active, m, values) => {
    const op = currentOp(), spare = () => op ? op.left() - OP_RESERVE_MS : Infinity;
    const waitMs = Math.max(0, TASK_PROOF_STABILITY.gapMs - (now() - m.b) + TASK_PROOF_STABILITY.marginMs);
    if (spare() < waitMs + TASK_PROOF_STABILITY.readMs) return undefined;
    for (let slept = 0; slept < waitMs; slept += TASK_PROOF_QUIET_WAIT.pollMs) await sleep(Math.min(TASK_PROOF_QUIET_WAIT.pollMs, waitMs - slept));
    const second = await measurer.stabilityRead({ answers: values, ownerOperation: active.id, sequence: ++measureSerial,
      bindingGeneration: active.token.generation, bindingHash: active.token.hash, inputGeneration: active.inputsAtBegin,
      current: () => enabled(active) && inputSerial === active.inputsAtBegin }, Math.min(TASK_PROOF_STABILITY.readMs, spare()));
    const selection = active.contract?.selection, n = selection?.kind === 'FIRST' && Number.isSafeInteger(selection.N) ? selection.N : null;
    const summary = read => ({ listId: read.listId, count: typeof read.extent === 'number' ? read.extent : read.extent?.count ?? null,
      prefix: (n === null ? read.sequence ?? [] : (read.sequence ?? []).slice(0, n)).map(member => clone(member.identityTuple ?? null)),
      digest: read.subtreeDigest ?? null, complete: read.complete === true });
    return { source: TASK_PROOF_STABILITY_SOURCE, gapMs: Number.isFinite(second?.a) ? second.a - m.b : null,
      revisionBefore: clone(m.revisionBefore ?? null), revisionAfter: clone(second?.revisionAfter ?? null), secondComplete: second?.complete === true,
      first: m.reads.map(summary), second: (second?.reads ?? []).map(summary) };
  };
  const quietHeld = value => typeof value === 'number' && Number.isFinite(value) && value >= TASK_PROOF_QUIET_MS;
  const waitForQuiet = async () => {
    const op = currentOp(), started = now();
    const allowedMs = Math.max(0, Math.min(TASK_PROOF_QUIET_WAIT.ms, op ? op.left() - OP_RESERVE_MS - TASK_PROOF_BUDGET.ceilingMs : TASK_PROOF_QUIET_WAIT.ms));
    let polls = 0, value = quiet();
    while (!quietHeld(value) && polls < Math.floor(allowedMs / TASK_PROOF_QUIET_WAIT.pollMs)) {
      await new Promise(resolve => setTimeout(resolve, TASK_PROOF_QUIET_WAIT.pollMs));
      polls += 1; value = quiet();
    }
    return { reached: quietHeld(value), polls, allowedMs, waitedMs: now() - started, sinceMs: value ?? null };
  };
  // CORE-5: the view an op carries (`then`: the owner reads the page it leaves, after its act, in the same op), by its op
  // name ('view' when it names none the host knows); null without one.
  const viewOf = command => { const spec = command?.then; if (spec === undefined || spec === null) return null;
    return typeof spec === 'string' ? spec : typeof spec?.op === 'string' ? spec.op : typeof spec?.find === 'string' ? 'find' : 'view'; };
  const readOp = op => { try { return isRead({ op }) === true; } catch { return false; } };
  // CORE-5: every op the owner began on the measured document other than the finish, and the view the op that loaded it
  // carried (the view acted on this document after its load, inside that op: today's record omitted it).
  const opsOnDocument = active => [
    ...(documentSeen?.causedBy?.view ? [{ ownerOperation: documentSeen.causedBy.ownerOperation, op: documentSeen.causedBy.view,
      beganAtMs: documentSeen.causedBy.beganAtMs, read: readOp(documentSeen.causedBy.view), loadView: true }] : []),
    ...ops.filter(op => op.ownerOperation >= documentSeen.firstSeenOperation && op.ownerOperation !== active.id)];
  // CORE-5 (the director's ruling DR-103, 11 Oct 2026). The load-time witness: after an op of a bound task during which
  // another document loaded (the op began on one document and leaves another), ONE read of that document as loaded,
  // before any op begins on it, inside the op's spare time (its reserve kept): the kernel's layer look and the proof read
  // with no answers, summarised (task-proof-load-witness.mjs). Where that read found no results population yet (a page
  // that draws its results after its load), the first op begun on the document reads it once more BEFORE it acts
  // (`before`: the owner asks before the act; nothing has acted on the document yet). Nothing is read for any other op,
  // for the finish, or with no task bound. The owner asks through measure() (baseline null before the act).
  const loadRead = async (command, entry, before = false) => {
    const active = entry ? records.get(entry) : null;
    if (!active || command?.op === 'finish' || !same(commandKey(command), commandKey(active.command)) || !enabled(active)) return null;
    const loaded = clone(revision());
    if (!loaded || loaded.navigationPending !== false) return null;
    let held;
    if (before) {
      // Only the first op that can touch the page begun on the document a bound op loaded (no other such op began on it;
      // page-free ops act on nothing), and only an op that may stand under the witness (it reads or watches: an op that
      // presses, types or leaves would end the route anyway), while that load's read stands incomplete, once.
      const own = ops.find(op => op.ownerOperation === active.id);
      // CERT8 (DR-129): while the load's read has seen no population (a list drawn late), each admitted op that
      // begins on the document reads it again until one sees it; an op that is neither a read nor admitted ends
      // the route as before. The finish's comparison still guards every change after the witness.
      const admitted = op => op.read || TASK_PROOF_LOAD_WITNESS_OPS.includes(op.op);
      if (!own || !admitted(own)
        || !documentSeen || documentSeen.causedBy?.view
        || ops.some(op => op.ownerOperation >= documentSeen.firstSeenOperation && op.ownerOperation !== active.id && !admitted(op))
        || !sameDocument(documentSeen.revision, loaded)
        || !sameDocument(active.revisionAtBegin, loaded) || !loadWitness || !sameDocument(loadWitness.revision, loaded)
        || loadWitness.summary !== null) return null;
      held = loadWitness; held.again = true; held.reason = null; held.ms = null;
    } else {
      if (sameDocument(active.revisionAtBegin, loaded)) return null;
      if (loadWitness && sameDocument(loadWitness.revision, loaded)) return null;
      held = { revision: loaded, operation: active.id, summary: null, reason: null, ms: null, again: false };
      loadWitness = held;
    }
    const op = currentOp(), spare = op ? op.left() - OP_RESERVE_MS : Infinity;
    const allowedMs = Math.min(TASK_PROOF_LOAD_WITNESS.readMs, spare);
    const told = () => ({ phase: before ? 'before' : 'load', revision: clone(held.revision), operation: held.operation, complete: held.summary !== null, reason: held.reason, ms: held.ms });
    if (!(allowedMs >= TASK_PROOF_LOAD_WITNESS.minMs)) { held.reason = 'no_time'; return told(); }
    let read = null;
    try { read = await measurer.loadWitnessRead({ ownerOperation: active.id, bindingGeneration: active.token.generation, bindingHash: active.token.hash,
      inputGeneration: active.inputsAtBegin, current: () => enabled(active) && inputSerial === active.inputsAtBegin }, allowedMs); } catch { read = null; }
    held.ms = Number.isFinite(read?.ms) ? read.ms : null;
    if (read?.complete !== true || !sameDocument(read.revision, loaded)) { held.reason = read?.reason ?? 'unavailable'; return told(); }
    const summary = loadWitnessSummary(read.projection);
    if (summary.complete === true) held.summary = summary; else held.reason = summary.reason;
    return told();
  };
  // CORE-5: at the gated finish, when some op begun on the measured document since its load is not read-only, whether
  // the load-time witness of THIS document (read before any op began on it) equals the finish's measurement and every
  // such op only reads or watches. Null when every op was read-only (nothing to compare). Decided here, applied by receipt.
  const loadVerdict = (active, m) => {
    if (!m || !documentSeen || !sameDocument(documentSeen.revision, m.revisionBefore)) return null;
    const since = opsOnDocument(active);
    if (since.every(op => op.read)) return null;
    const selection = active.contract?.selection;
    const verdict = !loadWitness || !sameDocument(loadWitness.revision, documentSeen.revision) || !(loadWitness.operation < documentSeen.firstSeenOperation)
      ? { holds: false, why: 'witness' }
      : opsLost || !since.every(op => op.read || TASK_PROOF_LOAD_WITNESS_OPS.includes(op.op)) ? { holds: false, why: 'ops' }
      : loadWitnessCompare({ witness: loadWitness.summary ?? { complete: false }, finish: loadWitnessSummary(m.projection), listId: m.reads?.at(-1)?.listId ?? null,
        n: selection?.kind === 'FIRST' ? selection.N : null });
    return { ...verdict, operations: since.map(op => op.ownerOperation), reason: loadWitness?.reason ?? null, readMs: loadWitness?.ms ?? null };
  };
  const api = {
    begin(command, entry) {
      serial += 1;
      // The owner's own dispatch record: every op it begins that can touch the page.
      let input = true;
      try { input = isInput(command) !== false; } catch { input = true; }
      if (input) inputSerial += 1;
      const beganAtMs = now(), revisionAtBegin = clone(revision());
      const active = entry ? { entry, token: entry.token, contract: entry.contract, command: clone(command), id: serial,
        inputsAtBegin: inputSerial, revisionAtBegin, beganAtMs } : null;
      latest = active;
      if (entry) records.set(entry, active);
      if (!enabled(active)) { chain = []; chainOperations = []; presented = []; pendingNext = null; ops = []; opsLost = false; documentSeen = null; loadWitness = null; return; }
      // Kept only while a task is bound. The document the host sees now, when it first saw it, and the op begun before that.
      if (!sameDocument(documentSeen?.revision, revisionAtBegin)) documentSeen = { revision: revisionAtBegin, firstSeenAtMs: beganAtMs,
        firstSeenOperation: serial, previousDocumentGeneration: Number.isSafeInteger(documentSeen?.revision?.documentGeneration) ? documentSeen.revision.documentGeneration : null,
        // CORE-5: an op of this task began while no http(s) document was open (the kernel's pageRevision() was null): the
        // document seen now was loaded after it began. Not stated when the host saw nothing before (the task bound later).
        previousAbsent: documentSeen !== null && documentSeen.revision === null, causedBy: ops.at(-1) ? { ownerOperation: ops.at(-1).ownerOperation, op: ops.at(-1).op, beganAtMs: ops.at(-1).beganAtMs, view: ops.at(-1).view ?? null } : null };
      if (input) {
        let read = false;
        try { read = isRead(command) === true; } catch { read = false; }
        // DR-159: whether the op can change the state of the page it acts on (src/pure/agent-state-ops.mjs: it types,
        // fills, selects, checks, presses or clicks, sends keys, drags, uploads or runs a script; not a read, a
        // navigation or a watch). Judged from the command as the owner began it; anything unknown can.
        let changing = true;
        try { changing = agentStateOps({ op: 'classify', read, command: { op: command?.op, pages: command?.pages, pageTurn: command?.pageTurn,
          then: command?.then === undefined ? undefined : clone(command.then) } }).changing !== false; } catch { changing = true; }
        ops.push({ ownerOperation: serial, op: typeof command?.op === 'string' ? command.op : null, beganAtMs, read, view: viewOf(command), changing });
        if (ops.length > 512) { ops.shift(); opsLost = true; }
      }
      measurer.prepare();
      const continued = pendingNext && same(commandKey(command), pendingNext.command)
        && entry.token === pendingNext.token && same(active.revisionAtBegin, pendingNext.revision);
      if (!continued) { chain = []; chainOperations = []; presented = []; }
      // Only this owner's previously emitted shown values survive an exact
      // continuation. Equal strings are not merged: two fields can agree.
      active.priorBatches = clone(chain); active.priorBatchOperations = clone(chainOperations);
      active.priorPresentedValues = clone(presented);
      pendingNext = null;
    },
    // The gated finish's one measurement. It runs for a bound task only, after the finish answered,
    // and only when the certificate could be asked at all; otherwise nothing is read.
    // CORE-5: for any other op of a bound task, the load-time witness of a document it loaded (loadRead, above).
    async measure(command, baseline = {}, entry = latest?.entry) {
      if (command?.op !== 'finish') return loadRead(command, entry, baseline === null);
      const active = entry ? records.get(entry) : null;
      if (!active || command?.op !== 'finish' || !same(commandKey(command), commandKey(active.command)) || !enabled(active)) return null;
      if (active.measured) return active.measurement ?? null;
      active.measured = true; active.measurement = null;
      const values = answerValues(command.text);
      // One reply's finish: display receipts are read now, so an answer continued over several replies is not measured.
      if ((baseline?.ok !== true || baseline?.bounded === true || baseline?.from === 'page') || active.contract?.closed !== true || !values || (active.priorBatches ?? []).length > 0) {
        // CERT r7: the first of these that holds is the stage the reply names (an open contract has its own needs).
        active.stage = active.contract?.closed !== true ? null : (baseline?.ok !== true || baseline?.bounded === true || baseline?.from === 'page') ? 'finish' : !values ? 'answer' : 'continued';
        return null;
      }
      let shaped = false;
      try { shaped = taskDonePreGate(active.contract, { ...command, text: values }, { busy: false, wall: false, blocking: false, navigationPending: false }) === true; }
      catch { shaped = false; }
      if (!shaped) { active.stage = 'answer'; return null; }
      let capable = false;
      try { const r = runtime(); capable = ['overlays', 'taskLook', 'taskRootClosure'].every(name => typeof r?.[name] === 'function'); } catch { capable = false; }
      if (!capable) { active.stage = 'lane'; return null; }
      const captured = () => { try { return binding.capture(); } catch { return null; } };
      // CORE-4 (the director's ruling A, 11 Oct 2026). The measurement may wait for the host to be quiet: after the
      // finish's own reads, before its own, polling the kernel's existing networkQuietSinceMs() output, for at most
      // TASK_PROOF_QUIET_WAIT.ms and only inside the op's spare time (what the op keeps for its answer and the whole
      // certificate ceiling stay reserved). Bounded by its poll count, whatever the clock. Past it the freshness rule
      // refuses as before; the quiet the rule judges is still read at the receipt, after every read.
      active.quietWait = await waitForQuiet();
      try {
        active.measurement = await measurer.measure({ sequence: ++measureSerial, answers: values, ownerOperation: active.id,
          bindingGeneration: active.token.generation, bindingHash: active.token.hash, inputGeneration: active.inputsAtBegin,
          current: () => enabled(active) && captured()?.generation === active.token.generation && inputSerial === active.inputsAtBegin,
          // CERT8 lane F: the op's remaining spare time (its reserve kept), as a statement only — the one
          // fenced-guard-read retry of an unfenced first read runs inside it (task-proof-measure.mjs);
          // null without a live op bound. Nothing else reads it and no read starts for it alone.
          spareMs: () => { const op = currentOp(); return op && typeof op.left === 'function' ? op.left() - OP_RESERVE_MS : null; } });
      } catch { active.measurement = null; }
      active.stage = active.measurement ? active.measurement.stage ?? null : 'unavailable';
      // CORE-4 (the director's stability ruling, 11 Oct 2026). Where the host did not quiet before the reads, the
      // stability witness: the same lists read again at least TASK_PROOF_STABILITY.gapMs after the measurement's read
      // ended, inside the op's spare time (its reserve kept), each read's first N identities, count and subtree digest
      // stated for the freshness rule (which compares them). Nothing is decided here.
      active.stability = undefined;
      const m = active.measurement;
      if (m && m.complete === true && active.quietWait?.reached !== true && Array.isArray(m.reads) && m.reads.length > 0 && Number.isFinite(m.b)) {
        try { active.stability = await stabilityPair(active, m, values); } catch { active.stability = undefined; }
      }
      // CORE-5: the load-time witness's comparison with this measurement (kept on the private record; receipt applies it).
      if (m) { try { m.loadWitness = loadVerdict(active, m); } catch { m.loadWitness = { holds: false, why: 'error' }; } }
      return active.measurement;
    },
    receipt(command, baseline = {}, entry = latest?.entry) {
      const active = entry ? records.get(entry) : null;
      if (!active || !same(commandKey(command), commandKey(active.command))) return { refused: true };
      if (!enabled(active)) return { refused: true };
      const receiptStarted = now();
      const before = active.revisionAtBegin, after = clone(revision());
      const revisionChanged = !before || !after || !same(before, after);
      // The finish reply's own evidence (tier 3 reads the same): each value the
      // reply says shown, and the line that says it. A value the reply does not
      // say shown is not shown.
      const evidence = command.op === 'finish' ? finishEvidenceRecords(command, baseline, { changed: revisionChanged }) : null;
      const finishId = `owner-finish:${active.id}`;
      // Only a value shown as the agent gave it: a part or a nearby block the
      // reply showed in its place is not that value.
      const asked = command.op === 'finish' ? answerValues(command.text)?.map(normal) ?? null : null;
      const receipts = (evidence?.items ?? []).filter(item => item.framed === true && asked?.includes(item.name)).map(item => ({ finishId,
        rawValue: item.name, line: item.text, shown: true, source: 'finish.reply', strictRevision: clone(after) }));
      // The measurement of this same finish, if its gate admitted one, and only while nothing moved since.
      const m = command.op === 'finish' && active.measurement && active.measurement.ownerOperation === active.id
        && same(active.measurement.revisionBefore, after) ? active.measurement : null;
      const batch = { ownerOperation: active.id, receiptAvailable: evidence !== null && evidence.unknown !== true, receipts,
        ...(m ? { displayReceipts: clone(m.receipts ?? []) } : {}) };
      const batches = [...clone(active.priorBatches ?? []), ...(command.op === 'finish' ? [batch] : [])];
      const batchOwnerOperations = [...clone(active.priorBatchOperations ?? []), ...(command.op === 'finish' ? [active.id] : [])];
      const presentedValues = [...(active.priorPresentedValues ?? []),
        ...(command.op === 'finish' ? answerValues(baseline.shown) ?? (baseline.shown === true ? receipts.map(row => row.rawValue) : []) : [])];
      const candidateValues = answerValues(command.text) ? [...(active.priorPresentedValues ?? []), ...answerValues(command.text)] : null;
      // Only the latest op's finish carries the owner's continuation forward.
      if (command.op === 'finish' && active === latest) {
        presented = clone(presentedValues); chain = clone(batches); chainOperations = clone(batchOwnerOperations);
        const next = baseline.next;
        pendingNext = next?.op === 'finish' ? { command: clone(commandKey(next)), token: active.token, revision: clone(after) } : null;
      }
      const sinceMs = quiet();
      const freshness = {
        hostQuiet: { ...(sinceMs === undefined ? {} : { sinceMs }), source: TASK_PROOF_QUIET_SOURCE },
        // The stability witness of this finish's measurement, when the host took one (CORE-4).
        ...(m && active.stability ? { stability: clone(active.stability) } : {}),
        document: { ...(after ? { url: after.url } : {}), revisionBefore: before, revisionAfter: after,
          navigated: baseline.navigated === true || (!!before && !!after
            && (before.url !== after.url || before.documentGeneration !== after.documentGeneration || before.navigationEpoch !== after.navigationEpoch)),
          changed: baseline.changed === true || revisionChanged },
        inputs: { opsSinceMeasurement: inputSerial - active.inputsAtBegin },
        // As the finish's own reads report it: an unknown or unsettled look is not settled.
        ...(command.op === 'finish' && baseline && typeof baseline === 'object'
          ? { settled: baseline.unknown !== true && baseline.unsettled !== true } : {}),
      };
      const captured = typeof binding.capture === 'function' ? binding.capture() : null;
      // The measured document, as the closure read's own frame tree names it, and what the owner's record says of its load.
      const read = m?.reads?.at(-1) ?? null, identity = m?.identity ?? null;
      if (m && identity && documentSeen && sameDocument(documentSeen.revision, after)) {
        // Every op the owner began on this document other than this finish, each stated against the measured list.
        // An op that only watches or shows the page changes at most what is in view.
        let marks = opsOnDocument(active)
          .map(op => ({ ownerOperation: op.ownerOperation, op: op.op, dispatchedAtMs: op.beganAtMs, pageId: identity.pageId,
            documentGeneration: after.documentGeneration, listId: read?.listId ?? null, ...(op.read ? { effect: 'extent-only' } : {}) }));
        // CORE-5 (DR-103): ops that are not read-only since the load are stated as the observed-load routes need them only
        // when this finish's measurement found the load-time witness of this document equal to it (loadVerdict) for the
        // same ops, each of which only reads or watches. Else the record stands as it is.
        if (m.loadWitness?.holds === true && marks.every(mark => mark.effect === 'extent-only' || (TASK_PROOF_LOAD_WITNESS_OPS.includes(mark.op)
          && m.loadWitness.operations.includes(mark.ownerOperation)))) {
          marks = marks.map(mark => mark.effect === 'extent-only' ? mark : { ...mark, effect: 'extent-only', basis: TASK_PROOF_LOAD_WITNESS_BASIS });
        }
        // The route is the owner's statement: no list-defining op began on this document (it is as loaded), or some did.
        freshness.route = marks.some(mark => mark.effect !== 'extent-only') ? 'response' : 'document';
        freshness.proofReadId = read?.id ?? null;
        freshness.scope = { pageId: identity.pageId, documentGeneration: after.documentGeneration, listId: read?.listId ?? null, frameId: identity.frameId };
        freshness.inputDispatches = { clock: TASK_PROOF_CLOCK, source: 'owner.ops', marks, completeForTask: !opsLost };
        // DR-159 (the director's ruling, 17 Oct 2026): the agent's own state-changing ops of this task begun BEFORE the
        // measured document (on an earlier document, or the op that loaded this one), from the owner's record since the
        // task was bound, on any origin. A site may keep what such an op chose (storage, session, a server render) and
        // restore it at this document's load, where it reads as the page's default. Ops begun on this document after its
        // load are the marks above. The core applies load-state neutrality only where this states none.
        { const agent = agentStateOps({ op: 'statement', ops: ops.map(op => ({ ownerOperation: op.ownerOperation, op: op.op, changing: op.changing })),
            firstOperation: documentSeen.firstSeenOperation, complete: !opsLost });
          freshness.agentState = { source: 'owner.ops', completeForTask: !opsLost, none: agent.none === true, before: clone(agent.before ?? []) }; }
        // The document's load: its loader id is the main frame's own, its address (url and fragment together) and type are the frame tree's; it began no
        // earlier than the op the host began last before it first saw this document.
        freshness.documentLoad = { requestId: identity.documentId, requestIdSource: 'frame.loaderId',
          startedAtMs: documentSeen.causedBy?.beganAtMs ?? null, startedAtSource: 'owner.op.began',
          documentGeneration: after.documentGeneration, previousDocumentGeneration: documentSeen.previousDocumentGeneration,
          ...(documentSeen.previousAbsent === true && documentSeen.previousDocumentGeneration === null ? { previousDocument: 'none' } : {}),
          currentDocumentBinding: identity.address === after.url && identity.frameTreeDigest !== null,
          loadedAddress: identity.address, renderableMainDocumentResponse: identity.unreachable === false
            && ['text/html', 'application/xhtml+xml'].includes(String(identity.mimeType ?? '').split(';', 1)[0].trim().toLowerCase()) };
      }
      const runtimeFacts = m ? { ...clone(m.runtimeFacts), navigationPending: m.runtimeFacts?.navigationPending ?? after?.navigationPending ?? null }
        : { busy: null, wall: null, blocking: null, navigationPending: after?.navigationPending ?? null };
      const clear = Object.values(runtimeFacts).length === 4 && Object.values(runtimeFacts).every(value => value === false);
      const facts = {
        // Without the gated measurement no read carries a proof projection, and the whole-document
        // guard negatives need the closed-root inventory: all stay unavailable, by name.
        projection: m?.projection ? { ...clone(m.projection), revisionAtProof: clone(after) } : null,
        runtimeFacts,
        runtimeFactsReason: m ? (m.runtimeFactsComplete === true ? null : m.guardRootCoverage?.reason ?? m.reason ?? 'guard_negatives_unavailable') : 'closed_root_presence_unobservable',
        rootPresence: m ? clone(m.rootPresence ?? { ...ROOT_PRESENCE_UNAVAILABLE, reasons: [m.closureReason ?? m.reason ?? 'root_closure_unavailable'] }) : clone(ROOT_PRESENCE_UNAVAILABLE),
        rootClosure: m?.rootClosure ? clone(m.rootClosure) : null,
        finalMeasurement: m ? { complete: m.complete === true, bindingStable: m.bindingStable === true, revisionStable: m.revisionStable === true,
          measurementSequence: m.measurementSequence, ownerOperation: m.ownerOperation, pageId: m.pageId, documentId: m.documentId,
          documentGeneration: m.documentGeneration, inputGeneration: m.inputGeneration, bindingGeneration: m.bindingGeneration,
          a: m.a, b: m.b, clock: m.clock, addedMs: m.addedMs ?? null, readMs: m.readMs ?? null, timing: clone(m.timing ?? null), commands: clone(m.commands ?? []), layers: clone(m.layers ?? null),
          reason: m.reason ?? null, closureReason: m.closureReason ?? null, closureMetrics: clone(m.rootClosure?.metrics ?? null),
          // CERT8 lane F: stated when the kept measurement is the one fenced-guard-read retry (the first
          // read came back unfenced); the first read's cost and stage, for the record.
          guardReadRetry: clone(m.guardReadRetry ?? null),
          observableDomGuardFacts: clone(m.observableDomGuardFacts ?? null), guardRootCoverage: clone(m.guardRootCoverage ?? null) } : null,
        readLedger: m ? { clock: TASK_PROOF_CLOCK, complete: m.complete === true && !opsLost, reads: clone(m.reads ?? []) } : null,
        proofMs: m?.proofMs ?? null,
        freshness,
        finishEvidence: evidence ? { ...clone(evidence), asked } : null,
        answerChain: { ownerContinuation: true, bindingGeneration: active.token.generation, strictRevision: after,
          priorPresentedValues: clone(active.priorPresentedValues ?? []), candidateValues, presentedValues: clone(presentedValues),
          batches, batchOwnerOperations },
        proofRuntime: { op: command.op,
          hostBound: binding.isCurrent(active.token), conflict: !binding.isCurrent(active.token),
          // A binding port without capture() supplies no proof-time witness.
          generationAtEntry: active.token.generation, generationAtProof: captured?.generation,
          generationAtEmission: captured?.generation,
          bindingAtEntry: clone(active.token.binding), bindingAtProof: clone(captured?.binding),
          bindingAtEmission: clone(captured?.binding),
          // The engine lane is the owner's statement for the runtime it built; it is given only with a measurement.
          kernel: m && lane === 'chromium' ? 'chromium' : null, runtimeVetoes: { clear: m ? clear : false }, proofMs: m?.proofMs ?? null, budgetMs: TASK_PROOF_BUDGET.projectionMs,
          finish: { id: finishId, path: typeof command.text === 'string' ? 'single-text' : Array.isArray(command.text) ? 'text-list' : 'refs',
            explicitValues: answerValues(command.text) !== null, rawAnswer: answerValues(command.text),
            receipt: { schema: 'apc-proof-finish-receipt.v1', complete: baseline.ok === true && baseline.bounded !== true && baseline.from !== 'page',
              ...Object.fromEntries(['parts', 'closest', 'missing'].filter(key => Object.hasOwn(baseline, key)).map(key => [key, clone(baseline[key])])),
              ...Object.fromEntries(['covered', 'unknown', 'changed', 'refLost'].map(key => [key, !!baseline[key]])) } } },
        proofContract: active.contract, proofBinding: active.token.binding,
        hostHistoryComplete: true, refused: false,
      };
      const result = ports.receipt(command, facts);
      if (!result) return result;
      // CERT r7. Why the certificate could not be attempted, as one enumerated word the terminal words in ONE need
      // (TASK_DONE_STAGES, task-done.mjs), or null: the proof can be asked. Stated for a finish of a closed contract
      // only (an open contract has its own needs). In order: the finish itself was refused; the owner had no time
      // to spare for the measurement; the page moved between the measurement and this join; what measure() or
      // the measurement states; no projection with clear guard negatives reached the proof.
      const staged = command.op === 'finish' && active.contract?.closed === true;
      const recorded = command.op === 'finish' && active.measurement?.ownerOperation === active.id && active.measurement.revisionBefore ? active.measurement : null;
      const certificateStage = !staged ? null : (baseline?.ok !== true || baseline?.bounded === true || baseline?.from === 'page') ? 'finish' : active.measured !== true ? 'time'
        : recorded && !m ? 'moved' : active.stage ? active.stage : result.projection == null || !clear ? 'page' : null;
      const stated = staged ? { certificateStage } : {};
      // CERT r4. The time this finish has spent on the certificate so far, against the total ceiling: the
      // measurement of this same finish (kept even when the page moved after it: the time was spent) and this
      // join. `stage` names the read that ran out of its time, or the join when the ceiling passed here. The
      // proof itself is timed where it runs (task-done.mjs) and added to spentMs. Given only with a measurement.
      const measured = command.op === 'finish' && active.measurement?.ownerOperation === active.id ? active.measurement : null;
      if (!measured?.budget) return { ...result, ...stated, answerChain: clone(facts.answerChain) };
      const spentMs = (Number.isFinite(measured.budget.spentMs) ? measured.budget.spentMs : TASK_PROOF_BUDGET.ceilingMs) + (now() - receiptStarted);
      const stage = measured.budget.stage ?? (spentMs > TASK_PROOF_BUDGET.ceilingMs ? 'proof' : null);
      return { ...result, ...(staged ? { certificateStage: certificateStage ?? (stage !== null ? 'time' : null) } : {}), answerChain: clone(facts.answerChain),
        certificateBudget: { clock: TASK_PROOF_CLOCK, ceilingMs: TASK_PROOF_BUDGET.ceilingMs, spentMs, stage, part: measured.budget.part ?? null },
        ...(stage !== null ? { budgetExceeded: true, budgetStage: stage } : {}) };
    },
    reset() { records = new WeakMap(); latest = null; chain = []; chainOperations = []; presented = []; pendingNext = null;
      ops = []; opsLost = false; documentSeen = null; loadWitness = null; },
    close() { measurer.close(); },
  };
  return Object.freeze(api);
}
