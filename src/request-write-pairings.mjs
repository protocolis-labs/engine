// PROBE33 ([C021]): return the last completed snapshot. Probe, history and persistence run after delivery, in slices that
// give way to commands (src/after-delivery-slices.mjs), and become visible on a later listing. Nothing is dispatched; a
// candidate still needs human approval and settlement.
import { drainSteps } from './after-delivery-slices.mjs';
import { identitySlotProbeEnabled, probeCapturedCatalogSteps } from './client-flow-identity-slot-probe.mjs';
import { candidateCanLead, rankedCandidates } from './pure/identity-slot-probe.mjs';
import { REQUEST_PAIRING_PROBE_PROVENANCE } from './pure/request-pairing-record.mjs';

const rested = history => history?.lastRun === 'unknown' || history?.last === 'not_observed'
  || (history?.n > 0 && history?.provenance === 'unsupported');

/** One write's candidates against the record: a pair that bundles leads, a rested pair is not offered. */
function offered(candidates, histories) {
  const live = candidates.filter((_item, index) => !rested(histories[index]));
  const bundled = candidates.find((_item, index) => !rested(histories[index]) && candidateCanLead(_item) && histories[index]?.bundles === true) ?? null;
  const ranked = rankedCandidates(live.map(({ leader: _leader, ...item }) => item));
  return ranked.map(item => ({ ...item, leader: bundled ? item.readback === bundled.readback : item.leader }));
}
const publicPairing = (item, history) => ({ write: item.write, readback: item.readback, relation: item.relation, basis: item.basis, slots: item.slots,
  leader: item.leader, provenance: history?.provenance ?? REQUEST_PAIRING_PROBE_PROVENANCE });

// The history of each candidate, the grouping by write and the offer, suspended every few writes. A store that cannot
// be suspended (a plain object with `histories`) answers in one piece.
function* snapshotSteps(probe, store) {
  const histories = store?.historiesSteps ? yield* store.historiesSteps(probe.candidates)
    : store?.histories?.(probe.candidates) ?? probe.candidates.map(() => null);
  const byWrite = new Map();
  probe.candidates.forEach((item, index) => {
    const own = byWrite.get(item.write) ?? { items: [], histories: [] };
    own.items.push(item); own.histories.push(histories[index]);
    byWrite.set(item.write, own);
  });
  const pairings = [];
  let groups = 0;
  for (const { items, histories: own } of byWrite.values()) {
    for (const item of offered(items, own)) pairings.push(publicPairing(item, own[items.findIndex(other => other.readback === item.readback)]));
    if (++groups % GROUPS_PER_STEP === 0) yield;
  }
  return Object.freeze({ pairings: Object.freeze(pairings.map(Object.freeze)), pairingCounts: probe.counts });
}
const snapshotFor = (probe, store) => drainSteps(snapshotSteps(probe, store));
const GROUPS_PER_STEP = 32;
// A settlement can land between two slices; the offer is recomputed until the record holds still, then stands for that revision.
const MAX_REVISION_RETRIES = 3;

// Session identity is held weakly; at most this many page snapshots survive within it.
const snapshots = new WeakMap();
const EMPTY = Object.freeze({ pairings: Object.freeze([]) });
const MAX_PAGES = 32;

function* refreshSteps(state, { capture, store, env }, context) {
  try {
    if (!identitySlotProbeEnabled(env)) return;
    const probe = yield* probeCapturedCatalogSteps(capture, context);
    let revision, result, held = false;
    for (let attempt = 0; attempt < MAX_REVISION_RETRIES && !held; attempt += 1) {
      revision = store?.revision;
      result = yield* snapshotSteps(probe, store);
      if (store?.revision !== revision) continue;
      if (store?.recordCandidatesSteps) yield* store.recordCandidatesSteps(probe.candidates);
      else store?.recordCandidates?.(probe.candidates);
      held = store?.revision === revision;
    }
    // A record that never held still has no offer: the next listing, or the next settlement, builds one.
    if (!held) { state.reply = EMPTY; state.revision = revision; return; }
    state.probe = probe;
    state.reply = result;
    state.revision = revision;
    if (!state.onRecord && store?.onRecord) {
      state.onRecord = () => {
        // record() runs in the settlement's existing deferred callback, after its receipt.
        state.reply = EMPTY;
        if (!identitySlotProbeEnabled(env)) { state.revision = store.revision; return; }
        try { state.reply = snapshotFor(state.probe, store); } catch { /* Keep the offer empty. */ }
        state.revision = store.revision;
      };
      store.onRecord(state.onRecord);
    }
  } catch { state.reply = EMPTY; } // Failure cannot keep an old offer alive.
}
// One refresh per page at a time. A listing that arrives while one runs leaves its capture for a single follow-up, so a
// stream of listings cannot keep the first from finishing.
function* pageRefreshSteps(state, request, context) {
  if (state.running) { state.queued = request; return; }
  state.running = true;
  try {
    for (let next = request; next; next = state.queued) {
      state.queued = null;
      yield* refreshSteps(state, next, context);
    }
  } finally { state.running = false; }
}

export function exploreRequestPairings(capture, store, { env = process.env, defer = setImmediate,
  scope = store ?? capture, page = '' } = {}) {
  if (!identitySlotProbeEnabled(env)) return EMPTY;
  let pages = snapshots.get(scope);
  if (!pages) { pages = new Map(); snapshots.set(scope, pages); }
  let state = pages.get(page);
  if (!state) {
    state = { reply: EMPTY };
    if (pages.size >= MAX_PAGES) pages.delete(pages.keys().next().value);
    pages.set(page, state);
  }
  const reply = state.revision === store?.revision ? state.reply : EMPTY;
  // `steps` is the same work for a scheduler that slices it; called, the task runs it to the end.
  const steps = context => pageRefreshSteps(state, { capture, store, env }, context);
  const started = performance.now();
  const task = () => drainSteps(steps({ active: () => performance.now() - started }));
  task.steps = steps;
  defer(task);
  return reply;
}
