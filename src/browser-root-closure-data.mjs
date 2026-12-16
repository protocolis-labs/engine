// D-311 A1 / SR3. Host-only bridge for lane F's FINAL AGREEING measurement.
// This is deliberately not an agent operation, nor a change to the passive
// runtime.rootPresence(). No caller-supplied page JSON is authority here.
// current must return passive host identity/revision, never page I/O.
// The in-page heuristic belongs inside the existing isolated final read.
import { unavailableRootPresence } from './browser-root-presence.mjs';

// CERT r4 (director's ruling, set from real-page measurement): the closed-root inventory's own deadline.
// It is an operational bound: a read that does not end inside it is unavailable (root_acquisition_timeout),
// never a shorter or partial inventory. The gated finish's total ceiling is in task-proof-measure.mjs.
// (r3, 32 real documents with no budget: p50 70-102 ms, p90 345-430 ms, max 583 ms; the earlier 100 ms came
// from loopback pages of about 40 nodes.)
export const ROOT_CLOSURE_DEADLINE_MS = 1_500;
export const ROOT_CLOSURE_TOTAL_BUDGET_MS = ROOT_CLOSURE_DEADLINE_MS;
export const rootClosureNow = () => Number(process.hrtime.bigint()) / 1e6;
export const FIELDS = ['pageId','frameId','documentGeneration','navigationEpoch','frameTreeEpoch','navigationPending','url','revision','measurementSequence'];
const integer = v => Number.isSafeInteger(v) && v >= 0;
const text = v => typeof v === 'string' && v.length > 0;
export const freeze = v => {
  if (v && typeof v === 'object' && !Object.isFrozen(v)) {
    for (const child of Object.values(v)) freeze(child);
    Object.freeze(v);
  }
  return v;
};
export const bindingValid = b => b && ['pageId','frameId','url','revision'].every(k=>text(b[k])&&b[k].length<=8192)
  && ['documentGeneration','navigationEpoch','frameTreeEpoch','measurementSequence'].every(k=>integer(b[k]))
  && b.navigationPending === false;
export const same = (a,b) => bindingValid(a) && bindingValid(b) && FIELDS.every(k=>a[k]===b[k]);
export const bindingCopy = b => Object.fromEntries(FIELDS.map(k=>[k,b?.[k]??null]));
export const contextKey = m => JSON.stringify([m?.final,m?.agreeing,m?.neighbourhood?.schema,
  m?.neighbourhood?.available,m?.neighbourhood?.complete,m?.neighbourhood?.target,m?.neighbourhood?.region]);
export const blankCounts = () => ({closed:0,open:0,userAgent:0,relevantClosed:0,crossOriginFrames:0,unavailableFrames:0});
export function rootClosurePolicy({p99Ms,relevantClosedShare,heuristicRefusalShare,generation=0} = {}) {
  const measured = Number.isFinite(p99Ms) && p99Ms >= 0
    && [relevantClosedShare,heuristicRefusalShare].every(v=>Number.isFinite(v)&&v>=0&&v<=1);
  const reasons = !measured ? ['M3_unmeasured'] : [
    ...(p99Ms>100?['SR3_added_p99_over_100ms']:[]),
    ...(relevantClosedShare>.5?['SR3_relevant_closed_over_half']:[]),
  ];
  const fallback = !measured || reasons.length>0;
  return freeze({generation,method:fallback?'opaque-host-heuristic':'pierce',reasons,
    itemsOnly:measured&&fallback&&heuristicRefusalShare>.5,measured});
}

export function heuristicFacts(value) {
  // Keep bounded scalar evidence only. No page text or raw graph is retained.
  const complete=value?.schema==='apc-root-heuristic.v1'&&value.available===true&&value.complete===true;
  return {available:complete,complete,possibleClosedCount:integer(value?.possibleClosedCount)?value.possibleClosedCount:null,
    relevantPossibleClosedCount:integer(value?.relevantPossibleClosedCount)?value.relevantPossibleClosedCount:null,
    openRootCount:integer(value?.openRootCount)?value.openRootCount:null,
    unavailableFrameCount:integer(value?.unavailableFrameCount)?value.unavailableFrameCount:null,
    certificationEligible:false};
}
export function fallback(measurement, reason, metrics = {}, counts = blankCounts()) {
  const heuristic=heuristicFacts(measurement?.neighbourhood);
  const reasons=[reason,
    ...(heuristic.relevantPossibleClosedCount>0?['possible_closed_root_in_answer_neighbourhood']:[]),
    ...(heuristic.unavailableFrameCount>0?['heuristic_unavailable_frame']:[]),
    ...(!heuristic.complete?['opaque_host_heuristic_unavailable']:[]),
    'closed_root_presence_unavailable'];
  return freeze({schema:'apc-root-closure.v1',method:'opaque-host-heuristic',
    rootPresence:{...unavailableRootPresence(measurement?.binding),revision:measurement?.binding?.revision??null,
      measurementSequence:measurement?.sequence??null,reasons:[...new Set(reasons)]},
    counts,countsComplete:false,heuristic,reasons:[...new Set(reasons)],
    metrics:{addedMs:0,totalAddedMs:Number.isFinite(measurement?.addedMs)?measurement.addedMs:null,payloadBytes:null,...metrics}});
}
