// The freshness judge for a gated finish: one closed rule over four facts the
// host states from outputs the kernel and the owner already provide. Pure: no
// page access, no protocol call, no clock, no reply wiring.
//
//   hostQuiet = { sinceMs, source: 'runtime.networkQuietSinceMs' }
//   document  = { url, revisionBefore, revisionAfter, navigated, changed }
//   inputs    = { opsSinceMeasurement }
//   settled   = true | false
//
// Quiescence holds when the host has been quiet for 300 ms, the two revisions
// are the same settled document, nothing navigated or changed between the first
// read and the verdict, the owner dispatched no input op in between, and the
// reads were settled. Every missing or malformed fact refuses with a named
// need. There is no exemption list.
//
// Not judged here, because nothing observes it without kernel changes (out of
// scope by the owner's order of 9 Oct 2026): per-request ledgers and how each
// request ended, worker and frame request channels, socket and event-stream
// activity, the physical lineage of each input, and bracketed reads of the
// list's identities. Quiescence is therefore not a ledger transition: it does
// not name the route (document or response) by which a list came to be.
export const TASK_PROOF_QUIET_MS = 300;
export const TASK_PROOF_FRESHNESS_SCHEMA = 'apc-task-proof-freshness.v1';
export const TASK_PROOF_QUIET_SOURCE = 'runtime.networkQuietSinceMs';
export const TASK_PROOF_FRESHNESS_NEEDS = Object.freeze({
  hostQuiet: 'the host quiet for 300 ms',
  document: 'the same settled document before and after the reads',
  inputs: 'no input op since the measurement',
  settled: 'settled reads',
  stability: 'the same population in two reads at least 300 ms apart, with nothing in it changed',
});
// The stability pair's source, as the host states it (task-proof-host.mjs TASK_PROOF_STABILITY_SOURCE).
const STABILITY_SOURCE = 'host.stabilityPair';

// The stability witness, as the host states it: { source, gapMs, revisionBefore, revisionAfter, secondComplete,
// first: [read], second: [read] }, each read { listId, count, prefix (the first N identities, or all), digest (the
// list's subtree), complete }. It holds when the two reads are at least 300 ms apart (gapMs: the second read's start
// after the first's end, host clock), the document revision is the same settled one before the first and after the
// second, the second read is complete, and every read of the first has its equal in the second (the same list, count,
// prefix identities and subtree digest; the digest stated). Returns null when it holds, else the first failed fact.
function stabilityFailure(stability) {
  const fail = (fact, reason) => ({ fact: `stability.${fact}`, reason });
  if (!object(stability)) return fail('', 'malformed');
  if (stability.source !== STABILITY_SOURCE) return fail('source', 'malformed');
  if (typeof stability.gapMs !== 'number' || !Number.isFinite(stability.gapMs)) return fail('gapMs', 'malformed');
  if (stability.gapMs < TASK_PROOF_QUIET_MS) return fail('gapMs', 'not_held');
  if (!revisionShaped(stability.revisionBefore) || !revisionShaped(stability.revisionAfter)) return fail('revisionBefore', 'malformed');
  if (stability.revisionBefore.navigationPending !== false || stability.revisionAfter.navigationPending !== false
    || !sameRevision(stability.revisionBefore, stability.revisionAfter)) return fail('revisionAfter', 'not_held');
  if (stability.secondComplete !== true) return fail('secondComplete', 'not_held');
  const reads = key => Array.isArray(stability[key]) ? stability[key] : null, first = reads('first'), second = reads('second');
  if (!first || !second || first.length === 0 || first.length !== second.length) return fail('second', 'not_held');
  const shaped = read => object(read) && typeof read.listId === 'string' && read.listId.length > 0 && count(read.count) && read.count > 0
    && Array.isArray(read.prefix) && read.prefix.length > 0 && read.prefix.every(object) && typeof read.digest === 'string' && read.digest.length > 0 && read.complete === true;
  for (const [index, read] of first.entries()) {
    if (!shaped(read)) return fail(`first[${index}]`, 'malformed');
    const peer = second.find(other => object(other) && other.listId === read.listId);
    if (!peer || !shaped(peer)) return fail(`second[${index}]`, 'not_held');
    if (peer.count !== read.count) return fail(`second[${index}].count`, 'not_held');
    if (JSON.stringify(peer.prefix) !== JSON.stringify(read.prefix)) return fail(`second[${index}].prefix`, 'not_held');
    if (peer.digest !== read.digest) return fail(`second[${index}].digest`, 'not_held');
  }
  return null;
}

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const REVISION_KEYS = ['url', 'documentGeneration', 'navigationEpoch', 'navigationPending'];
const revisionShaped = value => object(value) && typeof value.url === 'string' && /^https?:\/\//u.test(value.url)
  && count(value.documentGeneration) && count(value.navigationEpoch) && typeof value.navigationPending === 'boolean';
const sameRevision = (a, b) => REVISION_KEYS.every(key => a[key] === b[key]);

/** The closed rule. `facts` is what the host stated; nothing else is read. */
export function evaluateTaskProofFreshness(facts) {
  const needs = [], clauses = {};
  const refuse = (clause, fact, reason, observed) => {
    clauses[clause] = false;
    needs.push({ code: 'N-FRESHNESS', clause, need: TASK_PROOF_FRESHNESS_NEEDS[clause], fact, reason,
      ...(observed === undefined ? {} : { observed }) });
  };
  const input = object(facts) ? facts : {};

  // CORE-4 (the director's stability ruling, 11 Oct 2026): quiescence is witnessed by network silence (the host quiet
  // for 300 ms) OR by stability (the host's pair of reads; stabilityFailure below). Either proves the clause and the
  // result states which (`witness`); when both fail, both needs are named.
  const quiet = input.hostQuiet, quietNeeds = [];
  const quietRefuse = (fact, reason, observed) => quietNeeds.push({ code: 'N-FRESHNESS', clause: 'hostQuiet', need: TASK_PROOF_FRESHNESS_NEEDS.hostQuiet, fact, reason,
    ...(observed === undefined ? {} : { observed }) });
  if (!object(quiet) || quiet.sinceMs === undefined) quietRefuse('hostQuiet.sinceMs', 'missing');
  else if (quiet.source !== TASK_PROOF_QUIET_SOURCE) quietRefuse('hostQuiet.source', 'malformed', quiet.source ?? null);
  else if (typeof quiet.sinceMs !== 'number' || !Number.isFinite(quiet.sinceMs) || quiet.sinceMs < 0) quietRefuse('hostQuiet.sinceMs', 'malformed');
  else if (quiet.sinceMs < TASK_PROOF_QUIET_MS) quietRefuse('hostQuiet.sinceMs', 'not_held', quiet.sinceMs);
  let witness = null;
  if (!quietNeeds.length) { clauses.hostQuiet = true; witness = 'network'; }
  else if (input.stability === undefined) { clauses.hostQuiet = false; needs.push(...quietNeeds); }
  else {
    const failed = stabilityFailure(input.stability);
    if (failed === null) { clauses.hostQuiet = true; witness = 'stability'; }
    else { clauses.hostQuiet = false; needs.push(...quietNeeds, { code: 'N-FRESHNESS', clause: 'hostQuiet', need: TASK_PROOF_FRESHNESS_NEEDS.stability, fact: failed.fact, reason: failed.reason }); }
  }

  const document = input.document;
  if (!object(document)) refuse('document', 'document', 'missing');
  else {
    const before = document.revisionBefore, after = document.revisionAfter;
    if (before === undefined || before === null) refuse('document', 'document.revisionBefore', 'missing');
    else if (!revisionShaped(before)) refuse('document', 'document.revisionBefore', 'malformed');
    if (after === undefined || after === null) refuse('document', 'document.revisionAfter', 'missing');
    else if (!revisionShaped(after)) refuse('document', 'document.revisionAfter', 'malformed');
    if (document.url === undefined) refuse('document', 'document.url', 'missing');
    else if (typeof document.url !== 'string' || !/^https?:\/\//u.test(document.url)) refuse('document', 'document.url', 'malformed');
    for (const key of ['navigated', 'changed']) {
      if (document[key] === undefined) refuse('document', `document.${key}`, 'missing');
      else if (typeof document[key] !== 'boolean') refuse('document', `document.${key}`, 'malformed');
      else if (document[key] !== false) refuse('document', `document.${key}`, 'not_held', true);
    }
    if (clauses.document !== false) {
      if (before.navigationPending !== false) refuse('document', 'document.revisionBefore.navigationPending', 'not_held', true);
      if (after.navigationPending !== false) refuse('document', 'document.revisionAfter.navigationPending', 'not_held', true);
      if (!sameRevision(before, after)) refuse('document', 'document.revisionAfter', 'not_held');
      if (document.url !== before.url || document.url !== after.url) refuse('document', 'document.url', 'not_held');
    }
    if (clauses.document !== false) clauses.document = true;
  }

  const inputs = input.inputs;
  if (!object(inputs) || inputs.opsSinceMeasurement === undefined) refuse('inputs', 'inputs.opsSinceMeasurement', 'missing');
  else if (!count(inputs.opsSinceMeasurement)) refuse('inputs', 'inputs.opsSinceMeasurement', 'malformed');
  else if (inputs.opsSinceMeasurement !== 0) refuse('inputs', 'inputs.opsSinceMeasurement', 'not_held', inputs.opsSinceMeasurement);
  else clauses.inputs = true;

  if (input.settled === undefined || input.settled === null) refuse('settled', 'settled', 'missing');
  else if (typeof input.settled !== 'boolean') refuse('settled', 'settled', 'malformed');
  else if (input.settled !== true) refuse('settled', 'settled', 'not_held', false);
  else clauses.settled = true;

  // The witness is stated wherever the host offered the stability pair (without one, only network silence can hold).
  return { schema: TASK_PROOF_FRESHNESS_SCHEMA, rule: 'QUIESCENCE', quietMs: TASK_PROOF_QUIET_MS,
    status: needs.length === 0 ? 'proven' : 'unproven', clauses, needs, ...(input.stability === undefined ? {} : { witness }) };
}
