// The proof core's freshness admission, for the closed quiescence rule. The
// core (task-proof-freshness-interface.mjs, unchanged) asks a code adapter
// whether the measured list may stand; this adapter reruns the reader's closed
// rule on the host's raw facts (a serialized status never stands in for it)
// and names the measured read as the transition.
//
// Only the document route is admitted: the list is the one the current
// document was loaded with. Beside quiescence it requires what the pre-CERT
// document rule required and the host can still state: this is the current
// document of the page, another document than the one before it, loaded as a
// renderable page from the address the projection read; that address carries
// the obligations and no leaf beyond them (the address join's `carried`); and
// the owner began no list-defining op on the document since it first saw it.
// A response route would need reads on both sides of the op that changed the
// list; none are taken, so a list changed by an op on the page is refused.
//
// What this admission does not say, because nothing observes it without kernel
// changes: how each request ended, worker and frame request channels, socket
// and event-stream activity, the physical lineage of each input. The registry's
// family freshness qualifier is not consumed here either (its only consumer was
// the removed ledger reader, and the shipped line states none).
import { evaluateTaskProofFreshness } from './task-proof-freshness-reader.mjs';

export const TASK_PROOF_READ_CLOCK = 'host-monotonic-ms';
const finite = value => typeof value === 'number' && Number.isFinite(value);
const known = value => value !== undefined && value !== null && value !== 'unavailable' && value !== '';
const normalized = value => typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim() : null;
const stable = value => JSON.stringify(value, function (key, item) {
  return item && typeof item === 'object' && !Array.isArray(item)
    ? Object.fromEntries(Object.keys(item).sort().map(name => [name, item[name]])) : item;
});

function identity(row, kind) {
  const tuple = row?.identityTuple;
  if (row?.identityComplete !== true || row?.truncated !== false || tuple?.kind !== kind) return null;
  const title = normalized(tuple.title);
  if (!title) return null;
  if (kind === 'place' && Array.isArray(tuple.hrefs) && tuple.hrefs.length > 0
    && tuple.hrefs.every(href => typeof href === 'string' && href.length > 0)) return { kind, hrefs: [...tuple.hrefs], title };
  if (kind === 'identifier' && normalized(tuple.identifier)) return { kind, identifier: normalized(tuple.identifier), title };
  return null;
}

/** One bracketed read as the ledger keeps it: its identities proven whole, or the reasons they are not. */
export function taskProofReadRecord(input) {
  const read = structuredClone(input ?? {}), reasons = [];
  if (!finite(read.a) || !finite(read.b) || read.a > read.b || read.clock !== TASK_PROOF_READ_CLOCK) reasons.push('read_clock');
  if (!['pageId', 'documentGeneration', 'listId', 'inputGeneration', 'extent'].every(key => known(read[key]))) reasons.push('read_binding');
  if (!['place', 'identifier'].includes(read.keyKind)) reasons.push('unsupported_key_kind');
  if (read.complete !== true || read.truncated === true || read.identityComplete === false) reasons.push('incomplete_read');
  if (!Array.isArray(read.sequence) || read.sequence.length === 0) reasons.push('missing_sequence');
  read.sequence = (Array.isArray(read.sequence) ? read.sequence : []).map(row => {
    const tuple = identity(row, read.keyKind);
    if (!tuple) reasons.push('incomplete_identity');
    return { ...row, ...(tuple ? { identityTuple: tuple } : {}) };
  });
  const tuples = read.sequence.map(row => stable(row.identityTuple));
  if (new Set(tuples).size !== tuples.length) reasons.push('ambiguous_duplicate_identity');
  if (typeof read.extent === 'number' && (!Number.isSafeInteger(read.extent) || read.extent <= 0 || read.sequence.length !== read.extent)) reasons.push('truncated_extent');
  if (read.extent && typeof read.extent === 'object'
    && (read.extent.complete === false || !Number.isSafeInteger(read.extent.count)
      || read.extent.count <= 0 || read.extent.count !== read.sequence.length)) reasons.push('truncated_extent');
  read.identityReasons = [...new Set(reasons)];
  read.identityProven = reasons.length === 0;
  if (!read.identityProven) read.complete = false;
  return read;
}

/** The ledger of the measurement's reads: complete only when the host kept every read and each is ordered. */
export function taskProofReadLedger(measured) {
  const reads = (Array.isArray(measured?.reads) ? measured.reads : []).map(taskProofReadRecord);
  const ids = reads.map(read => read.id);
  const ordered = reads.every(read => typeof read.id === 'string' && read.id.length > 0) && new Set(ids).size === ids.length;
  return { clock: TASK_PROOF_READ_CLOCK, complete: measured?.complete === true && reads.length > 0 && ordered, reads };
}

// Another document than the one before it: a different generation; or (CORE-5) the session's first web document: the host
// observed NO http(s) document open when an op of this task began before it first saw this one (`previousDocument:
// 'none'`, no generation stated), so this document was loaded after that op began. An unstated previous is refused.
const anotherDocument = load => Number.isSafeInteger(load.previousDocumentGeneration)
  ? load.previousDocumentGeneration !== load.documentGeneration
  : load.previousDocumentGeneration === null && load.previousDocument === 'none' && load.documentGeneration >= 1;
export function admitTaskProofQuiescence({ facts, contract, P } = {}) {
  const input = facts?.producerFreshness;
  if (!input || facts?.readLedger?.complete !== true || !Array.isArray(facts.readLedger.reads)) return null;
  // The closed rule, rerun on the raw facts.
  if (evaluateTaskProofFreshness(input).status !== 'proven') return null;
  if (input.route !== 'document' || typeof input.proofReadId !== 'string' || !input.proofReadId) return null;
  const route = 'F-DOC', load = input.documentLoad, marks = facts.inputDispatches;
  if (!load || load.currentDocumentBinding !== true || load.renderableMainDocumentResponse !== true
    || load.exactQsLeavesCarryObligation !== true || typeof load.requestId !== 'string' || !load.requestId
    || !finite(load.startedAtMs) || typeof load.loadedAddress !== 'string' || load.loadedAddress !== P?.address?.href
    || !Number.isSafeInteger(load.documentGeneration) || load.documentGeneration !== P?.revisionAfter?.documentGeneration
    || !anotherDocument(load)) return null;
  // No list-defining op on this document: the owner's complete record names only ops that watch or show.
  if (marks?.completeForTask !== true || !Array.isArray(marks.marks) || marks.marks.some(mark => mark?.effect !== 'extent-only')) return null;
  const transition = facts.readLedger.reads.find(read => read.id === input.proofReadId);
  if (!transition || transition.pageId !== P?.pageId || transition.listId !== P?.read?.listId
    || transition.documentGeneration !== P?.revisionAfter?.documentGeneration
    || transition.inputGeneration !== P?.inputGeneration) return null;
  // Quiescence stands for the whole measured population, not for the truth of
  // any task predicate: the core proves every named obligation separately.
  return { complete: true, route, transitionReadId: transition.id,
    obligationIds: (contract?.obligations ?? []).map((row, index) => row.id ?? `${row.kind}:${index}`) };
}
