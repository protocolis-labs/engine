import { LEVER_REPLIES, recordLeverFired, leverControlReply } from './apc-lever-context.mjs';

// Grid positions describe one rendered window, never an aggregate of pages.
// Keep the five fields together: dropping only the endpoints would still leave
// a stale renderedRows/totalRows pair on a multi-page answer.
// The existing read closure identifies one invocation without adding any
// off-path state. A failed read invalidates its window for the whole invocation.
// The WeakMap and read records are allocated only when a read is recorded.
// Module scope holds function declarations and an initially unset binding.
let readingsMap;
function getReading(read) {
  return readingsMap?.get(read);
}
function setReading(read, value) {
  (readingsMap ??= new WeakMap()).set(read, value);
}
export function noteGridRowsRead(read, answer) {
  const previous = getReading(read);
  setReading(read, { answer, failed: previous?.failed === true || answer?.ok !== true });
}
export function gridRowsReadState(read) {
  return getReading(read);
}

export function gridRowsForReply(answer, state = null) {
  const { renderedRows: _rendered, totalRows: _total, firstRow: _first, lastRow: _last,
    lastIsFinal: _final, incompleteReasons: _reasons, collectionCount: _collections, ...rest } = answer;
  const previous = (rest[LEVER_REPLIES] ?? []).filter(row => row.id !== 'TU-OBS3');
  if (previous.length) rest[LEVER_REPLIES] = previous; else delete rest[LEVER_REPLIES];
  const { pages = [], current, observedFinal, clicked, stopped, reading } = state ?? {};
  // An untouched page, or a single collection replaced by a fresh grown read,
  // accounts for all aggregate records. Any failed/uncertain transition or
  // distinct-page merge has no one rendered window. Its final scoped reading
  // remains internal in observedListState; extractCoverage removes that object
  // before delivery, so an aggregate makes no public claim about a live window.
  const fresh = reading?.failed === false && reading.answer === current
    && pages.length === 1 && pages[0] === current && stopped === null
    && (clicked === null ? observedFinal === null : observedFinal === current);
  // Reasons and collection count describe that same read. Keeping the first
  // read's virtual-window reason after another collection appears could hide
  // its caveat. Without a fresh single window, omit this suppression evidence.
  if (fresh) for (const key of ['renderedRows', 'totalRows', 'firstRow', 'lastRow', 'lastIsFinal',
    'incompleteReasons', 'collectionCount']) {
    if (Object.hasOwn(current, key)) rest[key] = current[key];
  }
  if (fresh) {
    const currentRows = (current[LEVER_REPLIES] ?? []).filter(row => row.id === 'TU-OBS3');
    if (currentRows.length) rest[LEVER_REPLIES] = [...previous, ...currentRows];
    return rest;
  }
  // Removing positions cancels their earlier provenance. The aggregate can
  // still change baseline counts or caveats, which is a different alteration.
  const baseline = leverControlReply(answer, 'TU-OBS3');
  const control = { ...rest };
  for (const key of ['renderedRows', 'totalRows', 'incompleteReasons', 'collectionCount']) {
    if (Object.hasOwn(baseline, key)) control[key] = baseline[key];
  }
  return recordLeverFired('TU-OBS3', 'grid-aggregate-suppression', rest, control);
}
