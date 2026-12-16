// PRIVACY23 S3. Serialized into isolated readers only. Raw values, input
// revisions and comparison snapshots stay inside that world; only the four
// display facts in the returned object may leave it.
export function maskEvidenceInDocument(element, kind, raw, { valueEvidence, seenValues, valueSnapshots, baseline } = {}) {
  if (seenValues.has(element)) return seenValues.get(element);
  let previous = valueEvidence.get(element);
  const was = baseline ? baseline.get(element) : previous && { raw: previous.raw, revision: previous.seen };
  const changed = was ? was.raw !== raw || was.revision !== previous?.revision : null;
  if (!previous) {
    previous = { raw, revision: 0, seen: 0 };
    valueEvidence.set(element, previous);
    // Input of the identical value is still an act. This passive listener
    // belongs to the isolated world and never dispatches or blocks input.
    element.addEventListener?.('input', () => { previous.revision += 1; }, { capture: true, passive: true });
  }
  previous.raw = raw;
  previous.seen = previous.revision;
  valueSnapshots.set(element, { raw, revision: previous.revision });
  const evidence = { kind, present: raw.length > 0, length: raw.length, changed };
  seenValues.set(element, evidence);
  return evidence;
}
