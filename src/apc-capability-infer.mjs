// Pure, deliberately uncalibrated policy heuristics; never a model-name detector.
// Source root: Project Support/tune-up-2026-10-03/ (relative to APC family).
// R1 §§3-4, §8.2; R1-scripts/out/E-1A.md conditions: 72/490 false-strong,
// 67/105 W1a-B. They forbid interpreting these confidence values as measured
// accuracy. Thresholds below are conservative engineering policy, not fitted
// weights. All class defaults remain off; benchmark arms require declared.
// Round 8 removes positive behavioural inference entirely. Observations are
// downgrade-only; no number of successful commands establishes a class.
export const INFERENCE_RULES = Object.freeze([
  { id: 'sustained-struggle', class: 'light', confidence: 0.65,
    source: 'R1 §2 C4, §8.3 T6 (repeats <=0.8%, not a family detector); owner round-2 malformed-batch downgrade',
    when: s => s.repeatAfterRefusalMaxStreak >= 2 || s.counts.malformedBatch >= 2 || s.counts.malformedCommand >= 3 },
  { id: 'delta-fallback', class: 'standard', confidence: 0.6,
    source: 'R1 §2 C3, §6 L3; R5:392 (0 measured deltas); sticky safe fallback, not measured strength',
    when: s => s.deltaNotCoping || s.counts.deltaNotCoping > 0 || s.counts.malformedBatch > 0 },
].map(Object.freeze));
const normalized = ledger => ({ commands: ledger?.commands ?? 0, counts: ledger?.counts ?? {},
  deltaNotCoping: ledger?.deltaNotCoping === true, repeatAfterRefusalMaxStreak: ledger?.repeatAfterRefusalMaxStreak ?? 0 });
export function struggleCapability(ledger) {
  const s = normalized(ledger);
  const row = INFERENCE_RULES.find(rule => rule.when(s));
  return row ? Object.freeze({ class: row.class, confidence: row.confidence }) : null;
}
