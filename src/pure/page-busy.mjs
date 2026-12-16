// Pure patience rule for a page whose renderer is currently unresponsive.
// Every clock is supplied by the caller; inputs and outputs are plain JSON so
// the rule can be ported to Rust without host or browser dependencies.

export const BUSY_PATIENCE_MS = 30_000;

const clock = value => Number.isSafeInteger(value) && value >= 0;

export function pageBusy(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return null;
  const { state, nowMs, lastAnsweredAtMs, navigationAtMs, alive } = input;
  if (state !== 'renderer_unresponsive' || alive !== true
    || !clock(nowMs) || !clock(lastAnsweredAtMs) || !clock(navigationAtMs)) return null;

  const elapsedMs = Math.max(0, nowMs - Math.max(lastAnsweredAtMs, navigationAtMs));
  return {
    busy: elapsedMs < BUSY_PATIENCE_MS,
    busyForMs: elapsedMs,
    patienceMs: BUSY_PATIENCE_MS,
    remainingMs: Math.max(0, BUSY_PATIENCE_MS - elapsedMs),
  };
}
