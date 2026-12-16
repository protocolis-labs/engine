// Restore only the page the agent still intends to visit. JSON in, JSON out.
const keyOf = url => { try { const key = new URL(url); key.hash = ''; return key.href; } catch { return null; } };
export function chooseRestorePosition({ navigateUrl = null, observed = null, saved = null, lastUrl = null, abandoned = [] } = {}) {
  if (keyOf(navigateUrl)) return { url: new URL(navigateUrl).href, referrer: null, history: null };
  for (const position of [observed, saved, { url: lastUrl, referrer: null, history: null }]) {
    const key = keyOf(position?.url);
    if (key && !abandoned.includes(key)) return position;
  }
  return { url: null, referrer: null, history: null };
}
export function restorationCrashReply({ url, cause, restored = null, nowMs, lossAtMs = null, windowMs = 5_000 } = {}) {
  const beganAt = Number.isFinite(restored?.startedAtMs) ? restored.startedAtMs : restored?.atMs;
  const diedAt = Number.isFinite(lossAtMs) && lossAtMs >= beganAt && lossAtMs <= nowMs ? lossAtMs : nowMs;
  if (!Number.isFinite(nowMs) || cause === 'deadline' || !keyOf(url) || keyOf(restored?.url) !== keyOf(url)
    || !Number.isFinite(restored?.atMs) || diedAt < beganAt || diedAt - restored.atMs > windowMs) return null;
  return { ok: false, code: 'page_keeps_crashing', retryable: false, lastUrl: url,
    error: `the page at ${url} died again immediately after its automatic restoration; navigate to the same address again to retry it; navigate elsewhere, or close the session`,
    next: 'navigate to the same address again to retry it; navigate elsewhere, or close' };
}
