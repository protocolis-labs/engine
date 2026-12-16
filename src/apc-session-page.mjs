// Memory-only public page summary. No URL path, query, page text or browser IO.
export function sessionPageSummary(observation, lastUrl, remembered = null) {
  let origin = null;
  const address = lastUrl ?? observation?.url ?? observation?.page?.url;
  try { const url = new URL(address); if (/^https?:$/u.test(url.protocol)) origin = url.origin; } catch {}
  const title = observation?.title ?? observation?.page?.title ?? (remembered?.origin === origin ? remembered.title : null);
  return { origin, title: typeof title === 'string' ? title.replace(/[\x00-\x1f\x7f-\x9f]/gu, ' ').slice(0, 200) : null };
}

const rememberedPages = new WeakMap();
export function rememberSessionPage(runtime, observed) {
  rememberedPages.set(runtime, sessionPageSummary(observed, observed?.url));
}
export function knownSessionPage(runtime) { return rememberedPages.get(runtime) ?? null; }
