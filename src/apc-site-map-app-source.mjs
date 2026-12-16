// ENTRYHINTS1112 part 3 (DESIGN.md section 5.3; GLM3-REVIEW.md section 3):
// Effectful `from: 'app'` sources plugging into createSiteMapSources (src/apc-site-map.mjs):
//   1. createSiteAppRoutesSource  — extracts framework route tables (Next.js Pages & App Router, Nuxt, Remix, React Router,
//      Shopify, SvelteKit/Angular/Gatsby), scans router/entry JS bundles (AST + regex), and checks OpenAPI/Swagger specs.
//   2. createSiteAppTrafficSource — passive zero-request observer over runtime network journal, redirects, and typed searches
//      (auto-learns search URL patterns on sites that publish none).
import { siteOfAddress } from './pure/task-scope.mjs';
import {
  discoverScriptUrls,
  extractFrameworkRoutes,
  extractJsRoutes,
  extractNextRoutes,
  extractOpenApiRoutes,
  extractTrafficInsights,
} from './pure/site-app-routes.mjs';

const DAY = 86_400_000;

export const SITE_APP_ROUTES_SOURCE = Object.freeze({
  name: 'app-routes',
  from: 'app',
  budgetMs: 6_000,
  requests: 10,
  bytes: 2 * 1024 * 1024,
  fileBytes: 512 * 1024,
  maxScripts: 5,
  maxEntries: 200,
  fresh: 7 * DAY,
});

export const SITE_APP_TRAFFIC_SOURCE = Object.freeze({
  name: 'app-traffic',
  from: 'app',
  budgetMs: 1_000,
  requests: 0,
  bytes: 0,
  fresh: null,
});

const OPENAPI_PATHS = Object.freeze(['/openapi.json', '/swagger.json', '/v1/openapi.json', '/api/openapi.json']);

const sameSite = (address, site) => {
  try { return siteOfAddress(new URL(address).href) === site; } catch { return false; }
};

export function createSiteAppRoutesSource(options = {}) {
  const limits = { ...SITE_APP_ROUTES_SOURCE, ...options };
  const enabled = typeof options.enabled === 'function' ? options.enabled : (() => options.enabled !== false);

  async function collect({ site, session, budget }) {
    if (!enabled({ site, session }) || typeof site !== 'string' || site === '') return { entries: [], complete: false };
    const origin = typeof session?.origin === 'string' && sameSite(session.origin, site)
      ? new URL(session.origin).origin : `https://${site}`;
    const signal = budget?.signal;
    const fetcher = typeof session?.fetch === 'function' ? session.fetch : null;
    const hasEmbedded = Array.isArray(session?.embeddedPayloads) && session.embeddedPayloads.length > 0;
    const hasFramework = session?.frameworkState != null;
    const hasHtml = typeof session?.html === 'string' && session.html.length > 0;
    if (!fetcher && !hasEmbedded && !hasFramework && !hasHtml && typeof session?.readEmbeddedState !== 'function' && typeof session?.readFrameworkState !== 'function') {
      return { entries: [], complete: false };
    }
    let requests = Math.max(0, budget?.requests ?? limits.requests);
    let bytes = Math.max(0, budget?.bytes ?? limits.bytes);

    async function getText(url, maxBytes = limits.fileBytes) {
      if (!fetcher || requests <= 0 || bytes <= 0 || signal?.aborted || !sameSite(url, site)) return null;
      requests -= 1;
      let reply;
      try { reply = await fetcher(url, { signal, maxBytes: Math.min(maxBytes, bytes) }); } catch { return null; }
      const body = Buffer.isBuffer(reply?.body) ? reply.body : Buffer.from(String(reply?.body ?? ''));
      bytes -= body.length;
      if (!reply?.ok || signal?.aborted) return null;
      return { url: typeof reply.url === 'string' && sameSite(reply.url, site) ? reply.url : url, text: body.toString('utf8') };
    }

    // Read embedded state / framework state if the session lends them (never runs when blind-fill guard pauses eval).
    let embeddedPayloads = Array.isArray(session?.embeddedPayloads) ? session.embeddedPayloads : [];
    if (embeddedPayloads.length === 0 && typeof session?.readEmbeddedState === 'function' && !signal?.aborted) {
      try {
        const res = await session.readEmbeddedState({ signal });
        if (Array.isArray(res?.payloads)) embeddedPayloads = res.payloads;
      } catch { /* non-fatal */ }
    }

    let frameworkState = session?.frameworkState ?? null;
    if (frameworkState === null && typeof session?.readFrameworkState === 'function' && !signal?.aborted) {
      try { frameworkState = await session.readFrameworkState({ signal }); } catch { /* non-fatal */ }
    }

    let html = typeof session?.html === 'string' ? session.html : '';
    let activeOrigin = origin;
    if (!html && fetcher && !signal?.aborted) {
      const home = await getText(`${origin}/`, 512 * 1024);
      if (home) {
        html = home.text;
        try { activeOrigin = new URL(home.url).origin; } catch { /* keep */ }
      }
    }

    const out = [];
    const seen = new Set();
    // Only tag provenance:'public' when session explicitly signals credential-free public fetch (Verifier bc7d776c0).
    const provenance = session?.fetchPublic === true && session?.signedIn !== true ? 'public'
      : session?.signedIn === true ? 'authenticated' : undefined;
    const pushItem = item => {
      const key = item.search ? `s:${item.search}` : `u:${item.url}`;
      if (!seen.has(key) && out.length < limits.maxEntries) {
        seen.add(key);
        out.push(provenance ? { ...item, provenance } : item);
      }
    };

    // 1. Next.js embedded + RSC + buildManifest fetch.
    const nextInitial = extractNextRoutes({ embeddedPayloads, html, origin: activeOrigin, site });
    for (const item of nextInitial.entries) pushItem(item);
    for (const manifestUrl of nextInitial.manifestUrls.slice(0, 2)) {
      const mf = await getText(manifestUrl, 256 * 1024);
      if (!mf) continue;
      const fromMf = extractNextRoutes({ buildManifestJs: mf.text, origin: activeOrigin, site });
      for (const item of fromMf.entries) pushItem(item);
      for (const item of extractJsRoutes(mf.text, activeOrigin, site)) pushItem(item);
    }

    // 2. Other SPA frameworks (Remix, React Router, Nuxt, Shopify, etc.).
    const fw = extractFrameworkRoutes({ embeddedPayloads, frameworkState, html, origin: activeOrigin, site });
    for (const item of [...fw.entries, ...fw.searches]) pushItem(item);

    // 3. Inline scripts + top same-site router/entry JS bundles (fetched concurrently within budget).
    for (const inlineMatch of String(html).slice(0, 1024 * 1024).matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]{20,120000}?)<\/script>/giu)) {
      for (const item of extractJsRoutes(inlineMatch[1], activeOrigin, site, { useAst: false })) pushItem(item);
    }

    const scriptUrls = discoverScriptUrls(html, activeOrigin, site, { limit: limits.maxScripts })
      .filter(u => !nextInitial.manifestUrls.includes(u));
    const scriptReplies = await Promise.all(scriptUrls.map(url => getText(url, 384 * 1024)));
    for (const reply of scriptReplies) {
      if (!reply) continue;
      for (const item of extractJsRoutes(reply.text, activeOrigin, site)) pushItem(item);
    }

    // 4. Published OpenAPI / Swagger specs (only while request budget remains).
    if (fetcher && requests > 0 && !signal?.aborted) {
      const specUrls = OPENAPI_PATHS.slice(0, Math.min(OPENAPI_PATHS.length, requests)).map(p => `${activeOrigin}${p}`);
      const specs = await Promise.all(specUrls.map(url => getText(url, 384 * 1024)));
      for (const spec of specs) {
        if (!spec) continue;
        for (const item of extractOpenApiRoutes(spec.text, activeOrigin, site)) pushItem(item);
      }
    }

    return { entries: out, complete: !signal?.aborted, partial: Boolean(signal?.aborted) };
  }

  return {
    name: limits.name,
    from: limits.from,
    collect,
    budgetMs: limits.budgetMs,
    requests: limits.requests,
    bytes: limits.bytes,
    fresh: limits.fresh,
  };
}

export function createSiteAppTrafficSource(options = {}) {
  const limits = { ...SITE_APP_TRAFFIC_SOURCE, ...options };
  const enabled = typeof options.enabled === 'function' ? options.enabled : (() => options.enabled !== false);

  async function collect({ site, session }) {
    if (!enabled({ site, session }) || typeof site !== 'string' || site === '') return { entries: [], complete: false };
    let journalEntries = Array.isArray(session?.networkJournal) ? session.networkJournal : [];
    if (journalEntries.length === 0 && typeof session?.readNetworkJournal === 'function') {
      try {
        const read = await session.readNetworkJournal();
        if (Array.isArray(read?.entries)) journalEntries = read.entries;
        else if (Array.isArray(read)) journalEntries = read;
      } catch { /* non-fatal */ }
    }
    const visitedUrls = Array.isArray(session?.visitedUrls) ? session.visitedUrls : [];
    const redirects = Array.isArray(session?.redirects) ? session.redirects : [];
    const lastSearchText = typeof session?.lastSearchText === 'string' ? session.lastSearchText : '';
    return extractTrafficInsights(journalEntries, { site, lastSearchText, visitedUrls, redirects });
  }

  return {
    name: limits.name,
    from: limits.from,
    collect,
    budgetMs: limits.budgetMs,
    requests: limits.requests,
    bytes: limits.bytes,
    fresh: limits.fresh,
  };
}
