// ENTRYHINTS1112 part 5 (DESIGN.md section 5.5; Owner Q2 ruling; Advisor ruling 214; OUTSIDE-INDEX-TERMS.md):
// Hedged outside passive index source (`from: 'index'`) using ONLY terms-vetted public providers:
//   1. Public DoH (Cloudflare 1.1.1.1 / Google 8.8.8.8 / Quad9): wildcard-calibrated entry-subdomain discovery
//      AND live DNS filtering for CT-discovered subdomains (commercial & hosted allowed, 1500+ QPS).
//   2. CertSpotter CT API (SSLMate): runs locally (anonymous or with Bearer key); OFF on hosted unless
//      `certSpotterKey` is configured (per terms report: anonymous tier is personal/evaluation). Cached 7d.
//   3. Common Crawl CDX Index: single-threaded, one lookup per site, 7d cached, proper product User-Agent,
//      immediate fail-open + 24h backoff on HTTP 503 (never retried fast).
// DROPPED per ruling 214 & terms report + addendum: urlscan.io, HackerTarget, Subdomain Center, RapidDNS, crt.sh, Wayback CDX.
//
// PRIVACY INVARIANTS:
// - Default mode is `public` (OUTSIDE_INDEX_DEFAULT = 'public'), including hosted; `mode: 'off'` disables (0 calls).
// - Uses Node's cookieless HTTP stack (`fetchImpl`, NEVER browser cookies or session headers — Advisor F1).
// - Every outbound query carries ONLY the bare registrable site name (never paths, task words, cookies, or vault/account/signed-in hosts).
import { randomBytes } from 'node:crypto';
import { isHosted } from './apc-hosted.mjs';
import { filterWildcardSubdomains } from './pure/site-probe.mjs';
import {
  DOH_DISCOVERY_LABELS,
  OUTSIDE_INDEX_DEFAULT,
  buildOutsideIndexItems,
  classifyDestinationHost,
  outsideIndexAllowed,
  parseCertSpotter,
  parseCommonCrawlCdx,
  parseDohJson,
} from './pure/site-outside-index.mjs';

const DAY = 86_400_000;
const FALLBACK_CC_INDEX = 'CC-MAIN-2026-47-index';
const USER_AGENT = 'apc-site-map/1.0';

export const SITE_OUTSIDE_INDEX_SOURCE = Object.freeze({
  name: 'outside-indexes',
  from: 'index',
  budgetMs: 6_500,
  requests: 40,
  bytes: 2 * 1024 * 1024,
  providerTimeoutMs: 3_500,
  dohTimeoutMs: 1_500,
  verifyDns: true,
  dohDiscovery: true,
  limit: 120,
  fresh: 7 * DAY,
});

export const DEFAULT_OUTSIDE_ENDPOINTS = Object.freeze({
  certspotter: site => `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(site)}&include_subdomains=true&expand=dns_names`,
  commonCrawlColl: () => 'https://index.commoncrawl.org/collinfo.json',
  commonCrawlCdx: (coll, site) => `https://index.commoncrawl.org/${encodeURIComponent(coll)}?url=${encodeURIComponent(site)}/*&output=json&filter==status:200&limit=80`,
  dohProviders: Object.freeze([
    host => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
    host => `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
    host => `https://dns.quad9.net:5053/dns-query?name=${encodeURIComponent(host)}&type=A`,
  ]),
});

import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { retryAfterMs } from './pure/site-probe.mjs';

export function createSiteOutsideIndexSource(options = {}) {
  const limits = { ...SITE_OUTSIDE_INDEX_SOURCE, ...options };
  const endpoints = { ...DEFAULT_OUTSIDE_ENDPOINTS, ...(options.endpoints ?? {}) };
  const fetchImpl = typeof options.fetchImpl === 'function' ? options.fetchImpl : fetch;
  // A 503 or 429 from an outside SERVICE stops every further request to that service, discovery and query alike, across
  // sites and across restarts (the Verifier on the frozen fba904607, row 25; a reviewer 01:43Z). The not-before time is
  // kept in a private file beside the site maps. Common Crawl: its promised 24 h, or Retry-After if longer. Any other
  // service: Retry-After, else 30 minutes (retryAfterMs's own default). The source's one network door is guarded below.
  const backoffFile = typeof options.backoffFile === 'string' && options.backoffFile ? options.backoffFile : null;
  const serviceBackoff = new Map();
  const loadServiceBackoff = () => {
    if (backoffFile === null) return;
    try {
      const held = JSON.parse(readFileSync(backoffFile, 'utf8'));
      for (const [name, until] of Object.entries(held ?? {})) if (typeof name === 'string' && Number.isSafeInteger(until)) serviceBackoff.set(name, until);
    } catch { /* no file, or none readable: nothing is held back that was not held in memory */ }
  };
  const blockedUntil = provider => { loadServiceBackoff(); const until = serviceBackoff.get(provider); return until !== undefined && now() < until ? until : null; };
  const noteServiceStop = (provider, status, headers) => {
    if (status !== 503 && status !== 429) return;
    const waitMs = provider.endsWith('commoncrawl.org') ? Math.max(24 * 3_600_000, retryAfterMs(headers, now())) : retryAfterMs(headers, now());
    serviceBackoff.set(provider, now() + waitMs);
    if (backoffFile === null) return;
    try {
      mkdirSync(path.dirname(backoffFile), { recursive: true, mode: 0o700 });
      writeFileSync(`${backoffFile}.tmp`, `${JSON.stringify(Object.fromEntries(serviceBackoff))}\n`, { mode: 0o600 });
      renameSync(`${backoffFile}.tmp`, backoffFile);
    } catch { /* the backoff holds in memory for this process; a file that will not write never fails a lookup */ }
  };
  const guardedFetch = async (url, init) => {
    const provider = new URL(url).hostname.toLowerCase();
    if (blockedUntil(provider) !== null) return { ok: false, status: 503, headers: {}, text: async () => '', serviceBackoff: true };
    const resp = await fetchImpl(url, init);
    noteServiceStop(provider, Number(resp?.status ?? (resp?.ok ? 200 : 0)), resp?.headers ?? {});
    return resp;
  };
  const now = typeof options.now === 'function' ? options.now : Date.now;
  const randomToken = typeof options.randomToken === 'function' ? options.randomToken : (() => randomBytes(5).toString('hex'));
  const modeOf = typeof options.mode === 'function' ? options.mode : (() => options.mode ?? OUTSIDE_INDEX_DEFAULT);
  const hostedOf = typeof options.hosted === 'function' ? options.hosted : (() => options.hosted ?? isHosted());
  const certSpotterKeyOf = typeof options.certSpotterKey === 'function'
    ? options.certSpotterKey
    : (() => options.certSpotterKey ?? null);
  const accountSitesOf = typeof options.accountSites === 'function' ? options.accountSites : (() => options.accountSites ?? []);
  const vaultSitesOf = typeof options.vaultSites === 'function' ? options.vaultSites : (() => options.vaultSites ?? []);
  const privacyStateOf = typeof options.privacyState === 'function' ? options.privacyState : null;

  const readSiteList = (fnOrVal, defaultKnown = true) => {
    try {
      const res = typeof fnOrVal === 'function' ? fnOrVal() : fnOrVal;
      if (Array.isArray(res)) return { known: defaultKnown, sites: res };
      if (res && typeof res === 'object' && Array.isArray(res.sites)) return { known: res.known === true, sites: res.sites };
      return { known: false, sites: [] };
    } catch { return { known: false, sites: [] }; }
  };

  let cachedCcIndex = null;
  let cachedCcAt = 0;
  let ccBlockedUntil = 0; // Common Crawl 503 -> immediate fail-open + backoff (per terms guidance).
  let certSpotterBlockedUntil = 0;
  let ccQueue = Promise.resolve(); // Single-threaded queue for Common Crawl per CC guidance.

  async function fetchRaw(url, { signal, timeoutMs, maxBytes = 512 * 1024, extraHeaders = {} } = {}) {
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal?.addEventListener?.('abort', onAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), timeoutMs ?? limits.providerTimeoutMs);
    timer?.unref?.();
    try {
      // Cookieless plain Node fetch — NEVER sends browser cookies or session headers (Advisor F1 / Row 27).
      const resp = await guardedFetch(url, {
        method: 'GET',
        signal: controller.signal,
        headers: { accept: 'application/json,application/dns-json,text/plain;q=0.8', 'user-agent': USER_AGENT, ...extraHeaders },
      });
      const status = Number(resp?.status ?? (resp?.ok ? 200 : 0));
      if (!resp?.ok) return { ok: false, status, text: '', headers: Object.fromEntries(resp?.headers ?? []) };
      const text = await resp.text();
      return { ok: true, status, text: text.slice(0, maxBytes) };
    } catch {
      return { ok: false, status: 0, text: '' };
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onAbort);
    }
  }

  /** Resolve a hostname via hedged Cloudflare / Google / Quad9 DoH JSON API (returns array of IP/CNAME strings). */
  async function resolveDoh(host, { signal } = {}) {
    if (typeof options.resolveDoh === 'function') return options.resolveDoh(host, { signal });
    const providers = endpoints.dohProviders ?? DEFAULT_OUTSIDE_ENDPOINTS.dohProviders;
    for (const makeUrl of providers) {
      if (signal?.aborted) return [];
      const res = await fetchRaw(makeUrl(host), {
        signal,
        timeoutMs: limits.dohTimeoutMs,
        maxBytes: 16 * 1024,
        extraHeaders: { accept: 'application/dns-json' },
      });
      if (res.ok) return parseDohJson(res.text);
    }
    return [];
  }

  async function resolveCommonCrawlId(signal) {
    if (cachedCcIndex && now() - cachedCcAt < DAY) return cachedCcIndex;
    const res = await fetchRaw(endpoints.commonCrawlColl(), { signal, timeoutMs: 2_000, maxBytes: 128 * 1024 });
    if (res.ok) {
      try {
        const list = JSON.parse(res.text);
        const first = Array.isArray(list) ? list[0]?.id : null;
        if (typeof first === 'string' && /^[A-Za-z0-9._-]+$/u.test(first)) {
          cachedCcIndex = `${first}-index`;
          cachedCcAt = now();
          return cachedCcIndex;
        }
      } catch { /* fallback */ }
    }
    return FALLBACK_CC_INDEX;
  }

  async function queryCommonCrawl(cleanSite, signal, timeoutMs) {
    if (now() < ccBlockedUntil) return { answered: false, urls: [] };
    // Single-threaded per Common Crawl FAQ guidance ("don't run multiple threads at once on the same IP").
    const job = ccQueue.then(async () => {
      if (now() < ccBlockedUntil || signal?.aborted) return { answered: false, urls: [] };
      const coll = await resolveCommonCrawlId(signal);
      const res = await fetchRaw(endpoints.commonCrawlCdx(coll, cleanSite), { signal, timeoutMs });
      if (res.status === 503 || res.status === 429) {
        ccBlockedUntil = now() + 24 * 3_600_000; // Wait 24h on IP block/503 per CC terms.
        return { answered: false, urls: [] };
      }
      if (!res.ok) return { answered: false, urls: [] };
      return { answered: true, urls: parseCommonCrawlCdx(res.text, cleanSite) };
    });
    ccQueue = job.catch(() => {});
    return job;
  }

  async function collect({ site, session, budget, known }) {
    const vaultInfo = readSiteList(vaultSitesOf);
    const accountInfo = readSiteList(accountSitesOf);
    const extraPrivacy = (() => {
      try { return privacyStateOf ? (privacyStateOf({ site, session }) ?? {}) : {}; }
      catch { return { privacyKnown: false }; }
    })();
    // Verifier 7a53f5280 item #3: classify the original full destination URL/origin (before site reduction) as well,
    // and combine conservatively so any 'private' or 'unknown' classification ALWAYS wins in both 'public' and 'all' modes.
    const destSource = session?.destinationUrl ?? session?.origin ?? null;
    const destClass = destSource ? classifyDestinationHost(destSource) : null;
    const rawClasses = [session?.siteClassification, extraPrivacy.siteClassification, destClass].filter(Boolean);
    const siteClassification = rawClasses.includes('private') ? 'private'
      : rawClasses.includes('unknown') ? 'unknown'
      : rawClasses[0] ?? null;
    const gate = outsideIndexAllowed(site, {
      mode: session?.outsideMode ?? modeOf({ site, session }),
      privacyKnown: session?.privacyKnown !== false && extraPrivacy.privacyKnown !== false,
      vaultKnown: vaultInfo.known && session?.vaultKnown !== false && extraPrivacy.vaultKnown !== false,
      accountKnown: accountInfo.known && session?.accountKnown !== false && extraPrivacy.accountKnown !== false,
      signedInKnown: session?.signedInKnown !== false && extraPrivacy.signedInKnown !== false,
      siteClassification,
      accountSites: [...accountInfo.sites, ...(session?.accountSites ?? []), ...(extraPrivacy.accountSites ?? [])],
      vaultSites: [...vaultInfo.sites, ...(session?.vaultSites ?? []), ...(extraPrivacy.vaultSites ?? [])],
      known,
      signedIn: session?.signedIn === true || extraPrivacy.signedIn === true,
    });
    if (!gate.allowed) return { entries: [], complete: false };

    const cleanSite = gate.site;
    const signal = budget?.signal;
    const remainingMs = () => Math.max(500, (budget?.untilMs ? budget.untilMs - now() : limits.budgetMs));
    const providerMs = () => Math.min(limits.providerTimeoutMs, remainingMs());
    const hosted = hostedOf() === true;
    const csKey = certSpotterKeyOf();

    const ctHosts = new Set();
    const allUrls = [];
    let answeredProviders = 0;

    // 1. CertSpotter CT API: local always (anonymous or keyed); hosted ONLY when a key is configured (ruling 214).
    const certSpotterAllowed = (!hosted || (typeof csKey === 'string' && csKey.trim() !== '')) && now() >= certSpotterBlockedUntil;
    const tasks = [];
    if (certSpotterAllowed) {
      tasks.push(
        fetchRaw(endpoints.certspotter(cleanSite), {
          signal,
          timeoutMs: providerMs(),
          extraHeaders: csKey ? { authorization: `Bearer ${csKey.trim()}` } : {},
        }).then(res => {
          if (res.status === 429) { certSpotterBlockedUntil = now() + 3_600_000; return; }
          if (res.ok) {
            answeredProviders += 1;
            for (const h of parseCertSpotter(res.text, cleanSite)) ctHosts.add(h);
          }
        }),
      );
    }

    // 2. Common Crawl CDX Index (single-threaded, 7d cached, fail-open on 503).
    tasks.push(
      queryCommonCrawl(cleanSite, signal, Math.min(4_500, remainingMs())).then(cc => {
        if (cc.answered) { answeredProviders += 1; allUrls.push(...cc.urls); }
      }),
    );

    // 3. Commercially permitted DoH wildcard-calibrated entry-subdomain discovery (Cloudflare / Google / Quad9).
    const dohDiscovered = new Set();
    let wildcardIps = [];
    if (limits.dohDiscovery) {
      tasks.push((async () => {
        const tok1 = randomToken();
        const tok2 = randomToken();
        const [w1, w2] = await Promise.all([
          resolveDoh(`apc-nx-${tok1}.${cleanSite}`, { signal }),
          resolveDoh(`apc-nx-${tok2}.${cleanSite}`, { signal }),
        ]);
        wildcardIps = [...new Set([...w1, ...w2])];
        const targets = DOH_DISCOVERY_LABELS.map(label => `${label}.${cleanSite}`);
        const resolvedPairs = await Promise.all(targets.map(async h => [h, await resolveDoh(h, { signal })]));
        const live = filterWildcardSubdomains(Object.fromEntries(resolvedPairs), wildcardIps);
        if (resolvedPairs.length > 0) answeredProviders += 1;
        for (const h of live) dohDiscovered.add(h);
      })());
    }

    await Promise.allSettled(tasks);
    if (signal?.aborted) return { entries: [], complete: false, partial: true };

    // 5. Verify CT-discovered subdomains are actually live via DoH (drops dead historic CT ghosts, Row 26).
    const liveHosts = new Set(dohDiscovered);
    const toVerify = [...ctHosts].filter(h => !liveHosts.has(h)).slice(0, 48);
    if (limits.verifyDns && toVerify.length > 0) {
      const verifiedPairs = await Promise.all(toVerify.map(async h => [h, await resolveDoh(h, { signal })]));
      const filtered = filterWildcardSubdomains(Object.fromEntries(verifiedPairs), wildcardIps);
      for (const h of filtered) liveHosts.add(h);
    } else {
      for (const h of toVerify) liveHosts.add(h);
    }

    const liveSet = new Set([cleanSite, `www.${cleanSite}`, ...liveHosts]);
    const liveUrls = limits.verifyDns
      ? allUrls.filter(row => { try { return liveSet.has(new URL(row.url).hostname.toLowerCase()); } catch { return false; } })
      : allUrls;

    const items = buildOutsideIndexItems({ hosts: [...liveHosts], urls: liveUrls, site: cleanSite, limit: limits.limit });
    const origins = [...liveHosts].slice(0, 32).map(host => ({ origin: `https://${host}`, provenance: 'public' }));
    return { entries: [...origins, ...items], complete: answeredProviders > 0 };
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
