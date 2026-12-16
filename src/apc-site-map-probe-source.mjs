// ENTRYHINTS1112 part 4 (DESIGN.md section 5.4; GLM3-REVIEW.md section 3; ADVISOR-READ-GLM3.md F2 & F3):
// Active entry path & subdomain probing (`from: 'probe'`) with DNS-first subdomain filtering, wildcard-DNS immunity,
// soft-404 / catch-all SPA calibration, immediate WAF/429 backoff, and reusable soft-404 baselines for Part 6.
import dns from 'node:dns/promises';
import { randomBytes } from 'node:crypto';
import { siteOfAddress } from './pure/task-scope.mjs';
import {
  buildSoft404Baseline,
  evaluateProbeResponse,
  filterWildcardSubdomains,
  fingerprintHtml,
  prioritizeProbePaths,
  prioritizeProbeSubdomains,
  retryAfterMs,
} from './pure/site-probe.mjs';

const DAY = 86_400_000;

export const SITE_PROBE_SOURCE = Object.freeze({
  name: 'site-probe',
  from: 'probe',
  budgetMs: 6_500,
  // Row 35 empirically verified pacing on 5 bot-defended sites (0/5 challenges, 0 cooldowns, 2-4 hits/site).
  requests: 16,
  bytes: 1024 * 1024,
  fileBytes: 48 * 1024,
  concurrency: 2,
  paceMs: 100,
  dnsTimeoutMs: 800,
  fresh: 30 * DAY,
  // ROW36C F4 (ruling 230, case a): a 503 with no Retry-After on the CALIBRATION request is remembered for the map's own
  // seven days, under this name, so later visits send that odd request no more; one fresh try when it expires.
  refusal: { name: "site-probe-calibration", fresh: 7 * DAY },
  // A 429, a 503 with Retry-After, or a challenge: the site is not probed again before this time, across restarts.
  until: { name: 'site-probe-backoff' },
});

const sameSite = (address, site) => {
  try { return siteOfAddress(new URL(address).href) === site; } catch { return false; }
};

async function defaultResolve4(host, timeoutMs) {
  let timer = null;
  try {
    return await Promise.race([
      dns.resolve4(host),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('dns timeout')), timeoutMs);
        timer?.unref?.();
      }),
    ]);
  } catch {
    return [];
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

export function createSiteProbeSource(options = {}) {
  const limits = { ...SITE_PROBE_SOURCE, ...options };
  const resolveHost = typeof options.resolveHost === 'function'
    ? options.resolveHost
    : (host => defaultResolve4(host, limits.dnsTimeoutMs));
  const randomToken = typeof options.randomToken === 'function'
    ? options.randomToken
    : (() => randomBytes(6).toString('hex'));
  const enabled = typeof options.enabled === 'function'
    ? options.enabled
    : (() => options.enabled !== false);
  const now = typeof options.now === 'function' ? options.now : Date.now;
  const baselines = options.baselines instanceof Map ? options.baselines : new Map();
  // Row 24 amendment: record per-site 429/503/challenge stops for Retry-After or 30 min; never retry within the session.
  const cooldowns = options.cooldowns instanceof Map ? options.cooldowns : new Map();

  async function collect({ site, session, budget, known }) {
    if (!enabled({ site, session }) || typeof site !== 'string' || site === '') return { entries: [], complete: false };
    // Row 22 amendment: never probe while a challenge or block is standing on the site.
    if (session?.walled === true || session?.blocked === true || session?.challenged === true) return { entries: [], complete: false };
    const activeStop = cooldowns.get(site);
    if (activeStop && (activeStop.sessionStopped || now() < activeStop.untilMs)) return { entries: [], complete: false };
    const fetcher = session?.fetch;
    if (typeof fetcher !== 'function') return { entries: [], complete: false };

    const origin = typeof session.origin === 'string' && sameSite(session.origin, site)
      ? new URL(session.origin).origin : `https://${site}`;
    const signal = budget?.signal;
    let requests = Math.max(0, budget?.requests ?? limits.requests);
    let bytes = Math.max(0, budget?.bytes ?? limits.bytes);
    let backedOff = false;
    let backoffUntil = null;   // durable: the registry writes it into the site map under the probe`s `until` name
    let calibrationRefused = false;

    const recordStop = (status, headers) => {
      backedOff = true;
      const waitMs = retryAfterMs(headers, now());
      backoffUntil = Math.max(backoffUntil ?? 0, now() + retryAfterMs(headers, now()));   // never shortened: the longest wait seen holds (Verifier f28c36a86, 24)
      cooldowns.set(site, {
        at: now(),
        untilMs: now() + waitMs,
        retryAfterMs: waitMs,
        status,
        sessionStopped: true,
      });
    };

    async function fetchFp(url, { calibration = false } = {}) {
      if (backedOff || requests <= 0 || bytes <= 0 || signal?.aborted) return null;
      requests -= 1;
      if (limits.paceMs > 0) await new Promise(resolve => setTimeout(resolve, limits.paceMs));
      let reply;
      try {
        reply = await fetcher(url, { signal, maxBytes: Math.min(limits.fileBytes, bytes) });
      } catch {
        return null;
      }
      const body = Buffer.isBuffer(reply?.body) ? reply.body : Buffer.from(String(reply?.body ?? ''));
      bytes -= body.length;
      if (signal?.aborted) return null;
      let reqPath = '';
      try { reqPath = new URL(url).pathname; } catch { /* ignore */ }
      const status = Number.isInteger(reply?.status) ? reply.status : (reply?.ok ? 200 : 0);
      const headers = reply?.headers ?? {};
      const fp = fingerprintHtml(body.toString('utf8'), {
        status,
        url: typeof reply?.url === 'string' ? reply.url : url,
        contentType: reply?.contentType ?? headers['content-type'] ?? '',
        headers,
        requestedPath: reqPath,
      });
      if (fp.challenge) {
        // F4 (ruling 230). (a) A 503 with no Retry-After on the calibration request: this visit's probing is given up with
        // no rate cooldown, and the refusal is remembered for seven days (the registry stamps it). (b) A 429, or either
        // status with a Retry-After: the header's length, on a calibration as on a real path. (c) A real path's 503 or 429:
        // as before. A challenge page that is not a 503: as before.
        const retryAfter = Object.keys(headers ?? {}).some(key => key.toLowerCase() === 'retry-after');
        if (calibration && status === 503 && !retryAfter) { calibrationRefused = true; backedOff = true; }
        else recordStop(status, headers);
      }
      return fp;
    }

    // 1. Calibrate soft-404 & homepage baseline (2 impossible paths + home page if not lent by session).
    const tok1 = randomToken();
    const tok2 = randomToken();
    const homePromise = typeof session.homeHtml === 'string'
      ? Promise.resolve(fingerprintHtml(session.homeHtml, { status: 200, url: `${origin}/`, contentType: 'text/html' }))
      : fetchFp(`${origin}/`);
    const [homeFp, miss1, miss2] = await Promise.all([
      homePromise,
      fetchFp(`${origin}/__apc_probe_nx_${tok1}`, { calibration: true }),
      fetchFp(`${origin}/__apc_probe_nx_${tok2}/sub`, { calibration: true }),
    ]);
    if (backedOff || signal?.aborted) return { entries: [], complete: false, partial: true, ...(calibrationRefused ? { calibrationRefused: true } : {}), ...(backoffUntil !== null ? { backoffUntil } : {}) };

    const baseline = buildSoft404Baseline({ home: homeFp, misses: [miss1, miss2] });
    baselines.set(site, { at: Date.now(), baseline });

    // 2. DNS-first subdomain discovery with 2-probe wildcard DNS calibration (fast, ~0 HTTP cost for dead names).
    const knownUrls = Object.keys(known?.entries ?? {});
    const knownHosts = new Set([
      ...(known?.origins ?? []).map(o => { try { return new URL(o).hostname; } catch { return ''; } }),
      ...knownUrls.map(u => { try { return new URL(u).hostname; } catch { return ''; } }),
    ].filter(Boolean));

    const subCandidates = prioritizeProbeSubdomains({ task: session.task ?? '', site, knownHosts });
    const liveSubdomains = [];
    if (subCandidates.length > 0 && !signal?.aborted) {
      const [wild1, wild2] = await Promise.all([
        resolveHost(`apc-nx-${tok1}.${site}`),
        resolveHost(`apc-nx-${tok2}.${site}`),
      ]);
      const wildcardIps = [...new Set([...(wild1 ?? []), ...(wild2 ?? [])])];
      const resolvedEntries = await Promise.all(
        subCandidates.map(async row => [row.host, await resolveHost(row.host)]),
      );
      const resolvedMap = Object.fromEntries(resolvedEntries);
      const filtered = new Set(filterWildcardSubdomains(resolvedMap, wildcardIps));
      for (const row of subCandidates) {
        if (filtered.has(row.host)) liveSubdomains.push(row);
      }
    }

    // 3. Build prioritized HTTP probe queue: live subdomains first (high ROI!), then task/vocabulary/robots paths.
    const pathCandidates = prioritizeProbePaths({
      task: session.task ?? '',
      knownUrls,
      robotsText: session.robotsText ?? '',
      limit: Math.max(0, requests),
    });

    const targets = [
      ...liveSubdomains.slice(0, 8).map(row => ({ url: `https://${row.host}/`, kind: row.kind, isSubdomain: true })),
      ...pathCandidates.map(row => ({ url: `${origin}${row.path}`, kind: row.kind, isSubdomain: false })),
    ];

    // 4. Bounded concurrent HTTP probing with immediate stop on 429/WAF challenge.
    const found = [];
    const seen = new Set();
    let idx = 0;

    const provenance = session?.fetchPublic === true && session?.signedIn !== true ? 'public'
      : session?.signedIn === true ? 'authenticated' : undefined;

    async function worker() {
      while (idx < targets.length && !backedOff && requests > 0 && bytes > 0 && !signal?.aborted) {
        const target = targets[idx];
        idx += 1;
        const fp = await fetchFp(target.url);
        if (!fp || backedOff) break;
        const verdict = evaluateProbeResponse({
          requestedUrl: target.url,
          fp,
          baseline,
          site,
          hintedKind: target.kind,
        });
        if (verdict.backoff) { backedOff = true; break; }
        if (verdict.accept && verdict.item && !seen.has(verdict.item.url)) {
          seen.add(verdict.item.url);
          found.push(provenance ? { ...verdict.item, provenance } : verdict.item);
        }
      }
    }

    const workers = Array.from({ length: Math.min(limits.concurrency, targets.length) }, () => worker());
    await Promise.all(workers);

    return { entries: found, complete: !backedOff && !signal?.aborted, partial: backedOff || Boolean(signal?.aborted), ...(backoffUntil !== null ? { backoffUntil } : {}) };
  }

  return {
    name: limits.name,
    from: limits.from,
    collect,
    budgetMs: limits.budgetMs,
    requests: limits.requests,
    bytes: limits.bytes,
    fresh: limits.fresh,
    refusal: limits.refusal,   // F4: how a refused calibration is remembered (the registry validates and stamps it)
    until: limits.until,       // when its requests may resume after a 429/503/challenge: durable in the site map (Verifier fba904607 row 24)
    getBaseline: site => baselines.get(site)?.baseline ?? null,
    getCooldown: site => cooldowns.get(site) ?? null,
  };
}
