// ENTRYHINTS1112 part 4 (DESIGN.md section 5.4; GLM3-REVIEW.md section 3; ADVISOR-READ-GLM3.md F2 & F3):
// Pure probing dictionaries, vocabulary/locale derivation, soft-404 & catch-all SPA calibration, wildcard-DNS
// filtering, and WAF/challenge response detection (`from: 'probe'`). Zero I/O, zero clocks.
// Curated path/subdomain lists include common public web entry terms inspired by SecLists (MIT) and ffuf/feroxbuster (MIT).
import * as htmlparser2 from 'htmlparser2';
import { entryAddress, kindOfWords, kindsOfWords } from './site-map.mjs';
import { siteOfAddress } from './task-scope.mjs';

export const PROBE_PATHS = Object.freeze([
  // Order / Food / Commerce
  { path: '/order', kind: 'order' },
  { path: '/order-online', kind: 'order' },
  { path: '/menu', kind: 'order' },
  { path: '/delivery', kind: 'order' },
  { path: '/pickup', kind: 'order' },
  { path: '/catering', kind: 'order' },
  { path: '/shop', kind: 'buy' },
  { path: '/store', kind: 'buy' },
  { path: '/products', kind: 'buy' },
  { path: '/collections', kind: 'buy' },
  { path: '/deals', kind: 'order' },
  // Cart / Checkout
  { path: '/cart', kind: 'cart' },
  { path: '/bag', kind: 'cart' },
  { path: '/basket', kind: 'cart' },
  { path: '/checkout', kind: 'buy' },
  // Booking / Reservations
  { path: '/book', kind: 'book' },
  { path: '/booking', kind: 'book' },
  { path: '/reserve', kind: 'book' },
  { path: '/reservations', kind: 'book' },
  { path: '/appointments', kind: 'book' },
  // Auth / Account
  { path: '/login', kind: 'sign in' },
  { path: '/signin', kind: 'sign in' },
  { path: '/sign-in', kind: 'sign in' },
  { path: '/account', kind: 'account' },
  { path: '/my-account', kind: 'account' },
  { path: '/profile', kind: 'account' },
  { path: '/orders', kind: 'order' },
  { path: '/dashboard', kind: 'account' },
  { path: '/portal', kind: 'account' },
  // Tracking / Search / Locations / Support / Pricing / Docs
  { path: '/track', kind: 'track' },
  { path: '/track-order', kind: 'track' },
  { path: '/tracking', kind: 'track' },
  { path: '/search', kind: 'search' },
  { path: '/locations', kind: 'locations' },
  { path: '/stores', kind: 'locations' },
  { path: '/store-locator', kind: 'locations' },
  { path: '/pricing', kind: 'pricing' },
  { path: '/plans', kind: 'pricing' },
  { path: '/support', kind: 'support' },
  { path: '/help', kind: 'support' },
  { path: '/faq', kind: 'support' },
  { path: '/contact', kind: 'contact' },
  { path: '/returns', kind: 'support' },
  { path: '/docs', kind: null },
]);

export const PROBE_SUBDOMAINS = Object.freeze([
  { label: 'order', kind: 'order' },
  { label: 'orders', kind: 'order' },
  { label: 'ordering', kind: 'order' },
  { label: 'menu', kind: 'order' },
  { label: 'delivery', kind: 'order' },
  { label: 'shop', kind: 'buy' },
  { label: 'store', kind: 'buy' },
  { label: 'buy', kind: 'buy' },
  { label: 'checkout', kind: 'buy' },
  { label: 'cart', kind: 'cart' },
  { label: 'pay', kind: 'buy' },
  { label: 'book', kind: 'book' },
  { label: 'booking', kind: 'book' },
  { label: 'reserve', kind: 'book' },
  { label: 'reservations', kind: 'book' },
  { label: 'app', kind: 'account' },
  { label: 'my', kind: 'account' },
  { label: 'account', kind: 'account' },
  { label: 'accounts', kind: 'account' },
  { label: 'portal', kind: 'account' },
  { label: 'secure', kind: 'account' },
  { label: 'login', kind: 'sign in' },
  { label: 'signin', kind: 'sign in' },
  { label: 'auth', kind: 'sign in' },
  { label: 'sso', kind: 'sign in' },
  { label: 'id', kind: 'sign in' },
  { label: 'track', kind: 'track' },
  { label: 'tracking', kind: 'track' },
  { label: 'support', kind: 'support' },
  { label: 'help', kind: 'support' },
  { label: 'docs', kind: null },
  { label: 'developer', kind: null },
  { label: 'developers', kind: null },
  { label: 'api', kind: null },
  { label: 'status', kind: 'track' },
  { label: 'billing', kind: 'account' },
  { label: 'pricing', kind: 'pricing' },
  { label: 'locations', kind: 'locations' },
  { label: 'stores', kind: 'locations' },
  { label: 'deals', kind: 'order' },
  { label: 'offers', kind: 'order' },
  { label: 'rewards', kind: 'account' },
  { label: 'm', kind: null },
  { label: 'mobile', kind: null },
]);

const SOCIAL_OR_TRACKER_LABEL = /(?:^|\.)(?:facebook|fb|instagram|twitter|x|tiktok|youtube|youtu|linkedin|pinterest|snapchat|reddit|discord|whatsapp|telegram|medium|vimeo|doubleclick|googlesyndication|googletagmanager|google-analytics|hotjar|mixpanel|amplitude|sentry|datadog|newrelic)(?:\.|$)/iu;
const MULTILINGUAL_404 = /\b(?:404|page not found|not found|doesn'?t exist|does not exist|cannot be found|can'?t find that page|nothing here|no encontrada|página no encontrada|page introuvable|introuvable|nicht gefunden|seite nicht gefunden|pagina non trovata|non trovata|página não encontrada|não encontrada)\b/iu;
const CHALLENGE_TEXT = /\b(?:just a moment|attention required|verify you are human|checking your browser|enable javascript and cookies|access denied|request blocked|bot protection|ddos protection|captcha|cloudflare ray id|perimeterx|datadome)\b/iu;
const ROBOTS_SKIP = /^\/(?:wp-admin|wp-includes|wp-content|admin|cgi-bin|cdn|static|assets|_next|_nuxt|api\/internal|graphql|xmlrpc|feed|tag|author|page\/)/iu;
const LOCALE_SEGMENT = /^\/([a-z]{2}(?:-[a-z]{2})?)(?:\/|$)/iu;

/** Extract locale prefixes (e.g. "/en-us", "/fr") observed in a site's existing URLs. */
export function detectLocalePrefixes(knownUrls = []) {
  const counts = new Map();
  for (const raw of knownUrls ?? []) {
    try {
      const m = LOCALE_SEGMENT.exec(new URL(raw).pathname);
      if (m) {
        const prefix = `/${m[1].toLowerCase()}`;
        // Exclude common 2-letter non-locale paths like /go, /my, /tv, /id, /uk is locale, /us is locale.
        if (!['/go', '/my', '/tv', '/id', '/js', '/ui', '/io'].includes(prefix)) {
          counts.set(prefix, (counts.get(prefix) ?? 0) + 1);
        }
      }
    } catch { /* skip */ }
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 2).map(([prefix]) => prefix);
}

/** Extract clean literal entry paths from robots.txt Disallow/Allow lines (zero-cost discovery). */
export function robotsEntryCandidates(robotsText) {
  const out = [];
  const seen = new Set();
  for (const raw of String(robotsText ?? '').split(/\r\n|\r|\n/u).slice(0, 2000)) {
    const line = raw.replace(/#.*$/u, '').trim();
    const m = /^(?:disallow|allow)\s*:\s*(\/[^\s*?$]+)/iu.exec(line);
    if (!m) continue;
    let p = m[1].replace(/\/+$/u, '');
    if (!p || p === '/' || p.length > 64 || /\.[a-z0-9]{2,5}$/iu.test(p) || ROBOTS_SKIP.test(p)) continue;
    if (/\d{4,}/u.test(p)) continue;
    const words = p.replace(/[-_/]+/gu, ' ').trim();
    const kind = kindOfWords(words);
    if (!kind) continue;
    if (!seen.has(p)) {
      seen.add(p);
      out.push({ path: p, kind, fromRobots: true });
    }
  }
  return out;
}

/** Build a task-prioritized, locale-aware, deduplicated probe path list. */
export function prioritizeProbePaths({ task = '', knownUrls = [], robotsText = '', limit = 24 } = {}) {
  const taskKinds = kindsOfWords(task);
  const knownPaths = new Set();
  for (const raw of knownUrls ?? []) {
    try { knownPaths.add(new URL(raw).pathname.replace(/\/+$/u, '') || '/'); } catch { /* skip */ }
  }
  const locales = detectLocalePrefixes(knownUrls);
  const candidates = [];
  const seen = new Set();
  const push = (p, kind, priority) => {
    const clean = p.replace(/\/+$/u, '') || '/';
    if (seen.has(clean) || knownPaths.has(clean)) return;
    seen.add(clean);
    candidates.push({ path: clean, kind, priority });
  };

  // 1. Clean robots.txt entry paths matching task kinds get top priority (already confirmed by site config!).
  for (const r of robotsEntryCandidates(robotsText)) {
    const match = taskKinds.includes(r.kind);
    push(r.path, r.kind, match ? 5 : 3);
  }

  // 2. Curated entry paths ordered by task kind relevance.
  for (const row of PROBE_PATHS) {
    const match = row.kind !== null && taskKinds.includes(row.kind);
    push(row.path, row.kind, match ? 4 : 2);
    // 3. Vocabulary/locale-prefixed variants for task-matched or top core entry paths.
    if (locales.length > 0 && (match || ['order', 'cart', 'buy', 'book', 'sign in', 'account'].includes(row.kind))) {
      for (const locale of locales) push(`${locale}${row.path}`, row.kind, match ? 3.5 : 1.5);
    }
  }

  return candidates
    .sort((a, b) => b.priority - a.priority)
    .slice(0, limit);
}

/** Build a task-prioritized subdomain probe list, excluding already-known hosts. */
export function prioritizeProbeSubdomains({ task = '', site, knownHosts = [], limit = 44 } = {}) {
  if (typeof site !== 'string' || !site.includes('.') || /^\d+\.\d+\.\d+\.\d+$/u.test(site)) return [];
  const taskKinds = kindsOfWords(task);
  const known = new Set([...(knownHosts ?? [])].map(h => String(h).toLowerCase()));
  return PROBE_SUBDOMAINS
    .map((row, idx) => ({
      host: `${row.label}.${site}`,
      label: row.label,
      kind: row.kind,
      priority: row.kind && taskKinds.includes(row.kind) ? 2 : 1,
      idx,
    }))
    .filter(row => !known.has(row.host))
    .sort((a, b) => b.priority - a.priority || a.idx - b.idx)
    .slice(0, limit);
}

/** Fast deterministic FNV-1a 64-bit hex digest (no crypto overhead on hot loops). */
function fnv1aHex(text) {
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < text.length; i += 1) {
    h ^= BigInt(text.charCodeAt(i));
    h = (h * prime) & mask;
  }
  return h.toString(16).padStart(16, '0');
}

/** Normalize HTML response into a compact fingerprint for soft-404 / catch-all SPA / homepage comparison. */
export function fingerprintHtml(html, { status = 200, url = '', contentType = '', headers = {}, requestedPath = '' } = {}) {
  let title = '';
  let heading = '';
  const textParts = [];
  let inTitle = false;
  let inH1 = false;
  let skipDepth = 0;
  let textChars = 0;

  const parser = new htmlparser2.Parser({
    onopentag(name) {
      if (name === 'script' || name === 'style' || name === 'noscript' || name === 'svg') { skipDepth += 1; return; }
      if (name === 'title') inTitle = true;
      else if (name === 'h1' && !heading) inH1 = true;
    },
    ontext(chunk) {
      if (skipDepth > 0) return;
      if (inTitle && title.length < 200) title += chunk;
      if (inH1 && heading.length < 200) heading += chunk;
      if (textChars < 16_000) {
        textParts.push(chunk);
        textChars += chunk.length;
      }
    },
    onclosetag(name) {
      if (name === 'script' || name === 'style' || name === 'noscript' || name === 'svg') { skipDepth = Math.max(0, skipDepth - 1); return; }
      if (name === 'title') inTitle = false;
      else if (name === 'h1') inH1 = false;
    },
  });
  parser.write(String(html ?? '').slice(0, 65_536));
  parser.end();

  const clean = s => s.replace(/\s+/gu, ' ').trim();
  const cleanTitle = clean(title).slice(0, 160);
  const cleanHeading = clean(heading).slice(0, 160);
  let visible = clean(textParts.join(' '));
  // Scrub echoed requested path, last slug & hex/numeric request IDs so templated 404s (even with different
  // per-path <title> or <h1>, Row 23 amendment!) hash identically across two random paths and a real dead path.
  const scrubPathText = text => {
    let out = String(text ?? '').toLowerCase();
    if (requestedPath && requestedPath.length > 1) {
      const variants = [
        requestedPath.toLowerCase(),
        requestedPath.replace(/^\/+/u, '').toLowerCase(),
        requestedPath.replace(/^\/+|\/+$/gu, '').split('/').pop()?.toLowerCase() ?? '',
        requestedPath.replace(/[-_/]+/gu, ' ').trim().toLowerCase(),
      ].filter(v => v.length >= 2);
      for (const v of [...new Set(variants)].sort((a, b) => b.length - a.length)) {
        const escaped = v.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
        out = out.replace(new RegExp(escaped, 'gu'), '<path>');
      }
    }
    return out
      .replace(/__apc_probe_nx_[a-z0-9/_-]+/gu, '<probe>')
      .replace(/\b[0-9a-f]{8,}\b/gu, '<hex>')
      .replace(/\b\d{4,}\b/gu, '<num>')
      .replace(/\s+/gu, ' ')
      .trim();
  };

  const normalized = scrubPathText(visible);
  const normalizedTitle = scrubPathText(cleanTitle);
  const words = normalized ? normalized.split(' ').filter(Boolean) : [];
  return {
    status,
    url,
    contentType: String(contentType ?? '').toLowerCase(),
    title: cleanTitle,
    normalizedTitle,
    heading: cleanHeading,
    wordCount: words.length,
    normalizedHash: fnv1aHex(normalized.slice(0, 8000)),
    challenge: isChallengeResponse({ status, headers, title: cleanTitle, text: visible.slice(0, 2000) }),
  };
}

/** Parse Retry-After header (seconds or HTTP-date) in ms, defaulting to 30 minutes (Row 24 amendment). */
export const PROBE_DEFAULT_COOLDOWN_MS = 30 * 60_000;
export function retryAfterMs(headers = {}, nowMs = Date.now()) {
  const lowerHeaders = Object.fromEntries(Object.entries(headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v ?? '').trim()]));
  // A native fetch Response hands a Headers object, which is not a plain object: Object.entries sees nothing of it.
  // Read it through its own API, so a Retry-After of 48 h is 48 h and not the default (the Verifier on f28c36a86, 25).
  const raw = typeof headers?.get === 'function' ? headers.get('retry-after') : lowerHeaders['retry-after'];
  if (!raw) return PROBE_DEFAULT_COOLDOWN_MS;
  if (/^\d+$/u.test(raw)) return Math.max(Number(raw) * 1000, 1000);
  const dateMs = Date.parse(raw);
  if (Number.isFinite(dateMs) && dateMs > nowMs) return dateMs - nowMs;
  return PROBE_DEFAULT_COOLDOWN_MS;
}

/** Detect rate limiting (429, 503) or bot/WAF challenge pages so probing backs off immediately (Row 24 & Advisor F2). */
export function isChallengeResponse({ status = 200, headers = {}, title = '', text = '' } = {}) {
  if (status === 429 || status === 503) return true;
  const lowerHeaders = Object.fromEntries(Object.entries(headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v ?? '')]));
  if (lowerHeaders['cf-mitigated'] || lowerHeaders['x-datadome'] || lowerHeaders['x-px-blocked']) return true;
  if (status === 403 && (CHALLENGE_TEXT.test(title) || CHALLENGE_TEXT.test(text))) return true;
  if (status === 200 && CHALLENGE_TEXT.test(title)) return true;
  return false;
}

const canonicalNoSlash = url => {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname.replace(/\/+$/u, '') || '/'}`;
  } catch { return String(url ?? ''); }
};

/** Build a reusable per-site soft-404 & homepage baseline (shared by Part 4 probing and Part 6 landing recovery, Advisor F3). */
export function buildSoft404Baseline({ home = null, misses = [] } = {}) {
  return Object.freeze({
    home: home ? {
      url: canonicalNoSlash(home.url),
      status: home.status,
      title: home.title ?? '',
      normalizedTitle: home.normalizedTitle ?? (home.title ?? '').toLowerCase(),
      heading: home.heading ?? '',
      wordCount: home.wordCount ?? 0,
      normalizedHash: home.normalizedHash ?? '',
    } : null,
    misses: (misses ?? []).filter(Boolean).map(m => ({
      url: canonicalNoSlash(m.url),
      status: m.status,
      title: m.title ?? '',
      normalizedTitle: m.normalizedTitle ?? (m.title ?? '').toLowerCase(),
      heading: m.heading ?? '',
      wordCount: m.wordCount ?? 0,
      normalizedHash: m.normalizedHash ?? '',
    })),
  });
}

function similarFingerprint(a, b, tolerance = 0.08) {
  if (!a || !b) return false;
  if (a.normalizedHash && b.normalizedHash && a.normalizedHash === b.normalizedHash) return true;
  const aTitle = a.normalizedTitle || (a.title ?? '').toLowerCase();
  const bTitle = b.normalizedTitle || (b.title ?? '').toLowerCase();
  if (aTitle && bTitle && aTitle === bTitle) {
    const maxW = Math.max(a.wordCount ?? 0, b.wordCount ?? 0, 1);
    const diff = Math.abs((a.wordCount ?? 0) - (b.wordCount ?? 0)) / maxW;
    if (diff <= tolerance) return true;
  }
  return false;
}

/**
 * Language-independent soft-404 / catch-all SPA / homepage-bounce detector (Advisor F3).
 * Compares a landed page fingerprint against the site's calibrated baseline first, then falls back to multilingual 404 phrases.
 */
export function matchSoft404OrBounce(fp, baseline, requestedUrl) {
  if (!fp) return { hit: true, reason: 'unreadable' };
  if (fp.challenge) return { hit: true, reason: 'challenge' };
  if (fp.status === 404) return { hit: true, reason: 'http_404' };
  if (fp.status === 410) return { hit: true, reason: 'http_410' };
  if (fp.status >= 500) return { hit: true, reason: 'http_5xx' };

  const reqCanon = canonicalNoSlash(requestedUrl);
  const landCanon = canonicalNoSlash(fp.url || requestedUrl);

  // Redirected straight back to the homepage when a deep path was requested.
  if (baseline?.home?.url && reqCanon !== baseline.home.url && landCanon === baseline.home.url) {
    return { hit: true, reason: 'bounced_home' };
  }
  // Same body/title as homepage (SPA catch-all serving homepage on every path).
  if (baseline?.home && reqCanon !== baseline.home.url && similarFingerprint(fp, baseline.home, 0.06)) {
    return { hit: true, reason: 'bounced_home' };
  }
  // Matches one of the calibrated impossible-path baselines (works in ANY language!).
  for (const miss of baseline?.misses ?? []) {
    if (miss.status === fp.status && similarFingerprint(fp, miss, 0.08)) {
      return { hit: true, reason: 'soft_404' };
    }
  }
  // Multilingual title/H1 fallback when no baseline matched (or site has no baseline yet).
  if (MULTILINGUAL_404.test(fp.title ?? '') || MULTILINGUAL_404.test(fp.heading ?? '')) {
    return { hit: true, reason: 'soft_404' };
  }
  return { hit: false, reason: null };
}

/** Filter out subdomains whose DNS IPs are completely contained in the wildcard DNS IP set. */
export function filterWildcardSubdomains(resolvedMap, wildcardIps = []) {
  const wild = new Set(wildcardIps ?? []);
  const kept = [];
  for (const [host, ips] of Object.entries(resolvedMap ?? {})) {
    const list = Array.isArray(ips) ? ips.filter(Boolean) : [];
    if (list.length === 0) continue;
    if (wild.size > 0 && list.every(ip => wild.has(ip))) continue;
    kept.push(host);
  }
  return kept;
}

/** Decide whether a probed URL's response represents a real, usable entry page and format its site-map item. */
export function evaluateProbeResponse({ requestedUrl, fp, baseline, site, hintedKind = null } = {}) {
  if (!fp) return { accept: false, reason: 'no_response' };
  if (fp.challenge) return { accept: false, reason: 'challenge', backoff: true };
  if (fp.status === 401 || fp.status === 403) {
    // Only keep auth-gated endpoints if they're explicitly auth/account paths and baseline wasn't also 401/403.
    const baseSame = (baseline?.misses ?? []).some(m => m.status === fp.status);
    if (baseSame || !['account', 'sign in'].includes(hintedKind)) return { accept: false, reason: `http_${fp.status}` };
  } else if (fp.status < 200 || fp.status >= 300) {
    return { accept: false, reason: `http_${fp.status}` };
  }

  if (fp.contentType && !/(?:text\/html|application\/xhtml)/iu.test(fp.contentType)) {
    return { accept: false, reason: 'not_html' };
  }

  const check = matchSoft404OrBounce(fp, baseline, requestedUrl);
  if (check.hit) return { accept: false, reason: check.reason };

  const reqAddr = entryAddress(requestedUrl);
  if (!reqAddr || reqAddr.site !== site) return { accept: false, reason: 'invalid_address' };

  const finalUrl = fp.url && fp.url !== requestedUrl ? fp.url : null;
  let finalAddr = null;
  if (finalUrl) {
    const parsedFinal = entryAddress(finalUrl);
    if (parsedFinal) {
      const same = parsedFinal.site === site;
      const host = new URL(parsedFinal.url).hostname.toLowerCase();
      if (same || !SOCIAL_OR_TRACKER_LABEL.test(host)) finalAddr = parsedFinal.url;
    }
  }

  const label = (fp.heading || fp.title || '').replace(/\s*[|–—-]\s*[^|–—-]+$/u, '').trim();
  const pathWords = new URL(reqAddr.url).pathname.replace(/[-_/]+/gu, ' ').trim();
  const hostPrefix = new URL(reqAddr.url).hostname.split('.')[0];
  const words = label || pathWords || (hostPrefix !== 'www' ? hostPrefix : '');
  const kind = hintedKind ?? kindOfWords(`${label} ${pathWords} ${hostPrefix}`);

  return {
    accept: true,
    item: {
      url: reqAddr.url,
      ...(finalAddr && finalAddr !== reqAddr.url ? { final: finalAddr } : {}),
      words,
      from: 'probe',
      ...(kind ? { kind } : {}),
      evidence: finalAddr ? 'probe-redirect' : 'probe-ok',
    },
  };
}
