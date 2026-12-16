// ENTRYHINTS1112 part 5 (DESIGN.md section 5.5; Owner Q2 ruling; Advisor ruling 214; OUTSIDE-INDEX-TERMS.md):
// Pure privacy fence, infra/staging noise scrubber, DoH DNS-JSON & provider parsers for outside indexes (`from: 'index'`).
//
// LEGALLY VETTED PROVIDER STACK (per /home/v/Scratch/entryhints-1112-terms/OUTSIDE-INDEX-TERMS.md + addendum):
// - KEPT: CertSpotter (local anonymous or hosted with Bearer key; 7d cache), Common Crawl CDX (single-threaded,
//   7d cache, 503 immediate fail-open), Google/Cloudflare/Quad9 DoH (high-QPS live DNS + wildcard-calibrated
//   entry-subdomain resolution).
// - DROPPED: urlscan.io (OEM required), HackerTarget (20/day + commercial bar), Subdomain Center (non-commercial),
//   RapidDNS (security-pros-only + paid API key), crt.sh (Sectigo non-commercial ToS + 5/min), Wayback CDX
//   (Internet Archive scholarship/research-only ToS).
// - Default switch: `public` (OUTSIDE_INDEX_DEFAULT = 'public'), including hosted.
// - Payloads leaving the machine contain ONLY the bare registrable site name (never paths, task words, cookies,
//   account IDs, vault sites, or signed-in sites).
import { parse as parseTld } from 'tldts';
import { entryAddress, kindOfWords } from './site-map.mjs';
import { siteOfAddress } from './task-scope.mjs';
import { PROBE_SUBDOMAINS } from './site-probe.mjs';

export const OUTSIDE_INDEX_DEFAULT = 'public';
export const OUTSIDE_INDEX_MODES = Object.freeze(['off', 'public', 'all']);

// High-ROI entry subdomains resolved via commercially permitted DoH (Cloudflare / Google / Quad9) with wildcard filtering.
export const DOH_DISCOVERY_LABELS = Object.freeze(PROBE_SUBDOMAINS.map(row => row.label));

const PRIVATE_TLD = /\.(?:local|internal|lan|home|corp|intranet|localhost|invalid|example|test|localdomain|arpa|private|localnet|workgroup|office|intra|ad)$/iu;
const INTRANET_HOST = /^(?:localhost|ip6-localhost|broadcasthost|router|gateway|intranet|internal|corp|admin|vpn)(?:\.|$)/iu;
const PRIVATE_SUBDOMAIN_LABEL = /^(?:localhost|ip6-localhost|broadcasthost|intranet|internal|corp|corporate|private|lan|local|vpn|bastion|gateway|router|staging|stg|dev|qa|uat|sandbox|preprod|jenkins|gitlab|jira|confluence|grafana|kibana|prometheus|backoffice|admin)\d*$/iu;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/u;
const PRIVATE_IPV4 = /^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|0\.)/u;
const PUBLIC_SITE_NAME = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/iu;

/**
 * Classify an ORIGINAL destination URL or hostname BEFORE reducing it to a registrable site (Verifier 7a53f5280 item #3).
 * Preserves private/intranet subdomain labels (e.g. `https://intranet.company.com/` -> `'private'`) that would
 * otherwise be stripped by `siteOfAddress`. Returns `'public' | 'private' | 'unknown'`.
 */
export function classifyDestinationHost(urlOrHost) {
  if (typeof urlOrHost !== 'string' || !urlOrHost.trim()) return 'unknown';
  let hostname = '';
  const trimmed = urlOrHost.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(trimmed)) {
    let parsed;
    try { parsed = new URL(trimmed); } catch { return 'unknown'; }
    if (!['http:', 'https:'].includes(parsed.protocol)) return 'unknown';
    hostname = parsed.hostname.toLowerCase().replace(/\.$/u, '');
  } else {
    hostname = trimmed.toLowerCase().replace(/\.$/u, '');
  }
  if (!hostname || hostname.includes(':') || hostname.startsWith('[') || hostname.includes('/') || hostname.includes(' ')) {
    return hostname === '::1' || hostname.startsWith('[') ? 'private' : 'unknown';
  }
  if (IPV4.test(hostname) || PRIVATE_IPV4.test(hostname)) return 'private';
  if (hostname === 'localhost' || PRIVATE_TLD.test(hostname) || INTRANET_HOST.test(hostname)) return 'private';
  const labels = hostname.split('.').filter(Boolean);
  if (labels.length < 2) return 'private';
  // Check ALL non-TLD labels on the full original hostname (catches intranet.company.com, corp.acme.com, vpn.acme.com, etc.).
  const subLabels = labels.slice(0, -1);
  if (subLabels.some(label => PRIVATE_SUBDOMAIN_LABEL.test(label))) return 'private';
  if (!PUBLIC_SITE_NAME.test(hostname)) return 'unknown';
  const parsed = parseTld(hostname, { allowPrivateDomains: true });
  if (!parsed || parsed.isIp === true) return 'private';
  if (!(parsed.isIcann === true || parsed.isPrivate === true) || !parsed.domain) return 'unknown';
  return 'public';
}

// Infra, email-relay, CDN, tracking, and non-production staging labels scrubbed from passive recon noise (Row 26).
const NOISE_LABEL = /^(?:mail\d*|smtp\d*|mx\d*|pop\d*|imap\d*|mta\d*|bounce\d*|click\d*|em\d*|email\d*|e-offers|autodiscover|cpanel|whm|webmail|ns\d+|dns\d*|cdn\d*|static\d*|assets\d*|img\d*|images\d*|media\d*|files\d*|s3|blob|edge\d*|origin\d*|lb\d*|vpn\d*|gw\d*|proxy\d*|bastion|jenkins|gitlab|jira|confluence|grafana|kibana|prometheus|metrics|logs|sentry|dev\d*|www-dev\d*|stg\d*|stage\d*|staging\d*|qa\d*|test\d*|uat\d*|preprod\d*|sandbox\d*|demo\d*|beta\d*|alpha\d*|canary\d*|internal\d*|intranet|corp\d*|admin\d*|backoffice|contest[a-z0-9]*|r\d+|www\d{2,}|_dmarc|_domainkey)$/iu;
const NOISE_ANYWHERE = /(?:^|[.-])(?:dev\d*|stg\d*|stage|staging|qa\d*|uat\d*|sandbox|preprod|mta\d*|bounce|autodiscover|prod\d+m|internal)(?:$|[.-])/iu;
const ASSET_PATH = /\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf|zip|gz|xml|json|txt|mp4|mp3)$/iu;

/** True ONLY when `site` is a verified public ICANN/PSL registrable domain (never IP, localhost, RFC1918, .local, intranet, or unknown TLD). */
export function isPublicRegistrableSite(site) {
  if (typeof site !== 'string') return { ok: false, reason: 'invalid_site' };
  const clean = site.trim().toLowerCase();
  if (!clean || clean === 'localhost' || clean.includes(':') || clean.includes('/') || clean.includes(' ') || clean.startsWith('[')) {
    return { ok: false, reason: 'invalid_site' };
  }
  if (IPV4.test(clean) || PRIVATE_IPV4.test(clean)) return { ok: false, reason: 'ip_address' };
  if (PRIVATE_TLD.test(clean) || INTRANET_HOST.test(clean) || !PUBLIC_SITE_NAME.test(clean)) {
    return { ok: false, reason: 'private_host' };
  }
  const parsed = parseTld(clean, { allowPrivateDomains: true });
  if (!parsed || parsed.isIp === true || !(parsed.isIcann === true || parsed.isPrivate === true)) {
    return { ok: false, reason: 'unknown_or_private_suffix' };
  }
  if (parsed.domain !== clean || siteOfAddress(`https://${clean}/`) !== clean) {
    return { ok: false, reason: 'not_registrable' };
  }
  return { ok: true, site: clean };
}

/**
 * Strict fail-closed privacy fence (Verifier bc7d776c0 + Leader 20:19Z & 20:29Z rulings):
 * - In EVERY mode (`public` AND `all`, unconditional fail-closed): private/local/RFC1918/RFC6598/IP/non-ICANN/
 *   intranet-shaped hosts AND any host whose classification is unknown (`siteClassification === 'unknown' | 'private'`)
 *   NEVER go outside.
 * - In `public` mode (the default, fail-closed): vault sites, account sites, signed-in sites, sites with any
 *   `authRequired: true` or `provenance: 'authenticated'` entry, AND unknown vault/account/signed-in privacy state
 *   (e.g. a locked vault file on disk) are ALL refused.
 * - In `all` mode ("All sites: those too"): public ICANN/PSL domains that are in the vault, signed in, or when the
 *   vault is locked ARE looked up (bare registrable name only), while private/local/unclassifiable hosts stay refused.
 */
export function outsideIndexAllowed(site, {
  mode = OUTSIDE_INDEX_DEFAULT,
  privacyKnown = true,
  vaultKnown = true,
  accountKnown = true,
  signedInKnown = true,
  siteClassification = null,
  accountSites = [],
  vaultSites = [],
  known = null,
  signedIn = false,
} = {}) {
  if (mode !== 'public' && mode !== 'all') return { allowed: false, reason: 'mode_off' };
  const checked = isPublicRegistrableSite(site);
  if (!checked.ok) return { allowed: false, reason: checked.reason };
  const clean = checked.site;

  // Host classification unknown/private fails closed in EVERY mode (`public` AND `all`).
  if (siteClassification === 'unknown' || siteClassification === 'private') {
    return { allowed: false, reason: 'host_classification_unknown' };
  }

  // Protected-site & vault/account privacy exclusions apply in `public` mode (fail closed when unknown);
  // in `all` mode the person explicitly opted into looking up vault/signed-in public domains too.
  if (mode === 'public') {
    if (privacyKnown !== true || vaultKnown !== true || accountKnown !== true || signedInKnown !== true) {
      return { allowed: false, reason: 'privacy_unknown' };
    }
    const blocked = new Set([...(accountSites ?? []), ...(vaultSites ?? [])].map(s => String(s).trim().toLowerCase()).filter(Boolean));
    if (blocked.has(clean)) return { allowed: false, reason: 'private_or_vault_site' };
    if (signedIn === true) return { allowed: false, reason: 'signed_in_site' };
    if (Object.values(known?.entries ?? {}).some(entry => entry?.authRequired === true || entry?.provenance === 'authenticated')) {
      return { allowed: false, reason: 'signed_in_site' };
    }
  }
  return { allowed: true, site: clean };
}

/** True when a discovered subdomain looks like infra/mail/staging/CDN noise rather than a user-facing site host. */
export function isNoiseSubdomain(hostname, site) {
  const host = String(hostname ?? '').trim().toLowerCase().replace(/^\*\./u, '').replace(/\.$/u, '');
  if (!host || host === site || host === `www.${site}`) return false;
  if (!host.endsWith(`.${site}`)) return true;
  const sub = host.slice(0, -(site.length + 1));
  const labels = sub.split('.').filter(Boolean);
  if (labels.length === 0 || labels.length > 3) return true;
  if (labels.some(l => NOISE_LABEL.test(l) || l.length > 32 || /\d{4,}/u.test(l))) return true;
  if (NOISE_ANYWHERE.test(sub)) return true;
  return false;
}

/** Normalize a raw subdomain hostname into a clean same-site non-noise hostname, or null. */
export function cleanSubdomain(rawHost, site) {
  const host = String(rawHost ?? '').trim().toLowerCase().replace(/^\*\./u, '').replace(/\.$/u, '');
  if (!host || !PUBLIC_SITE_NAME.test(host)) return null;
  if (siteOfAddress(`https://${host}/`) !== site) return null;
  if (isNoiseSubdomain(host, site)) return null;
  return host;
}

/** Parse DNS-over-HTTPS JSON response (Cloudflare 1.1.1.1 / Google 8.8.8.8 / Quad9) into resolved A/AAAA/CNAME data list. */
export function parseDohJson(text) {
  let data;
  try { data = JSON.parse(String(text ?? '')); } catch { return []; }
  if (!data || data.Status !== 0 || !Array.isArray(data.Answer)) return [];
  return data.Answer
    .filter(row => [1, 5, 28].includes(row?.type) && typeof row?.data === 'string' && row.data.trim() !== '')
    .map(row => row.data.trim().toLowerCase());
}

/** Parse CertSpotter CT API JSON (`[{ dns_names: [...] }]`) into clean subdomains. */
export function parseCertSpotter(text, site) {
  let rows;
  try { rows = JSON.parse(String(text ?? '')); } catch { return []; }
  if (!Array.isArray(rows)) return [];
  const hosts = new Set();
  for (const row of rows.slice(0, 500)) {
    for (const name of Array.isArray(row?.dns_names) ? row.dns_names : []) {
      const clean = cleanSubdomain(name, site);
      if (clean) hosts.add(clean);
    }
  }
  return [...hosts];
}

/** Parse Common Crawl CDX NDJSON lines (`{"url":"...","status":"200","mime":"text/html"}`) into entry URLs. */
export function parseCommonCrawlCdx(ndjson, site) {
  const urls = new Map();
  for (const line of String(ndjson ?? '').split(/\r?\n/u).slice(0, 500)) {
    if (!line.trim()) continue;
    let row;
    try { row = JSON.parse(line); } catch { continue; }
    if (String(row?.status ?? '') !== '200') continue;
    if (row.mime && !/html/iu.test(String(row.mime))) continue;
    const checked = entryAddress(row.url);
    if (!checked || checked.site !== site) continue;
    const u = new URL(checked.url);
    if (isNoiseSubdomain(u.hostname, site) || ASSET_PATH.test(u.pathname)) continue;
    const depth = u.pathname.split('/').filter(Boolean).length;
    const pathWords = u.pathname.replace(/[-_/]+/gu, ' ').trim();
    const kind = kindOfWords(pathWords) ?? kindOfWords(u.hostname.split('.')[0]);
    if ((kind || depth <= 1) && !urls.has(checked.url)) {
      urls.set(checked.url, { url: checked.url, words: pathWords, kind, evidence: 'commoncrawl' });
    }
  }
  return [...urls.values()];
}

/** Convert discovered subdomains + URLs into `from: 'index'` site-map source items, prioritizing entry kinds & shallow pages. */
export function buildOutsideIndexItems({ hosts = [], urls = [], site, limit = 120 } = {}) {
  const byUrl = new Map();
  for (const host of hosts ?? []) {
    const clean = cleanSubdomain(host, site);
    if (!clean || clean === site || clean === `www.${site}`) continue;
    const url = `https://${clean}/`;
    const prefix = clean.slice(0, -(site.length + 1)).replace(/\./gu, ' ');
    const kind = kindOfWords(prefix);
    byUrl.set(url, {
      url,
      words: prefix,
      from: 'index',
      provenance: 'public',
      ...(kind ? { kind } : {}),
      evidence: 'index-subdomain',
    });
  }
  for (const row of urls ?? []) {
    const checked = entryAddress(row?.url);
    if (!checked || checked.site !== site || byUrl.has(checked.url)) continue;
    const u = new URL(checked.url);
    if (isNoiseSubdomain(u.hostname, site)) continue;
    const pathWords = u.pathname.replace(/[-_/]+/gu, ' ').trim();
    const hostPrefix = u.hostname === site || u.hostname === `www.${site}` ? '' : u.hostname.slice(0, -(site.length + 1));
    const words = (row.words || pathWords || hostPrefix).trim();
    const kind = row.kind ?? kindOfWords(`${words} ${pathWords} ${hostPrefix}`);
    byUrl.set(checked.url, {
      url: checked.url,
      words,
      from: 'index',
      provenance: 'public',
      ...(kind ? { kind } : {}),
      evidence: row.evidence || 'index-url',
    });
  }
  const all = [...byUrl.values()];
  return [
    ...all.filter(r => r.kind),
    ...all.filter(r => !r.kind),
  ].slice(0, limit);
}
