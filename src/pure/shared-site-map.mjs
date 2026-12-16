// ENTRYHINTS1112 part 7 (DESIGN.md section 5.6; GLM3-REVIEW.md Q3; ROWS-19-32-NONAUTHOR.md rows 31-32):
// Pure closed-schema shared site-map export, validation, merge, and prior projection (`from: 'shared'`).
// Mirrors CORPUS33 (src/pure/shared-corpus.mjs): fail-closed validation on BOTH send and receive, random 32-hex
// installation ID replacing prior contributions, foreign evidence kept strictly as a prior (never local `proven`),
// and ZERO personal URLs, task text, authRequired pages, account-lane sites, or vault sites ever admitted.
import { SITE_MAP_KINDS, entryAddress, entryWords, searchPattern } from './site-map.mjs';
import { siteOfAddress } from './task-scope.mjs';
import { isPublicRegistrableSite, outsideIndexAllowed } from './site-outside-index.mjs';

export const SHARED_SITE_MAP_SCHEMA = 'apc-shared-site-map.v1';
export const SHARED_SITE_MAP_SENT_AT = '1970-01-01T00:00:00Z';
export const SHARED_SITE_MAP_COUNT_LIMIT = 1_000_000_000;
export const SHARED_SITE_MAP_MAX_SITES = 2_000;
export const SHARED_SITE_MAP_MAX_ENTRIES_PER_SITE = 200;
export const SHARED_SITE_MAP_MAX_WORDS = 60;
export const SHARED_SITE_MAP_CONTRACT = 'Carries only public registrable site names with sanitized entry URLs (no query values, tokens, or personal data), closed entry kinds, short public labels (never user task text), search patterns, subdomains, and aggregate counts under a random installation id. No authRequired page, account-lane site, vault site, private host, cookie, or task text ever leaves.';

const EXPORTABLE_SOURCES = Object.freeze(['page', 'site', 'app', 'probe', 'index']);
const EXPORT_TOP_KEYS = Object.freeze(['schema', 'installation', 'at', 'sites']);
const PRIOR_TOP_KEYS = Object.freeze(['schema', 'at', 'sites']);
const SITE_KEYS = Object.freeze(['site', 'entries', 'searches', 'subdomains']);
const ENTRY_EXPORT_KEYS = Object.freeze(['url', 'words', 'kind', 'region', 'final', 'sources', 'confirmations', 'misses']);
const ENTRY_PRIOR_KEYS = Object.freeze(['url', 'words', 'kind', 'region', 'final', 'sources', 'confirmations', 'misses', 'installations']);

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const closedKeys = (obj, allowed) => Object.keys(obj).every(k => allowed.includes(k));
const safeCount = v => Number.isSafeInteger(v) && v >= 0 && v <= SHARED_SITE_MAP_COUNT_LIMIT;
const isoStampValid = v => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(v);
export const sharedSiteMapInstallationValid = v => typeof v === 'string' && /^[0-9a-f]{32}$/u.test(v);

const publicRegistrableSite = site => isPublicRegistrableSite(site).ok;

function validateEntry(entry, path, isPrior) {
  if (!isObj(entry)) return { ok: false, path };
  const allowed = isPrior ? ENTRY_PRIOR_KEYS : ENTRY_EXPORT_KEYS;
  if (!closedKeys(entry, allowed)) return { ok: false, path };
  if (typeof entry.url !== 'string' || entryAddress(entry.url)?.url !== entry.url) return { ok: false, path: `${path}.url` };
  if (entry.words !== undefined) {
    if (typeof entry.words !== 'string' || entry.words.length > SHARED_SITE_MAP_MAX_WORDS) return { ok: false, path: `${path}.words` };
    if (entry.words !== '' && entryWords(entry.words) !== entry.words) return { ok: false, path: `${path}.words` };
  }
  if (entry.kind !== undefined && !SITE_MAP_KINDS.includes(entry.kind)) return { ok: false, path: `${path}.kind` };
  if (entry.region !== undefined && !['nav', 'main', 'page'].includes(entry.region)) return { ok: false, path: `${path}.region` };
  if (entry.final !== undefined && (typeof entry.final !== 'string' || entryAddress(entry.final)?.url !== entry.final)) {
    return { ok: false, path: `${path}.final` };
  }
  if (!Array.isArray(entry.sources) || entry.sources.length === 0 || !entry.sources.every(s => EXPORTABLE_SOURCES.includes(s))) {
    return { ok: false, path: `${path}.sources` };
  }
  if (!safeCount(entry.confirmations) || !safeCount(entry.misses)) return { ok: false, path: `${path}.counts` };
  if (isPrior && !(Number.isSafeInteger(entry.installations) && entry.installations >= 1 && entry.installations <= SHARED_SITE_MAP_COUNT_LIMIT)) {
    return { ok: false, path: `${path}.installations` };
  }
  return { ok: true };
}

function validateSiteBucket(bucket, path, isPrior) {
  if (!isObj(bucket) || !closedKeys(bucket, SITE_KEYS)) return { ok: false, path };
  if (!publicRegistrableSite(bucket.site)) return { ok: false, path: `${path}.site` };
  if (!Array.isArray(bucket.entries) || bucket.entries.length > SHARED_SITE_MAP_MAX_ENTRIES_PER_SITE) return { ok: false, path: `${path}.entries` };
  const seenUrls = new Set();
  for (let i = 0; i < bucket.entries.length; i += 1) {
    const v = validateEntry(bucket.entries[i], `${path}.entries[${i}]`, isPrior);
    if (!v.ok) return v;
    if (seenUrls.has(bucket.entries[i].url)) return { ok: false, path: `${path}.entries[${i}].url` };
    seenUrls.add(bucket.entries[i].url);
  }
  if (!Array.isArray(bucket.searches) || bucket.searches.length > 4) return { ok: false, path: `${path}.searches` };
  for (let i = 0; i < bucket.searches.length; i += 1) {
    const s = bucket.searches[i];
    if (typeof s !== 'string' || searchPattern(s)?.search !== s || searchPattern(s)?.site !== bucket.site) {
      return { ok: false, path: `${path}.searches[${i}]` };
    }
  }
  if (!Array.isArray(bucket.subdomains) || bucket.subdomains.length > 100) return { ok: false, path: `${path}.subdomains` };
  for (let i = 0; i < bucket.subdomains.length; i += 1) {
    const h = bucket.subdomains[i];
    if (typeof h !== 'string' || !/^[a-z0-9.-]+$/u.test(h) || siteOfAddress(`https://${h}/`) !== bucket.site) {
      return { ok: false, path: `${path}.subdomains[${i}]` };
    }
  }
  return { ok: true };
}

/** Strict fail-closed validator run on the exact serialized contribution BEFORE any byte leaves the machine (Row 32). */
export function sharedSiteMapExportValid(doc) {
  if (!isObj(doc) || !closedKeys(doc, EXPORT_TOP_KEYS)) return { ok: false, path: '$' };
  if (doc.schema !== SHARED_SITE_MAP_SCHEMA) return { ok: false, path: '$.schema' };
  if (!sharedSiteMapInstallationValid(doc.installation)) return { ok: false, path: '$.installation' };
  if (doc.at !== SHARED_SITE_MAP_SENT_AT) return { ok: false, path: '$.at' };
  if (!Array.isArray(doc.sites) || doc.sites.length > SHARED_SITE_MAP_MAX_SITES) return { ok: false, path: '$.sites' };
  const seenSites = new Set();
  for (let i = 0; i < doc.sites.length; i += 1) {
    const v = validateSiteBucket(doc.sites[i], `$.sites[${i}]`, false);
    if (!v.ok) return v;
    if (seenSites.has(doc.sites[i].site)) return { ok: false, path: `$.sites[${i}].site` };
    seenSites.add(doc.sites[i].site);
  }
  return { ok: true };
}

/** Strict fail-closed validator run on a received shared prior BEFORE accepting any entry (Row 32: drop whole on failure). */
export function sharedSiteMapPriorValid(doc) {
  if (!isObj(doc) || !closedKeys(doc, PRIOR_TOP_KEYS)) return { ok: false, path: '$' };
  if (doc.schema !== SHARED_SITE_MAP_SCHEMA) return { ok: false, path: '$.schema' };
  if (!isoStampValid(doc.at)) return { ok: false, path: '$.at' };
  if (!Array.isArray(doc.sites) || doc.sites.length > SHARED_SITE_MAP_MAX_SITES) return { ok: false, path: '$.sites' };
  const seenSites = new Set();
  for (let i = 0; i < doc.sites.length; i += 1) {
    const v = validateSiteBucket(doc.sites[i], `$.sites[${i}]`, true);
    if (!v.ok) return v;
    if (seenSites.has(doc.sites[i].site)) return { ok: false, path: `$.sites[${i}].site` };
    seenSites.add(doc.sites[i].site);
  }
  return { ok: true };
}

/**
 * FORWARD-COMPATIBLE READ (Leader, 11 Dec 23:01Z): what a NEWER teammate may send. Run on a RECEIVED record before the
 * strict validator, which then judges only what is left:
 * - an entry whose `kind` this release does not know is left out, THAT ENTRY ONLY. The rest of its record is kept.
 *   (Until now one unknown kind, `sign up` being the first, made a teammate on an older release drop every record that
 *   held one.)
 * - a field this release does not know is ignored wherever it stands: the document's, a site bucket's, an entry's.
 * Nothing else is relaxed. A malformed entry, a bad count, a site that is not a public registrable site, a wrong schema
 * or a non-object still fails the record whole (Row 32), and the export validator that guards OUR OWN bytes never runs
 * on a softened document. Provenance is not read here: it is checked where it always was, per entry, at export.
 * A future kind is a non-empty STRING the vocabulary does not name (seam review 812fd1fc0: a numeric kind, or a future
 * kind on an entry whose address or count is malformed, must NOT be let through by dropping the entry before the
 * validator can refuse the record). So two documents come back. `check` is what the strict validator judges: every
 * entry kept, a future kind taken out of it, a field this release does not know left out. `doc` is what is admitted once
 * `check` has passed: the same, with the future-kind entries gone. Returns { doc, check, entriesDropped, fieldsIgnored };
 * both documents are null for anything that is not an object.
 */
export function sharedSiteMapReadCompatible(doc, { prior = false } = {}) {
  if (!isObj(doc)) return { doc: null, check: null, entriesDropped: 0, fieldsIgnored: 0 };
  const topKeys = prior ? PRIOR_TOP_KEYS : EXPORT_TOP_KEYS, entryKeys = prior ? ENTRY_PRIOR_KEYS : ENTRY_EXPORT_KEYS;
  let entriesDropped = 0, fieldsIgnored = 0;
  const understood = (object, allowed) => {
    const out = {};
    for (const [key, value] of Object.entries(object)) {
      if (allowed.includes(key)) out[key] = value;
      else fieldsIgnored += 1;
    }
    return out;
  };
  const futureKind = kind => typeof kind === 'string' && kind !== '' && !SITE_MAP_KINDS.includes(kind);
  const buckets = drop => doc.sites.map(bucket => {
    if (!isObj(bucket)) return bucket;                       // the validator refuses the record, as before
    const site = understood(bucket, SITE_KEYS);
    if (Array.isArray(bucket.entries)) {
      site.entries = bucket.entries.flatMap(entry => {
        if (!isObj(entry)) return [entry];                     // refused by the validator, as before
        const known = understood(entry, entryKeys);
        if (!futureKind(entry.kind)) return [known];          // a known kind, or a malformed one: kept, and judged
        if (drop) { entriesDropped += 1; return []; }         // admitted: a well-formed future kind costs its entry (tallied here, once)
        const { kind, ...rest } = known;                     // checked: it stays, its future kind out, so a malformed address or count on it still fails the record
        return [rest];
      });
    }
    return site;
  });
  // The checked document first; then the tallies are zeroed and the admitted one is built, so each is counted once.
  const check = understood(doc, topKeys);
  if (Array.isArray(doc.sites)) check.sites = buckets(false);
  entriesDropped = 0; fieldsIgnored = 0;
  const admitted = understood(doc, topKeys);
  if (Array.isArray(doc.sites)) admitted.sites = buckets(true);
  return { doc: admitted, check, entriesDropped, fieldsIgnored };
}

/**
 * Export sanitized public site-map records from one installation into `apc-shared-site-map.v1`.
 * Verifier bc7d776c0 strict public-provenance contract:
 * - Fail-closed when `privacyKnown === false` (returns zero sites).
 * - Excludes ALL vault sites, account-lane sites, signed-in sites, private/local/non-ICANN hosts, and any site whose
 *   privacy classification is unknown.
 * - Requires EXPLICIT `entry.provenance === 'public'` (from a credential-free public observation!) on EVERY exported
 *   entry, search pattern (`search.provenance === 'public'`), and origin (`record.publicOrigins`).
 * - Legacy/previously cached entries lacking `provenance: 'public'` are EXCLUDED until revalidated publicly!
 * - Exported labels use ONLY `entry.publicWords`, redirects ONLY `entry.publicFinal`, sources ONLY `entry.publicSources`,
 *   and confirmations ONLY `entry.publicConfirmations` (requiring an independent public observation AND unauthenticated confirmation).
 */
export function exportSharedSiteMap(records = [], {
  installation,
  privacyKnown = true,
  accountSites = [],
  vaultSites = [],
  signedInSites = [],
  isAuthRequired = () => false,
} = {}) {
  if (!sharedSiteMapInstallationValid(installation)) throw new Error('valid 32-hex installation id is required');
  if (privacyKnown !== true) {
    return { schema: SHARED_SITE_MAP_SCHEMA, installation, at: SHARED_SITE_MAP_SENT_AT, sites: [] };
  }
  const blockedSites = new Set([...(accountSites ?? []), ...(vaultSites ?? []), ...(signedInSites ?? [])].map(s => String(s).trim().toLowerCase()));
  const sites = [];

  for (const record of Array.isArray(records) ? records : []) {
    if (!record || typeof record.site !== 'string') continue;
    const site = record.site.trim().toLowerCase();
    const siteGate = outsideIndexAllowed(site, {
      mode: 'public',
      privacyKnown: true,
      accountSites: [...blockedSites],
      known: null,
      signedIn: blockedSites.has(site),
    });
    if (!siteGate.allowed) continue;

    const entries = [];
    for (const [url, entry] of Object.entries(record.entries ?? {})) {
      if (!entry || typeof entry !== 'object') continue;
      // Fail-closed public provenance gate: unknown / legacy / authenticated / authRequired entries are NEVER exported!
      if (entry.provenance !== 'public' || entry.authRequired === true || isAuthRequired(site, url) === true) continue;
      const addr = entryAddress(url);
      if (!addr || addr.url !== url) continue;
      // Only export sources that independently observed this URL publicly (never echoing foreign `shared`-only or authenticated sources).
      const pubSources = (Array.isArray(entry.publicSources) ? entry.publicSources : []).filter(s => EXPORTABLE_SOURCES.includes(s));
      if (pubSources.length === 0) continue;

      const confirmations = Number.isSafeInteger(entry.publicConfirmations) && entry.publicConfirmations > 0
        ? Math.min(entry.publicConfirmations, SHARED_SITE_MAP_COUNT_LIMIT) : 0;
      const misses = Number.isSafeInteger(entry.misses) && entry.misses > 0 ? Math.min(entry.misses, SHARED_SITE_MAP_COUNT_LIMIT) : 0;

      // Export ONLY independently public words & redirects — NEVER authenticated labels, authenticated redirects, or learned task words!
      const safeWords = typeof entry.publicWords === 'string'
        ? [...entryWords(entry.publicWords)].slice(0, SHARED_SITE_MAP_MAX_WORDS).join('') : '';
      const finalChecked = typeof entry.publicFinal === 'string' && entryAddress(entry.publicFinal)?.url === entry.publicFinal
        ? entry.publicFinal : undefined;

      entries.push({
        url,
        ...(safeWords ? { words: safeWords } : {}),
        ...(SITE_MAP_KINDS.includes(entry.kind) ? { kind: entry.kind } : {}),
        ...(['nav', 'main', 'page'].includes(entry.region) ? { region: entry.region } : {}),
        ...(finalChecked && finalChecked !== url ? { final: finalChecked } : {}),
        sources: pubSources,
        confirmations,
        misses,
      });
    }

    // Export ONLY search patterns with explicit public provenance (never legacy or authenticated search patterns!).
    const searches = Object.entries(record.searches ?? {})
      .filter(([s, meta]) => meta?.provenance === 'public' && searchPattern(s)?.search === s && searchPattern(s)?.site === site)
      .map(([s]) => s)
      .slice(0, 4);

    // Export ONLY subdomains from publicly observed origins or publicly provenanced exported entries!
    const subdomains = [...new Set([
      ...(Array.isArray(record.publicOrigins) ? record.publicOrigins : []),
      ...entries.map(e => e.url),
    ].map(u => { try { const h = new URL(u).hostname.toLowerCase(); return siteOfAddress(`https://${h}/`) === site ? h : null; } catch { return null; } })
      .filter(Boolean))].sort().slice(0, 100);

    if (entries.length === 0 && searches.length === 0) continue;
    entries.sort((a, b) => b.confirmations - a.confirmations || Number(Boolean(b.kind)) - Number(Boolean(a.kind)) || (a.url < b.url ? -1 : 1));
    sites.push({
      site,
      entries: entries.slice(0, SHARED_SITE_MAP_MAX_ENTRIES_PER_SITE),
      searches,
      subdomains,
    });
  }

  sites.sort((a, b) => (a.site < b.site ? -1 : a.site > b.site ? 1 : 0));
  const doc = {
    schema: SHARED_SITE_MAP_SCHEMA,
    installation,
    at: SHARED_SITE_MAP_SENT_AT,
    sites: sites.slice(0, SHARED_SITE_MAP_MAX_SITES),
  };
  const check = sharedSiteMapExportValid(doc);
  if (!check.ok) throw new Error(`shared site map export failed validation at ${check.path}`);
  return doc;
}

/**
 * Merge contributions from multiple installations into one prior, excluding `exclude` (caller's own installation id)
 * so an installation NEVER receives its own counts back as foreign corroboration.
 */
export function mergeSharedSiteMaps(contributions = [], { exclude = null, at = SHARED_SITE_MAP_SENT_AT } = {}) {
  const bySite = new Map();
  // Latest contribution per installation id wins.
  const dedup = new Map();
  for (const doc of Array.isArray(contributions) ? contributions : []) {
    if (!sharedSiteMapExportValid(doc).ok) continue;
    if (exclude && doc.installation === exclude) continue;
    dedup.set(doc.installation, doc);
  }

  for (const doc of dedup.values()) {
    for (const bucket of doc.sites) {
      let siteAgg = bySite.get(bucket.site);
      if (!siteAgg) {
        siteAgg = { entries: new Map(), searches: new Set(), subdomains: new Set() };
        bySite.set(bucket.site, siteAgg);
      }
      for (const s of bucket.searches) if (siteAgg.searches.size < 4) siteAgg.searches.add(s);
      for (const h of bucket.subdomains) if (siteAgg.subdomains.size < 100) siteAgg.subdomains.add(h);
      for (const entry of bucket.entries) {
        let agg = siteAgg.entries.get(entry.url);
        if (!agg) {
          agg = {
            url: entry.url,
            words: entry.words ?? '',
            kind: entry.kind,
            region: entry.region,
            final: entry.final,
            sources: new Set(entry.sources),
            confirmations: 0,
            misses: 0,
            installations: new Set(),
          };
          siteAgg.entries.set(entry.url, agg);
        }
        if (!agg.words && entry.words) agg.words = entry.words;
        if (!agg.kind && entry.kind) agg.kind = entry.kind;
        if (!agg.region && entry.region) agg.region = entry.region;
        if (!agg.final && entry.final) agg.final = entry.final;
        for (const s of entry.sources) agg.sources.add(s);
        agg.confirmations = Math.min(SHARED_SITE_MAP_COUNT_LIMIT, agg.confirmations + entry.confirmations);
        agg.misses = Math.min(SHARED_SITE_MAP_COUNT_LIMIT, agg.misses + entry.misses);
        agg.installations.add(doc.installation);
      }
    }
  }

  const sites = [...bySite.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .slice(0, SHARED_SITE_MAP_MAX_SITES)
    .map(([site, agg]) => ({
      site,
      entries: [...agg.entries.values()]
        .map(e => ({
          url: e.url,
          ...(e.words ? { words: e.words } : {}),
          ...(e.kind ? { kind: e.kind } : {}),
          ...(e.region ? { region: e.region } : {}),
          ...(e.final ? { final: e.final } : {}),
          sources: EXPORTABLE_SOURCES.filter(s => e.sources.has(s)),
          confirmations: e.confirmations,
          misses: e.misses,
          installations: e.installations.size,
        }))
        .sort((a, b) => b.installations - a.installations || b.confirmations - a.confirmations || (a.url < b.url ? -1 : 1))
        .slice(0, SHARED_SITE_MAP_MAX_ENTRIES_PER_SITE),
      searches: [...agg.searches].slice(0, 4),
      subdomains: [...agg.subdomains].sort().slice(0, 100),
    }));

  return {
    schema: SHARED_SITE_MAP_SCHEMA,
    at: isoStampValid(at) ? at : SHARED_SITE_MAP_SENT_AT,
    sites,
  };
}

/**
 * Project one site's validated shared prior into `createSiteMapSources` items (`from: 'shared'`, NEVER local `proven`)
 * plus prior statistics (`installations`, `confirmations`, `misses`, `rate`) for Part 6 Tier 2 corroboration.
 * Row 32 amendment: a received prior failing `sharedSiteMapPriorValid` is dropped WHOLE (returns empty).
 */
export function sharedPriorEntriesForSite(priorDoc, site) {
  if (!sharedSiteMapPriorValid(priorDoc).ok) return { valid: false, items: [], priors: {} };
  const cleanSite = String(site ?? '').trim().toLowerCase();
  const bucket = priorDoc.sites.find(s => s.site === cleanSite);
  if (!bucket) return { valid: true, items: [], priors: {} };

  const items = [];
  const priors = {};
  for (const entry of bucket.entries) {
    const total = entry.confirmations + entry.misses;
    const rate = total === 0 ? 1 : entry.confirmations / total;
    priors[entry.final ?? entry.url] = {
      confirmations: entry.confirmations,
      misses: entry.misses,
      installations: entry.installations,
      rate,
    };
    items.push({
      url: entry.url,
      ...(entry.final ? { final: entry.final } : {}),
      words: entry.words ?? '',
      from: 'shared',
      ...(entry.kind ? { kind: entry.kind } : {}),
      ...(entry.region ? { region: entry.region } : {}),
      evidence: `shared:${entry.installations}`,
    });
  }
  for (const search of bucket.searches) {
    items.push({ search, from: 'shared', evidence: 'shared-search' });
  }
  return { valid: true, items, priors };
}
