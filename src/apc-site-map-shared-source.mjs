// ENTRYHINTS1112 part 7 (DESIGN.md section 5.6; ROWS-19-32-NONAUTHOR.md rows 31-32):
// Effectful shared site-map source (`from: 'shared'`) + sync helpers supporting both local team directories /
// seed files (two installations on disk, offline) and an HTTP team/cloud gateway (`/v1/site-map/sync`).
// Every outbound body is checked by `sharedSiteMapExportValid` before a byte is sent, and every received record
// (a prior, a teammate's file, a gateway's answer) is read forward-compatibly (`sharedSiteMapReadCompatible`: an
// unknown kind costs its entry, an unknown field costs that field) and then checked whole by
// `sharedSiteMapPriorValid` / `sharedSiteMapExportValid` before any entry is admitted.
import { randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import {
  exportSharedSiteMap,
  mergeSharedSiteMaps,
  sharedPriorEntriesForSite,
  sharedSiteMapExportValid,
  sharedSiteMapInstallationValid,
  sharedSiteMapPriorValid,
  sharedSiteMapReadCompatible,
} from './pure/shared-site-map.mjs';

const DAY = 86_400_000;

export const SITE_SHARED_SOURCE = Object.freeze({
  name: 'shared-site-map',
  from: 'shared',
  budgetMs: 3_000,
  requests: 2,
  bytes: 2 * 1024 * 1024,
  fresh: DAY,
});

const isoNow = now => new Date(now()).toISOString().replace(/\.\d{3}Z$/u, 'Z');

export function createSiteSharedSource(options = {}) {
  const limits = { ...SITE_SHARED_SOURCE, ...options };
  const modeOf = typeof options.mode === 'function' ? options.mode : (() => options.mode ?? 'receive');
  const now = typeof options.now === 'function' ? options.now : Date.now;
  const fetchImpl = typeof options.fetchImpl === 'function' ? options.fetchImpl : fetch;
  const installation = sharedSiteMapInstallationValid(options.installation)
    ? options.installation : randomBytes(16).toString('hex');
  const teamDir = typeof options.teamDir === 'string' && options.teamDir ? options.teamDir : null;
  const priorFile = typeof options.priorFile === 'string' && options.priorFile ? options.priorFile : null;
  const endpoint = typeof options.endpoint === 'string' && options.endpoint ? options.endpoint : null;
  const authHeader = typeof options.authHeader === 'string' && options.authHeader ? options.authHeader : null;
  const accountSitesOf = typeof options.accountSites === 'function' ? options.accountSites : (() => options.accountSites ?? []);
  const vaultSitesOf = typeof options.vaultSites === 'function' ? options.vaultSites : (() => options.vaultSites ?? []);
  const isAuthRequired = typeof options.isAuthRequired === 'function' ? options.isAuthRequired : (() => false);

  const readSiteList = fnOrVal => {
    try {
      const res = typeof fnOrVal === 'function' ? fnOrVal() : fnOrVal;
      if (Array.isArray(res)) return { known: true, sites: res };
      if (res && typeof res === 'object' && Array.isArray(res.sites)) return { known: res.known === true, sites: res.sites };
      return { known: false, sites: [] };
    } catch { return { known: false, sites: [] }; }
  };
  const exportOptions = () => {
    const acct = readSiteList(accountSitesOf);
    const vault = readSiteList(vaultSitesOf);
    return {
      installation,
      privacyKnown: acct.known && vault.known,
      accountSites: acct.sites,
      vaultSites: vault.sites,
      isAuthRequired,
    };
  };

  let cachedPrior = null;
  const sitePriors = new Map(); // site -> { [url]: { confirmations, misses, installations, rate } }

  async function readLocalPrior() {
    if (priorFile) {
      try {
        const raw = JSON.parse(await fs.readFile(priorFile, 'utf8'));
        // FORWARD-COMPATIBLE READ (Leader, 11 Dec 23:01Z): an entry of a kind this release does not know, and a field it
        // does not know, cost that entry and that field and no more. What is left is judged as strictly as before.
        const compatible = sharedSiteMapReadCompatible(raw, { prior: true });
        if (compatible.check !== null && sharedSiteMapPriorValid(compatible.check).ok) return compatible.doc;   // check: judged with every entry kept; doc: admitted, the future-kind entries gone (seam review 812fd1fc0)
        return null; // Row 32 amendment: an invalid received map is still dropped whole.
      } catch {
        return null;
      }
    }
    if (teamDir) {
      let names;
      try { names = await fs.readdir(teamDir); } catch { return null; }
      const contributions = [];
      for (const name of names) {
        if (!name.endsWith('.json')) continue;
        try {
          const parsed = JSON.parse(await fs.readFile(path.join(teamDir, name), 'utf8'));
          // A teammate on a newer release may name a kind this one does not know yet: that costs the entry, not the file.
          const compatible = sharedSiteMapReadCompatible(parsed);
          if (compatible.check !== null && sharedSiteMapExportValid(compatible.check).ok) contributions.push(compatible.doc);
        } catch { /* skip damaged file */ }
      }
      return mergeSharedSiteMaps(contributions, { exclude: installation, at: isoNow(now) });
    }
    return null;
  }

  /** Publish sanitized local records into a local team directory (0600 atomic write). */
  async function publishToTeamDir(records) {
    if (!teamDir) return { ok: false, code: 'no_team_dir' };
    const doc = exportSharedSiteMap(records, exportOptions());
    const check = sharedSiteMapExportValid(doc);
    if (!check.ok) return { ok: false, code: 'export_refused', path: check.path };
    await fs.mkdir(teamDir, { recursive: true, mode: 0o700 });
    const target = path.join(teamDir, `${installation}.json`);
    const tmp = path.join(teamDir, `.${installation}.${randomBytes(4).toString('hex')}.tmp`);
    await fs.writeFile(tmp, `${JSON.stringify(doc)}\n`, { flag: 'wx', mode: 0o600 });
    await fs.rename(tmp, target);
    return { ok: true, sites: doc.sites.length };
  }

  /** Exchange sanitized export (when mode === 'sync') and fetch validated prior from HTTP gateway. */
  async function syncWithGateway(records = [], { signal } = {}) {
    const mode = modeOf();
    if (mode === 'off' || !endpoint) return { ok: false, code: mode === 'off' ? 'shared_off' : 'no_endpoint' };
    let body = null;
    if (mode === 'sync') {
      body = exportSharedSiteMap(records, exportOptions());
      const valid = sharedSiteMapExportValid(body);
      if (!valid.ok) return { ok: false, code: 'export_refused', path: valid.path };
    }
    const headers = {
      accept: 'application/json',
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(authHeader ? { authorization: authHeader } : {}),
    };
    const resp = await fetchImpl(endpoint, {
      method: body ? 'POST' : 'GET',
      signal,
      headers,
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (!resp?.ok) return { ok: false, code: `http_${resp?.status ?? 0}` };
    let prior;
    try { prior = JSON.parse(await resp.text()); } catch { return { ok: false, code: 'invalid_json' }; }
    const compatible = sharedSiteMapReadCompatible(prior, { prior: true });
    const check = compatible.check === null ? { ok: false, path: '$' } : sharedSiteMapPriorValid(compatible.check);
    if (!check.ok) return { ok: false, code: 'prior_refused', path: check.path };
    prior = compatible.doc;   // what this release understands is what is kept and what is written
    cachedPrior = prior;
    if (priorFile) {
      await fs.mkdir(path.dirname(priorFile), { recursive: true, mode: 0o700 });
      const tmp = `${priorFile}.${randomBytes(4).toString('hex')}.tmp`;
      await fs.writeFile(tmp, `${JSON.stringify(prior)}\n`, { flag: 'wx', mode: 0o600 });
      await fs.rename(tmp, priorFile);
    }
    return { ok: true, sites: prior.sites.length };
  }

  async function collect({ site, budget }) {
    if (modeOf() === 'off' || typeof site !== 'string' || site === '') return { entries: [], complete: false };
    let prior = cachedPrior;
    if (!prior) {
      prior = await readLocalPrior();
      if (!prior && endpoint) {
        const res = await syncWithGateway([], { signal: budget?.signal }).catch(() => null);
        if (res?.ok) prior = cachedPrior;
      } else if (prior) {
        cachedPrior = prior;
      }
    }
    if (!prior) return { entries: [], complete: false };
    const projected = sharedPriorEntriesForSite(prior, site);
    if (!projected.valid) {
      cachedPrior = null;
      return { entries: [], complete: false };
    }
    if (Object.keys(projected.priors).length > 0) sitePriors.set(site, projected.priors);
    return { entries: projected.items, complete: true };
  }

  return {
    name: limits.name,
    from: limits.from,
    collect,
    budgetMs: limits.budgetMs,
    requests: limits.requests,
    bytes: limits.bytes,
    fresh: limits.fresh,
    installation,
    publishToTeamDir,
    syncWithGateway,
    invalidateCache: () => { cachedPrior = null; },
    getSitePrior: site => sitePriors.get(site) ?? null,
  };
}
