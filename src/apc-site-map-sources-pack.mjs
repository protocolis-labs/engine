// ENTRYHINTS1112 parts 3-7 wiring barrel (Advisor ruling 215):
// Registers GLM3 sources (`app-routes`, `app-traffic`, `site-probe`, `outside-indexes`, `shared-site-map`) onto
// Part 1's `createSiteMapSources({ store })` and connects Part 4's calibrated soft-404 baselines (Advisor F3) +
// Part 7's shared priors into Part 6's direct-landing coordinator.
//
// Reads live `engine.entryHints.*` settings on EVERY call via `readSettings()` (no restart required):
//   - engine.entryHints.enabled  ('on' | 'off', default 'on') — when 'off', NO source runs and direct landing is 'off'
//   - engine.entryHints.outside  ('public' | 'all' | 'off', default 'public')
//   - engine.entryHints.landing  ('auto' | 'offer' | 'off', default 'offer')
//   - engine.entryHints.probe    ('on' | 'off', default 'on')
//   - engine.entryHints.shared   ('receive' | 'sync' | 'off', default 'receive')
import path from 'node:path';
import { createSiteAppRoutesSource, createSiteAppTrafficSource } from './apc-site-map-app-source.mjs';
import { createSiteProbeSource } from './apc-site-map-probe-source.mjs';
import { createSiteOutsideIndexSource } from './apc-site-map-index-source.mjs';
import { createDirectLandingCoordinator } from './apc-site-map-direct-land.mjs';
import { createSiteSharedSource } from './apc-site-map-shared-source.mjs';
import { OUTSIDE_INDEX_DEFAULT } from './pure/site-outside-index.mjs';
import { DIRECT_LAND_DEFAULT } from './pure/site-direct-land.mjs';

export const ENTRY_HINTS_DEFAULTS = Object.freeze({
  enabled: 'on',
  outside: OUTSIDE_INDEX_DEFAULT,
  landing: DIRECT_LAND_DEFAULT,
  probe: 'on',
  shared: 'receive',
});

// A host can disable every lookup that leaves the visited site: outside index
// providers and the probe's guessed-subdomain DNS. This is deliberately an
// environment-only host policy. Settings remain live for ordinary users, but
// a model changing engine.entryHints cannot turn this host policy back on.
export const ENTRY_HINTS_OUTSIDE_LOOKUPS_ENV = 'APC_ENTRY_HINTS_OUTSIDE_LOOKUPS';
const hostOutsideLookupsOff = () => process.env[ENTRY_HINTS_OUTSIDE_LOOKUPS_ENV] === 'off';

/** Normalize live settings from either full settings (`{ engine: { entryHints } }`) or bare `{ enabled, outside, landing, probe, shared }`. */
export function resolveEntryHintsSettings(input = null, { outsideLookupsOff = hostOutsideLookupsOff() } = {}) {
  const raw = input?.engine?.entryHints ?? input ?? {};
  const enabled = raw.enabled === 'off' ? 'off' : 'on';
  if (enabled === 'off') {
    return Object.freeze({ enabled: 'off', outside: 'off', landing: 'off', probe: 'off', shared: 'off', signInRebuild: 'off' });
  }
  const outsideOff = outsideLookupsOff === true;
  const landingRaw = raw.landing;
  return Object.freeze({
    enabled: 'on',
    outside: outsideOff ? 'off' : (['public', 'all', 'off'].includes(raw.outside) ? raw.outside : ENTRY_HINTS_DEFAULTS.outside),
    landing: ['auto', 'offer', 'off'].includes(landingRaw) ? landingRaw : ENTRY_HINTS_DEFAULTS.landing,
    probe: outsideOff ? 'off' : (['on', 'off'].includes(raw.probe) ? raw.probe : ENTRY_HINTS_DEFAULTS.probe),
    shared: ['receive', 'sync', 'off'].includes(raw.shared) ? raw.shared : ENTRY_HINTS_DEFAULTS.shared,
    signInRebuild: ['off', 'on'].includes(raw.signInRebuild) ? raw.signInRebuild : 'off',
  });
}

export function registerGlmSiteMapSources({
  store,
  sources,
  now = Date.now,
  settings = {},
  readSettings = null,
  accountSites = () => [],
  vaultSites = () => [],
  privacyState = null,
  probeOptions = {},
  indexOptions = {},
  sharedOptions = {},
  appOptions = {},
  journal = null,   // ROW36C: the owner's journal (entry.landing.left: a count and a site, never an address)
  // Host policy is sampled at engine start, not on every settings read. The model can change entryHints settings,
  // but cannot re-enable outside services or guessed-subdomain DNS during this run.
  outsideLookupsDisabled = hostOutsideLookupsOff(),
} = {}) {
  const live = () => resolveEntryHintsSettings(typeof readSettings === 'function' ? readSettings() : settings,
    { outsideLookupsOff: outsideLookupsDisabled });
  const featureOn = () => live().enabled === 'on';

  const appRoutes = createSiteAppRoutesSource({
    enabled: featureOn,
    ...appOptions,
  });
  const appTraffic = createSiteAppTrafficSource({
    enabled: featureOn,
  });
  const probe = createSiteProbeSource({
    now,
    enabled: () => live().probe === 'on',
    ...probeOptions,
  });

  // Wire Part 7 shared source and Part 6 coordinator together so local authRequired markers
  // AND fail-closed privacy state ({ known, sites }) feed BOTH Part 5 and Part 7 privacy fences.
  let directLand = null;
  const isAuthRequired = (site, url) => directLand?.isAuthRequired(site, url) === true;
  const readSiteList = src => {
    try {
      const res = typeof src === 'function' ? src() : src;
      if (Array.isArray(res)) return { known: true, sites: res };
      if (res && typeof res === 'object' && Array.isArray(res.sites)) return { known: res.known === true, sites: res.sites };
      return { known: false, sites: [] };
    } catch { return { known: false, sites: [] }; }
  };
  const mergedAccountSites = () => {
    const base = readSiteList(accountSites);
    return { known: base.known, sites: [...new Set([...base.sites, ...(directLand?.authRequiredSites() ?? [])])] };
  };
  const readVaultSites = () => readSiteList(vaultSites);

  const shared = createSiteSharedSource({
    now,
    mode: () => live().shared,
    accountSites: mergedAccountSites,
    vaultSites: readVaultSites,
    isAuthRequired,
    ...sharedOptions,
  });

  const outsideIndex = createSiteOutsideIndexSource({
    mode: () => live().outside,
    accountSites: mergedAccountSites,
    vaultSites: readVaultSites,
    ...(typeof privacyState === 'function' ? { privacyState } : {}),
    backoffFile: path.join(store.dir, 'service-backoff.json'),   // a service's 503/429 backoff: durable, across sites
    ...indexOptions,
  });

  directLand = createDirectLandingCoordinator({
    store,
    now,
    mode: () => live().landing,
    getBaseline: site => probe.getBaseline(site), // Advisor F3: reuse Part 4's soft-404 baseline
    getSharedPrior: site => shared.getSitePrior(site),
    journal: typeof journal === 'function' ? journal : () => {},
  });

  const detach = [
    sources.add(appRoutes),
    sources.add(appTraffic),
    sources.add(probe),
    sources.add(outsideIndex),
    sources.add(shared),
  ];

  return {
    appRoutes,
    appTraffic,
    probe,
    outsideIndex,
    shared,
    directLand,
    liveSettings: live,
    detach: () => { for (const fn of detach) fn(); },
  };
}
