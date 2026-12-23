// The Firefox kernel — canonical main-engine machinery, not an engine variant.
// Chrome remains the primary kernel (pinned binary, tunnel substrate, frozen
// contracts); this kernel exists for surfaces whose challenge backend rejects
// the Chromium context server-side (observed as telemetry 401 before any
// widget renders). The engine routes to it by evidence, the way it routes
// between the rendererless and browser lanes: one engine, several kernels.
// Visual-less by mandate: headless, text-only readback, no rendering layer.
//
// It obeys the same contract as the Chrome kernel:
//   - health is state set by the browser's own events, never error text;
//   - launch is single-flight, bounded, and cleared when it fails, so a dead
//     browser is relaunched by the next caller instead of failing every call;
//   - every read opens its own page, races ONE deadline (launch included), can
//     be aborted, and closes its page when it ends;
//   - process signals stay with the owner (the driver installs no handlers);
//   - the kernel presents ONE persisted device generated for the host it runs
//     on, and a cookie jar is only ever restored into the device that earned it.
// The broker's sign-in and any caller that needs a context of its own (a flow
// runtime) borrow this supervised browser; nobody launches a second one. The
// identity kernel (src/apc-identity-kernel.mjs) is the one other Firefox: one
// native profile per account, in its own process. It takes this kernel's device
// rules and settled read (prepareFirefoxDevice, firefoxPersistentLaunchSpec,
// readFirefoxPage), never this browser, its device or its jar.
import { createHash, randomUUID } from 'node:crypto';
import { renameSync } from 'node:fs';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';

import { visibleTextInPage } from './browser-page-surface-actions.mjs';
import { detectHostProfile } from './browser-kernel-host-profile.mjs';
import { trackerGuardChallengeDocument, trackerGuardDecision, trackerGuardDirectory } from './browser-kernel-firefox-guard.mjs';
import { createStateWriter, readStateOrQuarantine, writeStateAtomic } from './browser-kernel-state-store.mjs';
import { classifyWallText, isWallTitle } from './browser-kernel-wall-vocabulary.mjs';
import { headlessLaunchAdditions } from './browser-kernel-firefox-passkeys.mjs';
export { firefoxPasskeyPort }
  from './browser-kernel-firefox-passkeys.mjs';

export const FIREFOX_KERNEL_LANE_SCHEMA = 'apc-browser-kernel-firefox-lane.v1';
export const FIREFOX_KERNEL_IDENTITY_SCHEMA = 'apc-browser-kernel-firefox-identity.v1';
const FIREFOX_JAR_SCHEMA = 'apc-browser-kernel-firefox-jar.v1';
export const FIREFOX_LANE_SESSION_ID = `firefox-warm-${randomUUID()}`;

export class BrowserKernelFirefoxLaneError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirefoxLaneError';
    this.code = code;
  }
}

const laneError = (code, message) => new BrowserKernelFirefoxLaneError(code, message);
function fail(code, message) {
  throw laneError(code, message);
}
const reason = error => `${error?.message ?? error}`.split('\n')[0].slice(0, 200);
const sleep = ms => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));
const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const log = line => { try { process.stderr.write(`${line}\n`); } catch { /* a log line never fails a read */ } };

// --- timing contract ----------------------------------------------------------
const READ_TIMEOUT = Object.freeze({ min: 1_000, max: 90_000, fallback: 45_000 });
const ACQUIRE_TIMEOUT = Object.freeze({ min: 1_000, max: 120_000, fallback: 60_000 });
const POLL_MS = 400; // how often a read looks at the page's own words
const QUIET_MS = 2_000; // a wall whose exchange has been silent this long has stood
const STUCK_REQUEST_MS = 10_000; // a request open this long no longer counts as the page working
const CLEAN_SETTLE_MS = 1_200; // longest a clean surface waits for its text to hold still
const STALLED_LOOK_MS = 1_000; // a look unanswered this long means the page stopped answering
const WALL_SCAN_CHARS = 2_000; // the lane has always judged a page by its first 2,000 characters
const TEXT_READ_CHARS = 40_000;
const TEXT_KEEP_CHARS = 32_768;
const LAUNCH_TIMEOUT_MS = 30_000;
const IDENTITY_GEO_MS = 8_000; // the one egress lookup a new device waits for
const EGRESS_REFRESH_MS = 3_000; // the once-per-process egress refresh of a saved device
const IDENTITY_ATTEMPTS = 5;
const PAGE_CLOSE_MS = 1_000;
const SAVE_MS = 2_000;
const CLOSE_DEFAULT_MS = 3_000;
const JAR_LIMIT = 512;

// Race one driver call against a deadline. The abandoned call gets a no-op
// catch: a page that never answers must not surface later as an unhandled
// rejection in the owner's process.
function until(work, deadlineAt, onTimeout) {
  const settled = Promise.resolve(work);
  settled.catch(() => {});
  const remaining = deadlineAt - Date.now();
  if (remaining <= 0) return Promise.reject(onTimeout());
  let timer = null;
  const expired = new Promise((_, reject) => { timer = setTimeout(() => reject(onTimeout()), remaining); });
  return Promise.race([settled, expired]).finally(() => clearTimeout(timer));
}
const DEADLINE = Symbol('deadline');

// --- input --------------------------------------------------------------------
const clamp = (value, bounds) => (typeof value === 'number' && Number.isFinite(value)
  ? Math.min(bounds.max, Math.max(bounds.min, Math.round(value))) : bounds.fallback);
const validPersistPath = value => (typeof value === 'string' && value.startsWith('/') && value.length <= 512
  ? value : null);
const FIREFOX_OSES = new Set(['macos', 'windows', 'linux']);

function validateHostProfile(profile) {
  if (profile === undefined) return null;
  const languages = profile?.languages;
  let timeZoneValid = false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: profile?.timeZone });
    timeZoneValid = typeof profile?.timeZone === 'string' && profile.timeZone.length > 0;
  } catch { /* an unknown zone is refused below */ }
  if (!isPlainObject(profile) || !FIREFOX_OSES.has(profile.firefoxOs) || !timeZoneValid
    || !Array.isArray(languages) || languages.length === 0 || languages.length > 8
    || !languages.every(tag => typeof tag === 'string' && /^[a-z]{2,3}(?:-[A-Z]{2})?$/u.test(tag))
    || !Number.isSafeInteger(profile.hardwareConcurrency) || profile.hardwareConcurrency < 1
    || profile.hardwareConcurrency > 256
    || (profile.architecture !== undefined && !['arm', 'x86'].includes(profile.architecture))) {
    fail('firefox_lane_input_invalid', 'hostProfile must be a detected host profile (firefoxOs, timeZone, languages, hardwareConcurrency)');
  }
  return Object.freeze({ firefoxOs: profile.firefoxOs, timeZone: profile.timeZone,
    languages: Object.freeze([...languages]), hardwareConcurrency: profile.hardwareConcurrency,
    architecture: profile.architecture });
}

function validateProxy(proxyServer) {
  if (proxyServer !== undefined
    && (typeof proxyServer !== 'string' || !/^http:\/\/127\.0\.0\.1:\d{1,5}$/u.test(proxyServer))) {
    fail('firefox_lane_proxy_invalid', 'proxyServer must be one numeric-loopback APC proxy when given');
  }
  return proxyServer;
}

function validateLaneInput(input) {
  const { url } = input ?? {};
  if (typeof url !== 'string' || !/^https:\/\/[a-z0-9.-]+/iu.test(url)) {
    fail('firefox_lane_url_invalid', 'the firefox lane serves exact https urls only');
  }
  return {
    url,
    proxyServer: validateProxy(input.proxyServer),
    timeoutMs: clamp(input.timeoutMs, READ_TIMEOUT),
    persistPath: validPersistPath(input.persistPath),
    hostProfile: validateHostProfile(input.hostProfile),
  };
}

function validateAcquireInput(input) {
  if (input !== undefined && !isPlainObject(input)) fail('firefox_lane_input_invalid', 'one input object is required');
  const { contextOptions } = input ?? {};
  if (contextOptions !== undefined && !isPlainObject(contextOptions)) {
    fail('firefox_lane_input_invalid', 'contextOptions must be a plain object when given');
  }
  return {
    proxyServer: validateProxy(input?.proxyServer),
    timeoutMs: clamp(input?.timeoutMs, ACQUIRE_TIMEOUT),
    persistPath: validPersistPath(input?.persistPath),
    hostProfile: validateHostProfile(input?.hostProfile),
    contextOptions,
  };
}

// --- one path resolver ----------------------------------------------------------
// The owner and every lane resolve a label's session state the same way. The
// Firefox files live beside the Chrome jar but are never merged with it: a
// cookie is bound to the device that earned it, and the two kernels are two
// devices.
const ENGINE_ROOT = path.resolve(import.meta.dirname, '..');
export function resolveWarmSessionStatePaths({ env = process.env } = {}) {
  const stateRoot = env.EXP239_STATE_ROOT ? path.resolve(env.EXP239_STATE_ROOT) : engineHome({ packageRoot: ENGINE_ROOT, env });
  const label = `${env.APC_SESSION_LABEL ?? 'default'}`
    .normalize('NFKC').replace(/[^A-Za-z0-9._-]+/gu, '-').slice(0, 48) || 'default';
  const scopeRoot = label === 'default' ? stateRoot : path.join(stateRoot, 'labels', label);
  const directory = path.join(scopeRoot, 'warm-session-state');
  return Object.freeze({
    stateRoot, label, scopeRoot, directory,
    cookieJarPath: path.join(directory, 'cookies.json'),
    firefoxJarPath: path.join(directory, 'firefox-cookies.json'),
    firefoxIdentityPath: path.join(directory, 'firefox-identity.json'),
  });
}

// --- the device -----------------------------------------------------------------
// Firefox reports every Apple-silicon GPU as this one family; an Apple-silicon
// host never presents another vendor's GPU (camoufox-js otherwise draws Intel,
// Radeon, even a Direct3D renderer for a Mac about 1 time in 5).
const hostGpu = host => (host.firefoxOs === 'macos' && host.architecture === 'arm'
  ? Object.freeze(['Apple', 'Apple M1, or similar']) : undefined);

// camoufox-js rolls a new device on every launch — any OS, any core count, any
// GPU — so one lane presented a Windows machine, then a Mac, and restored the
// same cookies into each. A clearance earned by one device and presented by
// another is exactly what a wall is built to notice. So the device is generated
// once, FOR THIS HOST (its OS, cores, clock and languages), saved beside its
// jar, and launched as-is every time after. What the network decides (the
// egress location, the WebRTC address) is refreshed from the egress once per
// process; what the host decides (clock, languages) follows the host.
const EGRESS_KEY = /^(?:geolocation:|webrtc:)/u;
const EGRESS_PREFS = Object.freeze(['network.dns.disableIPv6']);
const HOST_KEY = /^(?:locale:)|^timezone$/u;
const INSTALL_KEYS = new Set(['addons']);
// camoufox-js's own rule for the Firefox version inside a generated string.
const VERSION_TOKEN = /(?<!\d)(1[0-9]{2})(\.0)(?!\d)/gu;
const versioned = key => key.startsWith('navigator.') || key.startsWith('headers.');
const OS_SIGNS = Object.freeze({
  macos: { ua: /\bMacintosh\b/u, platform: /^Mac/u, oscpu: /\bMac OS X\b/u },
  windows: { ua: /\bWindows\b/u, platform: /^Win/u, oscpu: /\bWindows\b/u },
  linux: { ua: /\b(?:Linux|X11)\b/u, platform: /\bLinux\b/u, oscpu: /\bLinux\b/u },
});

const sortDeep = value => (Array.isArray(value) ? value.map(sortDeep)
  : isPlainObject(value) ? Object.fromEntries(Object.keys(value).sort().map(key => [key, sortDeep(value[key])]))
    : value);
const canonical = value => JSON.stringify(sortDeep(value));
const pick = (object, keep) => Object.fromEntries(Object.entries(object ?? {}).filter(([key]) => keep(key)));

function fingerprintHashOf(config, prefs) {
  const device = {};
  for (const [key, value] of Object.entries(config)) {
    if (EGRESS_KEY.test(key) || HOST_KEY.test(key) || INSTALL_KEYS.has(key)) continue;
    device[key] = typeof value === 'string' && versioned(key) ? value.replaceAll(VERSION_TOKEN, 'N$2') : value;
  }
  const devicePrefs = pick(prefs, key => !EGRESS_PREFS.includes(key));
  return createHash('sha256').update(canonical({ device, prefs: devicePrefs })).digest('hex').slice(0, 32);
}

function agreesWithOs(config, os) {
  const signs = OS_SIGNS[os];
  const ua = `${config['navigator.userAgent'] ?? ''}`;
  const platform = config['navigator.platform'];
  const oscpu = config['navigator.oscpu'];
  return signs.ua.test(ua)
    && (platform === undefined || signs.platform.test(`${platform}`))
    && (oscpu === undefined || signs.oscpu.test(`${oscpu}`));
}

const majorOfUserAgent = ua => {
  const match = /\bFirefox\/(\d+)\.0\b/u.exec(`${ua ?? ''}`);
  return match ? Number(match[1]) : null;
};
const majorOfVersion = version => {
  const match = /^(\d+)\./u.exec(`${version ?? ''}`);
  return match ? Number(match[1]) : null;
};

function makeIdentity({ os, config, firefoxUserPrefs, createdAt, updatedAt }) {
  const kept = Object.fromEntries(Object.entries(config).filter(([key]) => !INSTALL_KEYS.has(key)));
  return Object.freeze({
    schema: FIREFOX_KERNEL_IDENTITY_SCHEMA,
    fingerprintHash: fingerprintHashOf(kept, firefoxUserPrefs),
    os,
    browserMajor: majorOfUserAgent(kept['navigator.userAgent']),
    createdAt: createdAt ?? new Date().toISOString(),
    updatedAt: updatedAt ?? createdAt ?? new Date().toISOString(),
    config: Object.freeze(kept),
    firefoxUserPrefs: Object.freeze({ ...firefoxUserPrefs }),
  });
}

// The host's clock is the device's clock at every launch. (Its core count is
// fixed into the device when the device is made, so a saved jar never finds
// its device changed under it.)
function forHost(config, host) {
  return { ...config, timezone: host.timeZone };
}

function setAside(file, why) {
  const aside = `${file}.${why}-${Date.now()}`;
  try { renameSync(file, aside); return aside; } catch { return null; }
}

// --- the Camoufox install (H6) ------------------------------------------------------
// camoufox-js 0.12.0 reads CAMOUFOX_INSTALL_DIR once, when it is first imported
// (its install and GeoIP paths), so every import of it below goes through
// loadCamoufox, which tells it the engine's directory first (macOS Application
// Support, or a valid Caches install used in place: apc-camoufox-launch.mjs).
// Both are read on first use only, like camoufox-js itself.
const installModule = () => import('./apc-camoufox-launch.mjs');
let installState = null;
let installTold = null;
const unreadInstall = error => { log(`APC Camoufox install not read (${reason(error)})`); return null; };
const camoufoxInstall = () => installState ??= installModule()
  .then(module => module.camoufoxLaunchState()).catch(unreadInstall);
const loadCamoufox = () => (installTold ??= installModule()
  .then(module => module.prepareCamoufoxLaunch()).catch(unreadInstall)).then(() => import('camoufox-js'));

// GeoIP recorded absent at install (apc setup found no verifiable copy): with
// geoip on, camoufox-js would download an unchecked database itself, so no device
// request asks for it (geoip off), and the next reply says so, once.
const GEOIP_ABSENT_WARNING = 'GeoIP is not installed (apc setup could not fetch a verifiable copy), '
  + 'so this Firefox device took no location from its network address.';
const geoipNotice = { given: false, pending: null };
async function geoipOff() {
  if ((await camoufoxInstall())?.geoip !== 'absent') return false;
  if (!geoipNotice.given) {
    geoipNotice.given = true;
    geoipNotice.pending = GEOIP_ABSENT_WARNING;
    log(`APC Firefox: ${GEOIP_ABSENT_WARNING}`);
  }
  return true;
}

// --- the default launcher (camoufox-js) ------------------------------------------
// camoufox-js carries the whole device in CAMOU_CONFIG_<n> environment chunks.
// Feeding a saved config back through its launchOptions() does NOT reproduce
// it — the library regenerates a fingerprint and fills keys the saved one lacks
// (measured: 15 of 20 re-derivations drifted). So the launch replaces those
// chunks with the saved device exactly, and takes only what belongs to this
// install (addon paths) and this host (locale keys) from the fresh computation.
function decodeCamoufoxConfig(env) {
  const chunks = Object.entries(env ?? {}).filter(([key]) => /^CAMOU_CONFIG_\d+$/u.test(key))
    .sort(([left], [right]) => Number(left.slice(13)) - Number(right.slice(13)));
  return chunks.length === 0 ? {} : JSON.parse(chunks.map(([, value]) => value).join(''));
}

function withCamoufoxConfig(env, config) {
  const out = Object.fromEntries(Object.entries(env ?? {}).filter(([key]) => !/^CAMOU_CONFIG_\d+$/u.test(key)));
  const text = JSON.stringify(config);
  const size = process.platform === 'win32' ? 2_047 : 32_767; // camoufox-js's own chunk size
  for (let index = 0; index * size < text.length; index += 1) {
    out[`CAMOU_CONFIG_${index + 1}`] = text.slice(index * size, (index + 1) * size);
  }
  return out;
}

// The host's languages, as camoufox-js takes them: its region-qualified primary
// tag, plus the full list as locale:all. (camoufox-js parses its territory table
// asynchronously at import, so a bare tag such as "en" handed to it in the same
// breath fails; the list is joined here exactly as it would join it.)
const localeKeys = languages => (languages.length > 1
  ? { 'locale:all': [...new Set(languages)].join(', ') } : {});

// What a headless launch adds (D-526 passkeys: browser-kernel-firefox-passkeys.mjs),
// installed below the default launcher; while none is, a launch is as before.
const launchHooks = { headless: null };
const headlessAdditions = async headless => (headless !== false && launchHooks.headless !== null
  ? launchHooks.headless() : null);

// FOXREST0912: what this browser's profile keeps of what is typed into a page: nothing. The Camoufox build already
// ships these three values (measured on it, 9 Dec 2026: no typed value on disk at any moment, headless or in a
// person's window); the launch sets them itself, AFTER the device's own prefs, so that neither a later build's default
// nor a saved device's pref can turn one on (measured: privacy_level 0 from a device's prefs put a typed name and
// address into the session record). A page cannot read a pref, and the values are the build's own, so the device a
// site sees is unchanged. Cookies, site storage and the passkey store are not touched by any of the three.
const PROFILE_KEEPS_NOTHING_TYPED = Object.freeze({
  'browser.sessionstore.privacy_level': 2, // the session record holds no box contents
  'browser.formfill.enable': false, // no form history
  'signon.rememberSignons': false, // no offer to save a login
});

// The Playwright launch options that present the saved device exactly: the
// launch recomputes what belongs to this install and this host, then replaces
// every CAMOU_CONFIG chunk (an inherited one included) with the saved device.
async function presentedLaunchOptions({ identity, languages, proxyServer, headless, added = null }) {
  const { launchOptions } = await loadCamoufox();
  // uBlock Origin is not shipped; exactly `on` opts in for comparison runs only.
  const excludeUblock = process.env.APC_FIREFOX_UBLOCK !== 'on';
  // Mozilla's own Tracking Protection (MPL-2.0, hardened in Firefox itself):
  // the browser's network-level tracker tables — ads, analytics, social,
  // fingerprinting — the broad half of what a filtering browser carries, the
  // class of endpoint the guard's vendor-specific rules do not cover. Prefs
  // only; a saved device's own prefs always win; exactly 'off' disables it
  // (the comparison arms).
  const trackerProtection = process.env.APC_FIREFOX_TRACKER_PROTECTION !== 'off' ? {
    'privacy.trackingprotection.enabled': true,
    'privacy.trackingprotection.socialtracking.enabled': true,
    'privacy.trackingprotection.fingerprinting.enabled': true,
    'privacy.trackingprotection.cryptomining.enabled': true,
  } : {};
  // The launcher keeps an add-on entry it is handed when it computes none, so
  // with uBlock Origin left out a saved device's entry is dropped before it.
  const saved = excludeUblock ? pick(identity.config, key => key !== 'addons') : identity.config;
  const compute = addons => launchOptions({
    headless, os: identity.os, geoip: false, locale: [languages[0]], i_know_what_im_doing: true,
    ...(excludeUblock ? { exclude_addons: ['UBO'] } : {}),
    ...(addons ? { addons } : {}),
    config: structuredClone(saved), firefox_user_prefs: { ...trackerProtection, ...identity.firefoxUserPrefs },
    ...(proxyServer !== undefined ? { proxy: { server: proxyServer } } : {}),
  });
  let computed;
  if (excludeUblock && process.env.APC_FIREFOX_TRACKER_GUARD !== 'off') {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        computed = await compute([await trackerGuardDirectory()]);
        break;
      } catch (error) {
        if (attempt === 1) log(`APC Firefox tracker guard unavailable: ${reason(error)}`);
      }
    }
  }
  // Recompute from the saved device without the guard after either failure;
  // unrelated launch errors still propagate exactly as they do with guard off.
  computed ??= await compute();
  const fresh = decodeCamoufoxConfig(computed.env);
  const config = { ...pick(saved, key => !key.startsWith('locale:')),
    ...pick(fresh, key => key.startsWith('locale:')), ...localeKeys(languages) };
  if (Array.isArray(fresh.addons)) config.addons = fresh.addons;
  return {
    ...computed,
    env: { ...withCamoufoxConfig(computed.env, config), ...(added?.env ?? {}) },
    // A headless launch's additions before the device's own: a saved device's prefs still win.
    firefoxUserPrefs: { ...(computed.firefoxUserPrefs ?? {}), ...(added?.prefs ?? {}), ...identity.firefoxUserPrefs,
      ...PROFILE_KEEPS_NOTHING_TYPED },
  };
}

// camoufox-js is loaded on first use: importing it costs ~300 ms, which the
// owner otherwise paid at every start whether or not it ever used this kernel.
export const camoufoxLauncher = Object.freeze({
  async createIdentity({ os, languages, proxyServer, geoip = true, gpu }) {
    const { launchOptions } = await loadCamoufox();
    // An empty environment: camoufox-js lets the caller's environment win over
    // what it computes, so a CAMOU_CONFIG_<n> this process inherited would be
    // decoded as the new device. Only the computation itself is kept.
    const computed = await launchOptions({ headless: true, os, geoip, locale: [languages[0]], env: {},
      // Comparison-only opt-in; the default must not fetch or load uBlock Origin.
      ...(process.env.APC_FIREFOX_UBLOCK !== 'on' ? { exclude_addons: ['UBO'] } : {}),
      ...(gpu ? { webgl_config: [...gpu] } : {}),
      ...(proxyServer !== undefined ? { proxy: { server: proxyServer } } : {}) });
    return { config: { ...decodeCamoufoxConfig(computed.env), ...localeKeys(languages) },
      firefoxUserPrefs: { ...(computed.firefoxUserPrefs ?? {}) } };
  },
  async launch({ identity, languages, proxyServer, headless, handleSIGINT, handleSIGTERM, handleSIGHUP, timeout }) {
    const [{ NewBrowser }, { firefox }] = await Promise.all([loadCamoufox(), import('playwright-core')]);
    const added = await headlessAdditions(headless);
    try {
      const options = await presentedLaunchOptions({ identity, languages, proxyServer, headless, added });
      const browser = await NewBrowser(firefox, headless, { ...options, handleSIGINT, handleSIGTERM, handleSIGHUP, timeout });
      await added?.launched(browser);
      return browser;
    } catch (error) { added?.abandon(); throw error; }
  },
  // The same device on a native, on-disk profile: camoufox-js hands a
  // user_data_dir to Playwright's launchPersistentContext, so this returns a
  // BrowserContext (never call newContext on it), and keeps camoufox's own
  // window-size behaviour (viewport: null) when the device spoofs it.
  async launchPersistent({ identity, languages, proxyServer, headless, handleSIGINT, handleSIGTERM, handleSIGHUP,
    timeout, userDataDir, contextOptions }) {
    const [{ NewBrowser }, { firefox }] = await Promise.all([loadCamoufox(), import('playwright-core')]);
    const added = await headlessAdditions(headless);
    try {
      const options = await presentedLaunchOptions({ identity, languages, proxyServer, headless, added });
      const context = await NewBrowser(firefox, headless, { ...options, ...(contextOptions ?? {}),
        handleSIGINT, handleSIGTERM, handleSIGHUP, timeout }, userDataDir);
      await added?.launched(context);
      return context;
    } catch (error) { added?.abandon(); throw error; }
  },
});

// --- the supervisor ---------------------------------------------------------------
// (The default launcher's headless additions, D-526.)
launchHooks.headless = () => headlessLaunchAdditions();
const kernel = {
  launcher: null, // null: camoufoxLauncher
  state: 'idle',
  atMs: Date.now(),
  detail: null,
  browser: null,
  context: null,
  held: new Set(), // cookie keys the shared context has held this generation
  generation: 0,
  launching: null, // the single in-flight launch
  closing: null,
  epoch: 0, // bumped by closeWarmFirefox, so a launch that finishes after it is not adopted
  launchProxy: undefined,
  persistPath: null,
  hostProfile: null,
  identity: null,
  identityPath: undefined,
  egressChecked: new Set(),
  pages: new Set(), // pages open on the shared context (reads and sign-ins)
  leases: new Set(), // contexts handed to callers
  reads: new Map(), // url -> the read in flight
};
const launcherInUse = () => kernel.launcher ?? camoufoxLauncher;
let detectedHost = null;
const hostInUse = () => kernel.hostProfile ?? (detectedHost ??= validateHostProfile(detectHostProfile()));

function setState(state, detail = null) {
  kernel.state = state;
  kernel.atMs = Date.now();
  kernel.detail = detail;
}

/** Health from the browser's own events; synchronous, never touches a page. */
export function firefoxKernelHealth() {
  const gone = kernel.state === 'healthy' && kernel.browser !== null && kernel.browser.isConnected() === false;
  return Object.freeze({
    state: gone ? 'disconnected' : kernel.state,
    atMs: kernel.atMs,
    detail: gone ? 'the browser is no longer connected' : kernel.detail,
    generation: kernel.generation,
    identity: kernel.identity?.fingerprintHash ?? null,
  });
}

// Only the browser that is still the current one may clear the kernel: an
// orphan's late death must never take the live browser with it.
function resetWarmFirefox(browser, cause) {
  if (browser === null || kernel.browser !== browser) return false;
  kernel.browser = null;
  kernel.context = null;
  kernel.held = new Set();
  for (const lease of kernel.leases) if (lease.browser === browser) kernel.leases.delete(lease);
  if (cause === 'closed') setState('idle');
  else setState('disconnected', cause);
  return true;
}

/**
 * The one seam: where a browser comes from. `launcher` provides
 * createIdentity({ os, languages, proxyServer, geoip }) → { config, firefoxUserPrefs }
 * and launch(spec) → browser; null restores camoufox-js. Changes only while no
 * browser is up, and forgets the device and host it was given.
 */
export function setFirefoxKernelLauncher(launcher) {
  if (launcher !== null
    && (typeof launcher?.launch !== 'function' || typeof launcher?.createIdentity !== 'function')) {
    fail('firefox_lane_input_invalid', 'a launcher provides launch(spec) and createIdentity(input)');
  }
  if (kernel.browser !== null || kernel.launching !== null) {
    fail('firefox_lane_busy', 'the launcher changes only while no browser is up');
  }
  const previous = kernel.launcher;
  kernel.launcher = launcher;
  kernel.identity = null;
  kernel.identityPath = undefined;
  kernel.hostProfile = null;
  kernel.persistPath = null;
  kernel.launchProxy = undefined;
  kernel.egressChecked = new Set();
  return previous;
}

function launchSpec(identity, host, proxyServer) {
  return Object.freeze({
    headless: true,
    identity: Object.freeze({ os: identity.os, fingerprintHash: identity.fingerprintHash,
      config: Object.freeze(forHost(identity.config, host)), firefoxUserPrefs: identity.firefoxUserPrefs }),
    languages: host.languages,
    ...(proxyServer !== undefined ? { proxyServer } : {}),
    // The owner handles SIGINT, SIGTERM and SIGHUP; the driver must not.
    handleSIGINT: false,
    handleSIGTERM: false,
    handleSIGHUP: false,
    timeout: LAUNCH_TIMEOUT_MS,
  });
}

// A launch that outlives its bound is closed the moment it arrives, never adopted.
function launchBrowser(spec, deadlineAt) {
  let abandoned = false;
  const launching = Promise.resolve().then(() => launcherInUse().launch(spec));
  launching.then(browser => { if (abandoned) closeQuietly(browser); }, () => {});
  return until(launching, deadlineAt,
    () => laneError('firefox_lane_launch_failed', `the browser did not start within ${LAUNCH_TIMEOUT_MS} ms`))
    .catch(error => { abandoned = true; throw error; });
}

function closeQuietly(browser, ms = PAGE_CLOSE_MS * 3) {
  if (!browser) return Promise.resolve();
  return until(Promise.resolve().then(() => browser.close()), Date.now() + ms, () => null).catch(() => {});
}

function closePage(page) {
  if (!page || page.isClosed()) return Promise.resolve();
  return until(Promise.resolve().then(() => page.close({ runBeforeUnload: false })), Date.now() + PAGE_CLOSE_MS,
    () => null).catch(() => {});
}

// --- device lifecycle -------------------------------------------------------------
async function generateDevice({ host, proxyServer, launcher = launcherInUse() }) {
  const gpu = hostGpu(host);
  const request = geoip => launcher.createIdentity({ os: host.firefoxOs, languages: host.languages, proxyServer, geoip,
    ...(gpu ? { gpu } : {}) });
  let egress = null;
  const egressLookup = !(await geoipOff());
  for (let attempt = 1; attempt <= IDENTITY_ATTEMPTS; attempt += 1) {
    let made;
    if (attempt === 1) {
      made = await until(request(egressLookup), Date.now() + IDENTITY_GEO_MS,
        () => laneError('firefox_lane_launch_failed', 'the egress lookup did not answer')).catch(error => {
        log(`WARMSTATE firefox device made without an egress location (${reason(error)})`);
        return null;
      });
      made ??= await request(false);
      egress = { config: pick(made?.config, key => EGRESS_KEY.test(key)),
        prefs: pick(made?.firefoxUserPrefs, key => EGRESS_PREFS.includes(key)) };
    } else {
      made = await request(false);
      if (isPlainObject(made?.config)) {
        made = { config: { ...pick(made.config, key => !EGRESS_KEY.test(key)), ...egress.config },
          firefoxUserPrefs: { ...pick(made.firefoxUserPrefs, key => !EGRESS_PREFS.includes(key)), ...egress.prefs } };
      }
    }
    if (!isPlainObject(made?.config)) fail('firefox_lane_launch_failed', 'the launcher generated no device');
    if (agreesWithOs(made.config, host.firefoxOs)) {
      return makeIdentity({ os: host.firefoxOs,
        config: forHost({ ...made.config, 'navigator.hardwareConcurrency': host.hardwareConcurrency }, host),
        firefoxUserPrefs: isPlainObject(made.firefoxUserPrefs) ? made.firefoxUserPrefs : {} });
    }
    log(`WARMSTATE firefox generated device contradicted the host (${host.firefoxOs}); generating another`);
  }
  fail('firefox_lane_identity_invalid', `no generated device agreed with the host OS (${host.firefoxOs})`);
}

function loadIdentity(identityPath, host) {
  const { value } = readStateOrQuarantine(identityPath, { log });
  if (value === null) return null;
  const valid = isPlainObject(value) && value.schema === FIREFOX_KERNEL_IDENTITY_SCHEMA
    && isPlainObject(value.config) && isPlainObject(value.firefoxUserPrefs)
    && value.fingerprintHash === fingerprintHashOf(value.config, value.firefoxUserPrefs);
  if (!valid || value.os !== host.firefoxOs) {
    const aside = setAside(identityPath, 'foreign');
    log(`WARMSTATE firefox device record ${valid ? `is for ${value.os}, not this ${host.firefoxOs} host`
      : 'failed its own check'}; kept aside as ${aside ? path.basename(aside) : 'unmovable'}`);
    return null;
  }
  return makeIdentity(value);
}

async function refreshEgress(identity, proxyServer, host, launcher = launcherInUse()) {
  try {
    if (await geoipOff()) return identity; // no GeoIP: no lookup, keep what was saved
    const fresh = await until(launcher.createIdentity({ os: identity.os, languages: host.languages,
      proxyServer, geoip: true }), Date.now() + EGRESS_REFRESH_MS, () => laneError('firefox_lane_deadline', 'no answer'));
    const egress = pick(fresh?.config, key => EGRESS_KEY.test(key));
    if (Object.keys(egress).length === 0) return identity; // no lookup happened: keep what was saved
    const config = { ...pick(identity.config, key => !EGRESS_KEY.test(key)), ...egress };
    const prefs = { ...pick(identity.firefoxUserPrefs, key => !EGRESS_PREFS.includes(key)),
      ...pick(fresh.firefoxUserPrefs, key => EGRESS_PREFS.includes(key)) };
    if (canonical(config) === canonical(identity.config) && canonical(prefs) === canonical(identity.firefoxUserPrefs)) {
      return identity;
    }
    log(`WARMSTATE firefox device ${identity.fingerprintHash} took its location from the current egress`);
    return makeIdentity({ ...identity, config, firefoxUserPrefs: prefs, updatedAt: new Date().toISOString() });
  } catch (error) {
    log(`WARMSTATE firefox device ${identity.fingerprintHash} kept its saved location (${reason(error)})`);
    return identity;
  }
}

function persistIdentity(identityPath, identity) {
  if (identityPath === null) return;
  try {
    writeStateAtomic(identityPath, `${JSON.stringify(identity, null, 2)}\n`, { durable: true });
  } catch (error) {
    log(`WARMSTATE firefox device ${identity.fingerprintHash} could not be saved (${reason(error)})`);
  }
}

// The saved device at devicePath (null: none is kept), or one generated for
// this host and saved before anything launches. What the egress decides is
// refreshed once per process: a path already in `refreshed` is not looked up.
async function prepareDevice({ devicePath, host, proxyServer, launcher, refreshed }) {
  let identity = devicePath === null ? null : loadIdentity(devicePath, host);
  let changed = false;
  if (identity === null) {
    identity = await generateDevice({ host, proxyServer, launcher });
    changed = true;
    log(`WARMSTATE firefox device ${identity.fingerprintHash} created for this ${host.firefoxOs} host`);
  } else if (!refreshed.has(devicePath)) {
    const next = await refreshEgress(identity, proxyServer, host, launcher);
    changed = next !== identity;
    identity = next;
  }
  refreshed.add(devicePath);
  if (changed) persistIdentity(devicePath, identity);
  return identity;
}

async function ensureIdentity({ proxyServer, host }) {
  const identityPath = kernel.persistPath === null ? null
    : path.join(path.dirname(kernel.persistPath), 'firefox-identity.json');
  if (kernel.identity !== null && kernel.identityPath === identityPath
    && kernel.identity.os === host.firefoxOs) return kernel.identity;
  const identity = await prepareDevice({ devicePath: identityPath, host, proxyServer,
    launcher: launcherInUse(), refreshed: kernel.egressChecked });
  kernel.identity = identity;
  kernel.identityPath = identityPath;
  return identity;
}

// The same device, presenting the browser it actually runs in: after a camoufox
// upgrade the device keeps its facts and names its new version, the way an
// updated browser does. An unreadable or unchanged version changes nothing.
function deviceForVersion(identity, version) {
  const major = majorOfVersion(version);
  if (major === null || identity.browserMajor === null || major === identity.browserMajor) return identity;
  return makeIdentity({ ...identity, updatedAt: new Date().toISOString(),
    config: Object.fromEntries(Object.entries(identity.config).map(([key, value]) => [key,
      typeof value === 'string' && versioned(key) ? value.replaceAll(VERSION_TOKEN, `${major}$2`) : value])) });
}

// --- a device and a profile of a caller's own ---------------------------------------
// The identity kernel keeps one device per account profile, beside that
// profile, under this kernel's rules: made for the host, saved before anything
// launches, restored exactly, never another OS, the egress refreshed once per
// process. Nothing here touches this kernel's own browser, device or jar.
const CALLER_CONTEXT_OPTIONS = new Set(['ignoreHTTPSErrors']);

/**
 * Load the device saved at devicePath (absolute), or generate one for this
 * host through launcher.createIdentity and save it there. Pass one `refreshed`
 * set per process. Resolves to { device, host }.
 */
export async function prepareFirefoxDevice({ devicePath, hostProfile, proxyServer, launcher = camoufoxLauncher,
  refreshed = new Set() } = {}) {
  if (validPersistPath(devicePath) === null) {
    fail('firefox_lane_input_invalid', 'devicePath must be one absolute path');
  }
  if (typeof launcher?.createIdentity !== 'function') {
    fail('firefox_lane_input_invalid', 'a launcher provides createIdentity(input)');
  }
  const host = validateHostProfile(hostProfile) ?? (detectedHost ??= validateHostProfile(detectHostProfile()));
  const device = await prepareDevice({ devicePath, host, proxyServer: validateProxy(proxyServer), launcher, refreshed });
  return Object.freeze({ device, host });
}

/** The device presenting `version` (the running browser's own), or the device itself. */
export function firefoxDeviceForVersion(device, version) {
  return deviceForVersion(device, version);
}

/**
 * The launch spec for a device on a caller's own native profile (userDataDir,
 * absolute): the device exactly, the host's clock, headless, and the owner's
 * signals left to the owner. contextOptions takes ignoreHTTPSErrors only —
 * anything else (a viewport, a locale, a user agent) would contradict the device.
 */
export function firefoxPersistentLaunchSpec(device, { hostProfile, proxyServer, userDataDir, contextOptions } = {}) {
  if (validPersistPath(userDataDir) === null) fail('firefox_lane_input_invalid', 'userDataDir must be one absolute path');
  if (contextOptions !== undefined && (!isPlainObject(contextOptions)
    || !Object.entries(contextOptions).every(([key, value]) => CALLER_CONTEXT_OPTIONS.has(key)
      && typeof value === 'boolean'))) {
    fail('firefox_lane_input_invalid', 'contextOptions carries ignoreHTTPSErrors only');
  }
  const host = validateHostProfile(hostProfile) ?? (detectedHost ??= validateHostProfile(detectHostProfile()));
  return Object.freeze({ ...launchSpec(device, host, validateProxy(proxyServer)), userDataDir,
    ...(contextOptions !== undefined ? { contextOptions: Object.freeze({ ...contextOptions }) } : {}) });
}

// A browser whose own version moved under the device (camoufox upgraded): the
// same device presents its new version, the way an updated browser does.
async function launchAs(identity, host, proxyServer, deadlineAt) {
  let current = identity;
  for (let pass = 1; ; pass += 1) {
    const browser = await launchBrowser(launchSpec(current, host, proxyServer), deadlineAt);
    let version = null;
    try { version = browser.version(); } catch { /* a version we cannot read changes nothing */ }
    const presenting = deviceForVersion(current, version);
    if (presenting === current || pass > 1) return { browser, identity: current };
    await closeQuietly(browser);
    current = presenting;
    persistIdentity(kernel.identityPath ?? null, current);
    kernel.identity = current;
    log(`WARMSTATE firefox device ${current.fingerprintHash} now presents Firefox ${current.browserMajor}`);
  }
}

// --- the jar --------------------------------------------------------------------
const SAME_SITE = new Set(['Strict', 'Lax', 'None']);
const bareDomain = domain => `${domain ?? ''}`.replace(/^\./u, '');
const cookieKey = cookie => `${bareDomain(cookie?.domain ?? (cookie?.url ? new URL(cookie.url).hostname : ''))}`
  + `|${cookie?.name ?? ''}|${cookie?.path ?? '/'}`;
const liveOnly = entries => {
  const nowSeconds = Date.now() / 1_000;
  return entries.filter(entry => !(Number.isFinite(entry?.expires) && entry.expires > 0 && entry.expires <= nowSeconds));
};

function toBrowserCookie(entry) {
  if (!isPlainObject(entry) || typeof entry.name !== 'string' || typeof entry.value !== 'string'
    || typeof entry.domain !== 'string' || entry.name.length === 0 || entry.domain.length === 0) return null;
  const base = {
    name: entry.name.slice(0, 128), value: entry.value.slice(0, 4_096),
    expires: Number.isFinite(entry.expires) ? entry.expires : -1,
    httpOnly: entry.httpOnly === true, secure: entry.secure === true,
    sameSite: SAME_SITE.has(entry.sameSite) ? entry.sameSite : 'Lax',
  };
  // A __Host- cookie may not carry a Domain attribute; it goes in by URL.
  if (entry.name.startsWith('__Host-')) return { ...base, url: `https://${bareDomain(entry.domain)}/`, secure: true };
  return { ...base, domain: entry.domain.slice(0, 200), path: typeof entry.path === 'string' ? entry.path.slice(0, 200) : '/' };
}

const toJarCookie = cookie => ({
  name: `${cookie.name ?? ''}`.slice(0, 128), value: `${cookie.value ?? ''}`.slice(0, 4_096),
  domain: `${cookie.domain ?? ''}`.slice(0, 200), path: `${cookie.path ?? '/'}`.slice(0, 200),
  expires: Number.isFinite(cookie.expires) ? cookie.expires : -1,
  httpOnly: cookie.httpOnly === true, secure: cookie.secure === true,
  sameSite: SAME_SITE.has(cookie.sameSite) ? cookie.sameSite : 'Lax',
});

async function heldKeys(context, deadlineAt) {
  try {
    return new Set((await until(context.cookies(), deadlineAt, () => DEADLINE)).map(cookieKey));
  } catch {
    return new Set(); // unknown: nothing counts as held, so nothing is inferred deleted
  }
}

// Restore the jar into a context — only when the jar was earned by this device.
async function restoreJar(context, identity, deadlineAt) {
  const jarPath = kernel.persistPath;
  if (jarPath === null) return new Set();
  const { value: jar } = readStateOrQuarantine(jarPath, { log });
  if (jar === null) return heldKeys(context, deadlineAt);
  if (!isPlainObject(jar) || jar.identity !== identity.fingerprintHash) {
    const aside = setAside(jarPath, 'foreign');
    log(`WARMSTATE firefox jar was earned by ${isPlainObject(jar) && typeof jar.identity === 'string'
      ? `device ${jar.identity.slice(0, 32)}` : 'an unrecorded device'}; kept aside as `
      + `${aside ? path.basename(aside) : 'unmovable'}, never restored into device ${identity.fingerprintHash}`);
    return heldKeys(context, deadlineAt);
  }
  const offered = Array.isArray(jar.cookies) ? jar.cookies : [];
  const restorable = liveOnly(offered).slice(0, JAR_LIMIT).map(toBrowserCookie).filter(cookie => cookie !== null);
  const refused = [];
  const timedOut = () => DEADLINE;
  if (restorable.length > 0) {
    try {
      await until(context.addCookies(restorable), deadlineAt, timedOut);
    } catch {
      // One entry the browser will not take costs only itself.
      for (const cookie of restorable) {
        try { await until(context.addCookies([cookie]), deadlineAt, timedOut); } catch { refused.push(cookie.name); }
      }
    }
  }
  const held = await heldKeys(context, deadlineAt);
  const restored = restorable.filter(cookie => held.has(cookieKey(cookie))).length;
  log(`WARMSTATE firefox restored ${restored} of ${offered.length} cookies into device ${identity.fingerprintHash}`
    + `${refused.length > 0 ? ` (REFUSED: ${refused.slice(0, 16).join(', ')})` : ''}`);
  return held;
}

// One writer per context: saves from one context coalesce, and a save from one
// context never replaces a pending save from another.
const writers = new WeakMap();
const jarCounts = new Map();
function saveJarFrom(context, held, identity, { durable = false } = {}) {
  const jarPath = kernel.persistPath;
  if (jarPath === null || !context || !identity) return Promise.resolve(null);
  let writer = writers.get(context);
  if (writer === undefined || writer.target !== jarPath) {
    writer = createStateWriter(jarPath, {
      onError: error => log(`WARMSTATE firefox jar not saved (${reason(error)})`) });
    writers.set(context, writer);
  }
  return writer.save(async () => {
    // A context that cannot list its cookies writes nothing: an empty answer
    // from a dead browser must never replace the real jar.
    const live = await until(context.cookies(), Date.now() + SAVE_MS,
      () => laneError('firefox_lane_deadline', 'the browser did not list its cookies in time'));
    for (const cookie of live) held.add(cookieKey(cookie));
    const liveKeys = new Set(live.map(cookieKey));
    const { value: prior } = readStateOrQuarantine(jarPath, { log });
    let carried = [];
    if (isPlainObject(prior) && prior.identity === identity.fingerprintHash && Array.isArray(prior.cookies)) {
      // Keep what this browser never held; forget what it held and the site removed.
      carried = liveOnly(prior.cookies).filter(entry => isPlainObject(entry)
        && !held.has(cookieKey(entry)) && !liveKeys.has(cookieKey(entry)));
    } else if (prior !== null) {
      const aside = setAside(jarPath, 'foreign');
      log(`WARMSTATE firefox jar belonged to another device; kept aside as ${aside ? path.basename(aside) : 'unmovable'}`);
    }
    const cookies = [...live, ...carried].map(toJarCookie).slice(0, JAR_LIMIT);
    jarCounts.set(jarPath, cookies.length);
    return `${JSON.stringify({ schema: FIREFOX_JAR_SCHEMA, savedAt: new Date().toISOString(),
      identity: identity.fingerprintHash, cookies }, null, 2)}\n`;
  }, { durable }).then(wrote => (wrote ? jarCounts.get(jarPath) ?? null : null));
}

// --- launch and acquire --------------------------------------------------------------
function entryOf() {
  return Object.freeze({ browser: kernel.browser, context: kernel.context, generation: kernel.generation,
    identity: kernel.identity, held: kernel.held });
}

async function launchKernel({ proxyServer, persistPath, hostProfile }) {
  const epoch = kernel.epoch;
  setState('launching');
  if (persistPath !== null) kernel.persistPath = persistPath; // bound at launch, as before
  if (hostProfile !== null) kernel.hostProfile = hostProfile;
  const host = hostInUse();
  const deadlineAt = Date.now() + LAUNCH_TIMEOUT_MS;
  let browser = null;
  try {
    const device = await until(ensureIdentity({ proxyServer, host }), deadlineAt,
      () => laneError('firefox_lane_launch_failed', 'preparing the device outlived the launch bound'));
    const launched = await launchAs(device, host, proxyServer, deadlineAt);
    browser = launched.browser;
    if (epoch !== kernel.epoch) fail('firefox_lane_closed', 'the kernel was closed while it launched');
    const context = await until(browser.newContext(), deadlineAt,
      () => laneError('firefox_lane_launch_failed', 'the browser did not open a context in time'));
    browser.on?.('disconnected', () => resetWarmFirefox(browser, 'the browser disconnected'));
    const held = await restoreJar(context, launched.identity, deadlineAt);
    if (epoch !== kernel.epoch) fail('firefox_lane_closed', 'the kernel was closed while it launched');
    if (browser.isConnected() === false) fail('firefox_lane_browser_disconnected', 'the browser died as it launched');
    kernel.browser = browser;
    kernel.context = context;
    kernel.held = held;
    kernel.identity = launched.identity;
    kernel.generation += 1;
    kernel.launchProxy = proxyServer;
    setState('healthy');
    return entryOf();
  } catch (error) {
    if (browser !== null) closeQuietly(browser);
    const typed = error instanceof BrowserKernelFirefoxLaneError ? error
      : laneError('firefox_lane_launch_failed', `the Firefox kernel failed to launch: ${reason(error)}`);
    if (epoch === kernel.epoch) setState('failed', typed.message);
    throw typed;
  }
}

// Single-flight: every caller that finds no browser awaits the same launch,
// which is cleared the moment it settles, so a failed launch is retried by the
// next caller rather than remembered.
function beginLaunch(request) {
  const promise = (async () => {
    await null;
    return launchKernel(request);
  })();
  kernel.launching = promise;
  const clear = () => { if (kernel.launching === promise) kernel.launching = null; };
  promise.then(clear, clear);
  return promise;
}

async function retire(browser, deadlineAt) {
  await until(saveJarFrom(kernel.context, kernel.held, kernel.identity), Math.min(deadlineAt, Date.now() + SAVE_MS),
    () => null).catch(() => null);
  resetWarmFirefox(browser, 'closed');
  await closeQuietly(browser, Math.max(0, Math.min(deadlineAt - Date.now(), 5_000)));
}

async function acquireKernel({ proxyServer, persistPath, hostProfile, deadlineAt }) {
  const expired = () => laneError('firefox_lane_deadline', 'the Firefox kernel was not ready within the deadline');
  for (let attempt = 0; attempt < 4; attempt += 1) {
    if (kernel.closing !== null) await until(kernel.closing.catch(() => null), deadlineAt, expired);
    const live = kernel.browser;
    if (live !== null && live.isConnected()) {
      if (proxyServer === undefined || proxyServer === kernel.launchProxy) return entryOf();
      // The tunnel is fixed at launch. An idle browser on another path is
      // relaunched; a busy one is never pulled out from under its callers.
      if (kernel.pages.size > 0 || kernel.leases.size > 0) {
        fail('firefox_lane_proxy_mismatch', `the Firefox kernel is serving through ${kernel.launchProxy
          ?? 'a direct connection'}; a caller on ${proxyServer} waits until it is idle`);
      }
      await retire(live, deadlineAt);
      continue;
    }
    if (live !== null) resetWarmFirefox(live, 'the browser disconnected');
    const launching = kernel.launching
      ?? beginLaunch({ proxyServer: proxyServer ?? kernel.launchProxy, persistPath, hostProfile });
    await until(launching, deadlineAt, expired);
  }
  fail('firefox_lane_launch_failed', 'the Firefox kernel could not be brought up');
}

// --- reading a surface ----------------------------------------------------------------
// In-page, in camoufox's isolated world: the page's own script never sees it.
// Compose the same masked projection used by ordinary page text operations.
// This is one evaluation, so title/text/url still describe one document.
const readSurface = new Function(`return function readSurface(limit) {
  return { title: document.title,
    text: (${visibleTextInPage})({ scope: 'body', limit }), url: location.href };
};`)();

// One definition of walled (the shared vocabulary), over the reach the lane has
// always had: the first 2,000 characters of a page of any length, with no form
// guard. A hard block is not a clean read either, and a wall's title is often
// all it has.
function observeSurface(snapshot) {
  const title = `${snapshot?.title ?? ''}`.slice(0, 200);
  const text = `${snapshot?.text ?? ''}`.normalize('NFKC');
  const verdict = classifyWallText(text, { requireNoForm: false, maxChars: Infinity, scanChars: WALL_SCAN_CHARS });
  const titled = isWallTitle(title);
  return {
    title,
    text: text.slice(0, TEXT_KEEP_CHARS),
    finalUrl: `${snapshot?.url ?? ''}`.slice(0, 2_048),
    challengePresent: verdict.kind !== null || titled,
    wallKind: verdict.walled || titled ? 'challenge' : verdict.kind,
  };
}

function watchNetwork(page) {
  const net = { inflight: 0, lastEventAt: Date.now(), mainStatus: null };
  net.guardSuppressed = [];
  // Failed sensor requests on a challenge document are diagnostic evidence only.
  // The guard passes these documents; this journal cannot establish the cause.
  const failed = request => {
    ended();
    try {
      const frame = request.frame();
      const documentUrl = frame.url();
      const url = request.url();
      const type = request.isNavigationRequest() && frame === page.mainFrame()
        ? 'main_frame' : request.resourceType();
      if (!trackerGuardChallengeDocument(documentUrl) || trackerGuardDecision(url, { type }) !== 'cancel'
        || net.guardSuppressed.length >= 20) return;
      const withoutQuery = value => {
        const parsed = new URL(value);
        parsed.search = ''; parsed.hash = ''; parsed.username = ''; parsed.password = '';
        return parsed.href;
      };
      net.guardSuppressed.push({ url: withoutQuery(url), documentUrl: withoutQuery(documentUrl),
        at: new Date().toISOString() });
    } catch { /* a detached frame or unavailable URL cannot establish a journal entry */ }
  };
  const started = () => { net.inflight += 1; net.lastEventAt = Date.now(); };
  const ended = () => { net.inflight = Math.max(0, net.inflight - 1); net.lastEventAt = Date.now(); };
  const responded = response => {
    try {
      if (response.request().isNavigationRequest() && response.frame() === page.mainFrame()) {
        net.mainStatus = response.status();
      }
    } catch { /* a response that cannot be read says nothing about the document */ }
  };
  page.on('request', started);
  page.on('requestfinished', ended);
  page.on('requestfailed', failed);
  page.on('response', responded);
  net.quietForMs = () => {
    const since = Date.now() - net.lastEventAt;
    return net.inflight === 0 || since >= STUCK_REQUEST_MS ? since : 0;
  };
  net.dispose = () => {
    page.off('request', started);
    page.off('requestfinished', ended);
    page.off('requestfailed', failed);
    page.off('response', responded);
  };
  return net;
}

// Poll the page's own words and return as soon as the wall is gone, or when a
// standing wall's exchange has gone silent, or at the deadline — never a fixed
// settle. Every look is raced against the deadline.
async function settleSurface(page, { deadlineAt, net, read }) {
  let last = null;
  let cleanSince = null;
  for (;;) {
    if (read.cancelled) throw read.cancelled;
    let snapshot = null;
    const lookedAt = Date.now();
    try {
      snapshot = await until(page.evaluate(readSurface, TEXT_READ_CHARS), deadlineAt, () => DEADLINE);
    } catch (error) {
      // A look the page never answered: its main thread stopped yielding.
      // The words it showed before that are not a settled read of it — the
      // read fails on its deadline, whether or not an early look answered.
      if (error === DEADLINE && Date.now() - lookedAt >= STALLED_LOOK_MS) {
        throw laneError('firefox_lane_deadline', 'the page stopped answering before the read deadline');
      }
      if (error === DEADLINE) break;
      if (page.isClosed()) throw error;
      // The document was replaced mid-look (the wall navigated): look again.
    }
    if (snapshot !== null) {
      const observation = observeSurface(snapshot);
      const unchanged = last !== null && last.text === observation.text && last.title === observation.title;
      last = observation;
      if (!observation.challengePresent || observation.wallKind === 'block') {
        cleanSince ??= Date.now();
        const quiet = net.quietForMs() >= QUIET_MS;
        if ((unchanged && (observation.text.length > 0 || quiet)) || Date.now() - cleanSince >= CLEAN_SETTLE_MS) {
          return { ...observation, settledBy: observation.challengePresent ? 'blocked' : 'clean' };
        }
      } else {
        cleanSince = null;
        if (unchanged && net.quietForMs() >= QUIET_MS) return { ...observation, settledBy: 'walled_quiet' };
      }
    }
    const next = Math.min(Date.now() + POLL_MS, deadlineAt);
    if (next <= Date.now()) break;
    await sleep(next - Date.now());
  }
  if (last === null) throw laneError('firefox_lane_deadline', 'the page never answered within the read deadline');
  return { ...last, settledBy: 'deadline' };
}

function outcomeOf({ url, status, observation, identity, guardSuppressed = [] }) {
  const warning = geoipNotice.pending; // said once: the first reply after it arose
  geoipNotice.pending = null;
  return Object.freeze({
    schema: FIREFOX_KERNEL_LANE_SCHEMA,
    kernel: 'firefox-camoufox',
    url,
    finalUrl: observation.finalUrl,
    status,
    title: observation.title,
    text: observation.text,
    challengePresent: observation.challengePresent,
    wallKind: observation.wallKind,
    settledBy: observation.settledBy,
    identity: identity?.fingerprintHash ?? null,
    candidateOnly: true,
    ...(guardSuppressed.length > 0
      ? { guardSuppressed: Object.freeze(guardSuppressed.map(entry => Object.freeze({ ...entry }))) } : {}),
    ...(warning !== null ? { warnings: Object.freeze([warning]) } : {}),
  });
}

// A failure is named by state, not by the driver's wording.
function classify(error, read) {
  if (error instanceof BrowserKernelFirefoxLaneError) return error;
  if (read.cancelled) return read.cancelled;
  if (Date.now() >= read.deadlineAt) return laneError('firefox_lane_deadline', 'the read did not finish within its deadline');
  const entry = read.entry;
  if (entry && (entry.browser.isConnected() === false || kernel.generation !== entry.generation)) {
    return laneError('firefox_lane_browser_disconnected', `the Firefox kernel disconnected during the read: ${reason(error)}`);
  }
  if (read.crashed) return laneError('firefox_lane_page_crashed', `the read's page crashed: ${reason(error)}`);
  if (read.page?.isClosed()) return laneError('firefox_lane_page_closed', `the read's page closed: ${reason(error)}`);
  if (read.stage === 'navigate') return laneError('firefox_lane_navigation_failed', `warm firefox read failed: ${reason(error)}`);
  return laneError('firefox_lane_failed', `warm firefox read failed: ${reason(error)}`);
}

async function runRead(read, { url, proxyServer, persistPath, hostProfile }) {
  const { deadlineAt } = read;
  const expired = () => laneError('firefox_lane_deadline', 'the read did not finish within its deadline');
  read.entry = await acquireKernel({ proxyServer, persistPath, hostProfile, deadlineAt });
  const { entry } = read;
  const page = await until(entry.context.newPage(), deadlineAt, expired);
  if (read.cancelled || read.settled) {
    closePage(page);
    throw read.cancelled ?? expired();
  }
  read.page = page;
  kernel.pages.add(page);
  page.once('close', () => kernel.pages.delete(page));
  page.once('crash', () => { read.crashed = true; });
  read.net = watchNetwork(page);
  read.stage = 'navigate';
  const response = await until(page.goto(url, { waitUntil: 'domcontentloaded',
    timeout: Math.max(1, deadlineAt - Date.now()) }), deadlineAt, expired);
  read.stage = 'settle';
  const observation = await settleSurface(page, { deadlineAt, net: read.net, read });
  const status = read.net.mainStatus ?? (typeof response?.status === 'function' ? response.status() : null);
  // The jar is on disk before the read returns, when the deadline leaves room.
  if (deadlineAt - Date.now() > 250) {
    read.saved = true;
    await until(saveJarFrom(entry.context, entry.held, entry.identity), Math.min(deadlineAt - 150, Date.now() + SAVE_MS),
      () => null).catch(() => null);
  }
  return outcomeOf({ url, status, observation, identity: entry.identity, guardSuppressed: read.net.guardSuppressed });
}

function createRead(spec, deadlineAt) {
  const read = { url: spec.url, deadlineAt, refs: 0, settled: false, cancelled: null, page: null, entry: null,
    net: null, stage: 'acquire', crashed: false, saved: false, closed: Promise.resolve() };
  let rejectStop;
  const stop = new Promise((_, reject) => { rejectStop = reject; });
  stop.catch(() => {});
  const timer = setTimeout(() => rejectStop(laneError('firefox_lane_deadline',
    `the read did not finish within ${spec.timeoutMs} ms`)), Math.max(0, deadlineAt - Date.now()));
  read.cancel = error => {
    if (read.settled || read.cancelled) return;
    read.cancelled = error;
    rejectStop(error);
    read.closed = closePage(read.page);
  };
  const work = runRead(read, spec);
  work.catch(() => {});
  read.promise = Promise.race([work, stop]).then(outcome => outcome, error => { throw classify(error, read); });
  read.promise.catch(() => {});
  const finish = () => {
    read.settled = true;
    clearTimeout(timer);
    read.net?.dispose();
    read.closed = closePage(read.page);
    if (!read.saved && read.entry !== null && read.stage !== 'acquire') {
      saveJarFrom(read.entry.context, read.entry.held, read.entry.identity).catch(() => null);
    }
  };
  read.promise.then(finish, finish);
  return read;
}

function makeHandle(read, deadlineAt) {
  read.refs += 1;
  let released = false;
  let rejectOwn;
  const own = new Promise((_, reject) => { rejectOwn = reject; });
  own.catch(() => {});
  let timer = null;
  const release = () => {
    if (released) return;
    released = true;
    clearTimeout(timer);
    read.refs -= 1;
    if (read.refs <= 0) read.cancel(laneError('firefox_lane_aborted', 'every caller of this read let it go'));
  };
  // A caller that joined a read already in flight still keeps its own deadline.
  if (deadlineAt < read.deadlineAt) {
    timer = setTimeout(() => {
      rejectOwn(laneError('firefox_lane_deadline', 'the read did not finish within its deadline'));
      release();
    }, Math.max(0, deadlineAt - Date.now()));
  }
  const promise = Promise.race([read.promise, own]);
  promise.catch(() => {});
  promise.then(() => clearTimeout(timer), () => clearTimeout(timer));
  const abort = async () => {
    if (!released) {
      rejectOwn(laneError('firefox_lane_aborted', 'the read was aborted by its caller'));
      release();
    }
    await read.closed;
  };
  return Object.freeze({ promise, abort });
}

/**
 * Start one bounded read through the supervised Firefox kernel. Returns
 * { promise, abort }: the promise settles within timeoutMs (clamped to
 * [1,000, 90,000]; launch included); abort() closes this read's page. A read of
 * a URL already in flight joins it. Never throws synchronously.
 */
export function startFirefoxRead(input) {
  let spec;
  try {
    if (arguments.length !== 1) fail('firefox_lane_input_invalid', 'one exact lane input is required');
    spec = validateLaneInput(input);
  } catch (error) {
    const promise = Promise.reject(error);
    promise.catch(() => {});
    return Object.freeze({ promise, abort: async () => {} });
  }
  const deadlineAt = Date.now() + spec.timeoutMs;
  let read = kernel.reads.get(spec.url);
  if (read === undefined || read.settled || read.cancelled) {
    read = createRead(spec, deadlineAt);
    kernel.reads.set(spec.url, read);
    const forget = () => { if (kernel.reads.get(spec.url) === read) kernel.reads.delete(spec.url); };
    read.promise.then(forget, forget);
  }
  return makeHandle(read, deadlineAt);
}

/**
 * Warm-session read: the same contract as startFirefoxRead, as a promise.
 * Reputation accrues across calls exactly as it does for the Chrome kernel's
 * long-lived owner.
 */
export function readThroughFirefoxKernelWarm(...args) {
  return startFirefoxRead(...args).promise;
}

/**
 * One cold, isolated read: its own browser and a fresh device generated for
 * this host (no jar), the same one-deadline settle, the browser closed before
 * the promise settles. An escalation read, not a session.
 */
export async function readThroughFirefoxKernel(input) {
  if (arguments.length !== 1) fail('firefox_lane_input_invalid', 'one exact lane input is required');
  const { url, proxyServer, timeoutMs, hostProfile } = validateLaneInput(input);
  const deadlineAt = Date.now() + timeoutMs;
  const expired = () => laneError('firefox_lane_deadline', `the cold read did not finish within ${timeoutMs} ms`);
  const host = hostProfile ?? hostInUse();
  const read = { deadlineAt, stage: 'launch', page: null, entry: null, cancelled: null, crashed: false };
  let browser = null;
  let net = null;
  try {
    const identity = await until(generateDevice({ host, proxyServer }), deadlineAt, expired);
    browser = await launchBrowser(launchSpec(identity, host, proxyServer), deadlineAt);
    const context = await until(browser.newContext(), deadlineAt, expired);
    const page = await until(context.newPage(), deadlineAt, expired);
    read.page = page;
    net = watchNetwork(page);
    read.stage = 'navigate';
    const response = await until(page.goto(url, { waitUntil: 'domcontentloaded',
      timeout: Math.max(1, deadlineAt - Date.now()) }), deadlineAt, expired);
    read.stage = 'settle';
    const observation = await settleSurface(page, { deadlineAt, net, read });
    return outcomeOf({ url, observation, identity, guardSuppressed: net.guardSuppressed,
      status: net.mainStatus ?? (typeof response?.status === 'function' ? response.status() : null) });
  } catch (error) {
    throw classify(error, read);
  } finally {
    net?.dispose();
    await closeQuietly(browser);
  }
}

/**
 * One bounded read on a page the caller owns (the identity kernel's, on an
 * account's own profile): navigate when `url` is given, else read the page
 * where it stands, then settle on the page's own words exactly as a lane read
 * does, within ONE deadline (timeoutMs, clamped as a lane read's). The page is
 * never closed here; `device` ({ fingerprintHash }) names who presented it.
 */
async function readFirefoxPageOnce(page, { url, timeoutMs, device = null } = {}) {
  if (typeof page?.evaluate !== 'function') fail('firefox_lane_input_invalid', 'a page is required');
  if (url !== undefined && (typeof url !== 'string' || !/^https:\/\/[a-z0-9.-]+/iu.test(url))) {
    fail('firefox_lane_url_invalid', 'the firefox lane serves exact https urls only');
  }
  const bound = clamp(timeoutMs, READ_TIMEOUT);
  const deadlineAt = Date.now() + bound;
  const expired = () => laneError('firefox_lane_deadline', `the read did not finish within ${bound} ms`);
  const read = { deadlineAt, stage: url === undefined ? 'settle' : 'navigate', page, entry: null, cancelled: null,
    crashed: false };
  const crashed = () => { read.crashed = true; };
  page.on?.('crash', crashed);
  const net = watchNetwork(page);
  try {
    let response = null;
    if (url !== undefined) {
      response = await until(page.goto(url, { waitUntil: 'domcontentloaded',
        timeout: Math.max(1, deadlineAt - Date.now()) }), deadlineAt, expired);
      read.stage = 'settle';
    }
    const observation = await settleSurface(page, { deadlineAt, net, read });
    return outcomeOf({ url: url ?? observation.finalUrl, observation, identity: device, guardSuppressed: net.guardSuppressed,
      status: net.mainStatus ?? (typeof response?.status === 'function' ? response.status() : null) });
  } catch (error) {
    throw classify(error, read);
  } finally {
    net.dispose();
    page.off?.('crash', crashed);
  }
}

// A page that ANSWERS with nothing readable — the measured first-visit
// interstitial class (booking's ?chal_t=, tripadvisor's empty landing: 200 OK,
// zero characters, every later visit full) — gets exactly one human-style
// reload before the read settles; a navigation that dies with the browser's
// abort error (the measured NS_ERROR_ABORT class, non-reproducing across
// paired runs) gets exactly one re-navigation. One retry, never two; the
// retry's own failure leaves the original outcome or error in place.
export async function readFirefoxPage(page, { url, timeoutMs, device = null } = {}) {
  try {
    const outcome = await readFirefoxPageOnce(page, { url, timeoutMs, device });
    if (url !== undefined && outcome.status === 200 && outcome.text === '') {
      try {
        await page.reload({ waitUntil: 'domcontentloaded', timeout: Math.max(1, clamp(timeoutMs, READ_TIMEOUT)) });
      } catch { /* the reload is best-effort; the original outcome stands */ }
      const retried = await readFirefoxPageOnce(page, { timeoutMs, device }).catch(() => null);
      if (retried !== null && retried.text !== '') return { ...retried, url };
    }
    return outcome;
  } catch (error) {
    if (url !== undefined && /(?:NS_ERROR_ABORT|ERR_ABORTED)/u.test(String(error?.message ?? ''))) {
      const retried = await readFirefoxPageOnce(page, { url, timeoutMs, device }).catch(() => null);
      if (retried !== null) return retried;
    }
    throw error;
  }
}

// --- the supervised browser, lent -------------------------------------------------------
/**
 * A page on the kernel's shared context (the broker's sign-in uses this): the
 * page is the caller's, the browser stays the kernel's. saveJar() writes the
 * shared context's cookies into this device's jar and resolves to its size.
 */
export async function openFirefoxKernelPage(input) {
  const { proxyServer, persistPath, timeoutMs, hostProfile } = validateAcquireInput(input);
  const deadlineAt = Date.now() + timeoutMs;
  const entry = await acquireKernel({ proxyServer, persistPath, hostProfile, deadlineAt });
  const page = await until(entry.context.newPage(), deadlineAt,
    () => laneError('firefox_lane_deadline', 'the Firefox kernel did not open a page in time'));
  kernel.pages.add(page);
  page.once('close', () => kernel.pages.delete(page));
  return Object.freeze({
    page,
    generation: entry.generation,
    identity: entry.identity.fingerprintHash,
    saveJar: ({ durable = false } = {}) => saveJarFrom(entry.context, entry.held, entry.identity, { durable }),
    close: () => closePage(page),
  });
}

/**
 * A BrowserContext of the caller's own on the supervised browser — for a flow
 * runtime that drives the Firefox kernel. Launch, single-flight, health and
 * relaunch stay here; the context carries this device's jar, and saveJar()
 * writes what the caller's flow earned back into it. close() saves, then closes
 * the context (never the browser).
 */
export async function acquireFirefoxKernelContext(input = {}) {
  const { proxyServer, persistPath, timeoutMs, hostProfile, contextOptions } = validateAcquireInput(input);
  const deadlineAt = Date.now() + timeoutMs;
  const expired = () => laneError('firefox_lane_deadline', 'the Firefox kernel did not open a context in time');
  const entry = await acquireKernel({ proxyServer, persistPath, hostProfile, deadlineAt });
  const context = await until(entry.browser.newContext({ ...(contextOptions ?? {}) }), deadlineAt, expired);
  const held = await restoreJar(context, entry.identity, deadlineAt);
  const lease = { browser: entry.browser };
  kernel.leases.add(lease);
  let released = false;
  const saveJar = ({ durable = false } = {}) => saveJarFrom(context, held, entry.identity, { durable });
  lease.saveJar = saveJar;
  context.once?.('close', () => kernel.leases.delete(lease));
  const close = async ({ timeoutMs: closeMs = CLOSE_DEFAULT_MS } = {}) => {
    if (released) return;
    released = true;
    await until(saveJar({ durable: true }), Date.now() + closeMs, () => null).catch(() => null);
    kernel.leases.delete(lease);
    await until(Promise.resolve().then(() => context.close()), Date.now() + closeMs, () => null).catch(() => {});
  };
  return Object.freeze({
    browser: entry.browser, context, generation: entry.generation, identity: entry.identity.fingerprintHash,
    saveJar, close,
  });
}

/**
 * Save every jar the kernel holds (durably), then close the browser, all within
 * timeoutMs. Reads in flight end as disconnected; the next caller relaunches.
 */
export async function closeWarmFirefox({ timeoutMs = CLOSE_DEFAULT_MS } = {}) {
  const started = Date.now();
  const deadlineAt = started + clamp(timeoutMs, { min: 50, max: 30_000, fallback: CLOSE_DEFAULT_MS });
  kernel.epoch += 1;
  const run = (async () => {
    if (kernel.launching !== null) await until(kernel.launching.catch(() => null), deadlineAt, () => null).catch(() => null);
    const browser = kernel.browser;
    if (browser === null) {
      setState('idle');
      return { closed: false, saved: false };
    }
    const shared = saveJarFrom(kernel.context, kernel.held, kernel.identity, { durable: true });
    const lent = [...kernel.leases].filter(lease => lease.browser === browser)
      .map(lease => lease.saveJar({ durable: true }));
    const saved = await until(Promise.allSettled([shared, ...lent]), deadlineAt, () => null)
      .then(results => results[0].status === 'fulfilled' && results[0].value !== null, () => false);
    resetWarmFirefox(browser, 'closed');
    const closed = await until(Promise.resolve().then(() => browser.close()), deadlineAt, () => null)
      .then(() => true, () => false);
    return { closed, saved };
  })();
  kernel.closing = run;
  try {
    return Object.freeze({ ...(await run), ms: Date.now() - started });
  } finally {
    if (kernel.closing === run) kernel.closing = null;
  }
}
