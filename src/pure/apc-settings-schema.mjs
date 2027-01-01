// Shared settings validators. Pure: no state, environment or I/O.
import path from 'node:path';
import { challengePolicy } from './challenge-view.mjs';
import { WINDOW_GROW_DEFAULT } from './window-grow.mjs';
import { ENTRY_HINTS_CHOICES, ENTRY_HINTS_DEFAULTS, entryHintsWaitValid } from './entry-hints.mjs';
import { STEALTH_MODES } from './stealth.mjs';
// TypeSafe's public System One address: the Fast-mode chooser's endpoint when the person sets none (a key alone is
// enough); engine.fast.url overrides it for a proxy. Infrastructure the engine calls, admitted in SITE_SCAN_ALLOW.
export const TYPESAFE_SYSTEM_ONE_URL = 'https://api.typesafe.ai/v1/systemone';
// GEARS36: one saved key selects the default chooser endpoint; no key bytes leave the reader.
export const OPENROUTER_SYSTEM_ONE_URL = 'https://openrouter.ai/api/v1/systemone';
export const OPENROUTER_KEY_PREFIX = 'sk-or-v1-';
// GEARS36 (Sol r8): a model id as providers write it — vendor/name or a bare name; letters, digits and . _ : ~ - only; one slash at most;
// at most 128 characters. Anything else (empty, a URL, a path, spaces) is not an id and never reaches a fact, a reply or a receipt.
const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:~-]*(?:\/[A-Za-z0-9][A-Za-z0-9._:~-]*)?$/u;
export function modelIdOf(value) {
  return typeof value === 'string' && value.length <= 128 && MODEL_ID.test(value) ? value : null;
}
// APC Cloud: Protocolis's own server, the default for engine.apcCloud.url (the API key lives in a 0600 file).
export const APC_CLOUD_URL = 'https://app.protocolis.co';

export const APC_SETTINGS_SCHEMA = 'apc-settings.v1';
export const APC_REPLAY_SCHEMA = 'apc-replay.v1';
export const APC_REPLAY_MODES = Object.freeze(['off', 'on-request', 'always']);
// ADAPTIVE30: engine.replies; the first is the default (absent means it).
export const REPLIES_MODES = Object.freeze(['full', 'adaptive']);
// COOKIES (owner, 15 Nov 2026): what the engine does with a cookie-consent banner on its own. The first is the default (absent
// means it): leave it to the agent (or the person instructing it), as before; accept all; or reject all (a site keeps only the
// cookies it needs to work). Low stakes, so an agent may change it as the person may.
export const COOKIE_BANNER_MODES = Object.freeze(['agent', 'accept', 'reject']);
// BROWSERFILL (owner, 15 Nov 2026): who fills a released card on Chromium. The first is the default (absent means it): the
// broker's own fill, as before; auto, the browser's own autofill where it can (the engine's otherwise); browser, the
// browser's only. The broker keeps custody either way (src/apc-broker-native-autofill.mjs).
export const CARD_FILL_MODES = Object.freeze(['engine', 'auto', 'browser']);

// ADDRESSSAVE (owner, 16 Nov 2026): what the broker does with an address, email or phone the agent typed into a form once
// that form submits. The first is the default (absent means it): save it into the vault; ask, a pending row the person
// accepts; off, nothing. Never a card or a bank account. An agent may change it as the person may.
export const ADDRESS_SAVE_MODES = Object.freeze(['auto', 'ask', 'off']);
// PASSKEYCAPTURE0108 (owner, 28 Nov 2026): whether the broker makes its own passkey for a site when the page offers one,
// on its own (automatic), or only when an agent asks for it (on-request, the default: absent means it). An agent may
// change it as the person may. What any registration then asks of the person is the transfer gate's, unchanged.
export const PASSKEY_CAPTURE_MODES = Object.freeze(['on-request', 'automatic']);

// This is the validator's key vocabulary, not a second policy allowlist.
// Catalogue coverage tests walk it; adding a validator key requires classification.
export const SETTINGS_FIELDS = Object.freeze({
  settings: ['schema', 'engine', 'broker', 'siteAccounts'],
  engine: ['idleTimeoutMs', 'claimIdleMs', 'useOpenSession', 'stateRoot', 'knowledgeRoot', 'agentModel', 'taskDone', 'handoff', 'challenge', 'signIn', 'sites', 'keepAwake', 'keepAwakeExcept', 'closeAfterMs', 'siteKnowledge', 'accountLane', 'presentation', 'verification', 'fast', 'agentMode', 'apcCloud', 'proxy', 'replies', 'browser', 'cookieBanners', 'cardFill', 'entryHints', 'stealth', 'captchaVision'],
  broker: ['transferMode', 'paymentMode', 'paymentSiteCheck', 'agentImport', 'siteBinding', 'pinSalt', 'pinHash', 'pinEnabled', 'classifier', 'sobrietyPolicy', 'sobrietyEscalation', 'oauth', 'addressSave', 'passkeyCapture'],
  // OAUTH16 (16 Nov 2026): per provider, the account sign-in offers lead with (an identityId) and whether, when the agent's
  // user asked to log in, the agent signs in with it without asking (use) or suggests it and asks (ask, the default).
  'broker.oauth': ['google', 'microsoft', 'github'],
  'broker.oauth.google': ['default', 'mode'], 'broker.oauth.microsoft': ['default', 'mode'], 'broker.oauth.github': ['default', 'mode'],
  'engine.taskDone': ['items', 'checkedFinish'], 'engine.challenge': ['person', 'enabled', 'methods', 'window', 'autoSolve'], 'engine.signIn': ['person', 'rememberDevice'],
  'engine.siteKnowledge': ['remember', 'use'],
  'engine.accountLane': ['eval'],
  // ENTRYHINTS1112 (ruling 215): a site's map for agents; each key's values in src/pure/entry-hints.mjs.
  'engine.entryHints': ['enabled', 'outside', 'landing', 'probe', 'shared', 'signInRebuild', 'waitMs'],
  // UF24 LEAN (25 Oct 2026): what the engine does beyond the step itself, each "on" or "off" (absent: on) — the arrival
  // motion on an origin's first page, and the settle waits before a read. The person's to turn off (a measurement, an
  // internal application); an agent cannot.
  // WINDOWGROW (16 Nov 2026): windowGrow is "off", "run" or "all"; absent is the default, WINDOW_GROW_DEFAULT
  // (src/pure/window-grow.mjs; src/pure/window-grow.spec.md).
  'engine.presentation': ['arrivalMotion', 'taskLinks', 'navigationRanker', 'windowGrow'], 'engine.verification': ['settleWaits'],
  // ADAPTIVE30 (31 Oct 2026): engine.replies is one word, "full" (absent: the default) or "adaptive" (a heavy page's
  // read text and long lists compact, each with a pointer to the rest; an eval's long data runs elided).
  // UF24 (25 Oct 2026): fast mode from the person's settings — mode standard | fast | ultrafast (absent: fast while a
  // TypeSafe key is set, else standard), the chooser's endpoint and model name. The key itself lives in a file beside the settings.
  'engine.fast': ['mode', 'url', 'model', 'handbackModel'],
  'engine.agentMode': ['enabled', 'model'],
  'engine.apcCloud': ['url', 'use'],
  'engine.proxy': ['enabled', 'server', 'bypass'],
  // WEBRTCPREF (17 Nov 2026): webrtcPolicy is "proxied" (absent: the default), "all" or "off" (src/browser-kernel-profile-preferences.mjs).
  'engine.browser': ['hostGraphics', 'searchTyping', 'webrtcPolicy'],
  // CAPTCHAVISION1712: the typed-code reader's local vision model. enabled "on" or "off" (absent: off); url a loopback
  // http(s) address of an OpenAI-compatible server on this computer; model its name. The person's; an agent cannot.
  'engine.captchaVision': ['enabled', 'url', 'model'],
  replay: ['schema', 'mode'],
});
// CAPTCHAVISION1712: a picture is only ever sent to this computer.
export function loopbackUrl(value) {
  if (typeof value !== 'string' || !URL.canParse(value)) return false;
  const url = new URL(value);
  return ['http:', 'https:'].includes(url.protocol) && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) && !url.username && !url.password;
}
export const SETTINGS_FILENAME = 'settings.json';
export const PROVIDERS = new Set(['google', 'microsoft', 'github', 'apple']);
export const VAULT_SCOPE_HEX = /^[0-9a-f]{64}$/u;
export const MAX_IDLE_TIMEOUT_MS = 2147483647;
export const MAX_ACCOUNT_ID_LENGTH = 512;
export const MAX_STATE_ROOT_LENGTH = 4096;
export const MAX_ORIGIN_LENGTH = 2048;
export const HTTP_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
export const BROKER_TRANSFER_MODES = new Set(['approval', 'sobriety', 'pin', 'off']);
export const BROKER_POLICY_FIELDS = Object.freeze({
  paymentMode: new Set(['legacy', 'off', 'ask', 'remember', 'pin']),
  // AGENTPAYS01431 (the owner, 4 Dec 2026: "You can add that switch there, but by default, I shouldn't be getting blocked
  // anywhere"): refuse a payment on a lookalike, international or redirecting site. Off unless the person turns it on.
  paymentSiteCheck: new Set(['off', 'on']),
  // Password-file import by an agent is person-enabled by default and can be switched off in Broker settings.
  agentImport: new Set(['on', 'off']),
  sobrietyPolicy: new Set(['model', 'tiered', 'human']),
  sobrietyEscalation: new Set(['model', 'human', 'model-or-human', 'none']),
  // ADDRESSSAVE: a broker word with closed choices, validated and written as these are (no default in the shape below).
  addressSave: new Set(ADDRESS_SAVE_MODES),
  // PASSKEYCAPTURE0108: the same kind of word.
  passkeyCapture: new Set(PASSKEY_CAPTURE_MODES),
});
export const BROKER_POLICY_DEFAULTS = Object.freeze({ sobrietyPolicy: 'tiered', sobrietyEscalation: 'human' });
// OAUTH16: the providers with a default account and mode; absent means no default and ask.
export const OAUTH_DEFAULT_PROVIDERS = Object.freeze(['google', 'microsoft', 'github']);
export const OAUTH_MODES = Object.freeze(['ask', 'use']);
export const OAUTH_PREFERENCE_DEFAULT = Object.freeze({ default: null, mode: 'ask' });
// The broker's own identity id: provider, a dash and 24 lowercase hex characters (identityIdForAccount).
export const oauthIdentityIdValid = (provider, value) => typeof value === 'string'
  && new RegExp(`^${provider}-[0-9a-f]{24}$`, 'u').test(value);
// Every reader takes a provider's preference through this, so absence (the saved file, and the in-memory shape every
// older reader compares) means the default: no default account, mode ask.
export function oauthPreference(settings, provider) {
  const row = settings?.broker?.oauth?.[provider];
  return Object.freeze({ default: row?.default ?? null, mode: OAUTH_MODES.includes(row?.mode) ? row.mode : 'ask' });
}
function validatedOAuth(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw invalid('broker.oauth must be an object of google, microsoft and github');
  const unknown = unexpectedKey('broker.oauth', Object.keys(value), SETTINGS_FIELDS['broker.oauth']);
  if (unknown !== null) throw unknown;
  return Object.freeze(Object.fromEntries(OAUTH_DEFAULT_PROVIDERS.map(provider => {
    const row = value[provider];
    if (row === undefined) return [provider, OAUTH_PREFERENCE_DEFAULT];
    if (row === null || typeof row !== 'object' || Array.isArray(row)) throw invalid(`broker.oauth.${provider} must contain default and mode`);
    const rowUnknown = unexpectedKey(`broker.oauth.${provider}`, Object.keys(row), SETTINGS_FIELDS[`broker.oauth.${provider}`]);
    if (rowUnknown !== null) throw rowUnknown;
    const chosen = row.default ?? null;
    if (chosen !== null && !oauthIdentityIdValid(provider, chosen)) {
      throw invalid(`broker.oauth.${provider}.default must be null or a ${provider} identityId (${provider}- and 24 hex characters)`);
    }
    const mode = row.mode ?? 'ask';
    if (!OAUTH_MODES.includes(mode)) throw invalid(`broker.oauth.${provider}.mode must be ask or use`);
    return [provider, Object.freeze({ default: chosen, mode })];
  })));
}
export const LEGACY_CLASSIFIER_IGNORED_WARNING = 'APC broker: legacy classifier setting ignored; local classifiers are no longer supported.';
export const PIN_SALT_HEX = /^[0-9a-f]{32}$/u;
export const PIN_HASH_HEX = /^[0-9a-f]{64}$/u;
export const FOUR_DIGIT_PIN = /^\d{4}$/u;
export const PIN_SCRYPT_OPTIONS = Object.freeze({ N: 16_384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });

// Site binding off treats agent-created and person-created entries alike under the
// configured transfer gate. A person-set per-entry site lock restricts either mode.
export const defaultBrokerSettings = () => ({
  transferMode: 'sobriety', siteBinding: false, pinSalt: null, pinHash: null,
  ...BROKER_POLICY_DEFAULTS,
});

export class ApcSettingsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApcSettingsError';
    this.code = code;
  }
}

export const invalid = message => new ApcSettingsError('apc_settings_invalid', message);
export const busy = message => new ApcSettingsError('apc_settings_busy', message);
export const brief = (value, limit = 160) => {
  const text = typeof value === 'string' ? value : String(value);
  return text.length <= limit ? text : `${text.slice(0, limit)}…`;
};

export const pathTools = platform => (platform === 'win32' ? path.win32 : path.posix);

export const isAbsolutePathValue = value =>
  path.isAbsolute(value);

export const unexpectedKey = (scope, keys, allowed) => {
  const key = keys.find(key => !allowed.includes(key));
  return key === undefined ? null : invalid(`unexpected ${scope} field: ${brief(key)}`);
};

export function defaultApcSettings() {
  return {
    schema: APC_SETTINGS_SCHEMA,
    engine: { idleTimeoutMs: 21_600_000, stateRoot: null },
    broker: defaultBrokerSettings(),
    siteAccounts: [],
  };
}

export function canonicalSiteOrigin(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_ORIGIN_LENGTH) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username !== '' || url.password !== '') return null;
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.hostname === '') return null;
  if (url.protocol === 'http:' && !HTTP_LOOPBACK_HOSTS.has(url.hostname)) return null;
  const origin = url.origin;
  if (origin === 'null') return null;
  return origin;
}

export function normalizeSiteOrigin(value) {
  const origin = canonicalSiteOrigin(value);
  if (origin === null) {
    throw invalid(`not a canonical https (or loopback http) web origin: ${brief(value)}`);
  }
  return origin;
}

export function validatedEngine(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw invalid('settings must be a JSON object');
  }
  if (value.schema !== APC_SETTINGS_SCHEMA) {
    throw invalid(`unknown settings schema: ${brief(value.schema)}`);
  }
  const { engine } = value;
  if (engine === null || typeof engine !== 'object' || Array.isArray(engine)) {
    throw invalid('engine must be an object');
  }
  const engineKeys = Object.keys(engine);
  const allowed = SETTINGS_FIELDS.engine;
  const engineUnknown = unexpectedKey('engine settings', engineKeys, allowed);
  if (engineUnknown !== null) throw engineUnknown;
  if (!Object.hasOwn(engine, 'idleTimeoutMs') || !Object.hasOwn(engine, 'stateRoot')) {
    throw invalid('engine must contain exactly idleTimeoutMs and stateRoot');
  }
  const { idleTimeoutMs, stateRoot, claimIdleMs, useOpenSession } = engine;
  if (useOpenSession !== undefined && typeof useOpenSession !== 'boolean') {
    throw invalid('engine.useOpenSession must be true or false');
  }
  if (claimIdleMs !== undefined && (!Number.isSafeInteger(claimIdleMs) || claimIdleMs < 60_000 || claimIdleMs > 3_600_000)) {
    throw invalid('engine.claimIdleMs must be between 1 and 60 minutes in milliseconds');
  }
  if (idleTimeoutMs !== null
      && (typeof idleTimeoutMs !== 'number'
        || !Number.isSafeInteger(idleTimeoutMs)
        || idleTimeoutMs <= 0
        || idleTimeoutMs > MAX_IDLE_TIMEOUT_MS)) {
    throw invalid('engine.idleTimeoutMs must be null or a positive safe integer <= 2147483647');
  }
  if (stateRoot !== null
      && (typeof stateRoot !== 'string'
        || stateRoot.length === 0
        || stateRoot.length > MAX_STATE_ROOT_LENGTH
        || /\u0000/u.test(stateRoot)
        || !isAbsolutePathValue(stateRoot))) {
    throw invalid('engine.stateRoot must be null or an absolute path');
  }
  // KNOWLEDGE32: optional, absent by default; where the engine keeps what it learns. Null clears it (compactSettings).
  const { knowledgeRoot } = engine;
  if (knowledgeRoot !== undefined && knowledgeRoot !== null
      && (typeof knowledgeRoot !== 'string'
        || knowledgeRoot.length === 0
        || knowledgeRoot.length > MAX_STATE_ROOT_LENGTH
        || /\u0000/u.test(knowledgeRoot)
        || !isAbsolutePathValue(knowledgeRoot))) {
    throw invalid('engine.knowledgeRoot must be null or an absolute path');
  }
  const siteKnowledge = engine.siteKnowledge;
  if (siteKnowledge !== undefined && (!siteKnowledge || typeof siteKnowledge !== 'object' || Array.isArray(siteKnowledge)
    || Object.keys(siteKnowledge).some(key => !SETTINGS_FIELDS['engine.siteKnowledge'].includes(key) || typeof siteKnowledge[key] !== 'boolean'))) {
    throw invalid('engine.siteKnowledge takes remember and use booleans');
  }
  // ACCTEVAL (23 Oct 2026): `eval` on an account's signed-in page (identityId).
  // It is on unless the person turns it off: an eval there runs the caller's
  // JavaScript in the page and so can read that page's non-httpOnly cookies
  // and storage, which no other account-lane op can. Absence means on.
  const accountLane = engine.accountLane;
  if (accountLane !== undefined && (!accountLane || typeof accountLane !== 'object' || Array.isArray(accountLane)
    || Object.keys(accountLane).some(key => !SETTINGS_FIELDS['engine.accountLane'].includes(key))
    || !Object.hasOwn(accountLane, 'eval') || !['on', 'off'].includes(accountLane.eval))) {
    throw invalid('engine.accountLane.eval must be "on" or "off"');
  }
  // ENTRYHINTS1112: each key one of its own words; waitMs a whole number of milliseconds.
  const entryHints = engine.entryHints;
  if (entryHints !== undefined && (!entryHints || typeof entryHints !== 'object' || Array.isArray(entryHints)
    || Object.keys(entryHints).some(key => !SETTINGS_FIELDS['engine.entryHints'].includes(key))
    || Object.entries(entryHints).some(([key, value]) => (key === 'waitMs' ? !entryHintsWaitValid(value) : !ENTRY_HINTS_CHOICES[key].includes(value))))) {
    throw invalid(`engine.entryHints takes ${Object.entries(ENTRY_HINTS_CHOICES).map(([key, values]) => `${key} (${values.join(', ')})`).join(', ')} and waitMs (0 to 2000)`);
  }
  const switches = {};
  for (const group of ['presentation', 'verification']) {
    const value = engine[group];
    if (value === undefined) continue;
    if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).some(key => !SETTINGS_FIELDS[`engine.${group}`].includes(key))
      || Object.entries(value).some(([key, v]) => !(group === 'verification' ? ['auto', 'on', 'off']
        : key === 'navigationRanker' ? ['off', 'model2vec'] : key === 'windowGrow' ? ['off', 'run', 'all'] : ['on', 'off']).includes(v))) {
      throw invalid(`engine.${group} takes ${SETTINGS_FIELDS[`engine.${group}`].join(', ')}, each "on" or "off"${group === 'verification' ? ', or "auto"' : ''}`);
    }
    switches[group] = Object.freeze({ ...value });
  }
  const replies = engine.replies;
  if (replies !== undefined && !REPLIES_MODES.includes(replies)) {
    throw invalid('engine.replies must be "full" or "adaptive"');
  }
  // STEALTHSWITCH1612: engine.stealth is "on" (absent: the default) or "off" (src/pure/stealth.mjs).
  const stealth = engine.stealth;
  if (stealth !== undefined && !STEALTH_MODES.includes(stealth)) {
    throw invalid('engine.stealth must be "on" or "off"');
  }
  const cookieBanners = engine.cookieBanners;
  if (cookieBanners !== undefined && !COOKIE_BANNER_MODES.includes(cookieBanners)) {
    throw invalid('engine.cookieBanners must be "agent", "accept" or "reject"');
  }
  const cardFill = engine.cardFill;
  if (cardFill !== undefined && !CARD_FILL_MODES.includes(cardFill)) {
    throw invalid('engine.cardFill must be "engine", "auto" or "browser"');
  }
  const fast = engine.fast;
  if (fast !== undefined) {
    const text = (v, max) => v === null || v === undefined || (typeof v === 'string' && v.trim() !== '' && v.length <= max && !/[\u0000-\u001f]/u.test(v));
    if (!fast || typeof fast !== 'object' || Array.isArray(fast) || Object.keys(fast).some(key => !SETTINGS_FIELDS['engine.fast'].includes(key))
      || (fast.mode !== undefined && !['standard', 'off', 'fast', 'ultrafast', 'lean'].includes(fast.mode))
      || !text(fast.url, 512) || (typeof fast.url === 'string' && !/^https?:\/\/\S+$/u.test(fast.url)) || !text(fast.model, 128) || (fast.handbackModel !== undefined && fast.handbackModel !== null && modelIdOf(fast.handbackModel) === null)) {
      throw invalid('engine.fast takes mode (standard, fast, ultrafast or lean), url (an http(s) address), model (a name) and handbackModel (a model id such as vendor/name)');
    }
  }
  const captchaVision = engine.captchaVision;
  if (captchaVision !== undefined) {
    const text = (v, max) => v === null || v === undefined || (typeof v === 'string' && v.trim() !== '' && v.length <= max && !/[\u0000-\u001f]/u.test(v));
    if (!captchaVision || typeof captchaVision !== 'object' || Array.isArray(captchaVision)
      || Object.keys(captchaVision).some(key => !SETTINGS_FIELDS['engine.captchaVision'].includes(key))
      || ![undefined, 'on', 'off'].includes(captchaVision.enabled) || !text(captchaVision.url, 512) || !text(captchaVision.model, 128)
      || (typeof captchaVision.url === 'string' && !loopbackUrl(captchaVision.url))) {
      throw invalid('engine.captchaVision takes enabled (on or off), url (a loopback http(s) address on this computer) and model (a name)');
    }
  }
  const agentMode = engine.agentMode;
  if (agentMode !== undefined) {
    const text = v => v === null || v === undefined || (typeof v === 'string' && v.trim() !== '' && v.length <= 128 && !/[\u0000-\u001f]/u.test(v));
    if (!agentMode || typeof agentMode !== 'object' || Array.isArray(agentMode)
      || Object.keys(agentMode).some(key => !SETTINGS_FIELDS['engine.agentMode'].includes(key))
      || ![undefined, 'on', 'off'].includes(agentMode.enabled) || (agentMode.model !== undefined && agentMode.model !== null && modelIdOf(agentMode.model) === null)) {
      throw invalid('engine.agentMode takes enabled (on or off) and model (a model id such as vendor/name)');
    }
  }
  const browser = engine.browser;
  if (browser !== undefined && (!browser || typeof browser !== 'object' || Array.isArray(browser)
    || Object.entries(browser).some(([key, value]) => !SETTINGS_FIELDS['engine.browser'].includes(key)
      || (key === 'hostGraphics' ? !['on', 'fake', 'off'].includes(value) : key === 'webrtcPolicy' ? !['proxied', 'all', 'off'].includes(value)
        : !['on', 'off'].includes(value))))) {
    throw invalid('engine.browser takes hostGraphics (on, fake or off), searchTyping (on or off) and webrtcPolicy (proxied, all or off)');
  }
  const proxy = engine.proxy;
  if (proxy !== undefined) {
    const server = value => {
      if (value === null || value === undefined) return true;
      if (typeof value !== 'string' || value.length > 2048 || /[\s\u0000-\u001f]/u.test(value)) return false;
      const match = /^(?:(http|https|socks5):\/\/)?(\[[0-9a-f:]+\]|[a-z0-9_.-]+):(\d{1,5})$/iu.exec(value);
      if (!match || Number(match[3]) < 1 || Number(match[3]) > 65535) return false;
      try { const url = new URL(value.includes('://') ? value : `http://${value}`); return Boolean(url.hostname); } catch { return false; }
    };
    const bypass = value => value === null || value === undefined || (typeof value === 'string' && value.length <= 4096
      && value.split(',').every(part => /^(?:\*|(?:\*\.)?\.?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*|\[[0-9a-f:]+\])$/iu.test(part.trim())));
    if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy) || Object.keys(proxy).some(key => !SETTINGS_FIELDS['engine.proxy'].includes(key))
      || ![undefined, 'on', 'off'].includes(proxy.enabled) || !server(proxy.server) || !bypass(proxy.bypass)) {
      throw invalid('engine.proxy takes enabled (on or off), server (HTTP, HTTPS or SOCKS5 host:port without credentials) and bypass (comma-separated host patterns)');
    }
  }
  const apcCloud = engine.apcCloud;
  if (apcCloud !== undefined) {
    // An HTTPS origin (loopback HTTP for development), no path, query or credentials; null resets to APC_CLOUD_URL.
    const origin = v => v === null || v === undefined || (typeof v === 'string' && v.length <= 512
      && (/^https:\/\/[^/\s?#@]+\/?$/u.test(v) || /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d{1,5})?\/?$/u.test(v)));
    // use: where agents' page commands go — 'local' (this computer, the default) or 'cloud' (the APC Cloud server).
    if (!apcCloud || typeof apcCloud !== 'object' || Array.isArray(apcCloud) || Object.keys(apcCloud).some(key => !['url', 'use'].includes(key)) || !origin(apcCloud.url)
      || ![undefined, null, 'local', 'cloud'].includes(apcCloud.use))
      throw invalid('engine.apcCloud takes url (an https origin, such as https://platform.protocolis.co) and use (local or cloud)');
  }
  const closeAfterMs = engine.closeAfterMs;
  if (closeAfterMs !== undefined && closeAfterMs !== null
    && (!Number.isSafeInteger(closeAfterMs) || closeAfterMs <= 0 || closeAfterMs > MAX_IDLE_TIMEOUT_MS)) {
    throw invalid('engine.closeAfterMs must be null or a positive safe integer <= 2147483647');
  }
  // Optional per-user scalar or host-family map; no schema bump. Preserve
  // absence so undeclared writes remain byte-identical to main. A host's null
  // value explicitly abstains rather than falling through to the default.
  const hasModel = Object.hasOwn(engine, 'agentModel');
  const rawModel = hasModel ? engine.agentModel : null;
  const normalizeModel = value => {
    if (value !== null && (typeof value !== 'string' || value.length > 256 || /[\u0000-\u001f\u007f]/u.test(value))) {
      throw invalid('engine.agentModel values must be null or strings of at most 256 characters without controls');
    }
    return typeof value === 'string' ? value.trim() || null : null;
  };
  let agentModel;
  if (rawModel !== null && typeof rawModel === 'object' && !Array.isArray(rawModel)) {
    const hostFamilies = ['default', 'claude-code', 'codex', 'opencode', 'hermes', 'goose', 'gemini-cli', 'cursor', 'apc-harness'];
    if (Object.keys(rawModel).some(key => !hostFamilies.includes(key))) {
      throw invalid('engine.agentModel map keys must be host families or default');
    }
    agentModel = Object.freeze(Object.fromEntries(Object.entries(rawModel).map(([host, model]) => [host, normalizeModel(model)])));
  } else {
    agentModel = normalizeModel(rawModel);
  }
  const taskDone = engine.taskDone;
  if (taskDone !== undefined && (!taskDone || typeof taskDone !== 'object' || Array.isArray(taskDone)
    || Object.keys(taskDone).some(k => !SETTINGS_FIELDS['engine.taskDone'].includes(k)) || !Object.hasOwn(taskDone, 'items')
    || !['full', 'fixes', 'names'].includes(taskDone.items)
    || (Object.hasOwn(taskDone, 'checkedFinish') && !['off', 'on'].includes(taskDone.checkedFinish)))) {
    // There is no on/off or registry setting: a host that binds a task gets the feature. A file
    // that still states mode or registry is refused rather than read as something it no longer says.
    // `checkedFinish` is retired (14 Oct 2026: tier 3's default check always runs, measured on vs off
    // the same day); a file that still states it loads with the key dropped, since several readers
    // load this file at start without a catch.
    throw invalid('engine.taskDone states only items full/fixes/names; mode and registry are not settings (remove them)');
  }
  // A visible handoff for a local machine (D-526): "local" runs the session's
  // browser headed but minimized until `challenge show`; absent or "off", headless.
  const handoff = engine.handoff;
  if (handoff !== undefined && !['off', 'local'].includes(handoff)) {
    throw invalid('engine.handoff must be "off" or "local"');
  }
  const challenge = engine.challenge;
  let validatedChallenge;
  if (challenge !== undefined) {
    if (!challenge || typeof challenge !== 'object' || Array.isArray(challenge)) {
      throw invalid('engine.challenge must be a verification help object');
    }
    try {
      const policy = challengePolicy(challenge);
      // Reads must preserve legacy values. An explicit settings save replaces the
      // whole challenge object; canonical off retains its remembered methods.
      // CAPTCHASOLVER: the solver's own switch survives the legacy migration.
      validatedChallenge = Object.hasOwn(challenge, 'person')
        ? Object.freeze({ person: challenge.person,
          ...(Object.hasOwn(challenge, 'autoSolve') ? { autoSolve: challenge.autoSolve } : {}) })
        : policy;
    } catch (error) { throw invalid(`engine.challenge: ${error.message}`); }
  }
  // TIGHTEN20 A: absence is preserved; the reply preference defaults to agent.
  // D2 (SIGNINLANE01419): the group holds `person` and/or `rememberDevice` (a strict boolean; absent means on). An empty
  // group, any other key or shape, or a person other than agent/window is refused with the person message as before.
  const signIn = engine.signIn;
  if (signIn !== undefined) {
    const shaped = signIn && typeof signIn === 'object' && !Array.isArray(signIn) && Object.keys(signIn).length > 0
      && Object.keys(signIn).every(key => SETTINGS_FIELDS['engine.signIn'].includes(key))
      && (!Object.hasOwn(signIn, 'person') || ['agent', 'window'].includes(signIn.person))
      && (Object.hasOwn(signIn, 'person') || Object.hasOwn(signIn, 'rememberDevice'));
    if (!shaped) throw invalid('engine.signIn.person must be "agent" or "window"');
    if (Object.hasOwn(signIn, 'rememberDevice') && typeof signIn.rememberDevice !== 'boolean') {
      throw invalid('engine.signIn.rememberDevice must be true or false');
    }
  }
  // TIGHTEN20 B: use exactly the same canonical-origin contract as siteAccounts.
  const keepAwake = engine.keepAwake;
  if (keepAwake !== undefined && keepAwake !== null && !['off', '1h', '4h', 'until-closed'].includes(keepAwake)) {
    throw invalid('engine.keepAwake must be off, 1h, 4h or until-closed');
  }
  const keepAwakeExcept = engine.keepAwakeExcept;
  if (keepAwakeExcept !== undefined && keepAwakeExcept !== null) {
    if (!Array.isArray(keepAwakeExcept)) throw invalid('engine.keepAwakeExcept must be an array of canonical web origins');
    const seen = new Set();
    for (const origin of keepAwakeExcept) {
      if (typeof origin !== 'string' || canonicalSiteOrigin(origin) !== origin || seen.has(origin)) throw invalid('engine.keepAwakeExcept must contain unique canonical web origins');
      seen.add(origin);
    }
  }
  const sites = engine.sites;
  if (sites !== undefined) {
    if (!Array.isArray(sites)) throw invalid('engine.sites must be an array');
    const seen = new Set();
    for (const row of sites) {
      if (!row || typeof row !== 'object' || Array.isArray(row)
        || Object.keys(row).some(key => !['origin', 'idle', 'closeAfter'].includes(key))
        || !Object.hasOwn(row, 'origin') || (!Object.hasOwn(row, 'idle') && !Object.hasOwn(row, 'closeAfter'))) {
        throw invalid('engine.sites rows must contain origin and idle or closeAfter (or both)');
      }
      if (typeof row.origin !== 'string' || canonicalSiteOrigin(row.origin) !== row.origin) {
        throw invalid('engine.sites origin must be a canonical web origin');
      }
      if (Object.hasOwn(row, 'idle') && row.idle !== 'keep' && (!Number.isSafeInteger(row.idle) || row.idle <= 0)) {
        throw invalid('engine.sites idle must be "keep" or a positive safe integer ms');
      }
      if (Object.hasOwn(row, 'closeAfter') && row.closeAfter !== null
        && (!Number.isSafeInteger(row.closeAfter) || row.closeAfter <= 0 || row.closeAfter > MAX_IDLE_TIMEOUT_MS)) {
        throw invalid('engine.sites closeAfter must be null or a positive safe integer ms <= 2147483647');
      }
      if (seen.has(row.origin)) throw invalid('duplicate engine.sites origin');
      seen.add(row.origin);
    }
  }
  return Object.freeze({ idleTimeoutMs, stateRoot,
    ...(claimIdleMs === undefined ? {} : { claimIdleMs }),
    ...(useOpenSession === undefined ? {} : { useOpenSession }),
    ...(siteKnowledge === undefined ? {} : { siteKnowledge: Object.freeze({ ...siteKnowledge }) }),
    ...(accountLane === undefined ? {} : { accountLane: Object.freeze({ eval: accountLane.eval }) }),
    ...(entryHints === undefined ? {} : { entryHints: Object.freeze({ ...entryHints }) }),
    ...(switches.presentation ? { presentation: switches.presentation } : {}),
    ...(switches.verification ? { verification: switches.verification } : {}),
    ...(proxy === undefined ? {} : { proxy: Object.freeze({ ...proxy }) }),
    ...(browser === undefined ? {} : { browser: Object.freeze({ ...browser }) }),
    ...(captchaVision === undefined ? {} : { captchaVision: Object.freeze({ ...captchaVision }) }),
    ...(fast === undefined ? {} : { fast: Object.freeze({ ...fast, ...(fast.mode === 'off' ? { mode: 'standard' } : {}) }) }),
    ...(agentMode === undefined ? {} : { agentMode: Object.freeze({ ...agentMode }) }),
    ...(apcCloud === undefined ? {} : { apcCloud: Object.freeze({ ...apcCloud }) }),   // 'off' as first written: standard
    ...(closeAfterMs === undefined ? {} : { closeAfterMs }),
    ...(signIn === undefined ? {} : { signIn: Object.freeze({ ...(Object.hasOwn(signIn, 'person') ? { person: signIn.person } : {}),
      ...(Object.hasOwn(signIn, 'rememberDevice') ? { rememberDevice: signIn.rememberDevice } : {}) }) }),
    ...(keepAwake === undefined || keepAwake === null ? {} : { keepAwake }),
    ...(keepAwakeExcept === undefined || keepAwakeExcept === null ? {} : { keepAwakeExcept: Object.freeze([...keepAwakeExcept]) }),
    ...(sites === undefined ? {} : { sites: Object.freeze(sites.map(row => Object.freeze({ ...row }))) }),
    ...(challenge === undefined ? {} : { challenge: validatedChallenge }),
    ...(hasModel ? { agentModel } : {}),
    ...(taskDone === undefined ? {} : { taskDone: Object.freeze({ items: taskDone.items }) }),
    ...(handoff === undefined ? {} : { handoff }),
    ...(replies === undefined ? {} : { replies }),
    ...(stealth === undefined ? {} : { stealth }),
    ...(cookieBanners === undefined ? {} : { cookieBanners }),
    ...(cardFill === undefined ? {} : { cardFill }),
    ...(knowledgeRoot === undefined || knowledgeRoot === null ? {} : { knowledgeRoot }) });
}

export function validatedReplaySettings(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== SETTINGS_FIELDS.replay.length || Object.keys(value).some(key => !SETTINGS_FIELDS.replay.includes(key)) || value.schema !== APC_REPLAY_SCHEMA
    || !Object.hasOwn(value, 'mode') || !APC_REPLAY_MODES.includes(value.mode)) {
    throw invalid('replay settings must contain exactly schema apc-replay.v1 and mode off, on-request or always');
  }
  return Object.freeze({ schema: APC_REPLAY_SCHEMA, mode: value.mode });
}

export function validatedSettings(value) {
  const engine = validatedEngine(value);
  const topKeys = Object.keys(value);
  const hasBroker = Object.hasOwn(value, 'broker');
  const topUnknown = unexpectedKey('settings', topKeys, SETTINGS_FIELDS.settings);
  if (topUnknown !== null) throw topUnknown;
  if ((hasBroker && (topKeys.length !== 4 || !('engine' in value) || !('siteAccounts' in value)))
      || (!hasBroker && (topKeys.length !== 3 || !('engine' in value) || !('siteAccounts' in value)))) {
    throw invalid('settings must contain exactly schema, engine, broker and siteAccounts');
  }
  const { siteAccounts } = value;
  const broker = hasBroker ? value.broker : defaultBrokerSettings();
  if (broker === null || typeof broker !== 'object' || Array.isArray(broker)) {
    throw invalid('broker must contain transferMode plus a valid optional four-digit PIN hash');
  }
  const brokerKeys = Object.keys(broker);
  const legacyPinToggle = Object.hasOwn(broker, 'pinEnabled');
  const brokerUnknown = unexpectedKey('broker settings', brokerKeys,
    SETTINGS_FIELDS.broker);
  if (brokerUnknown !== null) throw brokerUnknown;
  if (!Object.hasOwn(broker, 'transferMode')) throw invalid('broker.transferMode is required');
  if (!Object.hasOwn(broker, 'pinSalt')) throw invalid('broker.pinSalt is required');
  if (!Object.hasOwn(broker, 'pinHash')) throw invalid('broker.pinHash is required');
  if (legacyPinToggle && typeof broker.pinEnabled !== 'boolean') throw invalid('broker.pinEnabled must be boolean');
  if (Object.hasOwn(broker, 'siteBinding') && typeof broker.siteBinding !== 'boolean') throw invalid('broker.siteBinding must be boolean');
  if (typeof broker.transferMode !== 'string' || !BROKER_TRANSFER_MODES.has(broker.transferMode)) {
    throw invalid('broker.transferMode must be approval, sobriety, pin or off');
  }
  if (broker.pinSalt !== null && (typeof broker.pinSalt !== 'string' || !PIN_SALT_HEX.test(broker.pinSalt))) {
    throw invalid('broker.pinSalt must be null or 32 lowercase hexadecimal characters');
  }
  if (broker.pinHash !== null && (typeof broker.pinHash !== 'string' || !PIN_HASH_HEX.test(broker.pinHash))) {
    throw invalid('broker.pinHash must be null or 64 lowercase hexadecimal characters');
  }
  if ((broker.pinSalt === null) !== (broker.pinHash === null)) throw invalid('broker.pinSalt and broker.pinHash must both be set or null');
  for (const [key, choices] of Object.entries(BROKER_POLICY_FIELDS)) {
    if (Object.hasOwn(broker, key) && !choices.has(broker[key])) {
      throw invalid(`broker.${key} must be one of: ${[...choices].join(', ')}`);
    }
  }
  if (Object.hasOwn(broker, 'classifier') && !['off', 'local'].includes(broker.classifier)) {
    throw invalid('broker.classifier must be one of: off, local');
  }
  // Previous private builds had an independent enable flag. Keep them readable
  // without altering bytes: an enabled configured PIN becomes the pin mode;
  // a disabled one leaves its selected transfer mode intact until a write.
  const transferMode = legacyPinToggle && broker.pinEnabled ? 'pin' : broker.transferMode;
  const oauth = broker.oauth === undefined ? null : validatedOAuth(broker.oauth);
  if (transferMode === 'pin' && (broker.pinSalt === null || broker.pinHash === null)) {
    throw invalid('broker.pinHash requires a configured four-digit PIN hash in pin mode');
  }
  if (!Array.isArray(siteAccounts)) {
    throw invalid('siteAccounts must be an array');
  }
  const seen = new Set();
  const rows = [];
  for (const entry of siteAccounts) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      throw invalid('each site account must be an object');
    }
    const rowKeys = Object.keys(entry);
    const rowUnknown = unexpectedKey('site account', rowKeys, ['vaultScope', 'origin', 'provider', 'accountId']);
    if (rowUnknown !== null) throw rowUnknown;
    if (rowKeys.length !== 4
        || !('vaultScope' in entry) || !('origin' in entry)
        || !('provider' in entry) || !('accountId' in entry)) {
      throw invalid('site account rows must contain exactly vaultScope, origin, provider and accountId');
    }
    const { vaultScope, origin, provider, accountId } = entry;
    if (typeof vaultScope !== 'string' || !VAULT_SCOPE_HEX.test(vaultScope)) {
      throw invalid('vaultScope must be 64 lowercase hex characters');
    }
    if (typeof origin !== 'string' || canonicalSiteOrigin(origin) !== origin) {
      throw invalid(`site account origin must be a canonical web origin: ${brief(origin)}`);
    }
    if (typeof provider !== 'string' || !PROVIDERS.has(provider)) {
      throw invalid(`unknown site account provider: ${brief(provider)}`);
    }
    if (typeof accountId !== 'string'
        || accountId.length === 0
        || accountId.length > MAX_ACCOUNT_ID_LENGTH
        || /\s/u.test(accountId)) {
      throw invalid('accountId must be a non-whitespace string of at most 512 characters');
    }
    const compound = `${vaultScope}\u0000${origin}\u0000${provider}`;
    if (seen.has(compound)) {
      throw invalid('duplicate site account row for the same vault scope, origin and provider');
    }
    seen.add(compound);
    rows.push(Object.freeze({ vaultScope, origin, provider, accountId }));
  }
  return Object.freeze({
    schema: APC_SETTINGS_SCHEMA,
    engine,
    broker: Object.freeze({
      transferMode,
      // Absence retains the historical interaction of transferMode and sobriety for wallet releases.
      ...(broker.paymentMode && broker.paymentMode !== 'legacy' ? { paymentMode: broker.paymentMode } : {}),
      siteBinding: broker.siteBinding ?? false,
      ...(Object.hasOwn(broker, 'agentImport') ? { agentImport: broker.agentImport } : {}),
      sobrietyPolicy: broker.sobrietyPolicy ?? BROKER_POLICY_DEFAULTS.sobrietyPolicy,
      sobrietyEscalation: broker.sobrietyEscalation ?? BROKER_POLICY_DEFAULTS.sobrietyEscalation,
      pinSalt: broker.pinSalt,
      pinHash: broker.pinHash,
      // Present only when saved (then all three providers, defaults filled): absent keeps every older shape exact.
      ...(oauth ? { oauth } : {}),
      // ADDRESSSAVE: present only when saved; absent means auto and keeps every older shape exact.
      ...(Object.hasOwn(broker, 'addressSave') ? { addressSave: broker.addressSave } : {}),
      ...(broker.paymentSiteCheck === 'on' ? { paymentSiteCheck: 'on' } : {}),
      // PASSKEYCAPTURE0108: present only when saved; absent means automatic (OUTOFBOX, 30 Nov 2026; was on-request).
      ...(Object.hasOwn(broker, 'passkeyCapture') ? { passkeyCapture: broker.passkeyCapture } : {}),
    }),
    siteAccounts: Object.freeze(rows),
  });
}


// Persistence only: validate first, then omit optional values whose absence has
// exactly the same meaning. A host-map null is an explicit abstention: keep it.
export function compactSettings(value) {
  const next = structuredClone(value), engine = next.engine;
  if (engine.knowledgeRoot === null) delete engine.knowledgeRoot;
  if (next.broker?.agentImport === 'on') delete next.broker.agentImport;
  // The defaults are not written: person agent, and rememberDevice on (D2: an explicit off is kept).
  if (engine.signIn && typeof engine.signIn === 'object') {
    if (engine.signIn.person === 'agent') { engine.signIn = { ...engine.signIn }; delete engine.signIn.person; }
    if (engine.signIn.rememberDevice === true) { engine.signIn = { ...engine.signIn }; delete engine.signIn.rememberDevice; }
    if (Object.keys(engine.signIn).length === 0) delete engine.signIn;
  }
  // CAPTCHASOLVER: the solver's own switch is orthogonal to person help and
  // on by default (owner, 19 Nov 2026) — writers store only an explicit off;
  // legacy person-off alone still compacts away (absent solver means on).
  if (engine.challenge?.autoSolve === 'on') delete engine.challenge.autoSolve;
  if (engine.challenge?.person === 'off' && !Object.hasOwn(engine.challenge, 'autoSolve')) delete engine.challenge;
  if (engine.siteKnowledge) {
    for (const key of ['remember', 'use']) if (engine.siteKnowledge[key] === true) delete engine.siteKnowledge[key];
    if (!Object.keys(engine.siteKnowledge).length) delete engine.siteKnowledge;
  }
  if (engine.handoff === 'off') delete engine.handoff;
  // STEALTHSWITCH1612: writers never store the default (on); an explicit off is stored.
  if (engine.stealth === 'on') delete engine.stealth;
  // COOKIES: writers never store the default (an older reader drops an unknown key; none needs to see this one).
  if (engine.cookieBanners === 'agent') delete engine.cookieBanners;
  // BROWSERFILL: writers never store the default ('auto' since OUTOFBOX, 30 Nov 2026); an explicit 'engine' is stored.
  if (engine.cardFill === 'auto') delete engine.cardFill;
  // An explicit Full choice has the default behavior but remains a chosen UI value.
  if (engine.accountLane?.eval === 'on') delete engine.accountLane;
  // ENTRYHINTS1112: writers never store a default.
  if (engine.entryHints) {
    for (const key of Object.keys(engine.entryHints)) if (engine.entryHints[key] === ENTRY_HINTS_DEFAULTS[key] || engine.entryHints[key] === null) delete engine.entryHints[key];
    if (!Object.keys(engine.entryHints).length) delete engine.entryHints;
  }
  if (engine.browser) {
    if (engine.browser.hostGraphics === 'fake') delete engine.browser.hostGraphics;
    if (engine.browser.searchTyping === 'off') delete engine.browser.searchTyping;
    if (engine.browser.webrtcPolicy === 'proxied') delete engine.browser.webrtcPolicy;
    if (!Object.keys(engine.browser).length) delete engine.browser;
  }
  // CAPTCHAVISION1712: writers never store the default (off) or a cleared field.
  if (engine.captchaVision) {
    if (engine.captchaVision.enabled === 'off') delete engine.captchaVision.enabled;
    for (const key of ['url', 'model']) if (engine.captchaVision[key] === null || engine.captchaVision[key] === undefined) delete engine.captchaVision[key];
    if (!Object.keys(engine.captchaVision).length) delete engine.captchaVision;
  }
  if (engine.proxy) {
    for (const key of Object.keys(engine.proxy)) if (engine.proxy[key] === null || engine.proxy[key] === undefined) delete engine.proxy[key];
    if (!Object.keys(engine.proxy).length) delete engine.proxy;
  }
  if (engine.fast) {
    for (const key of Object.keys(engine.fast)) if (engine.fast[key] === null || engine.fast[key] === undefined) delete engine.fast[key];
    if (!Object.keys(engine.fast).length) delete engine.fast;
  }
  if (engine.agentMode) {
    for (const key of Object.keys(engine.agentMode)) if (engine.agentMode[key] === null || engine.agentMode[key] === undefined) delete engine.agentMode[key];
    if (!Object.keys(engine.agentMode).length) delete engine.agentMode;
  }
  if (engine.apcCloud) {
    if (engine.apcCloud.url === null || engine.apcCloud.url === undefined) delete engine.apcCloud.url;
    if (engine.apcCloud.use === null || engine.apcCloud.use === undefined || engine.apcCloud.use === 'local') delete engine.apcCloud.use;
    if (!Object.keys(engine.apcCloud).length) delete engine.apcCloud;
  }
  for (const group of ['presentation', 'verification']) {
    if (!engine[group]) continue;
    // Explicit settle on is an override, and so is arrival motion's, off by default since 1.0.23: a choice made is kept as it is.
    for (const key of Object.keys(engine[group])) if (group === 'presentation' && ((key === 'navigationRanker' && engine[group][key] === 'off') || (key === 'windowGrow' && engine[group][key] === WINDOW_GROW_DEFAULT))) delete engine[group][key];
    if (!Object.keys(engine[group]).length) delete engine[group];
  }
  if (engine.sites?.length === 0) delete engine.sites;
  if (engine.keepAwake === 'off' || engine.keepAwake === null) delete engine.keepAwake;
  if (engine.keepAwakeExcept?.length === 0) delete engine.keepAwakeExcept;
  if (engine.closeAfterMs === null) delete engine.closeAfterMs;
  if (engine.agentModel === null || (engine.agentModel && typeof engine.agentModel === 'object' && !Object.keys(engine.agentModel).length)) delete engine.agentModel;
  if (engine.taskDone) delete engine.taskDone.checkedFinish; // retired; ignored by current readers
  if (engine.taskDone?.items === 'full') delete engine.taskDone;
  if (next.broker?.pinEnabled === false) delete next.broker.pinEnabled;
  if (next.broker?.classifier === 'off') delete next.broker.classifier;
  if (next.broker?.siteBinding === false) delete next.broker.siteBinding;
  if (next.broker?.paymentMode === 'legacy') delete next.broker.paymentMode;
  for (const [key, fallback] of Object.entries(BROKER_POLICY_DEFAULTS)) if (next.broker?.[key] === fallback) delete next.broker[key];
  if (next.broker?.paymentSiteCheck === 'off') delete next.broker.paymentSiteCheck; // AGENTPAYS01431: the default is never stored.
  if (next.broker?.addressSave === 'auto') delete next.broker.addressSave; // ADDRESSSAVE: writers never store the default.
  if (next.broker?.passkeyCapture === 'automatic') delete next.broker.passkeyCapture; // PASSKEYCAPTURE0108: nor this one ('automatic' since OUTOFBOX); an explicit 'on-request' is stored.
  if (next.broker?.oauth && typeof next.broker.oauth === 'object') {
    for (const provider of Object.keys(next.broker.oauth)) {
      const row = next.broker.oauth[provider];
      if (!row || typeof row !== 'object') continue;
      if (row.default === null || row.default === undefined) delete row.default;
      if (row.mode === 'ask' || row.mode === undefined) delete row.mode;
      if (!Object.keys(row).length) delete next.broker.oauth[provider];
    }
    if (!Object.keys(next.broker.oauth).length) delete next.broker.oauth;
  }
  return next;
}

// Only the owner's read path uses this projection. Known fields, including
// nested objects, still go through the identical strict validator.
export function knownEngineSettings(value, unknown = () => {}) {
  if (!value?.engine || typeof value.engine !== 'object' || Array.isArray(value.engine)) return value;
  const engine = { ...value.engine };
  for (const key of Object.keys(engine)) if (!SETTINGS_FIELDS.engine.includes(key)) {
    delete engine[key]; unknown(key);
  }
  return { ...value, engine };
}
