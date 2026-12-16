// APC Broker — authenticated-session surface: what the browser retains
// after an authentication, presented as per-origin checks (like a
// browser's own saved-login indicators). Cookie NAMES and expiry facts
// only — values never leave the jar. Two sources: the persisted jar
// (durable across owner restarts — the Vivaldi-like behavior) and the
// live context when an owner is running.
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';

export const APC_BROKER_SESSIONS_SCHEMA = 'apc-broker-sessions.v1';

// Known durable session cookies per provider (names are public
// knowledge, not secrets).
const PROVIDER_MARKERS = Object.freeze({
  'accounts.google.com': ['SID', 'HSID', 'SSID', 'APISID', 'SAPISID',
    '__Secure-1PSSID', '__Secure-3PSSID', '__Secure-1PSID', '__Secure-3PSID'],
  'github.com': ['user_session', '__Host-user_session_same_site', 'logged_in',
    '__Host-github_session'],
  'login.microsoftonline.com': ['ESTSAUTH', 'ESTSAUTHPERSISTENT', 'SignInState'],
  'login.live.com': ['ESTSAUTH', 'ESTSAUTHPERSISTENT'],
  'appleid.apple.com': ['DES{k}', 'DSESSION'],
});
// Site-neutral heuristic for every other origin: a durable-looking
// session cookie — authish name, host-scoped, long-lived or session.
const GENERIC_MARKER = /(?:sess|sid|auth|token|remember|login|keep.?me)/iu;

function jarPath() {
  // The jar lives beside the engine (work/warm-session-state), exactly
  // where the warm owner reads and writes it — repo-relative so the
  // whole engine relocates as one unit. APC_BROKER_STATE_ROOT overrides.
  return resolveLegacyApcPaths({ packageRoot: path.resolve(import.meta.dirname, '..') }).brokerCookiePath;
}

function classifyCookies(cookies) {
  const byOrigin = new Map();
  const now = Date.now();
  for (const cookie of cookies ?? []) {
    const domain = `${cookie.domain ?? ''}`.replace(/^\./u, '');
    if (domain.length === 0) continue;
    const name = `${cookie.name ?? ''}`;
    const durable = cookie.expires === -1 || cookie.expires === undefined
      ? true : (cookie.expires * 1000 - now) > 86_400_000; // >1day or session
    const providerHit = (PROVIDERS_WITH_MARKERS(domain)).some(
      marker => name === marker);
    const genericHit = GENERIC_MARKER.test(name) && cookie.httpOnly !== false;
    if (!providerHit && !genericHit) continue;
    const entry = byOrigin.get(domain) ?? { origin: domain,
      sessionCookies: [], persistent: false };
    if (!entry.sessionCookies.includes(name)) entry.sessionCookies.push(name);
    if (cookie.expires !== -1 && cookie.expires !== undefined
      && cookie.expires * 1000 - now > 86_400_000) {
      entry.persistent = true;
    }
    byOrigin.set(domain, entry);
  }
  return [...byOrigin.values()]
    .filter(entry => PROVIDERS_WITH_MARKERS(entry.origin).length > 0
      ? PROVIDERS_WITH_MARKERS(entry.origin).some(m => entry.sessionCookies.includes(m))
      : entry.sessionCookies.length >= 1)
    .map(entry => Object.freeze(entry));
}

function PROVIDERS_WITH_MARKERS(domain) {
  for (const [providerDomain, markers] of Object.entries(PROVIDER_MARKERS)) {
    if (domain === providerDomain || domain.endsWith(`.${providerDomain}`)) return markers;
  }
  return [];
}

/** The persisted jar's session state — durable, survives restarts. */
export function persistedSessions({ jarFile } = {}) {
  try {
    const file = jarFile ?? jarPath();
    const jar = JSON.parse(readFileSync(file, 'utf8'));
    return Object.freeze({
      schema: APC_BROKER_SESSIONS_SCHEMA,
      source: 'persisted-jar',
      sessions: Object.freeze(classifyCookies(jar.cookies)),
    });
  } catch {
    return Object.freeze({
      schema: APC_BROKER_SESSIONS_SCHEMA, source: 'persisted-jar',
      sessions: Object.freeze([]),
    });
  }
}

/** Live-context session state (owner must be running). */
export function liveSessions({ cookies } = {}) {
  return Object.freeze({
    schema: APC_BROKER_SESSIONS_SCHEMA, source: 'live-context',
    sessions: Object.freeze(classifyCookies(cookies)),
  });
}
