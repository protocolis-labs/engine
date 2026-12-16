// Public account metadata only. This module never opens a vault, reads a
// credential value, launches a browser, or treats saved state as authentication.
import { createHash } from 'node:crypto';

// Provider destinations are shared by account discovery and reply-only offers.
// Sign-in origins and provider domains stay separate; aliases add mail domains.
export const OAUTH_PROVIDER_DESCRIPTORS = Object.freeze(Object.fromEntries([
  ['google', 'Google', 'https://accounts.google.com', ['googlemail.com'], [], 'https://myaccount.google.com/'],
  // Measured 27 Oct 2026 on a real work account: this start serves personal and work/school accounts (FC-0188/K1).
  ['microsoft', 'Microsoft', 'https://login.microsoftonline.com', ['live.com', 'microsoft.com'], ['https://login.live.com', 'https://login.windows.net'], 'https://www.office.com/', 'https://www.office.com/login'],
  ['github', 'GitHub', 'https://github.com', [], [], 'https://github.com/', 'https://github.com/login'],
  ['apple', 'Apple', 'https://appleid.apple.com', ['icloud.com'], ['https://idmsa.apple.com']],
].map(([id, label, origin, aliases = [], additionalOrigins = [], home = new URL('/', origin).href, startUrl]) => {
  const loginOrigins = Object.freeze([origin, ...additionalOrigins]);
  const domains = Object.freeze([...new Set([origin]
    .map(value => new URL(value).hostname.split('.').slice(-2).join('.')).concat(aliases))]);
  return [id, Object.freeze({ id, label, origin, domains, home, loginOrigins, ...(startUrl ? { startUrl } : {}) })];
})));

function fail(code, message) { throw Object.assign(new Error(message), { code }); }
function descriptor(provider) {
  if (!Object.hasOwn(OAUTH_PROVIDER_DESCRIPTORS, provider)) {
    fail('broker_oauth_provider_invalid', 'Choose Google, Microsoft, GitHub, or Apple.');
  }
  return OAUTH_PROVIDER_DESCRIPTORS[provider];
}
function validAccountId(accountId) {
  return typeof accountId === 'string' && accountId.length > 0 && accountId.length <= 512
    && !/[\x00-\x20\x7f]/u.test(accountId);
}
const entriesOf = listing => Array.isArray(listing) ? listing : listing?.entries ?? [];

export function providerForOrigin(origin) {
  try {
    const url = new URL(origin);
    if (url.protocol !== 'https:' || url.username || url.password || (url.port && url.port !== '443')) return null;
    return Object.values(OAUTH_PROVIDER_DESCRIPTORS).find(provider => provider.domains.some(domain =>
      url.hostname === domain || url.hostname.endsWith(`.${domain}`)))?.id ?? null;
  } catch { return null; }
}

export function providerForEntry(entry) { return providerForOrigin(entry?.origin); }

// OAUTH16 (the owner, 16 Nov 2026): a saved login is a provider account by the account itself, not only its
// website. In order: (a) its saved site; only when NO website is saved, (b) its username's email domain, read from
// the listing's masked username (domain only; never when the UserName field is protected), then (c) a title naming
// exactly one provider as a word. A login saved for any other site is that site's login and is never re-assigned.
// (b) uses only the mail domains the provider descriptors already list (their own domains), no other literal.
const emailProvider = domain => Object.values(OAUTH_PROVIDER_DESCRIPTORS)
  .find(provider => provider.domains.some(known => domain === known || domain.endsWith(`.${known}`)))?.id ?? null;
const TITLE_PROVIDERS = Object.freeze([['google', /\b(?:gmail|google)\b/iu], ['microsoft', /\b(?:outlook|hotmail|microsoft)\b/iu],
  ['github', /\bgithub\b/iu]]);
export function providerForLogin(entry) {
  const saved = typeof entry?.origin === 'string' ? entry.origin.trim() : '';
  if (saved) {
    const provider = providerForOrigin(saved);
    return provider ? Object.freeze({ provider, by: 'site' }) : null;
  }
  const userName = Array.isArray(entry?.fields) ? entry.fields.find(field => field?.label === 'UserName') : null;
  const domain = userName && userName.protected !== true && typeof entry.usernameMasked === 'string'
    ? /@([^@\s]+)$/u.exec(entry.usernameMasked.trim())?.[1]?.toLowerCase() : null;
  const byEmail = domain ? emailProvider(domain) : null;
  if (byEmail) return Object.freeze({ provider: byEmail, by: 'email' });
  const named = titleProviders(entry);
  return named.length === 1 ? Object.freeze({ provider: named[0], by: 'title' }) : null;
}
const titleProviders = entry => TITLE_PROVIDERS.filter(([, words]) => words.test(`${entry?.title ?? ''}`)).map(([provider]) => provider);

// OAUTHACCT (the owner, 16 Nov 2026): OAuth is not site-specific; accounts are recognised by their email or title, not
// by a saved site. With site binding OFF (the caller decides; ON keeps providerForLogin alone, as before), a login with
// NO saved site is a provider's by an address it holds (its username, or any field whose value has the shape of an email
// address: the caller reads them, this module reads no value) on one of that provider's own domains (the descriptors
// above, no other literal), else by the title rule. Addresses naming two providers decide nothing. A saved site decides
// alone, as before: a login saved for another website is that website's.
const EMAIL_SHAPE = /^[^\s@]+@((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9][a-z0-9-]*[a-z0-9])$/iu;
export function addressDomain(value) {
  const match = typeof value === 'string' ? EMAIL_SHAPE.exec(value.trim()) : null;
  return match ? match[1].toLowerCase() : null;
}
const savedSite = entry => typeof entry?.origin === 'string' && entry.origin.trim() !== '';
// OAUTHACCT pass 2, narrowed by the non-author reader (17 Nov 2026): each provider's OWN consumer mail domains name an
// ADDRESS's provider, with site binding OFF only. They are identity data, never a site: providerForOrigin, providerForLogin
// (binding ON, the owner's 'exactly as today') and the sign-in origins never read them.
const PROVIDER_MAIL_DOMAINS = Object.freeze({ google: ['gmail.com'], microsoft: ['outlook.com', 'hotmail.com'], apple: ['me.com', 'mac.com'] });
const addressProvider = domain => emailProvider(domain) ?? Object.entries(PROVIDER_MAIL_DOMAINS)
  .find(([, mail]) => mail.some(known => domain === known || domain.endsWith(`.${known}`)))?.[0] ?? null;
const addressProviders = addresses => [...new Set((Array.isArray(addresses) ? addresses : [])
  .map(addressDomain).filter(Boolean).map(addressProvider).filter(Boolean))];
// GOOGLESIGNIN1212 part 2 / T8, as the Advisor ruled it (12 Dec ~11:46Z; his answer wins), with no prompt anywhere:
// - a saved site of the provider's (accounts.google.com, google.com, gmail.com, a Workspace sign-in page) or a TITLE that
//   names the provider ('Google', 'Gmail', 'Google account', 'Google Workspace') makes a login that provider's;
// - any NON-EMPTY title that does not name the provider ('LinkedIn', 'My email', anything) is never a provider's password,
//   whatever address its username holds; the audit lists it;
// - an UNTITLED, site-less login whose address is the provider's (a Gmail username) IS used, tried ONCE: if the provider's
//   own page then says the password is wrong, that link is dropped for good (`droppedLogins`), the agent is told to ask
//   the person for the password, and the audit lists it.
// A link the person made is T8's third source and is judged where it is made (the bridge).
// The title rule, on the provider-naming words (the a reviewer advisor's review 1, finding 2): addresses and web addresses in a
// title are no label (a "LinkedIn - user@gmail.com" title holds a username, not a provider's name), and a title qualifies
// only when every word left names that one provider or is a generic word about an account. A mixed title ("LinkedIn",
// "Gmail for Netflix") names another site and never makes a login a provider's. No brand list.
const TITLE_GENERIC = new Set(['account', 'accounts', 'acct', 'login', 'log', 'sign', 'signin', 'in', 'personal', 'work', 'school',
  'my', 'mail', 'email', 'e', 'workspace', 'id', 'the', 'main', 'primary', 'old', 'new', 'backup', 'profile', 'and', 'for', 'me', 'business', 'office',
  'home', 'default', 'private']);
const TITLE_WORDS = Object.freeze({ google: ['google', 'gmail', 'googlemail'], microsoft: ['microsoft', 'outlook', 'hotmail', 'live', 'office365'], github: ['github'] });
// An email address in a title is identity data, not a label: removed by its exact shape only, so the words around it stay
// ('LinkedIn:me@gmail.com' keeps 'LinkedIn'). A web address in a title names a SITE: the provider's own domains name the
// provider, any other domain is another site's word ('Google - linkedin.com' is not Google's). (The Advisor, 12:55Z, (c).)
const TITLE_EMAIL = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/giu;
const TITLE_DOMAIN = /\b(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:\/\S*)?/giu;
const domainProvider = host => Object.entries(OAUTH_PROVIDER_DESCRIPTORS).find(([, d]) => d.domains.some(known => host === known || host.endsWith(`.${known}`)))?.[0]
  ?? Object.entries(PROVIDER_MAIL_DOMAINS).find(([, mail]) => mail.some(known => host === known || host.endsWith(`.${known}`)))?.[0] ?? null;
const titleWords = entry => {
  const domains = [];
  const text = String(entry?.title ?? '').normalize('NFKC').toLowerCase().replace(TITLE_EMAIL, ' ')
    .replace(TITLE_DOMAIN, (match, host) => { domains.push(host); return ' '; });
  const words = text.split(/[^\p{L}\p{N}]+/u).filter(word => word !== '' && !/^\d+$/u.test(word));
  return { words, domains };
};
export function titleProvider(entry) {
  const { words, domains } = titleWords(entry);
  const named = new Set(), other = [];
  for (const host of domains) { const provider = domainProvider(host); if (provider) named.add(provider); else other.push(host); }
  for (const word of words) {
    const provider = Object.entries(TITLE_WORDS).find(([, list]) => list.includes(word))?.[0];
    if (provider) named.add(provider); else if (!TITLE_GENERIC.has(word)) other.push(word);
  }
  return named.size === 1 && other.length === 0 ? [...named][0] : null;
}
// A title made only of generic account words ('Personal', 'Login', 'Main account') names no site at all: it is read as
// untitled (the address tier, tried once). A title with any other word names another site (proposed to a reviewer 12 Dec
// ~12:30Z as option (a): it keeps the owner's own 'Personal' and 'Login' Google logins working).
export function titleIsGeneric(entry) {
  const { words, domains } = titleWords(entry);
  return domains.length === 0 && words.every(word => TITLE_GENERIC.has(word));
}
export function titleNamesOtherSite(entry) {
  return !titleIsGeneric(entry) && titleProvider(entry) === null;
}
// A saved site on a provider's own sign-in domains (providerForLogin) or on its own mail domains (https://gmail.com):
// with site binding OFF, gmail.com is a Google site.
const siteProvider = entry => {
  const byLogin = providerForLogin(entry);
  if (byLogin) return byLogin;
  try {
    const host = new URL(entry.origin.trim()).hostname.toLowerCase();
    const provider = Object.entries(PROVIDER_MAIL_DOMAINS).find(([, mail]) => mail.some(known => host === known || host.endsWith(`.${known}`)))?.[0];
    return provider ? Object.freeze({ provider, by: 'site' }) : null;
  } catch { return null; }
};
// THE one eligibility decision (listing, setup, connect and the audit all ask it).
export function providerForAccountEntry(entry, { addresses = [], dropped = null } = {}) {
  if (savedSite(entry)) return siteProvider(entry);
  if (!titleIsGeneric(entry)) {
    const named = titleProvider(entry);
    return named ? Object.freeze({ provider: named, by: 'title' }) : null;
  }
  if (dropped instanceof Set && dropped.has(entry?.id)) return null;      // rejected once by the provider: dropped for good
  const byAddress = addressProviders(addresses);
  return byAddress.length === 1 ? Object.freeze({ provider: byAddress[0], by: 'email' }) : null;
}
// Whether a login may serve `provider`'s sign-in (site binding OFF): recognised as that provider's by the rule above. An
// agent naming a login changes nothing.
// The tier a login serves `provider` by: 'site' | 'title' | 'email' (the address tier, which a person-linked Workspace
// address belongs to: tried once, a provider's rejection persisted), or null when it does not serve (the Verifier, 12 Dec).
export function servingTier(entry, provider, { addresses = [], dropped = null, chosen = false } = {}) {
  const recognised = providerForAccountEntry(entry, { addresses, dropped });
  if (recognised?.provider === provider) return recognised.by;
  return accountEntryServes(entry, provider, { addresses, dropped, chosen }) ? 'email' : null;
}
export function accountEntryServes(entry, provider, { addresses = [], dropped = null, chosen = false } = {}) {
  if (providerForAccountEntry(entry, { addresses, dropped })?.provider === provider) return true;
  // The Advisor (12 Dec ~12:10Z): a Workspace address on the login's own field counts, with no domain list, when the
  // person linked the login to this provider's account (`chosen`), its title is generic or empty, its address names no
  // other provider, and the provider has not rejected it.
  return chosen === true && !savedSite(entry) && titleIsGeneric(entry) && !(dropped instanceof Set && dropped.has(entry?.id))
    && (Array.isArray(addresses) ? addresses : []).some(address => addressDomain(address))   // no address: serves nobody
    && addressProviders(addresses).every(named => named === provider);
}
export function oauthOriginOf(provider) { return descriptor(provider).origin; }

export function identityIdForAccount(provider, accountId) {
  descriptor(provider);
  if (!validAccountId(accountId)) fail('broker_oauth_account_invalid', 'An account requires its vault entry ID.');
  return `${provider}-${createHash('sha256').update(`${provider}\0${accountId}`).digest('hex').slice(0, 24)}`;
}

// An explicit account never falls back to a different account. The legacy
// provider-only reference remains usable only while exactly one profile exists.
export function selectOAuthAccount(listing, { provider, accountId = null } = {}) {
  descriptor(provider);
  const eligible = entriesOf(listing).filter(entry => entry.type === 'oauth-profile'
    && providerForEntry(entry) === provider);
  const matches = accountId === null ? eligible : eligible.filter(entry => entry.id === accountId);
  if (matches.length === 0) fail('broker_oauth_account_absent', 'No matching OAuth account profile.');
  if (matches.length !== 1) fail('broker_oauth_account_ambiguous', 'Choose an account by its vault entry ID.');
  return matches[0];
}

export function parseOAuthRef(ref) {
  const match = typeof ref === 'string' && /^broker-oauth:\/\/([a-z]+)\/([^?#]+)$/u.exec(ref);
  if (!match) fail('broker_oauth_ref_invalid', 'Invalid OAuth account reference.');
  const provider = match[1];
  descriptor(provider);
  let parts;
  try { parts = match[2].split('/').map(decodeURIComponent); } catch {
    fail('broker_oauth_ref_invalid', 'Invalid OAuth account reference encoding.');
  }
  const legacy = parts.length === 1;
  const [accountId, field] = legacy ? [null, parts[0]] : parts;
  if ((!legacy && (parts.length !== 2 || !validAccountId(accountId))) || !/^[\w .-]{1,64}$/u.test(field)) {
    fail('broker_oauth_ref_invalid', 'Use a provider, account entry ID, and field label.');
  }
  return Object.freeze({ provider, accountId, field, legacy });
}

export function formatOAuthRef(provider, accountId, field) {
  descriptor(provider);
  if (!validAccountId(accountId) || !/^[\w .-]{1,64}$/u.test(field)) {
    fail('broker_oauth_ref_invalid', 'An OAuth reference requires an account entry ID and field label.');
  }
  return `broker-oauth://${provider}/${encodeURIComponent(accountId)}/${encodeURIComponent(field)}`;
}

const KNOWN_STATES = new Set(['registered', 'active', 'authenticated', 'challenge', 'blocked', 'unknown']);
// What the person must do for a pending second factor (the identity kernel's
// classes; an unknown one is only "verification needed").
const PENDING_ACTIONS = Object.freeze({
  approve_on_device: 'approve on your device', number_match: 'match the number', enter_code: 'enter the code',
  verify: null, mfa: 'complete your second factor', consent: 'review the requested consent',
});
const isoDate = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : null;
function safeOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.origin : null;
  } catch { return null; }
}

// "Profile saved", "browser running" and "sign-in verified at an origin" are
// separate facts; a label never lets one stand in for another.
export function identityStatusLabel(identity) {
  if (!identity.provider) return 'Choose a provider';
  if (!identity.statusAvailable) return 'Status unavailable';
  if (identity.state === 'challenge') {
    const action = PENDING_ACTIONS[identity.pendingAction] ?? null;
    return action === null ? 'Verification needed' : `Verification needed · ${action}`;
  }
  if (identity.state === 'blocked') return 'Sign-in blocked';
  if (!identity.online) return 'Saved profile · resumes on use';
  if (identity.state === 'authenticated' && identity.lastVerifiedAt && identity.lastOrigin) return 'Sign-in verified';
  if (identity.state === 'active' && identity.browser !== 'stopped') return 'Session open · sign-in not checked';
  return 'Profile saved · sign-in not checked';
}

export function listBrokerIdentities(listing, status = null) {
  return entriesOf(listing).filter(entry => entry.type === 'oauth-profile').map(entry => {
    const provider = providerForEntry(entry);
    const id = provider && validAccountId(entry.id) ? identityIdForAccount(provider, entry.id) : null;
    // Never attach another account's state merely because its provider matches.
    const runtime = id ? status?.identities?.find(item => item.id === id
      && item.provider === provider && item.accountId === entry.id) : null;
    const item = {
      id, provider, accountId: entry.id, label: entry.title || 'Untitled account',
      usernameMasked: entry.usernameMasked ?? null,
      online: status?.online === true,
      statusAvailable: status !== null && status?.unavailable !== true,
      state: KNOWN_STATES.has(runtime?.state) ? runtime.state : 'registered',
      pendingAction: Object.hasOwn(PENDING_ACTIONS, runtime?.pendingAction ?? '') ? runtime.pendingAction : null,
      browser: status?.online === true && runtime?.browser === 'running' ? 'running' : 'stopped',
      lastShutdown: ['clean', 'interrupted'].includes(runtime?.lastShutdown) ? runtime.lastShutdown : null,
      lastVerifiedAt: isoDate(runtime?.lastVerifiedAt), lastOrigin: safeOrigin(runtime?.lastOrigin),
      fingerprintHash: /^[a-f0-9]{16,128}$/u.test(runtime?.fingerprintHash ?? '') ? runtime.fingerprintHash : null,
      kernelPid: status?.online === true && Number.isSafeInteger(status.kernelPid) ? status.kernelPid : null,
    };
    return Object.freeze({ ...item, statusLabel: identityStatusLabel(item) });
  });
}
