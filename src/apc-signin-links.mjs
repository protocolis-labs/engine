// SIGNINSUGGEST01432 (the owner, 6 Dec 2026, in the ZeroClick signup thread, verbatim in part: "every single time I tell a
// agent to go log into a website they search in the broker for corresponding credentials to that website ... when an agent
// lands at a website ... at the login page. The broker will suggest possible logins for that website ... the broker should
// automatically capture that fill in association with that website as a possible connection so the next time an agent
// wants to login that suggestion can come up.").
//
// Three parts, one module, no value ever read:
//  - LEARN. A signIn that ends signed in (or at the site's own second step) with a login the agent NAMED records the pair
//    (entry id, the form's exact host) in a side file next to the vault, as apc-origin-decisions and the site-lock
//    decisions live next to it. The vault file is never written. A later signIn the site refuses with that pair on that
//    host demotes it; a later named success restores it.
//  - USE. The no-name lookup is every site a PERSON saved on the entry (its URL and KeePass's extra URL fields, never an
//    agent's proposal) on the existing site relation, plus the links learned for this exact host. One login: signIn uses
//    it. Several: the list, those used here most recently first.
//  - OFFER. A page reply that shows a sign-in form says which saved logins fit (titles and ids only).
//
// A learned link is a suggestion and widens nothing: it is used only with Site binding OFF (with binding ON a login whose
// saved site is not the form's is refused today and stays refused), only where the entry's site lock admits the form's
// origin, and only for a form on the page's own site. The private fill, its transfer gate and its guards decide every fill
// exactly as before. Hosted: no vault object exists there (src/apc-broker-vault.mjs refuses create and open, 10.4), so
// nothing here is read, offered or written.
import { closeSync, constants as fsConstants, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { assertBrokerEntrySite, brokerSite, sameBrokerSite } from './apc-broker-site.mjs';
import { PERSONAL_ENTRY_TYPES } from './apc-broker-personal.mjs';
import { acquireVaultFileLock } from './apc-vault-file-lock.mjs';
import { acquireVaultWriteLock } from './apc-vault-fence.mjs';

export const SIGNIN_LINKS_SCHEMA = 'apc-signin-links.v1';
// Bounded: the newest links are kept.
export const SIGNIN_LINKS_MAX = 512;
export const SIGNIN_LINKS_PER_HOST = 8;
// The page offer lists at most this many logins.
export const SIGNIN_OFFER_MAX = 5;

export const signInLinksPath = vaultPath => `${vaultPath}.apc-signin-links.json`;

/** The exact host of an http(s) origin or URL (port kept), lower-cased; null when it is not one. */
export function signInLinkHost(value) {
  try {
    const url = new URL(value);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || !url.hostname) return null;
    return url.host.toLowerCase();
  } catch { return null; }
}

const validLink = row => row && typeof row === 'object' && typeof row.entryId === 'string' && row.entryId && row.entryId.length <= 128
  && typeof row.host === 'string' && row.host && row.host.length <= 255 && Number.isFinite(Date.parse(row.lastAt))
  && Number.isSafeInteger(row.count) && row.count > 0;

// The file's links, or [] when it is absent, damaged, another vault's, or unreadable. Cached by size and mtime.
// (SIGNINR2 F3: read through O_NOFOLLOW, so a side file that is a link reads as absent; a pipe never blocks the read.)
let cache = { file: null, size: -1, mtimeMs: -1, ino: -1, links: [] };
const NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
function readLinks(vaultPath) {
  if (typeof vaultPath !== 'string' || !vaultPath) return [];
  const file = signInLinksPath(vaultPath);
  let facts;
  try { facts = statSync(file); } catch { return []; }
  if (!facts.isFile() || facts.size > 1024 * 1024) return [];
  if (cache.file === file && cache.size === facts.size && cache.mtimeMs === facts.mtimeMs && cache.ino === facts.ino) return cache.links;
  let links = [];
  try {
    const handle = openSync(file, fsConstants.O_RDONLY | NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0));
    let text;
    try {
      const own = fstatSync(handle);
      if (!own.isFile() || own.size > 1024 * 1024) return [];
      text = readFileSync(handle, 'utf8');
    } finally { closeSync(handle); }
    const data = JSON.parse(text);
    if (data?.schema === SIGNIN_LINKS_SCHEMA && data.vaultPath === vaultPath && Array.isArray(data.links)) links = data.links.filter(validLink);
  } catch { links = []; }
  cache = { file, size: facts.size, mtimeMs: facts.mtimeMs, ino: facts.ino, links };
  return links;
}

// (SIGNINR2 F3: a fresh temporary file that is never a link, O_EXCL|O_NOFOLLOW under a random name, then renamed.)
function writeLinks(vaultPath, links) {
  const file = signInLinksPath(vaultPath);
  const temporary = `${file}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
  const kept = [...links].sort((a, b) => Date.parse(b.lastAt) - Date.parse(a.lastAt)).slice(0, SIGNIN_LINKS_MAX);
  const handle = openSync(temporary, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | NOFOLLOW, 0o600);
  try { writeSync(handle, JSON.stringify({ schema: SIGNIN_LINKS_SCHEMA, vaultPath, links: kept })); fsyncSync(handle); } finally { closeSync(handle); }
  try { renameSync(temporary, file); } catch (error) { try { unlinkSync(temporary); } catch { /* gone */ } throw error; }
  cache = { file: null, size: -1, mtimeMs: -1, ino: -1, links: [] };
}

// (SIGNINR2 F4: every change reads the file afresh and writes it under one lock beside it, so two owners learning at the
// same moment both keep their link. Round 2 NB3: a lock whose bytes are not a lock record, or that is older than LOCK_STALE_MS
// (a change takes milliseconds), is stale and removed (only the same file that was read), so the wait is only ever for a live
// writer; it is at most LOCK_WAIT_MS on the owner's thread, in short jittered pauses, then the change is given up: it is best
// effort and no reply claims it. Round 3: 400 ms lost links under real contention (the public F4 rows, 4 runs of 8).)
const LOCK_WAIT_MS = 3000;
const LOCK_STALE_MS = 10_000;
const pause = ms => { try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* no wait */ } };
function clearStaleLock(lock) {
  let facts;
  try { facts = lstatSync(lock); } catch { return; }
  if (facts.isDirectory()) return;
  let at = null;
  if (facts.isFile()) {
    try {
      const handle = openSync(lock, fsConstants.O_RDONLY | NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0));
      try { const match = /^\d+ (-?\d+)$/u.exec(readFileSync(handle, 'utf8')); at = match ? Number(match[1]) : null; } finally { closeSync(handle); }
    } catch { at = null; }
  }
  // A record says when it was taken; it is fresh only while both that time and the file's own time are recent.
  if (Number.isSafeInteger(at) && Date.now() - at <= LOCK_STALE_MS && Date.now() - facts.mtimeMs <= LOCK_STALE_MS) return;
  try { if (lstatSync(lock).ino === facts.ino) unlinkSync(lock); } catch { /* gone or raced */ }
}
function changeLinks(vaultPath, change) {
  const lock = `${signInLinksPath(vaultPath)}.lock`;
  let release = null;
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (let first = true; release === null && (first || Date.now() < deadline); first = false) {
    clearStaleLock(lock);
    try { release = acquireVaultFileLock(lock, () => Object.assign(new Error('sign-in links busy'), { code: 'signin_links_busy' })); }
    catch (error) { if (error?.code !== 'signin_links_busy') throw error; pause(5 + Math.floor(Math.random() * 11)); }
  }
  if (release === null) return false;
  let releaseVault;
  try {
    releaseVault = acquireVaultWriteLock(vaultPath);
    cache = { file: null, size: -1, mtimeMs: -1, ino: -1, links: [] };
    const links = readLinks(vaultPath).map(row => ({ ...row }));
    const next = change(links);
    if (next === null) return false;
    writeLinks(vaultPath, next);
    return true;
  } finally { releaseVault?.(); release(); }
}

/** The links learned for this exact host that are not demoted, most recently used first. */
export function learnedSignInLinks(vaultPath, host) {
  if (typeof host !== 'string' || !host) return [];
  return readLinks(vaultPath).filter(row => row.host === host && typeof row.demotedAt !== 'string')
    .sort((a, b) => Date.parse(b.lastAt) - Date.parse(a.lastAt));
}

/** Owner-viewer projection only. The learner's host lookup and write policy stay independent. */
export function viewerSignInHistory(vaultPath) {
  return readLinks(vaultPath).filter(row => typeof row.demotedAt !== 'string'
    && signInLinkHost(`https://${row.host}`) === row.host)
    .map(({ entryId, host, count, lastAt }) => ({ entryId, host, count, lastAt }));
}

/** Record (or refresh) a link after a sign-in that went through. Best effort: a write that fails changes nothing. */
export function recordSignInLink(vaultPath, entryId, host, { now = Date.now } = {}) {
  if (typeof vaultPath !== 'string' || !vaultPath || typeof entryId !== 'string' || !entryId || typeof host !== 'string' || !host) return false;
  try {
    const at = new Date(now()).toISOString();
    return changeLinks(vaultPath, links => {
      const found = links.find(row => row.entryId === entryId && row.host === host);
      if (found) { found.count += 1; found.lastAt = at; delete found.demotedAt; }
      else links.push({ entryId, host, firstAt: at, lastAt: at, count: 1 });
      // At most SIGNIN_LINKS_PER_HOST per host: the oldest go.
      const sameHost = links.filter(row => row.host === host).sort((a, b) => Date.parse(b.lastAt) - Date.parse(a.lastAt));
      const dropped = new Set(sameHost.slice(SIGNIN_LINKS_PER_HOST));
      return links.filter(row => !dropped.has(row));
    });
  } catch (error) { if (error?.code === 'vault_fenced') throw error; return false; }
}

/** Demote a link after the site refused that login on that host. Best effort; a pair never learned is left alone. */
export function demoteSignInLink(vaultPath, entryId, host, { now = Date.now } = {}) {
  if (typeof vaultPath !== 'string' || !vaultPath || typeof entryId !== 'string' || typeof host !== 'string') return false;
  try {
    const at = new Date(now()).toISOString();
    return changeLinks(vaultPath, links => {
      const found = links.find(row => row.entryId === entryId && row.host === host && typeof row.demotedAt !== 'string');
      if (!found) return null;
      found.demotedAt = at;
      return links;
    });
  } catch (error) { if (error?.code === 'vault_fenced') throw error; return false; }
}

/**
 * SIGNINR2 F1 (the forget route): remove the links learned on one exact host, for one login or for every login. A person's
 * route (apc broker forget-site HOST [--login ID]); it only ever takes suggestions away, so it widens nothing whoever runs
 * it. Says how many links went; 0 when none was there.
 */
export function forgetSignInLinks(vaultPath, host, { entryId = null } = {}) {
  const exact = signInLinkHost(/^[a-z][a-z0-9+.-]*:\/\//iu.test(`${host ?? ''}`) ? host : `https://${host ?? ''}`);
  if (typeof vaultPath !== 'string' || !vaultPath || exact === null) return { forgotten: 0, host: exact };
  let forgotten = 0;
  // A host given without a port forgets that host on every port.
  const bare = !/:\d+$/u.test(`${host}`.replace(/^[a-z][a-z0-9+.-]*:\/\//iu, '').replace(/\/.*$/u, ''));
  const name = exact.replace(/:\d+$/u, '');
  const matches = row => (row.host === exact || (bare && row.host.replace(/:\d+$/u, '') === name)) && (entryId === null || row.entryId === entryId);
  try {
    changeLinks(vaultPath, links => {
      const kept = links.filter(row => !matches(row));
      forgotten = links.length - kept.length;
      return forgotten ? kept : null;
    });
  } catch (error) { if (error?.code === 'vault_fenced') throw error; forgotten = 0; }
  return { forgotten, host: exact };
}

const loginCapable = entry => !PERSONAL_ENTRY_TYPES.has(entry?.type) && entry?.type !== 'oauth-profile'
  && Array.isArray(entry?.fields) && entry.fields.some(field => field?.label === 'Password');

// (SIGNINR2 F7: an entry's extra URLs are kept while the vault file stands as it was (its size and time), so a page reply on a
// sign-in form asks each entry's facts once, not at every look.)
const extraSites = new WeakMap();
const vaultStamp = vault => { try { const facts = statSync(vault.filePath); return `${facts.ino}:${facts.size}:${facts.mtimeMs}`; } catch { return null; } };
function extraSitesOf(vault, entry, stamp) {
  if (stamp === null || typeof vault !== 'object' || vault === null) return null;
  let kept = extraSites.get(vault);
  if (kept?.stamp !== stamp) { kept = { stamp, sites: new Map() }; extraSites.set(vault, kept); }
  return kept;
}

/** The sites a PERSON saved on an entry: its URL and KeePass's extra URL fields (never an agent's proposed URL). */
export function personSavedSites(vault, entry, { stamp = undefined } = {}) {
  const sites = typeof entry?.origin === 'string' && entry.origin.trim() ? [entry.origin.trim()] : [];
  // (Only an entry whose labels show an extra URL field is asked for its facts.)
  if (typeof vault?.entryFacts !== 'function' || !(Array.isArray(entry?.fields) && entry.fields.some(field => /^KP2A_URL(?:_\d+)?$/u.test(`${field?.label ?? ''}`)))) return sites;
  const kept = extraSitesOf(vault, entry, stamp === undefined ? vaultStamp(vault) : stamp);
  let extra = kept?.sites.get(entry.id) ?? null;
  if (extra === null) {
    extra = [];
    try {
      const facts = vault.entryFacts(entry.id);
      for (const row of Array.isArray(facts?.additionalUrls) ? facts.additionalUrls : []) {
        if (typeof row?.url === 'string' && row.url.trim()) extra.push(row.url.trim());
      }
    } catch { extra = []; /* the first site only */ }
    kept?.sites.set(entry.id, extra);
  }
  for (const site of extra) if (!sites.includes(site)) sites.push(site);
  return sites;
}

const lockAdmits = (entry, origin) => { try { assertBrokerEntrySite(entry, origin, false); return true; } catch { return false; } };

/**
 * The saved logins that fit a sign-in form, value-free: [{entry, by: 'saved'|'learned', lastAt?}], ordered person-saved
 * first (in the vault's order), then learned ones, each group most recently used here first.
 *  - saved: the entry's first saved site covers the form's origin (the existing relation, sameBrokerSite); with Site binding
 *    OFF also any extra URL a person saved on it.
 *  - learned (Site binding OFF only): a link learned on this exact host, for a form on the page's own site.
 * Every candidate's site lock must admit the form's origin.
 */
export function signInCandidates({ vault, formOrigin, pageOrigin = formOrigin, siteBinding, learned = [], listed = null }) {
  if (!vault?.isOpen || typeof formOrigin !== 'string') return [];
  let entries;
  try { entries = (Array.isArray(listed) ? listed : vault.list().entries).filter(loginCapable); } catch { return []; }
  const recency = new Map(learned.map(row => [row.entryId, row.lastAt]));
  const stamp = vaultStamp(vault);
  // The first saved site decides as it did before this module (its lock is judged later, by signIn's own policy, and
  // said as site_locked). An extra URL is new here, so its entry's lock must admit the form first.
  const saved = entries.filter(entry => sameBrokerSite(entry.origin, formOrigin)
    || (siteBinding !== true && personSavedSites(vault, entry, { stamp }).slice(typeof entry.origin === 'string' && entry.origin.trim() ? 1 : 0)
      .some(site => sameBrokerSite(site, formOrigin)) && lockAdmits(entry, formOrigin)));
  const savedIds = new Set(saved.map(entry => entry.id));
  const ownSite = brokerSite(formOrigin) !== null && brokerSite(formOrigin) === brokerSite(pageOrigin);
  const learnedRows = siteBinding === true || !ownSite ? [] : learned
    .map(row => entries.find(entry => entry.id === row.entryId))
    .filter(entry => entry && !savedIds.has(entry.id) && lockAdmits(entry, formOrigin));
  const byRecency = (a, b) => (Date.parse(recency.get(b.id) ?? 0) || 0) - (Date.parse(recency.get(a.id) ?? 0) || 0);
  return [...[...saved].sort(byRecency).map(entry => ({ entry, by: 'saved', ...(recency.has(entry.id) ? { lastAt: recency.get(entry.id) } : {}) })),
    ...learnedRows.map(entry => ({ entry, by: 'learned', lastAt: recency.get(entry.id) }))];
}

/** The sites a person saved a login for, as words for a reply ("bank.com", "bank.com, bank.co.uk", the first three and
 * "and N more"); null when none. */
export function savedSiteWords(vault, entry) {
  const sites = personSavedSites(vault, entry).map(site => signInLinkHost(/^[a-z][a-z0-9+.-]*:\/\//iu.test(site) ? site : `https://${site}`))
    .filter(value => typeof value === 'string' && value);
  const unique = [...new Set(sites)];
  if (!unique.length) return null;
  return unique.length <= 3 ? unique.join(', ') : `${unique.slice(0, 3).join(', ')} and ${unique.length - 3} more`;
}

// ---- OFFER (A) ----
// The offer's listing of the vault, kept while the vault file stands as it was (its size and time): a page reply on a sign-in
// form pays the listing once, not at every look. signIn itself always lists afresh.
const offerLists = new WeakMap();
function offerEntries(vault) {
  let key = null;
  try { const facts = statSync(vault.filePath); key = `${facts.size}:${facts.mtimeMs}`; } catch { key = null; }
  const kept = offerLists.get(vault);
  if (key !== null && kept?.key === key) return kept.entries;
  const entries = vault.list().entries;
  if (key !== null) offerLists.set(vault, { key, entries });
  return entries;
}
const quoted = (value, max = 60) => `'${`${value ?? ''}`.normalize('NFKC').replace(/[\u0000-\u001f\u007f]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, max)}'`;
const SIGN_IN_WORDS = /\b(?:sign[ -]?in|log[ -]?in|log[ -]?on|se connecter|connexion|iniciar sesi[oó]n|acceder|anmelden|einloggen|entrar|acessar)\b|ログイン|サインイン|登录|登入/iu;
const SIGN_UP_WORDS = /\b(?:sign[ -]?up|create (?:an? |your )?account|register|registration|reset (?:your )?password|forgot(?:ten)? (?:your )?password|new password|change (?:your )?password)\b/iu;
const text = value => (typeof value === 'string' ? value : '');

/**
 * Whether a page reply's model shows a sign-in form, read from the reply alone: a password box that is not a new-password
 * box, or, on a page whose headings say sign in, a lone e-mail or username box (the first step of a two-step sign-in).
 * A page that says sign up, register or reset and not sign in is not one.
 */
export function replyShowsSignInForm(model) {
  if (!model || typeof model !== 'object' || Array.isArray(model)) return false;
  const fields = Array.isArray(model.fields) ? model.fields.filter(field => field && typeof field === 'object' && field.disabled !== true) : [];
  if (!fields.length) return false;
  const headings = [text(model.title), ...(Array.isArray(model.headings) ? model.headings : [])
    .map(heading => text(typeof heading === 'string' ? heading : heading?.text ?? heading?.name))].join(' ');
  const signInSaid = SIGN_IN_WORDS.test(headings);
  if (SIGN_UP_WORDS.test(headings) && !signInSaid) return false;
  const password = fields.filter(field => field.type === 'password' || field.sensitiveKind === 'password');
  if (password.length) return password.some(field => !/new-password/iu.test(text(field.autocomplete)));
  if (!signInSaid) return false;
  const identifier = fields.filter(field => /\b(?:e-?mail|username|user name|user id|login|identifier|account)\b/iu
    .test([field.label, field.name, field.autocomplete, field.type].map(text).join(' ')) || ['email', 'username'].includes(text(field.autocomplete)));
  return identifier.length === 1 && fields.filter(field => !['hidden', 'checkbox', 'radio', 'submit', 'button'].includes(text(field.type))).length <= 2;
}

/**
 * The page offer for a sign-in form on `origin` (A): which saved logins fit, as signIn's no-name lookup would weigh them,
 * titles and ids only. null when there is no vault (nothing is said). `titleHint(title, origin)` names a login with no saved
 * site whose title names this site.
 */
export function signInOffer({ vault, origin, siteBinding, titleHint = null, vaultFile = null }) {
  const site = signInLinkHost(origin);
  if (site === null) return null;
  if (!vault || vault.isOpen !== true) {
    // Locked (or not opened yet in this session): said only when this owner's vault file exists. signIn opens a vault with a
    // saved passphrase by itself (UNLOCKONDEMAND), so the words never say a person must act when signIn would not need one.
    let present = false;
    try { present = typeof vaultFile === 'string' && vaultFile !== '' && statSync(vaultFile).isFile(); } catch { present = false; }
    return present ? { site, locked: true, logins: [], next: 'The broker is locked now, so its saved logins for this site are not listed. signIn opens it by itself when a saved passphrase allows; otherwise a person unlocks it (apc broker).' } : null;
  }
  // No file behind the vault (the hosted service's empty stand-in): nothing to offer and nothing said.
  if (typeof vault.filePath !== 'string' || !vault.filePath) return null;
  const learned = siteBinding === true ? [] : learnedSignInLinks(vault.filePath, site);
  const candidates = signInCandidates({ vault, formOrigin: origin, pageOrigin: origin, siteBinding, learned, listed: offerEntries(vault) });
  const logins = candidates.slice(0, SIGNIN_OFFER_MAX).map(row => {
    // (SIGNINR2 F1: a login learned here names the site a person saved it for, so a look-alike host stands out beside it.)
    const savedFor = row.by === 'learned' ? savedSiteWords(vault, row.entry) : null;
    return { id: row.entry.id, title: `${row.entry.title ?? ''}`.slice(0, 120), how: row.by === 'learned' ? 'used here before' : 'saved for this site',
      ...(row.by === 'learned' ? { savedFor } : {}) };
  });
  if (logins.length === 1) {
    const only = logins[0];
    if (only.how === 'used here before') {
      return { site, logins, next: `Your broker has a login used on ${site} before: ${quoted(only.title)}, ${only.savedFor ? `saved for ${only.savedFor}` : 'saved for no site'}. `
        + `If ${site} is that login's own site, signIn signs in with it ({"op":"signIn"}, no login needed). If ${site} only looks like it, do not sign in here.` };
    }
    return { site, logins, next: `Your broker has a login for this site: ${quoted(only.title)}. signIn signs in with it ({"op":"signIn"}, no login needed); no search is needed.` };
  }
  if (logins.length > 1) {
    return { site, logins, ...(candidates.length > logins.length ? { more: candidates.length - logins.length } : {}),
      next: `Your broker has ${candidates.length} logins for this site: ${logins.map(row => `${quoted(row.title)} (${row.id}${row.how === 'used here before' ? `, used here before, ${row.savedFor ? `saved for ${row.savedFor}` : 'saved for no site'}` : ''})`).join(', ')}${candidates.length > logins.length ? ', and more' : ''}. signIn {"login":"<id>"} signs in with the one meant.` };
  }
  let hints = [];
  if (typeof titleHint === 'function') {
    try {
      hints = offerEntries(vault).filter(entry => loginCapable(entry) && !(typeof entry.origin === 'string' && entry.origin.trim()))
        .filter(entry => { try { return titleHint(entry.title, origin) === true; } catch { return false; } }).slice(0, 3);
    } catch { hints = []; }
  }
  return { site, logins: [], next: `No login is saved for ${site}.${hints.map(entry => ` A login titled ${quoted(entry.title)} has no saved site: signIn {"login":${JSON.stringify(entry.id)}} uses it.`).join('')} After signIn signs in with a login you name, the broker offers it here next time.` };
}

/** The key under which the identity bridge's remembered-accounts map carries the offer reader for its site. */
export const SIGNIN_OFFER_READER = Symbol.for('apc.signInSuggest.offer');
