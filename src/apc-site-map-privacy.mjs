// ENTRYHINTS1112: the durable, fail-closed list of sites a person may be signed in to, for outside lookups and shared export.
//
// Verifier rounds 7a53f5280, a76b2630e, cc05361b6 and a reviewer's rulings of 21:36Z-21:50Z. One file, one design:
//
// WHAT IS KNOWN
//   `signedInSites`  sites the engine itself observed a sign-in on (signIn, a credential fill, an account-lane op).
//   `rebuilt`        after an UNCLEAN end, the sites that MAY be signed in: every host with any cookie in the browser
//                    profile's cookie store (HOST NAMES only, src/pure/cookie-hosts.mjs), plus the vault's sites and
//                    siteAccounts. A superset on purpose: wrong in the safe direction.
//   `signedInKnown`  whether the engine holds a complete list. When it is false, 'public' mode fails closed for every site.
//
// WHEN THE LIST IS KNOWN
//   - a valid tracker with `complete: true`, whose session closed cleanly (no open-session marker);
//   - a fresh profile with no pre-existing cookies (the tracker is initialized empty and complete);
//   - after an unclean end, ONLY if the rebuild could run: engine.entryHints.signInRebuild is 'on' (it is 'off' until
//     the owner says the engine may read its own profile's cookie file), a cookie store is found and read, and the
//     settings are readable. Otherwise an unclean end leaves the list UNKNOWN.
//
// HOW IT HEALS (the Advisor's terms)
//   (1) A host whose outside lookup was already made while it was known public stays eligible: the map's own `index`
//       read stamp is the proof, and honouring it sends nothing new.
//   (2) A rebuilt ("possibly signed in") host is set firmly by a sign-in the engine observes, and is narrowed ONLY by a
//       real sign-out: the owner's own verdict (a sign-out or log-out control on the page) or its own clearCookies for
//       that site. The ABSENCE of a sign-out control is not evidence and narrows nothing. No new detector is invented.
//   (3) The number of hosts excluded for this reason is reported (a count, never a host name) for the journal and doctor.
//
// THE OPEN-SESSION MARKER (Verifier cc05361b6; Verifier 64e8d831d)
//   `signed-in-sites.open` means "this session has not ended cleanly". Written at launch before anything is acknowledged.
//   Removed ONLY by a clean close, and only when nothing observed is unsaved and no save has failed. NEVER by a save: it
//   was cleared by the first complete save, and then a later save the disk refused (the marker and the invalidation
//   refused with it) left the older complete snapshot to be certified without the second site. A launch that finds the
//   marker treats the tracker as incomplete, whatever the file says. So a crash, or a refused write, is visible to the
//   next launch; a session that closed cleanly is not. A launch that cannot write the marker is itself unknown.
//   The cost, stated: with the rebuild off, an owner crash after a good save now leaves the next launch unknown, where it
//   was known. A durable "complete" can be trusted only if the session that wrote it ended cleanly; nothing else survives
//   a disk that stops writing.
//
// WITH THE REBUILD ON (engine.entryHints.signInRebuild 'on'), two rules of its own (seam review 302b60222):
//   - An unclean launch's rebuild runs at FIRST USE, not at construction: the owner builds this state before its vault
//     and its journal exist. Until it has run, an unclean launch is simply unknown (fail closed).
//   - A tracker that omits the rebuilt sites is never written complete. It is marked incomplete when the rebuild runs
//     and stays so for the session, so a quiet clean close cannot certify the older snapshot. The next launch then
//     re-derives the list from the store again: that IS the way back from an unclean end, and it repeats at each launch.
//
// A FAILED SAVE never leaves a stale snapshot trusted: the tracker is best-effort invalidated on disk (complete:false,
// else unlinked, else renamed aside), the failure is reported to the caller and to `onSaveError`, and the owner journals it.
import { randomUUID } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { loadApcSettings } from './apc-settings.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { classifyDestinationHost } from './pure/site-outside-index.mjs';
import { cookieStorePath, readCookieHosts } from './pure/cookie-hosts.mjs';

export const SIGNED_IN_SITES_SCHEMA = 'apc-signed-in-sites.v1';
export const SIGNED_IN_SITES_FILE = 'signed-in-sites.json';
export const SIGNED_IN_SITES_OPEN_FILE = 'signed-in-sites.open';
const MAX_SITES = 4_096;
export const SIGNED_IN_SITES_MAX_SITES = MAX_SITES;
const MAX_BYTES = 512 * 1024;

// Chromium keeps session cookies in memory and on disk in a "Session Data" directory; a sign-in the browser has not
// flushed is one this tracker observed anyway (the engine saw the op), so nothing here depends on reading the store.
function readPlainPrivateJson(file) {
  let info;
  try { info = lstatSync(file); } catch (error) { return { present: false, ok: false, error }; }
  if (!info.isFile() || info.nlink !== 1) return { present: true, ok: false, reason: 'not_plain_file' };
  if (typeof process.getuid === 'function' && info.uid !== process.getuid()) return { present: true, ok: false, reason: 'foreign' };
  if (process.platform !== 'win32' && (info.mode & 0o777) !== 0o600) return { present: true, ok: false, reason: 'loose_mode' };
  if (info.size > MAX_BYTES) return { present: true, ok: false, reason: 'too_large' };
  try {
    return { present: true, ok: true, data: JSON.parse(readFileSync(file, 'utf8')) };
  } catch {
    return { present: true, ok: false, reason: 'corrupt_json' };
  }
}

function writeAtomicPrivate(file, text, guard) {
  const dir = path.dirname(file);
  guard?.(dir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(file)}.${randomUUID()}.tmp`);
  try {
    writeFileSync(tmp, text, { flag: 'wx', mode: 0o600 });
    renameSync(tmp, file);
  } catch (error) {
    try { unlinkSync(tmp); } catch { /* best-effort cleanup */ }
    throw error;
  }
}

function hasExistingChromeCookies(chromeProfileDir) {
  return cookieStorePath(chromeProfileDir) !== null;
}

const normalizeSite = input => {
  if (typeof input !== 'string' || !input.trim()) return null;
  const trimmed = input.trim().toLowerCase();
  if (/^https?:\/\//iu.test(trimmed)) return siteOfAddress(trimmed);
  return siteOfAddress(`https://${trimmed}/`);
};

export function createSiteMapPrivacyState({
  sessionScopeRoot = null,
  guard = null,
  chromeProfileDir = null,
  settingsOptions = {},
  readSettings = () => loadApcSettings(settingsOptions),
  identityStateRoot = null,
  getBrokerVault = () => null,
  getBrokerVaultPath = () => null,
  onSaveError = null,
  onRebuild = null,
  // The switch for the cookie-store reader. 'off' until the owner says yes; nothing reads a profile while it is off.
  signInRebuild = () => 'off',
  // node:sqlite's DatabaseSync, injected by the owner so the module is loaded only when the reader is enabled.
  openCookieStore = null,
  // The hosts the CRASHED session visited, from the engine's own journal (src/pure/journal-hosts.mjs): the closing of
  // the store's flush lag (a cookie set in the last ~30 s before a crash is not in the store yet). Injected by the owner.
  crashedSessionHosts = null,
} = {}) {
  const scopeOk = typeof sessionScopeRoot === 'string' && Boolean(sessionScopeRoot);
  const file = scopeOk ? path.join(sessionScopeRoot, SIGNED_IN_SITES_FILE) : null;
  const openMarker = scopeOk ? path.join(sessionScopeRoot, SIGNED_IN_SITES_OPEN_FILE) : null;

  const signedInSites = new Set();   // observed by the engine
  const rebuilt = new Set();         // possibly signed in, after an unclean end
  let signedInKnown = false;
  let initialized = false;
  let lastSaveError = null;
  let savePending = false;           // an observation of this session is not yet on disk
  let unsavable = false;             // an observation of this session could not be saved
  const saveFailures = [];
  let rebuildInfo = null;
  // An unclean or incomplete launch owes a rebuild. It is NOT run at construction (the owner's vault and journal do not
  // exist yet); it runs at first use, and until then the list is unknown.
  let pendingRebuild = null;
  let rebuiltSession = false;       // this session rebuilt: its tracker on disk never claims completeness again
  let snapshotStale = false;        // ...and that could not be put on disk: the marker must then stay
  let rebuildSetting = undefined;   // the switch, read once: a change applies at the next start, as its row says
  const rebuildOn = () => {
    if (rebuildSetting === undefined) {
      let value = false;
      try { value = signInRebuild() === 'on'; } catch { /* a setting that cannot be read is off */ }
      rebuildSetting = value;
    }
    return rebuildSetting;
  };

  const reportSaveError = (stage, error) => {
    lastSaveError = { stage, code: error?.code ?? null, message: String(error?.message ?? error).slice(0, 200) };
    saveFailures.push(lastSaveError);
    try { onSaveError?.(lastSaveError); } catch { /* a reporter never fails the tracker */ }
  };

  // ── the open-session marker ───────────────────────────────────────────────────────────────────────────────────────
  const markerPresent = () => {
    if (!openMarker) return false;
    try { return lstatSync(openMarker).isFile(); } catch { return false; }
  };
  const writeOpenMarker = () => {
    if (!openMarker) return false;
    try { writeAtomicPrivate(openMarker, `${JSON.stringify({ schema: SIGNED_IN_SITES_SCHEMA, openedAt: new Date().toISOString() })}\n`, guard); return true; }
    catch { return false; }
  };
  const clearOpenMarker = () => {
    if (!openMarker) return true;
    try { unlinkSync(openMarker); return true; } catch (error) { return error?.code === 'ENOENT'; }
  };

  // ── the lists beside the tracker: vault, remembered relying sites, identity registry ─────────────────────────────
  function readVaultPrivacy() {
    try {
      const vault = getBrokerVault?.();
      if (vault?.isOpen === true) {
        return { known: true, sites: [...new Set(vault.list().entries.map(e => siteOfAddress(e?.origin)).filter(Boolean))] };
      }
      const vaultPath = getBrokerVaultPath?.();
      if (typeof vaultPath === 'string' && vaultPath && existsSync(vaultPath)) {
        return { known: false, sites: [] }; // a vault file exists on disk while locked: fail closed
      }
      return { known: true, sites: [] };
    } catch {
      return { known: false, sites: [] };
    }
  }
  // Remembered relying sites live at TOP-LEVEL `settings.siteAccounts` (src/apc-settings.mjs).
  function readRememberedSites() {
    const sites = new Set();
    let known = true;
    try {
      for (const row of Array.isArray(readSettings()?.siteAccounts) ? readSettings().siteAccounts : []) {
        const site = siteOfAddress(row?.origin);
        if (site) sites.add(site);
      }
    } catch { known = false; }
    try {
      if (typeof identityStateRoot === 'string' && identityStateRoot) {
        const regFile = path.join(identityStateRoot, 'identities.json');
        if (existsSync(regFile)) {
          const parsed = JSON.parse(readFileSync(regFile, 'utf8'));
          for (const row of Array.isArray(parsed?.identities) ? parsed.identities : []) {
            const site = siteOfAddress(row?.lastOrigin);
            if (site) sites.add(site);
          }
        }
      }
    } catch { known = false; }
    return { known, sites: [...sites] };
  }

  // ── the rebuild from durable state (Leader 21:36Z) ────────────────────────────────────────────────────────────────
  // Host names only, plus the vault's sites and siteAccounts. Every host with any cookie counts. Runs ONLY when
  // engine.entryHints.signInRebuild is 'on'; an unreadable store or setting leaves the list unknown.
  function rebuildFromDurableState({ unclean = false } = {}) {
    if (!rebuildOn()) return { rebuilt: false, reason: 'setting_off' };
    if (typeof openCookieStore !== 'function') return { rebuilt: false, reason: 'reader_unavailable' };
    const store = cookieStorePath(chromeProfileDir);
    if (!store) return { rebuilt: false, reason: 'no_cookie_store' };
    const read = readCookieHosts(store, { open: openCookieStore });
    if (!read.ok) return { rebuilt: false, reason: read.reason };
    const vault = readVaultPrivacy();
    const remembered = readRememberedSites();
    if (!vault.known || !remembered.known) return { rebuilt: false, reason: 'lists_unreadable' };
    const hosts = new Set();
    for (const host of read.hosts) {
      const site = siteOfAddress(`https://${host}/`);
      if (site) hosts.add(site);
    }
    for (const site of [...vault.sites, ...remembered.sites]) hosts.add(site);
    // After an UNCLEAN end only: the hosts the crashed session visited, from the engine's own journal. The store commits
    // on an interval of about thirty seconds, so a sign-in moments before the crash is not in it; a sign-in in that window
    // can only be on a visited host. A superset, on purpose. The journal is this engine's own record, local; it is read
    // only under the same switch. A journal that is there and cannot be read leaves the list UNKNOWN (fail closed); one
    // that is not there is no failure.
    let visited = null;
    if (unclean && typeof crashedSessionHosts === 'function') {
      try { visited = crashedSessionHosts(); } catch { visited = { ok: false, reason: 'failed' }; }
      if (!visited.ok) return { rebuilt: false, reason: `journal_${visited.reason}` };
      for (const host of visited.hosts ?? []) {
        const site = siteOfAddress(`https://${host}/`);
        if (site) hosts.add(site);
      }
    }
    return { rebuilt: true, hosts: [...hosts].sort(), visited: visited?.hosts?.length ?? 0 };
  }
  // After a rebuild the durable tracker does not cover what this session knows: on disk are the observed sign-ins only.
  // It is written incomplete at once and never complete again in this session, so no later clean close can certify a
  // snapshot that omits a cookie-bearing site.
  function markSnapshotIncomplete() {
    snapshotStale = false;
    if (!file) return;
    try {
      writeAtomicPrivate(file, `${JSON.stringify({ schema: SIGNED_IN_SITES_SCHEMA, sites: [...signedInSites].sort().slice(0, MAX_SITES), complete: false })}\n`, guard);
    } catch (error) {
      snapshotStale = true;
      reportSaveError('rebuild-snapshot', error);
    }
  }
  // A rebuild makes the list KNOWN again with its superset. 'public' mode then excludes all of it. The outcome is
  // reported EITHER WAY: an unreadable store is the case a person most needs to be told about (it fails closed, and the
  // journal and the Sessions tab say so).
  function rebuildAfterUncleanEnd(reason) {
    let result;
    // The crashed session's journal is taken into the rebuild for the two triggers that mean a crash: the marker was
    // found (unclean_end), or the tracker cannot be read at all (how it ended is not known).
    try { result = rebuildFromDurableState({ unclean: reason === 'unclean_end' || reason === 'tracker_unreadable' }); } catch (error) { result = { rebuilt: false, reason: error?.code ?? 'failed' }; }
    rebuildInfo = { reason, rebuilt: result.rebuilt, hosts: result.rebuilt ? result.hosts.length : 0, visited: result.rebuilt ? result.visited ?? 0 : 0, cause: result.reason ?? null };
    if (!result.rebuilt) {
      signedInKnown = false;
      if (result.reason !== 'setting_off') { try { onRebuild?.(rebuildInfo); } catch { /* a reporter never fails the tracker */ } }
      return rebuildInfo;
    }
    for (const site of result.hosts) rebuilt.add(site);
    rebuiltSession = true;
    signedInKnown = true;
    markSnapshotIncomplete();
    try { onRebuild?.(rebuildInfo); } catch { /* a reporter never fails the tracker */ }
    return rebuildInfo;
  }

  // ── launch ────────────────────────────────────────────────────────────────────────────────────────────────────────
  function loadDurableSignedIn() {
    if (!file) { signedInKnown = false; return; }
    const read = readPlainPrivateJson(file);
    const interrupted = markerPresent();
    if (read.present) {
      if (!read.ok || read.data?.schema !== SIGNED_IN_SITES_SCHEMA || !Array.isArray(read.data?.sites)) {
        signedInKnown = false;
        pendingRebuild = 'tracker_unreadable';
        return;
      }
      for (const s of read.data.sites.slice(0, MAX_SITES)) {
        const clean = normalizeSite(s);
        if (clean) signedInSites.add(clean);
      }
      // Only a tracker that records a COMPLETE inventory, whose session closed cleanly, makes signed-in state known.
      signedInKnown = read.data.complete === true && read.data.sites.length <= MAX_SITES && !interrupted;
      if (!signedInKnown) pendingRebuild = interrupted ? 'unclean_end' : 'incomplete_tracker';
      return;
    }
    // No tracker yet: a profile that already holds cookies may hold sign-ins this tracker never saw.
    if (interrupted || hasExistingChromeCookies(chromeProfileDir)) {
      signedInKnown = false;
      pendingRebuild = interrupted ? 'unclean_end' : 'untracked_profile';
      return;
    }
    // Fresh profile with no pre-existing cookies: initialize the tracker so restarts preserve state.
    try {
      writeAtomicPrivate(file, `${JSON.stringify({ schema: SIGNED_IN_SITES_SCHEMA, sites: [], complete: true })}\n`, guard);
      signedInKnown = true;
    } catch (error) {
      reportSaveError('initialize', error);
      signedInKnown = false;
    }
  }
  // At construction: the durable state is read and the marker written, before any cookie arrives. A rebuild the launch
  // owes WAITS here. At every later call (every read, note and the close comes through here) it runs, once.
  function ensureInit() {
    if (!initialized) {
      initialized = true;
      loadDurableSignedIn();
      // From here on this session may observe sign-ins: the marker makes any crash or refused write visible to the next launch.
      if (file && !writeOpenMarker()) signedInKnown = false;
      return;
    }
    if (pendingRebuild !== null) {
      const reason = pendingRebuild;
      pendingRebuild = null;
      rebuildAfterUncleanEnd(reason);
    }
  }

  // ── saving ────────────────────────────────────────────────────────────────────────────────────────────────────────
  // Best-effort on-disk invalidation after a failed save: whatever survives must not read as a complete inventory.
  function invalidateOnDisk(error) {
    if (!file) return 'no_file';
    try {
      writeAtomicPrivate(file, `${JSON.stringify({ schema: SIGNED_IN_SITES_SCHEMA, sites: [], complete: false })}\n`, guard);
      return 'marked_incomplete';
    } catch { /* fall through */ }
    try { unlinkSync(file); return 'unlinked'; } catch { /* fall through */ }
    try { renameSync(file, `${file}.stale-${randomUUID().slice(0, 8)}`); return 'renamed_aside'; } catch { /* fall through */ }
    reportSaveError('invalidate', error);
    return 'left_stale';
  }
  function persistSignedIn() {
    if (!file) return { ok: false, reason: 'no_file' };
    try {
      const all = [...signedInSites].sort();
      // Completeness is durable: a launch that began unknown stays unknown, a list cut at MAX_SITES is never complete,
      // and a session that rebuilt writes its observed sign-ins only, which do not cover what it knows.
      const complete = signedInKnown === true && !rebuiltSession && all.length <= MAX_SITES;
      writeAtomicPrivate(file, `${JSON.stringify({ schema: SIGNED_IN_SITES_SCHEMA, sites: all.slice(0, MAX_SITES), complete })}\n`, guard);
      return { ok: true, complete };
    } catch (error) {
      return { ok: false, error };
    }
  }

  // A sign-in the engine observed. It sets the site firmly (it leaves the rebuilt superset: it is no longer a guess).
  function noteSignedIn(urlOrSite) {
    ensureInit();
    const site = normalizeSite(urlOrSite);
    if (!site) return { ok: false, saved: false, reason: 'not_a_site' };
    const had = signedInSites.has(site);
    rebuilt.delete(site);
    signedInSites.add(site);
    if (signedInSites.size > MAX_SITES) signedInKnown = false;   // the durable list can no longer hold every site
    if (!file) signedInKnown = false;
    if (had && !savePending && !unsavable && signedInKnown === true && lastSaveError === null) return { ok: true, saved: true, complete: true };
    savePending = true;
    const marked = markerPresent() || writeOpenMarker();        // the marker means "a save is pending" too
    if (!marked) signedInKnown = false;
    const saved = persistSignedIn();
    if (!saved.ok) {
      signedInKnown = false;
      unsavable = true;
      savePending = false;
      reportSaveError('save', saved.error);
      const disk = invalidateOnDisk(saved.error);
      return { ok: true, saved: false, complete: false, error: lastSaveError, disk };
    }
    savePending = false;
    // The marker is NOT cleared by a save, under either setting (Verifier 64e8d831d; a reviewer's root cause). It
    // used to be cleared by the first complete save, so when a LATER save was refused nothing durable was left to say
    // so: a disk that refuses the save refuses the marker and the invalidation with it, and the older complete snapshot
    // was then certified without the second site. The one witness that survives is the marker written at launch, while
    // the disk was good. It goes only at a clean close (close()).
    return { ok: true, saved: true, complete: saved.complete };
  }

  // Healing term (2): a REAL sign-out narrows the rebuilt superset. The signal is the owner's own: its signed-in verdict
  // for the page (a sign-out or log-out control listed), or its clearCookies for the site. Absence proves nothing.
  function noteSignedOut(urlOrSite) {
    ensureInit();
    const site = normalizeSite(urlOrSite);
    if (!site) return false;
    const wasRebuilt = rebuilt.delete(site);
    const wasObserved = signedInSites.delete(site);
    if (!wasRebuilt && !wasObserved) return false;
    if (wasObserved && file && existsSync(file) && signedInKnown === true) { savePending = true; persistSignedIn(); savePending = false; }
    rebuildInfo = { ...rebuildInfo, hosts: rebuilt.size };
    return true;
  }

  // A confirmed clean shutdown, and ONLY that (the owner's close op, or its shutdown on a signal or a supervisor's
  // replacement; never the generic exit hook, which a fatal exit reaches too). Nothing observed is unsaved, so the marker
  // goes and a session that observed nothing closes known. A crash never reaches this: its marker stays and the next
  // launch sees the tracker as incomplete.
  function close() {
    // A rebuild that no read ever asked for runs now: the session is ending, and what it knows must be on disk as not covered.
    ensureInit();
    if (!file) return { closed: true, known: false, reason: 'no_scope' };
    if (unsavable || savePending) {
      const saved = savePending ? persistSignedIn() : { ok: false, error: lastSaveError ?? new Error('unsaved') };
      if (savePending && saved.ok) savePending = false;
      if (unsavable || savePending || signedInKnown !== true) {
        return { closed: true, known: false, marker: markerPresent(), reason: unsavable ? 'unsavable' : 'pending' };
      }
    }
    if (signedInKnown !== true) return { closed: true, known: false, marker: markerPresent(), reason: 'incomplete' };
    // A session that rebuilt leaves its tracker incomplete on purpose (markSnapshotIncomplete). If that could not be put
    // on disk the marker STAYS: the next launch is then an unclean end and rebuilds again, rather than certifying the
    // older complete snapshot over a cookie-bearing site.
    if (snapshotStale) markSnapshotIncomplete();
    if (snapshotStale) return { closed: true, known: signedInKnown, marker: markerPresent(), reason: 'snapshot_stale' };
    const cleared = clearOpenMarker();
    if (!cleared) { signedInKnown = false; reportSaveError('close-marker', new Error('the open-session marker could not be removed')); }
    return { closed: true, known: signedInKnown, marker: markerPresent(), reason: cleared ? 'clean' : 'marker_stuck' };
  }

  // ── what the fences read ──────────────────────────────────────────────────────────────────────────────────────────
  function readAccountPrivacy() {
    ensureInit();
    const sites = new Set([...signedInSites, ...rebuilt]);
    const remembered = readRememberedSites();
    for (const site of remembered.sites) sites.add(site);
    return { known: signedInKnown && remembered.known, signedInKnown, sites: [...sites], rebuilt: [...rebuilt], rebuiltCount: rebuilt.size };
  }

  function stateFor(site, { url = null, origin = null } = {}) {
    ensureInit();
    const clean = normalizeSite(url ?? origin ?? site);
    const vault = readVaultPrivacy();
    const account = readAccountPrivacy();
    // Classify the ORIGINAL full destination hostname BEFORE reduction to a registrable site.
    const destination = (typeof url === 'string' && url) ? url
      : (typeof origin === 'string' && origin) ? origin
      : (typeof site === 'string' && site) ? site : null;
    return {
      privacyKnown: vault.known && account.known,
      vaultKnown: vault.known,
      accountKnown: account.known,
      signedInKnown: account.signedInKnown,
      siteClassification: classifyDestinationHost(destination),
      signedIn: Boolean(clean && signedInSites.has(clean)),
      possiblySignedIn: Boolean(clean && rebuilt.has(clean)),
      vaultSites: vault.sites,
      accountSites: account.sites,
    };
  }

  // Eagerly initialize on startup so a fresh profile writes its empty tracker (and its marker) before any cookie arrives.
  // The rebuild an unclean launch owes is NOT run here: see ensureInit.
  ensureInit();

  return {
    file,
    openMarker,
    noteSignedIn,
    noteSignedOut,
    close,
    readVaultPrivacy,
    readAccountPrivacy,
    stateFor,
    hasSignedIn: urlOrSite => { ensureInit(); const s = normalizeSite(urlOrSite); return Boolean(s && signedInSites.has(s)); },
    isSignedInKnown: () => { ensureInit(); return signedInKnown; },
    signedInSites: () => { ensureInit(); return [...signedInSites]; },
    saveFailures: () => saveFailures.slice(),
    rebuildInfo: () => { ensureInit(); return rebuildInfo; },
    rebuiltSites: () => { ensureInit(); return [...rebuilt]; },
  };
}
