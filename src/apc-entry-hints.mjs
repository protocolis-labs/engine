// ENTRYHINTS1112 part 1, the owner's wiring (the plan's sections 4.1, 4.2, 4.4, 4.5 and 5.1; rulings 211 and 215).
// One object between the session owner and a site's map (src/apc-site-map.mjs): the owner tells it what happens (a
// navigation begins, a page is in, a look, an answered op) and asks it what to say (`entries` on an arrival, the
// `siteMap` op, a failed deep address, a search by the site's own pattern). It holds no page and no browser: everything
// it needs of them is handed in, so it runs whole in a unit test.
//
//   store, sources   createSiteMapStore / createSiteMapSources (parts 2 to 7 add their sources to `sources`)
//   settings()       engine.entryHints as it stands NOW (read on every call: a change needs no restart)
//   score(task, labels)  the bundled embedding model (src/navrank-runtime.mjs); absent, late or failing: lexical order
//   lend({ url, site, task })  what the owner lends the sources for one run: { origin, task, fetch?, ... }
//   journal(op, fields)  the session journal
//   baseline(site)   part 4's measured not-found page for the site, when there is one
import { siteOfAddress } from './pure/task-scope.mjs';
import { emptySiteMap, entryAddress, foldSiteMap, localeCopyOf, siteMapLocaleCopies, siteMapSubdomains, sourceChanges, SITE_MAP_V1 } from './pure/site-map.mjs';
import { rankSiteMapHybrid } from './apc-site-map.mjs';
import { deepAddressOutcome, entryAct, entryHintsSettings, learnedChanges, offerConfirmChanges, pageLinkEntries, searchAddress,
  ENTRIES_MISS_NEXT, ENTRIES_NEXT, ENTRY_HINTS_DEFAULTS } from './pure/entry-hints.mjs';

// F5 (ROW36C): the site's own files (Part 2: robots, sitemaps, read BY THE BROWSER beside the page's load) are the only
// sources that run beside a navigation. The others (the index and its DNS, the probe, the app routes, the shared map)
// serve the NEXT visit: they start when the page is in, and never compete with this page's load. A `from`, not a name.
const SITE_FILES_FROM = 'site';
const originOf = url => { try { const parsed = new URL(url); return ['http:', 'https:'].includes(parsed.protocol) ? parsed.origin : null; } catch { return null; } };
const keyOf = url => entryAddress(url)?.url ?? null;
export const SITE_MAP_OP_WAIT_MS = Object.freeze({ default: 3_000, max: 10_000 });

export function createEntryHints({ store, sources, settings = () => ENTRY_HINTS_DEFAULTS, score = null, lend = () => ({}),
  journal = () => {}, baseline = () => null, now = Date.now } = {}) {
  if (!store || !sources) throw new Error('entry hints: a site map store and its sources are required');
  const set = () => { try { return entryHintsSettings(settings()); } catch { return ENTRY_HINTS_DEFAULTS; } };
  const on = () => set().enabled === 'on';
  // One task's way on the site it began on: what it was offered, what it took, where it began its work.
  let walk = null;
  const demoted = new Set();   // search patterns that failed in this session (row 18): not tried again
  const note = (site, changes) => { try { return store.note(site, changes); } catch { return false; } };
  const rank = (record, options) => rankSiteMapHybrid(record, options, { score });

  // The START of a navigation (ruling 211): the site's map is read and its sources begin beside the page's own load.
  // Nothing here waits; `arrival` does, and only on a cold site.
  function begin(url, { task = '' } = {}) {
    if (!on()) return null;
    const site = siteOfAddress(url);
    if (!site) return null;
    sync(task, site);
    const handle = { site, url, startedAt: now(), task };
    let session = {};
    try { session = lend({ url, site, task }) ?? {}; } catch { session = {}; }
    handle.loaded = Promise.resolve().then(() => store.load(site)).catch(() => null);
    handle.run = handle.loaded.then(() => sources.run({ site, session, only: SITE_FILES_FROM })).catch(() => []);
    // A navigation to an address this task was offered: the hint was used (the journal's line; a miss if it fails).
    const key = keyOf(url);
    if (walk !== null && key !== null && walk.took === null) {
      const at = walk.offered.findIndex(entry => entry.url === key);
      if (at >= 0) { walk.took = key; walk.used = at; walk.from = walk.offered[at].from; }
    }
    // QATAR R3: the LAST offered address the task went to (took is the first, for the journal's line).
    if (walk !== null && key !== null && walk.offered.some(entry => entry.url === key)) walk.followed = key;
    return handle;
  }
  // Whether this address was offered to the task now running (row 8: such an address, on whatever site, is the task's).
  const hinted = url => { const key = keyOf(url); return key !== null && walk !== null && walk.offered.some(entry => entry.url === key); };
  // Whether the map holds this address (or the task was offered it): the addresses a landing is read closely for.
  const known = url => { const key = keyOf(url), site = siteOfAddress(url); return key !== null && (hinted(url) || (!!site && store.view(site).entries?.[key] !== undefined)); };
  // A new task begins (or the task ended): its walk is closed and said.
  function task(text, { site = null } = {}) {
    if (walk !== null && walk.said !== true && walk.ops > 0) say('left');
    walk = typeof text === 'string' && text.trim() !== '' && on() ? { task: text, site, startedAt: now(), ops: 0, offered: [], took: null, used: null, from: null, followed: null, actAt: null, said: false, confirmed: false } : null;
  }
  // The walk follows the task: other words (or none) end the one before.
  function sync(text, site = null) {
    const wanted = typeof text === 'string' && text.trim() !== '' ? text : null;
    if ((walk?.task ?? null) !== wanted) task(wanted, { site });
  }
  function say(end) {
    if (walk === null || walk.said === true) return;
    walk.said = true;
    try { journal('entry.walk', { ok: true, site: walk.site, ops: walk.ops, ms: Math.max(0, now() - walk.startedAt), offered: walk.offered.length,
      used: walk.used, from: walk.from, end }); } catch { /* a journal that cannot be written costs nothing here */ }
  }

  // The page is in. `offer`: whether this arrival is one that gets `entries` (section 4.1: it registered a task, or the
  // task had not been on this site). Returns { entries, next } or null; with `status` and what the page shows, a failed
  // deep address instead (section 4.5): { missedEntry, missReason, entries?, next }.
  async function arrival(handle, { landed = null, task: text = '', offer = true, status = null, page = null, pageLinks = null, directLanding = false, pageCanonical = null } = {}) {
    if (handle === null || handle === undefined || !on()) return null;
    await handle.loaded;
    const landedSite = siteOfAddress(landed) ?? handle.site;
    if (landedSite !== handle.site) await Promise.resolve().then(() => store.load(landedSite)).catch(() => null);
    const origin = originOf(landed);
    if (origin !== null) note(landedSite, [{ at: now(), origin }]);
    // What this arrival's OFFER may draw on (F5; seam review 812fd1fc0): the map as it stood when the page came in, plus
    // the only two things the cold wait itself adds, the site's own files and the rendered page's own links. A late source
    // that happens to finish INSIDE the wait (a fast index, a shared prior) serves the next visit, as designed.
    // The offer is BUILT: the map as the page found it, with the allowed changes folded onto it. Never a filtered view of
    // the shared store's current values (seam review 016a4a696: filtering by key kept a late source's values, and a shared
    // prior's `final` rewrote where an own-file entry pointed, to another site). The files' run reports its changes as it
    // folds them (`observe`); the page's links are told by `look`.
    const mapAtArrival = store.view(landedSite) ?? emptySiteMap(landedSite);   // a site the map knows nothing of: an empty map
    const allowed = [];
    const allow = changes => { if (Array.isArray(changes)) allowed.push(...changes); };
    const offerable = () => foldSiteMap(mapAtArrival, allowed);
    // F5: the page is in. Every other source starts now, for the landed site (a redirect may have changed it), and passes
    // the privacy gate when IT starts, not at the navigate: the session is lent again, for the page that actually loaded.
    // Not awaited: whatever is ready by the next visit folds into the store.
    // (For every arrival, a task or none: a taskless first visit still teaches the map the second one reads.)
    if (typeof landedSite === 'string' && landedSite !== '' && typeof sources.run === 'function') {
      let lateSession = {};
      try { lateSession = lend({ url: landed ?? handle.url, site: landedSite, task: typeof text === 'string' ? text : '' }) ?? {}; } catch { lateSession = {}; }
      handle.late = Promise.resolve().then(() => sources.run({ site: landedSite, session: lateSession, except: SITE_FILES_FROM })).catch(() => []);
    }
    sync(text, landedSite);
    if (walk !== null && walk.site === null) walk.site = landedSite;
    // A redirect teaches the map where the address really is.
    const asked = keyOf(handle.url), arrived = keyOf(landed);
    const outcome = deepAddressOutcome({ requested: handle.url, landed, status, title: page?.title, heading: page?.heading, text: page?.text,
      baseline: (() => { try { return baseline(handle.site); } catch { return null; } })(), signIn: page?.signIn === true });
    if (outcome.miss) {
      note(handle.site, [{ at: now(), miss: handle.url }]);
      if (walk !== null && walk.took === asked) { walk.took = null; walk.used = null; walk.from = null; }
      const entries = await rank(offerable(), { task: text, here: landed, without: [handle.url], limit: SITE_MAP_V1.arrival, fold: true });
      remember(entries);
      return { missedEntry: true, missReason: outcome.reason, ...(entries.length > 0 ? { entries } : {}), next: ENTRIES_MISS_NEXT };
    }
    // The asked address must be one the map knew when the page came in, judged on the snapshot, not the live store (Code
    // worker 3,: an entry only a late source added during this arrival must not slip in by this door).
    const askedMap = handle.site === landedSite ? mapAtArrival : (store.view(handle.site) ?? emptySiteMap(handle.site));
    // QATAR R2 (a reviewer, 12 Dec 11:03Z): a redirect is recorded when the SITE made it, to any destination (as .18 did: a
    // root's genuine 302 to a deep page keeps its record); never the arrival of the engine's own direct landing
    // (`directLanding`, from the owner, which chose it). Recording that made the root's `final` the landed page: the root
    // rung read no locale, the map offered "Home" under the landed address, and the root's prior was shared as its.
    if (asked !== null && arrived !== null && asked !== arrived && askedMap.entries?.[asked] && directLanding !== true) {
      // A redirect teaches the map where the address really is. It is THIS arrival's own observation, so it is folded into
      // the offer too on a9d9cb478: the offer's snapshot predates it, and without this the offer suggested
      // the address that had just redirected here). No deferred source is admitted by it. The offer is the LANDED site's
      // map: the asked entry is in it only when the redirect stayed on the site.
      const redirect = { at: now(), from: askedMap.entries[asked].from[0], url: handle.url, final: landed };
      note(handle.site, [redirect]);
      if (mapAtArrival.entries?.[asked]) allow([redirect]);
    }
    if (typeof landed === 'string' && landedSite) await readCanonical(landed, landedSite, pageCanonical);
    if (offer !== true || typeof text !== 'string' || text.trim() === '') return null;
    let record = offerable();
    // Row 7: a site the map knows is answered from the map at once; a site it knows nothing of waits for its sources,
    // `waitMs` at most, and they go on after the reply. (Cold is judged on the map as the page found it: what a late source
    // added in the meantime does not make a site known.)
    const cold = Object.keys(mapAtArrival.entries ?? {}).length === 0 && Object.keys(mapAtArrival.searches ?? {}).length === 0;
    const wait = set().waitMs;
    // F2 (ROW36C): on a COLD arrival that will offer, the rendered page's own links are read once, for every kind: a
    // JavaScript-rendered menu is in no fetched HTML (36c: espn's /login and marriott's lookupReservation were in the
    // sites' own menus). `pageLinks(deadlineAtMs)` is the owner's one surface read of the page it has just loaded, and the
    // links go through the same pageLinkEntries a look uses: no new detector, no new request. It runs only inside a wait
    // the arrival is already making (sources still running), on that wait's own deadline, so it makes the arrival no later
    // than it was; a warm site never reads it (row 7), and a walled page never reaches here. Measured on the pinned
    // browser: 82 ms for the first read of a loaded page, 5 to 7 ms after, against a 400 ms window.
    // (An arrival that will not offer has already returned above, before any wait: only a COLD one reaches a read.)
    // F5: the cold wait is only the site's own files' (a fast read the browser makes), never the index's or the probe's.
    // F2's read of the rendered page rides in the same budget, and on a cold arrival that will offer it is made whether
    // the files are still in flight or not: a menu the page's script renders has nothing to do with the files. Both are
    // bounded by the one budget, waitMs; a warm site waits for nothing and reads nothing (row 7).
    const filesInFlight = cold && wait > 0 && landedSite === handle.site && sources.running(handle.site, SITE_FILES_FROM);
    const readPageLinks = cold && wait > 0 && landedSite === handle.site && typeof pageLinks === 'function' ? pageLinks : null;
    if (filesInFlight || readPageLinks !== null) {
      const until = now() + wait;
      await Promise.all([
        filesInFlight ? sources.run({ site: handle.site, waitMs: wait, only: SITE_FILES_FROM, observe: allow }).catch(() => []) : null,
        readPageLinks === null ? null : Promise.resolve().then(() => readPageLinks(until)).then(model => look(model, landed, allowed), () => 0),
      ]);
      record = offerable();
    }
    const entries = await rank(record, { task: text, here: landed, limit: SITE_MAP_V1.arrival, fold: true });   // fold: an arrival offer (F1)
    if (entries.length === 0) return null;
    remember(entries);
    return { entries, next: ENTRIES_NEXT };
  }
  function remember(entries) {
    if (walk === null) return;
    for (const entry of entries) {
      const key = typeof entry.url === 'string' ? keyOf(entry.url) : null;
      if (key !== null && !walk.offered.some(held => held.url === key) && walk.offered.length < SITE_MAP_V1.request) walk.offered.push({ url: key, from: entry.from });
    }
  }

  // QATAR R2 (a reviewer's CANNOTs): a page the browser opened that has copies in other languages in the map: the
  // <link rel=canonical> its LOADED document declares (`pageCanonical(untilMs)`, the owner's bounded read of the page it
  // has just loaded: no second request, which the page's own connect-src may refuse), kept on its entry when it names
  // another copy of the same page. 600 ms at most, only for such a page; the result is noted under the forget generation
  // the read started under, so a Forget in between drops it.
  async function readCanonical(address, site, pageCanonical) {
    const key = keyOf(address);
    if (key === null || !site || typeof pageCanonical !== 'function') return;
    const view = store.view(site);
    if (!view?.entries?.[key] || siteMapLocaleCopies(view, key).copies.length < 2) return;
    const generation = typeof store.generation === 'function' ? store.generation() : undefined;
    let declared = null;
    try { declared = await Promise.race([Promise.resolve().then(() => pageCanonical(now() + 600)), new Promise(resolve => { setTimeout(resolve, 700, null).unref?.(); })]); } catch { return; }
    const href = typeof declared === 'string' ? declared : typeof declared?.result === 'string' ? declared.result : null;
    const named = href === null ? null : entryAddress(href)?.url ?? null;
    if (named === null || named === key || localeCopyOf(named)?.key !== localeCopyOf(key)?.key) return;
    try { store.note(site, [{ at: now(), from: 'page', url: key, canonical: named }], { generation }); } catch { /* never fails the arrival */ }
  }

  // A look of the page (section 5.1): its links, into the map of the site it is on.
  function look(model, address, added = null) {   // `added`: an array an arrival's offer collects this look's changes in
    if (!on()) return 0;
    const site = siteOfAddress(address);
    if (!site) return 0;
    let rows = [];
    try { rows = pageLinkEntries(model?.links, address); } catch { return 0; }
    if (rows.length === 0) return 0;
    const changes = sourceChanges('page', rows, now());
    if (Array.isArray(added)) added.push(...changes);      // the arrival's offer (F5) folds exactly these
    note(site, changes);
    return rows.length;
  }

  // An answered op of the task. `before`: the address the page stood on when the op began; `landed`: whether the op
  // left that document; `finished`: an accepted finish. The first act is where the task's work began; a finish after it
  // confirms that address as an entry of the site the task began on (and of its own site, when that is another).
  function answered(command, result, { before = null, landed = false, finished = false, task: text } = {}) {
    if (!on()) return;
    if (text !== undefined) sync(text, siteOfAddress(before));
    if (walk === null) return;
    walk.ops += 1;
    if (walk.actAt === null && typeof before === 'string' && entryAct(command?.op, result, landed)) {
      walk.actAt = before;
      say('act');
    }
    if (finished === true && walk.confirmed !== true) {
      walk.confirmed = true;
      const changes = learnedChanges(walk, now());
      if (changes.length > 0) {
        const own = siteOfAddress(walk.actAt);
        for (const site of new Set([walk.site, own].filter(Boolean))) note(site, changes);
      }
      say('finish');
    }
    // QATAR R3 (a reviewer's landing row, 12 Dec 14:35Z; 36c at 7db4d14b6): a followed offer the task ENDED on earns that
    // entry its tie-breaking credit on any finish the engine ACCEPTED there, certified or not. In 36c a cookie dialog
    // covered the form's words, the second finish was accepted "not-certified", and the strict answered-finish test above
    // (which the learned confirmation keeps) let two followed visits earn nothing. Once per walk.
    const accepted = command?.op === 'finish' && result !== null && typeof result === 'object' && result.ok !== false && result.error === undefined;
    if (accepted && walk.offerCredited !== true) {
      walk.offerCredited = true;
      const earned = offerConfirmChanges(walk, before, now());
      if (earned.length > 0) note(siteOfAddress(earned[0].confirmOffer), earned);
      if (walk.confirmed !== true) say('finish');
    }
  }

  // The `siteMap` op (section 4.2): a site's map for a task, no page needed.
  async function siteMap(command, { waitMs = null } = {}) {
    if (!on()) return { ok: false, code: 'entry_hints_off', error: 'entry hints are off (engine.entryHints.enabled)' };
    const named = typeof command?.site === 'string' ? command.site.trim() : '';
    const site = named === '' || named.length > 2_048 ? null : siteOfAddress(/^[a-z][a-z0-9+.-]*:\/\//iu.test(named) ? named : `https://${named}/`);
    if (!site) return { ok: false, error: 'siteMap takes the site: {"op":"siteMap","site":"example.com","for":"what the task wants there"}' };
    if (command.for !== undefined && (typeof command.for !== 'string' || command.for.length > 400)) return { ok: false, error: 'for takes the task in words (at most 400 characters)' };
    const text = typeof command.for === 'string' ? command.for : '';
    const wait = Number.isSafeInteger(waitMs) && waitMs >= 0 ? Math.min(waitMs, SITE_MAP_OP_WAIT_MS.max) : SITE_MAP_OP_WAIT_MS.default;
    await Promise.resolve().then(() => store.load(site)).catch(() => null);
    let session = {};
    const url = /^[a-z][a-z0-9+.-]*:\/\//iu.test(named) ? named : `https://${named}/`;
    try { session = lend({ url, site, task: text }) ?? {}; } catch { session = {}; }
    const results = await sources.run({ site, session, waitMs: wait }).catch(() => []);
    const record = store.view(site);
    const entries = await rank(record, { task: text, limit: SITE_MAP_V1.request });
    return { ok: true, site, entries, subdomains: siteMapSubdomains(record),
      ...(results.some(result => result?.pending === true) ? { reading: true, note: 'the site is still being read: ask again for more' } : {}) };
  }

  // Section 4.4 (rows 17 and 18): the address a search of these words loads on this site, from a pattern the site
  // publishes; null when the map has none that still works. `failed(pattern)` after a load that was no results page.
  async function searchBy(address, words) {
    if (!on()) return null;
    const site = siteOfAddress(address);
    if (!site) return null;
    const record = await Promise.resolve().then(() => store.load(site)).catch(() => null);
    for (const pattern of Object.keys(record?.searches ?? {})) {
      if (demoted.has(pattern)) continue;
      const url = searchAddress(pattern, words);
      if (url !== null && siteOfAddress(url) === site) return { url, pattern };
    }
    return null;
  }

  // The session is closing: nothing is read after it (F5).
  function close() { try { if (typeof sources.close === 'function') sources.close(); else sources.cancel?.(); } catch { /* a source that will not stop is the process' exit's to end */ } }

  return { begin, arrival, look, answered, task, hinted, known, siteMap, searchBy, close, searchFailed: pattern => { demoted.add(pattern); },
    enabled: on, settings: set, walk: () => (walk === null ? null : { ...walk, offered: [...walk.offered] }), store, sources };
}
