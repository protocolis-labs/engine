// ENTRYHINTS1112 part 6 (DESIGN.md sections 4.3, 4.5, 10.7; ROWS-19-32-NONAUTHOR.md rows 28, 29, 30; Advisor F3):
// Direct-landing coordinator & return-after-signIn state manager ready for owner.mjs wiring.
// Handles:
//   - Tier 1 (Part 1's SITE_MAP_V1.gate: 2 confirmations at a rate of 0.8), the `confirmed` tier (ROW36C) and Tier 2
//     (corroborated cold start) direct landing;
//   - Automatic in-op fallback to homeUrl + miss docking on 404/5xx/soft-404 (using Part 4's baseline when present);
//   - The left-without-acting miss (ROW36C): a direct landing the agent leaves, on the same site, without acting on it;
//     recorded as `leftAt` (the same demotion as a dead address), journal entry.landing.left. The first act on a
//     corroborated landing confirms it (the `confirmed` tier).
//   - Sign-in bounce target preservation (no miss docked!) -> automatic return after successful signIn -> bounded
//     local post-signIn account-area navigation mapping tagged `authRequired: true`.
import { entryAddress, rankSiteMap } from './pure/site-map.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import {
  DIRECT_LAND_DEFAULT,
  chooseDirectLanding,
  classifyLandingOutcome,
  filterSignedInNavLinks,
  signInSucceeded,
} from './pure/site-direct-land.mjs';

const RETURN_TARGET_TTL_MS = 10 * 60_000;
// ROW36C (a reviewer's three conditions for "left without acting"): an ACT is a click, a fill, a select or a submit on
// the landed page. A describe or a read is not one. (Part 1's entryAct is narrower on purpose: a click that only went to
// another page was the way there, not the work. Here a click is a click: the agent did something with the page.)
const LEFT_ACT_OPS = new Set(['clickPhrase', 'click', 'fill', 'check', 'select', 'submit', 'press']);
const pathOf = url => { try { return new URL(url).pathname.replace(/\/+$/u, ''); } catch { return null; } };
// The landed page itself, or a DEEPER address under it (/order, then /order/menu): the walk continuing, not leaving it.
const isLandedOrBelow = (url, land) => {
  const here = pathOf(url), base = pathOf(land);
  if (here === null || base === null) return false;
  try { if (new URL(url).host !== new URL(land).host) return false; } catch { return false; }
  return here === base || here.startsWith(`${base}/`);
};

export function createDirectLandingCoordinator({
  store,
  getBaseline = () => null,
  getSharedPrior = () => null,
  now = Date.now,
  mode = DIRECT_LAND_DEFAULT,
  journal = () => {},
} = {}) {
  const modeOf = typeof mode === 'function' ? mode : (() => mode);
  let pendingReturn = null; // { url, site, task, at }
  let lastDirectLand = null; // { site, entryKey, targetUrl, homeUrl, at, acted }
  const authRequiredUrls = new Map(); // site -> Set<url> (local-only marker for Part 5/7 privacy fences)
  const demotedSearches = new Map(); // site -> Set<pattern> (Row 21 amendment: demote failing learned search pattern)

  const markAuthRequired = (site, urls) => {
    let set = authRequiredUrls.get(site);
    if (!set) { set = new Set(); authRequiredUrls.set(site, set); }
    for (const u of urls) set.add(u);
  };

  function resetTask() {
    pendingReturn = null;
    lastDirectLand = null;
  }

  // The transitions of a landing, told by whichever path makes them (seam review 016a4a696: the live owner plans and
  // loads inline, so it never entered this coordinator's navigateWithDirectLand; it calls these, and that method uses the
  // same). A landing that stood and was not bounced or missed is `noteLanding`; the agent's next navigate is
  // `noteDeparture`; the task's end is `resetTask`.
  function noteLanding({ site = null, entryKey = null, targetUrl = null, landedUrl = null, homeUrl = null, tier = 2, kind = null, task = '' } = {}) {
    if (typeof site !== 'string' || typeof entryKey !== 'string' || typeof targetUrl !== 'string') return;
    lastDirectLand = { site, entryKey, targetUrl, landedUrl: landedUrl ?? targetUrl, homeUrl: homeUrl ?? targetUrl,
      at: now(), acted: false, tier, kind, task: typeof task === 'string' ? task : '' };
  }
  // ENTRYHINTS landing faults (b), a reviewer's ruling B (12 Dec 15:24Z): a direct landing the site sends to its own sign-in
  // page is a WALL (the page needs an account; Row 30: it lands, and the return after sign-in stands). It is still the
  // planned entry's landing: if the agent LEAVES it without signing in or acting, the entry records `left` (a miss, as for
  // any landing left unacted). A successful sign-in closes it with nothing recorded; an act on the wall never earns the
  // `confirmed` tier (signing in is not the work). The entry is the plan's key; the owner tells only the address it
  // planned, so the map resolves it (the key itself, or the one entry whose recorded final it is; else none is recorded).
  // The owner plans inline and tells the plan here before it loads (notePlannedLanding); a bounce from that load is a wall
  // on the plan's OWN key (a reviewer's CANNOT on 2e32afc90: two entries can share one recorded final, and a key
  // inferred from the final is lost or wrong). Without a told plan (another caller), the address itself must be a key.
  let plannedLanding = null; // { site, entryKey, targetUrl }
  function notePlannedLanding({ site = null, entryKey = null, targetUrl = null } = {}) {
    const target = entryAddress(targetUrl ?? '')?.url ?? null;
    plannedLanding = typeof site === 'string' && typeof entryKey === 'string' && target !== null ? { site, entryKey, targetUrl: target } : null;
  }
  function wallEntryKey(site, url) {
    const planned = plannedLanding;
    plannedLanding = null;
    if (planned !== null && planned.site === site && planned.targetUrl === url) return planned.entryKey;
    return store.view?.(site)?.entries?.[url] ? url : null;
  }
  function openWall({ site, entryKey = null, targetUrl, wallUrl = null, task = '' }) {
    const key = entryKey ?? wallEntryKey(site, targetUrl);
    if (typeof site !== 'string' || typeof key !== 'string' || typeof targetUrl !== 'string') { lastDirectLand = null; return; }
    lastDirectLand = { site, entryKey: key, targetUrl, landedUrl: entryAddress(wallUrl ?? '')?.url ?? targetUrl, homeUrl: targetUrl,
      at: now(), acted: false, tier: 2, kind: null, task: typeof task === 'string' ? task : '', wall: true };
  }
  function noteDeparture({ site = null, requestedUrl = null, task = '' } = {}) {
    if (!lastDirectLand) return;
    if (site === null || lastDirectLand.site !== site) { lastDirectLand = null; return; }      // another site, or none: recorded on neither
    // A navigate for ANOTHER task: the task the landing was made for has ended, acted or not. Not a leaving.
    if (typeof task === 'string' && task.trim() !== '' && lastDirectLand.task && task.trim() !== lastDirectLand.task) { lastDirectLand = null; return; }
    const next = entryAddress(requestedUrl)?.url ?? null;
    // An address this map cannot hold is neither: the landing stays open. The landed page or below it: the walk
    // continues, and the landing is still open to an act, or to a leaving.
    if (next === null || isLandedOrBelow(next, lastDirectLand.landedUrl ?? lastDirectLand.targetUrl)) return;
    if (lastDirectLand.wall === true && isLandedOrBelow(next, lastDirectLand.targetUrl)) return;   // trying the walled page again
    if (!lastDirectLand.acted) {
      store.note(site, [{ at: now(), left: lastDirectLand.entryKey }]);
      try { journal('entry.landing.left', { ok: true, site }); } catch { /* a journal never fails a navigate */ }
    }
    lastDirectLand = null;
  }
  function noteNonNavigationAct(command, result, pageUrl = null) {
    if (!lastDirectLand) return;
    // Ruling B (a reviewer's CANNOT on 2e32afc90): on a WALL no act counts (a help click leaves the visitor unsigned);
    // only a successful sign-in passes it (afterSignIn).
    if (lastDirectLand.wall === true) return;
    // Only an act ON the landed page (or below it) counts, and only one that succeeded.
    if (!LEFT_ACT_OPS.has(command?.op) || result?.ok === false) return;
    const here = entryAddress(pageUrl ?? lastDirectLand.landedUrl ?? lastDirectLand.targetUrl)?.url;
    if (here && !isLandedOrBelow(here, lastDirectLand.landedUrl ?? lastDirectLand.targetUrl)) return;
    // The `confirmed` tier: the first act on a corroborated landing counts for that landing, once.
    if (!lastDirectLand.acted && lastDirectLand.tier === 2 && lastDirectLand.kind) {
      store.note(lastDirectLand.site, [{ at: now(), confirmLanding: lastDirectLand.entryKey, kind: lastDirectLand.kind }]);
    }
    lastDirectLand.acted = true;
  }

  /**
   * Execute a `navigate` command with Tier 1 / Tier 2 direct landing, soft-404/404 recovery, and sign-in bounce capture.
   * `loadUrl(url)` -> `{ url, status?, html?, title?, heading?, bodyText?, hasPasswordForm? }`.
   */
  async function navigateWithDirectLand({ command, task = '', loadUrl }) {
    const requestedUrl = command?.url;
    const site = siteOfAddress(requestedUrl);
    if (!site || typeof loadUrl !== 'function') return null;

    // ROW36C, the left-without-acting miss. Of a DIRECT landing only: an entry the agent chose from the offered list keeps
    // today's rule (a miss only when the address is dead). If the agent's next navigate on the same site goes anywhere but
    // the landed page or below it, and no act happened there, the landing was wrong: it is recorded under its own name
    // (`leftAt`, journal entry.landing.left) and counts toward the same demotion a dead address does. This reply does not
    // change: it is the next navigate's own. The one case not caught: the agent gives up without navigating.
    const activeTask = typeof command?.task === 'string' && command.task.trim() ? command.task : task;
    noteDeparture({ site, requestedUrl, task: activeTask });

    const record = await store.load(site);
    const baseline = getBaseline(site);
    const plan = chooseDirectLanding(record, {
      url: requestedUrl,
      task: activeTask,
      mode: command?.landMode ?? modeOf({ site, command }),
      directLand: command?.directLand !== false,
      sharedPrior: getSharedPrior(site),
    });

    if (plan) {
      const first = await loadUrl(plan.targetUrl);
      const outcome = classifyLandingOutcome({
        requestedUrl: plan.targetUrl,
        landedUrl: first?.url,
        status: first?.status ?? 200,
        html: first?.html ?? '',
        title: first?.title ?? '',
        heading: first?.heading ?? '',
        bodyText: first?.bodyText ?? '',
        hasPasswordForm: first?.hasPasswordForm === true,
        baseline,
        homeUrl: plan.homeUrl,
        expectLocale: plan.expectLocale ?? null,
      });

      // Row 28 amendment: a sign-in wall is NOT a miss; preserve target for Row 30 return-after-signIn.
      if (outcome.outcome === 'signin_bounce') {
        if (outcome.preserveTarget) {
          pendingReturn = { url: outcome.preserveTarget, site, task: activeTask, at: now() };
        }
        openWall({ site, entryKey: plan.entryKey, targetUrl: plan.targetUrl, wallUrl: first?.url ?? null, task: activeTask });
        const entries = rankSiteMap(store.view(site), { fold: true, task: activeTask, here: first?.url });
        return {
          ok: true,
          page: { url: first?.url ?? plan.targetUrl },
          landed: plan.landed,
          homeUrl: plan.homeUrl,
          bouncedToSignIn: true,
          wantedUrl: outcome.preserveTarget,
          entries,
          load: first,
        };
      }

      // Row 29: direct-landed 404/5xx/soft-404/home-bounce docks a miss and falls back to homeUrl in the same op!
      // (QATAR R2: an arrival in another language falls back the same way, with no miss.)
      if (outcome.isMiss || outcome.outcome === 'locale_redirect') {
        if (outcome.isMiss) store.note(site, [{ at: now(), miss: plan.entryKey }]);
        const fallback = await loadUrl(plan.homeUrl);
        const entries = rankSiteMap(store.view(site), { fold: true, task: activeTask, without: [plan.targetUrl, plan.entryKey], here: fallback?.url });
        return {
          ok: true,
          page: { url: fallback?.url ?? plan.homeUrl },
          fallbackFrom: plan.targetUrl,
          missReason: outcome.reason,
          entries,
          load: fallback,
        };
      }

      noteLanding({ site, entryKey: plan.entryKey, targetUrl: plan.targetUrl, landedUrl: first?.url ?? plan.targetUrl, homeUrl: plan.homeUrl,
        tier: plan.tier, kind: plan.kind, task: activeTask });
      const entries = rankSiteMap(store.view(site), { fold: true, task: activeTask, here: first?.url });
      return {
        ok: true,
        page: { url: first?.url ?? plan.targetUrl },
        landed: plan.landed,
        homeUrl: plan.homeUrl,
        entries,
        load: first,
      };
    }

    // Ordinary navigate (deep address, offer mode, no qualifying direct-land entry, or taskless navigate).
    const loaded = await loadUrl(requestedUrl);
    const outcome = classifyLandingOutcome({
      requestedUrl,
      landedUrl: loaded?.url,
      status: loaded?.status ?? 200,
      html: loaded?.html ?? '',
      title: loaded?.title ?? '',
      heading: loaded?.heading ?? '',
      bodyText: loaded?.bodyText ?? '',
      hasPasswordForm: loaded?.hasPasswordForm === true,
      baseline,
      homeUrl: `https://${new URL(requestedUrl).host}/`,
    });

    if (outcome.outcome === 'signin_bounce' && outcome.preserveTarget) {
      pendingReturn = { url: outcome.preserveTarget, site, task: activeTask, at: now() };
      const entries = rankSiteMap(store.view(site), { fold: true, task: activeTask, here: loaded?.url });
      return {
        ok: true,
        page: { url: loaded?.url ?? requestedUrl },
        bouncedToSignIn: true,
        wantedUrl: outcome.preserveTarget,
        entries,
        load: loaded,
      };
    }

    if (outcome.isMiss) {
      store.note(site, [{ at: now(), miss: requestedUrl }]);
      const entries = rankSiteMap(store.view(site), { fold: true, task: activeTask, without: [requestedUrl], here: loaded?.url });
      // Aligned with Part 1 (e7f6c7e6f): the browser did load a page, so `ok` stays true while `missedEntry` + `missReason` flag it.
      return {
        ok: true,
        missedEntry: true,
        missReason: outcome.reason,
        page: { url: loaded?.url ?? requestedUrl },
        entries,
        load: loaded,
      };
    }

    const entries = rankSiteMap(store.view(site), { fold: true, task: activeTask, here: loaded?.url });
    return {
      ok: true,
      page: { url: loaded?.url ?? requestedUrl },
      entries,
      load: loaded,
    };
  }

  /**
   * Hook called right after `case 'signIn'` finishes (Row 30 & §10.7; gated by a reviewer before 0.10.15.15, 12 Dec 03:09Z).
   * It NEVER navigates. A sign-in that interrupted an engine-chosen landing (recordSignInBounce) is answered with
   * `returnTo`, the page that landing was going to, for the agent to choose; and only when the sign-in is on that saved
   * site, under the same task, with no agent navigation since the bounce (noteAgentNavigation clears it), within the TTL.
   * Otherwise nothing is answered and the saved return is dropped. A failed or abandoned sign-in answers nothing.
   * The signed-in page's own navigation links are still mapped locally (`authRequired: true`).
   */
  async function afterSignIn({ answered, currentUrl = '', task = '', readNavLinks } = {}) {
    // A step that has not signed in yet (a code to enter, a person needed) is part of the same sign-in: the saved return
    // waits for its outcome. A successful sign-in consumes it, answered or dropped.
    if (!signInSucceeded(answered)) {
      return { returnTo: null, mappedAuthEntries: 0 };
    }
    const saved = pendingReturn;
    pendingReturn = null;
    if (lastDirectLand?.wall === true) lastDirectLand = null;   // ruling B: the wall was passed; nothing is recorded

    let returnTo = null;
    const activeUrl = currentUrl;
    const sameSite = saved && siteOfAddress(currentUrl) === saved.site;
    const stated = typeof task === 'string' ? task.trim() : '';
    const sameTask = saved && stated !== '' && stated === `${saved.task ?? ''}`.trim();
    if (saved && now() - saved.at <= RETURN_TARGET_TTL_MS && sameSite && sameTask && entryAddress(currentUrl)?.url !== saved.url) {
      returnTo = saved.url;
    }

    // Bounded post-signIn account-area navigation mapping (one page's nav links, local-only authRequired: true).
    let mappedAuthEntries = 0;
    const site = siteOfAddress(activeUrl) ?? saved?.site ?? null;
    if (site && typeof readNavLinks === 'function') {
      try {
        const rawLinks = await readNavLinks();
        const filtered = filterSignedInNavLinks(rawLinks, { site, limit: 40 });
        if (filtered.length > 0) {
          const at = now();
          store.note(site, filtered.map(item => ({
            at,
            from: 'page',
            url: item.url,
            words: item.words,
            ...(item.kind ? { kind: item.kind } : {}),
            region: item.region,
            authRequired: true, // Persisted directly in Part 1 store (1968ab2ce)!
          })));
          markAuthRequired(site, filtered.map(item => item.url));
          mappedAuthEntries = filtered.length;
        }
      } catch { /* non-fatal */ }
    }

    return { returnTo, mappedAuthEntries };
  }

  /**
   * Execute a site search using a learned/published search pattern with automatic error/soft-404 demotion
   * and in-op typed fallback (Row 17, 18 & Row 21 amendment).
   */
  async function searchWithPatternFallback({ site, query, loadUrl, fallbackTypedSearch, homeUrl = null }) {
    const cleanQuery = typeof query === 'string' ? query.trim() : '';
    if (!site || !cleanQuery) return null;
    const record = await store.load(site);
    const demoted = demotedSearches.get(site) ?? new Set();
    const candidates = Object.keys(record?.searches ?? {}).filter(tpl => !demoted.has(tpl));
    const baseline = getBaseline(site);

    for (const template of candidates) {
      const targetUrl = template.replace('{words}', encodeURIComponent(cleanQuery));
      const loaded = await loadUrl(targetUrl);
      const outcome = classifyLandingOutcome({
        requestedUrl: targetUrl,
        landedUrl: loaded?.url,
        status: loaded?.status ?? 200,
        html: loaded?.html ?? '',
        title: loaded?.title ?? '',
        heading: loaded?.heading ?? '',
        bodyText: loaded?.bodyText ?? '',
        baseline,
        homeUrl,
      });
      if (!outcome.isMiss && loaded?.ok !== false && loaded?.resultsDrawn !== false) {
        return { ok: true, via: 'search_pattern', template, page: { url: loaded?.url ?? targetUrl }, load: loaded };
      }
      // Demote failed/soft-404 pattern so future searches skip it, and fall back to typing in the same op!
      let set = demotedSearches.get(site);
      if (!set) { set = new Set(); demotedSearches.set(site, set); }
      set.add(template);
    }

    if (typeof fallbackTypedSearch === 'function') {
      const typed = await fallbackTypedSearch(cleanQuery);
      return { ...typed, via: typed?.via ?? 'typed_fallback', patternDemoted: candidates.length > 0 };
    }
    return { ok: false, via: 'none', patternDemoted: candidates.length > 0 };
  }

  // The agent's own navigation (navigate, back, forward): a return saved before it no longer continues where the agent is.
  function noteAgentNavigation() {
    pendingReturn = null;
  }

  // The page the agent is on: its exact address, its document and its main-frame navigation count (runtime.pageRevision()).
  // A different address (a link followed, a pop-up followed, a same-document route change), another document, or any
  // main-frame navigation since (a same-document round trip away and back: a reviewer's third probe) is another page.
  // Without an address or a navigation count the page is unknown (and a return never stands on an unknown page).
  const pageIdOf = page => (page && typeof page.url === 'string' && Number.isFinite(page.navigationEpoch)
    ? `${page.url}|${page.documentGeneration ?? ''}|${page.committedDocumentId ?? ''}|${page.navigationEpoch}` : null);
  function recordSignInBounce({ url, site, task = '', page = null } = {}) {
    const clean = entryAddress(url)?.url;
    if (!clean || !site) return;
    pendingReturn = { url: clean, site, task, at: now(), page: pageIdOf(page) };
    openWall({ site, targetUrl: clean, wallUrl: page?.url ?? null, task });
  }
  // At the START of every signIn op (a reviewer's CANNOTs on 16a1347df and 2bc76274b): the return stands only if the
  // agent is still on the exact page the landing bounced to, or on the page its own previous signIn step left it. Whatever
  // moved the page in between (a link, a followed pop-up, a route change, a navigation) drops it; so does an unknown page.
  function signInBegins(page) {
    if (!pendingReturn) return;
    const id = pageIdOf(page);
    if (pendingReturn.page === null || id === null || id !== pendingReturn.page) pendingReturn = null;
  }
  // At the END of a signIn op whose answer did not consume the return (a code to enter, a person needed): the page its own
  // redirects led to is where the next step must begin.
  function signInStepEnded(page) {
    if (!pendingReturn) return;
    pendingReturn.page = pageIdOf(page);
  }

  return {
    navigateWithDirectLand,
    noteLanding,
    noteDeparture,
    afterSignIn,
    searchWithPatternFallback,
    noteNonNavigationAct,
    recordSignInBounce,
    noteAgentNavigation,
    signInBegins,
    signInStepEnded,
    resetTask,
    notePlannedLanding,
    getPendingReturn: () => pendingReturn ? { ...pendingReturn } : null,
    isAuthRequired: (site, url) => authRequiredUrls.get(site)?.has(entryAddress(url)?.url) === true,
    isSearchPatternDemoted: (site, pattern) => demotedSearches.get(site)?.has(pattern) === true,
    authRequiredSites: () => [...authRequiredUrls.keys()],
  };
}
